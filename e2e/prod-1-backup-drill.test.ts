import { chmod, mkdir, mkdtemp, readdir, readFile, rm, writeFile } from 'node:fs/promises';
import { createServer, type IncomingMessage, type Server } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import type { BackupCreateOutput } from '#core/contract/index.js';
import { serverEnvSchema } from '#core/server/index.js';

import { runDrillFetch } from '../scripts/prod-1/drill-fetch.js';
import { loadOverlay, overlayPath, renderOverlay } from '../scripts/prod-1/manifest-policy.js';
import { shipBackup } from '../scripts/prod-1/off-node-backup.js';
import { objectNameFor } from '../scripts/prod-1/off-node-target.js';
import { runRestoreDrill, type DrillReport } from '../scripts/prod-1/restore-drill.js';

import { Bridge, unwrap } from './harness.js';

const harnessMasterKey = Buffer.alloc(32, 7).toString('base64');
const objectStoreToken = 'object-store-token-fixture';

interface Fixture {
  root: string;
  server: Server;
  objects: Map<string, Buffer>;
  backup: BackupCreateOutput;
  stale: BackupCreateOutput;
  config: string;
  fetchConfig: string;
  keyFile: string;
  anchorFile: string;
  object: string;
  masterKeyFile: string;
  drillRoot: string;
}

let fixture: Fixture | null = null;
const cleanups: (() => Promise<void>)[] = [];

const required = (): Fixture => {
  if (fixture === null) throw new Error('fixture was not prepared');
  return fixture;
};

const readRequest = async (request: IncomingMessage): Promise<Buffer> => {
  const chunks: Buffer[] = [];
  for await (const chunk of request) chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk)));
  return Buffer.concat(chunks);
};

const startObjectStore = async (objects: Map<string, Buffer>): Promise<{ server: Server; endpoint: string }> => {
  const server = createServer((request, response) => {
    void (async () => {
      if (request.headers.authorization !== `Bearer ${objectStoreToken}`) {
        response.writeHead(401).end();
        return;
      }
      const key = request.url ?? '';
      if (request.method === 'PUT') {
        const body = await readRequest(request);
        if (request.headers['if-none-match'] === '*' && objects.has(key)) {
          response.writeHead(412).end();
          return;
        }
        objects.set(key, body);
        response.writeHead(201).end();
        return;
      }
      const stored = objects.get(key);
      if (request.method !== 'GET' || stored === undefined) {
        response.writeHead(404).end();
        return;
      }
      response.writeHead(200, { 'content-length': String(stored.length) }).end(stored);
    })();
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  if (address === null || typeof address === 'string') throw new Error('object store did not bind');
  return { server, endpoint: `http://127.0.0.1:${String(address.port)}` };
};

const writeSecretFile = async (path: string, value: string): Promise<string> => {
  await writeFile(path, `${value}\n`, { mode: 0o600 });
  return path;
};

const configFiles = async (root: string, endpoint: string, keyFile: string): Promise<{ config: string; fetchConfig: string }> => {
  const tokenFile = await writeSecretFile(join(root, 'object-store.token'), objectStoreToken);
  const target = { kind: 'https', endpoint, prefix: 'ztab/prod-1', tokenFile };
  const config = join(root, 'config.json');
  await writeFile(config, JSON.stringify({ target, keyFile }), { mode: 0o600 });
  const fetchConfig = join(root, 'fetch.json');
  await writeFile(fetchConfig, JSON.stringify({ target }), { mode: 0o600 });
  return { config, fetchConfig };
};

let fetched = 0;

const fetchStage = async (object: string): Promise<{ out: string; envelopeSha256: string }> => {
  const { root, fetchConfig } = required();
  fetched += 1;
  const out = join(root, `fetched-${String(fetched)}.json`);
  return runDrillFetch(['--config', fetchConfig, '--object', object, '--out', out], { env: { PATH: process.env.PATH ?? '' } });
};

interface StageTwo {
  readonly keyFile?: string;
  readonly masterKeyFile?: string;
  readonly anchorFile?: string;
}

const restoreStage = (envelope: { out: string; envelopeSha256: string }, overrides: StageTwo = {}): Promise<DrillReport> => {
  const fixtureFiles = required();
  return runRestoreDrill([
    '--envelope',
    envelope.out,
    '--envelope-sha256',
    envelope.envelopeSha256,
    '--key-file',
    overrides.keyFile ?? fixtureFiles.keyFile,
    '--master-key-file',
    overrides.masterKeyFile ?? fixtureFiles.masterKeyFile,
    '--anchor-file',
    overrides.anchorFile ?? fixtureFiles.anchorFile,
    '--work-root',
    fixtureFiles.drillRoot,
  ]);
};

const checksOf = (report: DrillReport): [string, boolean][] => report.checks.map((check) => [check.name, check.ok]);

beforeAll(async () => {
  const root = await mkdtemp(join(tmpdir(), 'ztab-e2e-prod1-drill-'));
  cleanups.push(() => rm(root, { recursive: true, force: true }));
  await chmod(root, 0o700);
  const backupDir = join(root, 'backups');
  const anchorFile = join(root, 'audit.anchor');
  const bridge = await Bridge.start({ backupDir, auditAnchorFile: anchorFile });
  let backup: BackupCreateOutput;
  let stale: BackupCreateOutput;
  try {
    const activity = async (name: string): Promise<void> => {
      unwrap(
        await bridge.owner.credentialIssue({
          name,
          connectionId: bridge.connection,
          executionMode: 'approval',
          grants: [{ operationId: 'gmail.messages.modify', constraints: {} }],
        }),
      );
    };
    await activity('drill-activity');
    stale = unwrap(await bridge.owner.backupCreate());
    await activity('drill-activity-later');
    backup = unwrap(await bridge.owner.backupCreate());
  } finally {
    await bridge.close();
  }
  const objects = new Map<string, Buffer>();
  const { server, endpoint } = await startObjectStore(objects);
  const keyFile = await writeSecretFile(join(root, 'envelope.key'), Buffer.alloc(32, 11).toString('base64'));
  const { config, fetchConfig } = await configFiles(root, endpoint, keyFile);
  const masterKeyFile = await writeSecretFile(join(root, 'master.key'), harnessMasterKey);
  const drillRoot = join(root, 'drills');
  await mkdir(drillRoot, { mode: 0o700 });
  const object = objectNameFor(backup.directory.split('/').at(-1) ?? '');
  fixture = { root, server, objects, backup, stale, config, fetchConfig, keyFile, anchorFile, object, masterKeyFile, drillRoot };
}, 60_000);

afterAll(async () => {
  if (fixture !== null) {
    const { server } = fixture;
    await new Promise<void>((resolve) => server.close(() => {
      resolve();
    }));
    fixture = null;
  }
  await Promise.all(cleanups.splice(0).map((cleanup) => cleanup()));
});

describe('e2e/prod-1: off-node encrypted backup and isolated restore drill', () => {
  it('ships the newest server backup encrypted, idempotently, and reads it back', async () => {
    const { backup, config, objects, object } = required();
    const shipped = await shipBackup(['--config', config, '--backup-root', join(required().root, 'backups')]);
    expect(shipped).toMatchObject({ object, put: 'created', readback: 'verified', auditHead: backup.manifest.auditHead });
    const stored = objects.get(`/ztab/prod-1/${object}`);
    expect(stored?.toString('utf8')).toContain('ztab-off-node-backup/1');
    expect(stored?.includes(Buffer.from(backup.manifest.archiveSha256))).toBe(false);
    const again = await shipBackup(['--config', config, '--backup-dir', backup.directory]);
    expect(again).toMatchObject({ object, put: 'already-present', readback: 'verified' });
    expect(objects.size).toBe(1);
  });

  it('fetches with object-store credentials only, then restores in a separate stage against the independent anchor', async () => {
    const { backup, object, anchorFile, drillRoot } = required();
    const anchorBefore = await readFile(anchorFile, 'utf8');
    const envelope = await fetchStage(object);
    const report = await restoreStage(envelope);
    expect(checksOf(report)).toEqual([
      ['envelope', true],
      ['decrypt', true],
      ['integrity', true],
      ['anchor', true],
      ['isolation', true],
      ['restore', true],
      ['audit-chain', true],
    ]);
    expect(report).toMatchObject({ result: 'pass', auditHead: backup.manifest.auditHead, envelopeSha256: envelope.envelopeSha256 });
    expect(await readFile(anchorFile, 'utf8')).toBe(anchorBefore);
    expect(await readdir(drillRoot)).toEqual([]);
  }, 120_000);

  it('fails a rolled-back backup and a contradicted head against the independent anchor', async () => {
    const { root, stale, backup, config, anchorFile, drillRoot } = required();
    const shipped = await shipBackup(['--config', config, '--backup-dir', stale.directory]);
    expect(shipped.auditHead.seq).toBeLessThan(backup.manifest.auditHead.seq);
    const rolledBack = await restoreStage(await fetchStage(shipped.object));
    expect(rolledBack.result).toBe('fail');
    expect(rolledBack.checks.at(-1)).toMatchObject({ name: 'anchor', ok: false });
    expect(rolledBack.checks.at(-1)?.detail).toMatch(/predates independent anchor/u);

    const latest = await fetchStage(required().object);
    const forgedHead = join(root, 'forged-head.anchor');
    await writeFile(forgedHead, `${JSON.stringify({ seq: backup.manifest.auditHead.seq, hash: 'f'.repeat(64) })}\n`, { mode: 0o600 });
    const contradicted = await restoreStage(latest, { anchorFile: forgedHead });
    expect(contradicted.checks.at(-1)).toMatchObject({ name: 'anchor', ok: false });
    expect(contradicted.checks.at(-1)?.detail).toMatch(/contradicts/u);

    const forgedHistory = join(root, 'forged-history.anchor');
    await writeFile(forgedHistory, `${JSON.stringify({ seq: 1, hash: 'f'.repeat(64) })}\n`, { mode: 0o600 });
    const regressed = await restoreStage(latest, { anchorFile: forgedHistory });
    expect(regressed.checks.at(-1)).toMatchObject({ name: 'restore', ok: false });
    expect(regressed.checks.at(-1)?.detail).toMatch(/regressed/u);

    const empty = join(root, 'empty.anchor');
    await writeFile(empty, '', { mode: 0o600 });
    expect((await restoreStage(latest, { anchorFile: empty })).checks.at(-1)).toMatchObject({ name: 'anchor', ok: false });
    expect(await readFile(anchorFile, 'utf8')).toContain(backup.manifest.auditHead.hash);
    expect(await readdir(drillRoot)).toEqual([]);
  }, 120_000);

  it('fails deterministically on a wrong envelope key, a tampered object, a swapped envelope or a different master key', async () => {
    const { root, object, objects, drillRoot } = required();
    const envelope = await fetchStage(object);
    const wrongKey = await writeSecretFile(join(root, 'wrong-envelope.key'), Buffer.alloc(32, 12).toString('base64'));
    const wrongKeyReport = await restoreStage(envelope, { keyFile: wrongKey });
    expect(wrongKeyReport.result).toBe('fail');
    expect(wrongKeyReport.checks.at(-1)).toMatchObject({ name: 'decrypt', ok: false });

    const wrongMaster = await writeSecretFile(join(root, 'wrong-master.key'), Buffer.alloc(32, 8).toString('base64'));
    const wrongMasterReport = await restoreStage(envelope, { masterKeyFile: wrongMaster });
    expect(wrongMasterReport.result).toBe('fail');
    expect(wrongMasterReport.checks.at(-1)).toMatchObject({ name: 'restore', ok: false });
    expect(await readdir(drillRoot)).toEqual([]);

    const swapped = await restoreStage({ out: envelope.out, envelopeSha256: '0'.repeat(64) });
    expect(swapped.checks).toEqual([expect.objectContaining({ name: 'envelope', ok: false })]);

    const path = `/ztab/prod-1/${object}`;
    const original = objects.get(path) ?? Buffer.alloc(0);
    const parsed: unknown = JSON.parse(original.toString('utf8'));
    if (typeof parsed !== 'object' || parsed === null || !('ciphertext' in parsed) || typeof parsed.ciphertext !== 'string') throw new Error('unexpected envelope');
    const ciphertext = Buffer.from(parsed.ciphertext, 'base64');
    ciphertext[10] = (ciphertext[10] ?? 0) ^ 0xff;
    objects.set(path, Buffer.from(JSON.stringify({ ...parsed, ciphertext: ciphertext.toString('base64') })));
    try {
      const tampered = await restoreStage(await fetchStage(object));
      expect(tampered.result).toBe('fail');
      expect(tampered.checks.at(-1)).toMatchObject({ name: 'decrypt', ok: false });
    } finally {
      objects.set(path, original);
    }
    await expect(fetchStage('absent.ztab-backup.json')).rejects.toThrow(/404/u);
  }, 120_000);

  it('feeds the prod-1 overlay ConfigMap into the real server env schema', async () => {
    const overlay = renderOverlay(await loadOverlay(fileURLToPath(new URL(`../${overlayPath}`, import.meta.url))));
    const configMap = overlay.documents.find((document) => document.kind === 'ConfigMap');
    const data = configMap?.data;
    const env = serverEnvSchema.parse({ ...(typeof data === 'object' ? data : {}), ZTAB_MASTER_KEY: harnessMasterKey });
    expect(env).toMatchObject({ ZTAB_DB_DRIVER: 'pglite', ZTAB_OWNER_ALLOW_REMOTE: false, ZTAB_RELEASE_ENABLED: 'false' });
    expect(env.ZTAB_LISTENERS).toBeDefined();
  });
});
