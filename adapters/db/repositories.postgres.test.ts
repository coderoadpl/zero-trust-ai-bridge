import { spawn, type ChildProcessWithoutNullStreams } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { dirname, join } from 'node:path';
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';

import pg from 'pg';
import { afterAll, describe, expect, it } from 'vitest';
import { z } from 'zod';

import { createAesGcmEncryptor, keyIdForMasterKey } from '#adapters/crypto/encryptor.js';
import { sha256Hasher } from '#adapters/crypto/hasher.js';
import { EncryptedBlobSchema } from '#core/domain/index.js';
import type { AuditAppendInput, EncryptorPort } from '#core/server/index.js';
import { serverEnvSchema } from '#core/server/index.js';

import { createDb, type DbHandle } from './client.js';
import { secretValueContext } from './encrypted-columns.js';
import { releaseLifecycleRepositorySuite, releaseProfileRepositorySuite, releaseRepositorySuite } from './release-repository-suite.js';
import { repositorySuite, secretRepositorySuite } from './repository-suite.js';

const rootDir = join(dirname(fileURLToPath(import.meta.url)), '../..');
const tsxBin = join(rootDir, 'node_modules/.bin/tsx');
const childEntry = join(rootDir, 'adapters/db/postgres-lane-child.ts');
const masterKey = randomBytes(32).toString('base64');

const migratedUrl = new URL(z.url().parse(process.env.DATABASE_URL));
const templateDatabase = migratedUrl.pathname.slice(1);
const adminUrl = new URL(migratedUrl);
adminUrl.pathname = '/postgres';

const admin = new pg.Client({ connectionString: adminUrl.toString() });
const adminReady = admin.connect();
let cloneCounter = 0;

afterAll(async () => {
  await admin.end();
});

const cloneMigratedDatabase = async (): Promise<string> => {
  await adminReady;
  cloneCounter += 1;
  const name = `${templateDatabase}_clone_${process.pid}_${cloneCounter}`;
  await admin.query(`create database ${admin.escapeIdentifier(name)} template ${admin.escapeIdentifier(templateDatabase)}`);
  const cloneUrl = new URL(migratedUrl);
  cloneUrl.pathname = `/${name}`;
  return cloneUrl.toString();
};

const dropDatabase = async (databaseUrl: string): Promise<void> => {
  const name = new URL(databaseUrl).pathname.slice(1);
  await admin.query(`drop database if exists ${admin.escapeIdentifier(name)}`);
};

const openClone = async (encryptor: EncryptorPort): Promise<DbHandle> => {
  const databaseUrl = await cloneMigratedDatabase();
  const env = serverEnvSchema.parse({ ZTAB_MASTER_KEY: masterKey, ZTAB_DB_DRIVER: 'postgres', DATABASE_URL: databaseUrl });
  const db = await createDb(env, encryptor, sha256Hasher);
  return {
    ...db,
    close: async () => {
      await db.close();
      await dropDatabase(databaseUrl);
    },
  };
};

repositorySuite('Postgres', openClone);
secretRepositorySuite('Postgres', openClone);
releaseRepositorySuite('Postgres', openClone);
releaseProfileRepositorySuite('Postgres', openClone);
releaseLifecycleRepositorySuite('Postgres', openClone);

const childEventSchema = z.discriminatedUnion('event', [
  z.object({ event: z.literal('ready') }),
  z.object({ event: z.literal('running') }),
  z.object({ event: z.literal('result'), result: z.unknown() }),
]);

type ChildEvent = z.infer<typeof childEventSchema>;

class LaneChild {
  readonly events: ChildEvent[] = [];
  readonly exited: Promise<number | null>;
  closed = false;
  private readonly process: ChildProcessWithoutNullStreams;
  private stderr = '';
  private waiters: (() => void)[] = [];

  constructor(databaseUrl: string, command: Record<string, unknown>) {
    this.process = spawn(tsxBin, [childEntry, JSON.stringify(command)], {
      cwd: rootDir,
      env: { PATH: process.env.PATH, HOME: process.env.HOME, TMPDIR: process.env.TMPDIR, DATABASE_URL: databaseUrl },
    });
    this.process.stderr.on('data', (chunk) => {
      this.stderr += String(chunk);
    });
    createInterface({ input: this.process.stdout }).on('line', (line) => {
      this.events.push(childEventSchema.parse(JSON.parse(line)));
      this.wake();
    });
    this.exited = new Promise((resolve) => {
      this.process.on('close', (code) => {
        this.closed = true;
        this.wake();
        resolve(code);
      });
    });
  }

  has(event: ChildEvent['event']): boolean {
    return this.events.some((candidate) => candidate.event === event);
  }

  result(): unknown {
    return this.events.find((candidate) => candidate.event === 'result')?.result;
  }

  nextChange(): Promise<void> {
    return new Promise<void>((resolve) => this.waiters.push(resolve));
  }

  diagnostics(): string {
    return `events=${JSON.stringify(this.events)} stderr=${this.stderr}`;
  }

  send(signal: 'go' | 'release'): void {
    this.process.stdin.write(`${signal}\n`);
  }

  kill(): void {
    if (!this.closed) this.process.kill('SIGKILL');
  }

  private wake(): void {
    for (const wake of this.waiters.splice(0)) wake();
  }
}

const waitUntil = async (children: readonly LaneChild[], predicate: () => boolean): Promise<void> => {
  while (!predicate()) {
    if (children.every((child) => child.closed) || children.some((child) => child.closed && !child.has('result'))) {
      throw new Error(`lane children stopped early: ${children.map((child) => child.diagnostics()).join(' | ')}`);
    }
    await Promise.race(children.filter((child) => !child.closed).map((child) => child.nextChange()));
  }
};

const withChildren = async (
  databaseUrl: string,
  commands: readonly Record<string, unknown>[],
  run: (children: readonly LaneChild[]) => Promise<void>,
): Promise<void> => {
  const children = commands.map((command) => new LaneChild(databaseUrl, command));
  try {
    await waitUntil(children, () => children.every((child) => child.has('ready')));
    await run(children);
    await expect(Promise.all(children.map((child) => child.exited))).resolves.toEqual(children.map(() => 0));
  } finally {
    for (const child of children) child.kill();
  }
};

describe('cross-process contention on Postgres', () => {
  it('concurrent owner initialisations on separate connections: exactly one wins, the other gets already_initialised (kills M130)', async () => {
    const databaseUrl = await cloneMigratedDatabase();
    const env = serverEnvSchema.parse({ ZTAB_MASTER_KEY: masterKey, ZTAB_DB_DRIVER: 'postgres', DATABASE_URL: databaseUrl });
    const encryptor = createAesGcmEncryptor(masterKey);
    const first = await createDb(env, encryptor, sha256Hasher);
    const second = await createDb(env, encryptor, sha256Hasher);
    const blocker = new pg.Client({ connectionString: databaseUrl });
    await blocker.connect();
    try {
      await first.repositories.ownerAuth.replaceSetupCode({ codeHash: 'setup-hash', createdAt: '2026-09-22T08:00:00.000Z' });
      await blocker.query('begin');
      await blocker.query('lock table owner_tokens in access exclusive mode');
      const initialise = (suffix: string) =>
        (suffix === '1' ? first : second).repositories.ownerAuth.initialise({
          codeHash: 'setup-hash',
          token: {
            id: `00000000-0000-4000-8000-0000000f000${suffix}`,
            tokenHash: `token-hash-${suffix}`,
            createdAt: '2026-09-22T08:00:00.000Z',
            lastUsedAt: null,
            revokedAt: null,
          },
          consumedAt: '2026-09-22T08:00:00.000Z',
          auditEvent: {
            id: `00000000-0000-4000-8000-0000000f001${suffix}`,
            at: '2026-09-22T08:00:00.000Z',
            actor: { kind: 'system' },
            action: 'owner.initialised',
            subject: {},
            callKind: null,
            payload: {},
          },
        });

      const pending = [initialise('1'), initialise('2')];
      await new Promise((resolve) => setTimeout(resolve, 200));
      await blocker.query('commit');
      const settled = await Promise.allSettled(pending);

      expect(settled).toHaveLength(2);
      const fulfilled = settled.map((item) => {
        if (item.status === 'rejected') throw item.reason;
        return item.value;
      });
      expect(fulfilled.filter((result) => result.ok)).toHaveLength(1);
      expect(fulfilled.filter((result) => !result.ok)).toEqual([{ ok: false, reason: 'already_initialised' }]);
      await expect(first.repositories.auditEvents.list()).resolves.toMatchObject([{ action: 'owner.initialised' }]);
    } finally {
      await blocker.query('rollback').catch(() => undefined);
      await blocker.end();
      await first.close();
      await second.close();
      await dropDatabase(databaseUrl);
    }
  }, 60_000);

  it('grants exactly the per-secret limit when two credentials charge one secret bucket on two connections (FR-86)', async () => {
    const databaseUrl = await cloneMigratedDatabase();
    const env = serverEnvSchema.parse({ ZTAB_MASTER_KEY: masterKey, ZTAB_DB_DRIVER: 'postgres', DATABASE_URL: databaseUrl });
    const encryptor = createAesGcmEncryptor(masterKey);
    const first = await createDb(env, encryptor, sha256Hasher);
    const second = await createDb(env, encryptor, sha256Hasher);
    const secretId = '00000000-0000-4000-8000-0000000c0e01';
    const nowIso = '2026-11-13T08:00:00.000Z';
    const credentialLimit = { requestsPerMinute: 600, googleCallsPerMinute: 600, googleCallsPerDay: 20_000 };
    const charge = (db: DbHandle, credentialId: string) =>
      db.rateLimits.consumeSecretCall?.({ credentialId, credentialLimit, secretId, secretLimit: { callsPerMinute: 7, callsPerDay: 100 }, nowIso }) ??
      Promise.reject(new Error('consumeSecretCall is not wired'));
    try {
      const outcomes = await Promise.all(
        Array.from({ length: 20 }, (_, index) => [
          charge(first, '00000000-0000-4000-8000-0000000c0c01'),
          charge(second, `00000000-0000-4000-8000-0000000c0c${index % 2 === 0 ? '02' : '03'}`),
        ]).flat(),
      );

      expect(outcomes.filter((outcome) => outcome.ok)).toHaveLength(7);
      expect(outcomes.flatMap((outcome) => (outcome.ok ? [] : [outcome.error.code]))).toEqual(
        Array.from({ length: 33 }, () => 'rate_limited'),
      );
      await expect(first.rateLimits.secretBucketUsage?.(secretId, nowIso)).resolves.toEqual({ callsPerMinute: 7, callsPerDay: 7 });
    } finally {
      await first.close();
      await second.close();
      await dropDatabase(databaseUrl);
    }
  }, 60_000);

  it('never writes a destroyed secret cipher back when a revoke commits during master-key rotation (§3.30)', async () => {
    const databaseUrl = await cloneMigratedDatabase();
    const env = serverEnvSchema.parse({ ZTAB_MASTER_KEY: masterKey, ZTAB_DB_DRIVER: 'postgres', DATABASE_URL: databaseUrl });
    const db = await createDb(env, createAesGcmEncryptor(masterKey), sha256Hasher);
    const blocker = new pg.Client({ connectionString: databaseUrl });
    await blocker.connect();
    const at = '2026-11-13T08:00:00.000Z';
    const poolId = '00000000-0000-4000-8000-0000000d0001';
    const revokedId = '00000000-0000-4000-8000-0000000d0002';
    const keptId = '00000000-0000-4000-8000-0000000d0003';
    const audit = (id: string, action: AuditAppendInput['action']): AuditAppendInput => ({
      id,
      at,
      actor: { kind: 'owner', authId: null },
      action,
      subject: {},
      callKind: null,
      payload: {},
    });
    const create = (id: string, name: string, auditId: string) =>
      db.repositories.secrets.create({
        secret: {
          id,
          poolId,
          name,
          description: '',
          placement: { kind: 'header', name: 'Authorization', scheme: 'bearer' },
          hosts: [{ host: 'api.example.test', scheme: 'https' }],
          extraRequestHeaders: [],
          approvalPolicy: 'batch',
          rateLimit: { callsPerMinute: 60, callsPerDay: 2000 },
          graceSeconds: 0,
          createdAt: at,
        },
        value: { kind: 'token', value: `planted-race-value-${name}` },
        auditEvent: audit(auditId, 'secret.created'),
      });
    try {
      await expect(
        db.repositories.secrets.createPool({
          pool: { id: poolId, name: 'race', description: '', createdAt: at, updatedAt: at },
          auditEvent: audit('00000000-0000-4000-8000-0000000d0101', 'secret.pool_created'),
        }),
      ).resolves.toMatchObject({ ok: true });
      await expect(create(revokedId, 'revoked', '00000000-0000-4000-8000-0000000d0102')).resolves.toMatchObject({ ok: true });
      await expect(create(keptId, 'kept', '00000000-0000-4000-8000-0000000d0103')).resolves.toMatchObject({ ok: true });

      await blocker.query('begin');
      await blocker.query('update secret_versions set value_cipher = null, destroyed_at = $1 where secret_id = $2', [at, revokedId]);
      const nextKey = randomBytes(32).toString('base64');
      const target = createAesGcmEncryptor(nextKey, keyIdForMasterKey(nextKey));
      const rotation = db.repositories.maintenance.rotateEncryptedBlobs(target);
      const deadline = Date.now() + 20_000;
      for (;;) {
        const waiting = await admin.query(
          "select count(*)::int as count from pg_stat_activity where datname = $1 and wait_event_type = 'Lock'",
          [new URL(databaseUrl).pathname.slice(1)],
        );
        if (z.object({ count: z.number() }).array().parse(waiting.rows)[0]?.count === 1) break;
        if (Date.now() > deadline) throw new Error('rotation never waited on the uncommitted revoke');
        await new Promise((resolve) => setTimeout(resolve, 50));
      }
      await blocker.query('commit');

      await expect(rotation).resolves.toMatchObject({ secretValues: 1 });
      const stored = z
        .tuple([
          z.object({ secret_id: z.literal(revokedId), value_cipher: z.null(), destroyed: z.literal(true) }),
          z.object({ secret_id: z.literal(keptId), value_cipher: EncryptedBlobSchema, destroyed: z.literal(false) }),
        ])
        .parse(
          (
            await blocker.query(
              'select secret_id, value_cipher, destroyed_at is not null as destroyed from secret_versions order by secret_id',
            )
          ).rows,
        );
      expect(target.decryptJson(stored[1].value_cipher, secretValueContext(keptId, 1))).toMatchObject({
        secretId: keptId,
        value: 'planted-race-value-kept',
      });
    } finally {
      await blocker.query('rollback').catch(() => undefined);
      await blocker.end();
      await db.close();
      await dropDatabase(databaseUrl);
    }
  }, 60_000);

  it('lets exactly one of two processes execute the same project and the other gets conflict (SEC-16)', async () => {
    const databaseUrl = await cloneMigratedDatabase();
    const projectId = '00000000-0000-4000-8000-0000000c0001';
    try {
      await withChildren(databaseUrl, [{ mode: 'lock', projectId }, { mode: 'lock', projectId }], async (children) => {
        for (const child of children) child.send('go');
        await waitUntil(children, () => children.every((child) => child.has('running') || child.has('result')));

        const runners = children.filter((child) => child.has('running'));
        const losers = children.filter((child) => !child.has('running'));
        expect(runners).toHaveLength(1);
        expect(losers).toHaveLength(1);
        expect(losers[0]?.result()).toEqual({ ok: false, reason: 'conflict' });

        runners[0]?.send('release');
        await waitUntil(runners, () => runners.every((child) => child.has('result')));
        expect(runners[0]?.result()).toEqual({ ok: true, value: 'executed' });
      });

      const env = serverEnvSchema.parse({ ZTAB_MASTER_KEY: masterKey, ZTAB_DB_DRIVER: 'postgres', DATABASE_URL: databaseUrl });
      const db = await createDb(env, createAesGcmEncryptor(masterKey), sha256Hasher);
      try {
        await expect(db.repositories.projects.withExecutionLock(projectId, () => Promise.resolve('after'))).resolves.toEqual({
          ok: true,
          value: 'after',
        });
      } finally {
        await db.close();
      }
    } finally {
      await dropDatabase(databaseUrl);
    }
  }, 60_000);

  it('shares the global request limiter across two processes (US-058)', async () => {
    const databaseUrl = await cloneMigratedDatabase();
    const limit = 7;
    const command = { mode: 'limit', limit, attempts: limit, nowIso: '2026-09-22T08:00:00.000Z' };
    try {
      await withChildren(databaseUrl, [command, command], async (children) => {
        for (const child of children) child.send('go');
        await waitUntil(children, () => children.every((child) => child.has('result')));

        const outcomes = z
          .object({ granted: z.number().int(), limited: z.literal('rate_limited').array() })
          .array()
          .parse(children.map((child) => child.result()));
        expect(outcomes.reduce((total, outcome) => total + outcome.granted, 0)).toBe(limit);
        expect(outcomes.reduce((total, outcome) => total + outcome.limited.length, 0)).toBe(limit);
      });

      const counter = new pg.Client({ connectionString: databaseUrl });
      await counter.connect();
      try {
        const stored = await counter.query(
          "select count from rate_limit_counters where bucket = 'global_requests_per_minute'",
        );
        expect(stored.rows).toEqual([{ count: limit }]);
      } finally {
        await counter.end();
      }
    } finally {
      await dropDatabase(databaseUrl);
    }
  }, 60_000);
});
