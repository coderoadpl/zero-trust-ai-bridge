import { mkdir, mkdtemp, readFile, rm, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { runDrillFetch } from './drill-fetch.js';
import { sha256Hex } from './envelope.js';
import { restoreStageEnv, runRestoreDrill } from './restore-drill.js';

let root = '';
let store = '';
let fetchConfig = '';
const object = 'snapshot.ztab-backup.json';
const envelopeBytes = Buffer.from('{"format":"ztab-off-node-backup/1"}');

beforeEach(async () => {
  root = await mkdtemp(join(tmpdir(), 'ztab-drill-stages-'));
  store = join(root, 'store');
  await mkdir(store, { mode: 0o700 });
  await writeFile(join(store, object), envelopeBytes);
  fetchConfig = join(root, 'fetch.json');
  await writeFile(fetchConfig, JSON.stringify({ target: { kind: 'directory', path: store } }), { mode: 0o600 });
});

afterEach(async () => {
  await rm(root, { recursive: true, force: true });
});

describe('prod-1 drill stage 1: fetch', () => {
  it('writes the still-encrypted envelope to a new private file and reports its digest', async () => {
    const out = join(root, 'fetched.json');
    const report = await runDrillFetch(['--config', fetchConfig, '--object', object, '--out', out], { env: { PATH: '/usr/bin' } });
    expect(report).toEqual({ object, out, bytes: envelopeBytes.length, envelopeSha256: sha256Hex(envelopeBytes) });
    expect(await readFile(out)).toEqual(envelopeBytes);
    expect((await stat(out)).mode & 0o777).toBe(0o600);
    await expect(runDrillFetch(['--config', fetchConfig, '--object', object, '--out', out], { env: {} })).rejects.toThrow(/new file/u);
  });

  it('never holds restore authority: no master key in its env, no key or anchor flags, no key in its config', async () => {
    const out = join(root, 'fetched.json');
    const base = ['--config', fetchConfig, '--object', object, '--out', out];
    await expect(runDrillFetch(base, { env: { ZTAB_MASTER_KEY: 'present' } })).rejects.toThrow(/restore authority/u);
    for (const flag of ['--key-file', '--master-key-file', '--anchor-file']) {
      await expect(runDrillFetch([...base, flag, join(root, 'x')], { env: {} })).rejects.toThrow(/never takes an envelope key/u);
    }
    await writeFile(fetchConfig, JSON.stringify({ target: { kind: 'directory', path: store }, keyFile: join(root, 'envelope.key') }));
    await expect(runDrillFetch(base, { env: {} })).rejects.toThrow(/never an envelope key/u);
  });
});

describe('prod-1 drill stage 2: decrypt, restore, verify', () => {
  it('takes no object-store configuration and requires an independent anchor file and the stage 1 digest', async () => {
    const keyed = ['--envelope', join(root, 'e'), '--key-file', join(root, 'k'), '--master-key-file', join(root, 'm')];
    const files = [...keyed, '--envelope-sha256', 'a'.repeat(64)];
    await expect(runRestoreDrill([...files, '--anchor-file', join(root, 'a'), '--config', fetchConfig])).rejects.toThrow(/never takes object-store/u);
    await expect(runRestoreDrill([...files, '--anchor-file', join(root, 'a'), '--object', object])).rejects.toThrow(/never takes object-store/u);
    await expect(runRestoreDrill(files)).rejects.toThrow(/--anchor-file/u);
    await expect(runRestoreDrill([...files, '--anchor-file', join(root, 'absent.anchor')])).rejects.toThrow(/regular file/u);
    await expect(runRestoreDrill([...files, '--anchor-file', store])).rejects.toThrow(/regular file/u);
    await expect(runRestoreDrill([...keyed, '--anchor-file', join(root, 'a')])).rejects.toThrow(/^usage: restore-drill .*--envelope-sha256 <hex from stage 1>/u);
    await expect(runRestoreDrill([...keyed, '--anchor-file', join(root, 'a'), '--envelope-sha256', 'A'.repeat(64)])).rejects.toThrow(/64 lowercase hex/u);
  });

  it('hands the restore child only the master key, its isolated paths and locale basics', () => {
    const parent: NodeJS.ProcessEnv = {
      PATH: '/usr/bin',
      HOME: '/home/drill',
      LANG: 'C.UTF-8',
      ZTAB_MASTER_KEY: 'parent-master-key',
      OBJECT_STORE_TOKEN: 'synthetic-token',
      AWS_SECRET_ACCESS_KEY: 'synthetic-secret',
      HTTPS_PROXY: 'http://proxy.example.com:3129',
      NODE_OPTIONS: '--require=/tmp/x.js',
      ZTAB_BROKER_URL: 'http://broker.example.com',
    };
    const env = restoreStageEnv(parent, 'drill-master-key', '/work/db', '/work/anchor');
    expect(Object.keys(env).sort()).toEqual(
      [
        'APP_COMMIT_SHA',
        'HOME',
        'LANG',
        'PATH',
        'ZTAB_AUDIT_ANCHOR_FILE',
        'ZTAB_DB_DRIVER',
        'ZTAB_DB_PATH',
        'ZTAB_DRIVE_ADAPTER',
        'ZTAB_GMAIL_ADAPTER',
        'ZTAB_HTTP_ADAPTER',
        'ZTAB_MASTER_KEY',
        'ZTAB_OWNER_ALLOW_REMOTE',
        'ZTAB_RELEASE_ENABLED',
      ].sort(),
    );
    expect(env).toMatchObject({ ZTAB_MASTER_KEY: 'drill-master-key', ZTAB_AUDIT_ANCHOR_FILE: '/work/anchor', ZTAB_HTTP_ADAPTER: 'fake' });
  });
});
