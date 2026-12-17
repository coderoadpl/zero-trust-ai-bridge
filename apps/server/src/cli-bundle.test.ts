import { createHash } from 'node:crypto';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { z } from 'zod';

import { migrate } from '#adapters/db/migrate.js';
import { cliBundleManifestSchema } from '#core/contract/index.js';
import { serverEnvSchema } from '#core/server/index.js';

import { buildApp } from './app.js';
import { loadCliBundle } from './cli-bundle.js';
import { compose, type AppDeps } from './composition.js';

const masterKey = Buffer.alloc(32).toString('base64');
const commit = 'us079-route-commit';
const bundleText = '#!/usr/bin/env node\nconsole.log("ztab bundle stand-in");\n';
const digest = createHash('sha256').update(bundleText).digest('hex');

const dirs: string[] = [];
const tempDir = async (prefix: string): Promise<string> => {
  const dir = await mkdtemp(join(tmpdir(), prefix));
  dirs.push(dir);
  return dir;
};

const bundleDir = async (manifest: unknown, body = bundleText): Promise<string> => {
  const dir = await tempDir('ztab-cli-dist-');
  await writeFile(join(dir, 'ztab.mjs'), body);
  if (manifest !== undefined) await writeFile(join(dir, 'manifest.json'), typeof manifest === 'string' ? manifest : JSON.stringify(manifest));
  return dir;
};

const envelopeSchema = z.discriminatedUnion('ok', [
  z.object({ ok: z.literal(true), data: z.unknown() }),
  z.object({ ok: z.literal(false), error: z.object({ code: z.string(), message: z.string(), details: z.unknown().optional() }) }),
]);

const composed: AppDeps[] = [];
const composeWith = async (cliDistDir: string): Promise<AppDeps> => {
  const env = serverEnvSchema.parse({
    ZTAB_MASTER_KEY: masterKey,
    ZTAB_DB_PATH: await tempDir('ztab-cli-bundle-db-'),
    ZTAB_GMAIL_ADAPTER: 'fake',
    ZTAB_DRIVE_ADAPTER: 'fake',
    ZTAB_HTTP_ADAPTER: 'fake',
    APP_COMMIT_SHA: commit,
    CLI_DIST_DIR: cliDistDir,
  });
  await migrate(env);
  const deps = await compose(env);
  composed.push(deps);
  return deps;
};

const bundleManifest = async (deps: AppDeps) => {
  const envelope = envelopeSchema.parse(await (await buildApp(deps).request('/api/cli/manifest')).json());
  if (!envelope.ok) throw new Error(envelope.error.message);
  return cliBundleManifestSchema.parse(envelope.data);
};

let served: AppDeps;
let absent: AppDeps;
let mismatched: AppDeps;
let warnings: string[] = [];

beforeAll(async () => {
  const streams = [vi.spyOn(process.stdout, 'write').mockImplementation(() => true), vi.spyOn(process.stderr, 'write').mockImplementation(() => true)];
  served = await composeWith(await bundleDir({ commit, sha256: digest }));
  absent = await composeWith(join(await tempDir('ztab-cli-none-'), 'missing'));
  mismatched = await composeWith(await bundleDir({ commit: 'another-commit', sha256: digest }));
  warnings = streams.flatMap((stream) => stream.mock.calls.map(([chunk]) => String(chunk))).filter((line) => line.includes('cli_bundle.unavailable'));
  vi.restoreAllMocks();
}, 120_000);

afterAll(async () => {
  await Promise.all(composed.map((deps) => deps.close()));
  await Promise.all(dirs.map((dir) => rm(dir, { recursive: true, force: true })));
});

describe('loadCliBundle', () => {
  it('serves nothing when the directory holds no bundle', async () => {
    expect(await loadCliBundle(join(await tempDir('ztab-cli-empty-'), 'missing'), commit)).toEqual({ ok: true, value: null });
  });

  it('loads a bundle whose manifest names this commit and its digest', async () => {
    const loaded = await loadCliBundle(await bundleDir({ commit, sha256: digest }), commit);
    expect(loaded.ok && loaded.value !== null ? { sha256: loaded.value.sha256, text: Buffer.from(loaded.value.body).toString('utf8') } : null).toEqual({ sha256: digest, text: bundleText });
  });

  it('refuses a bundle of another commit, a changed bundle, and a missing, unreadable or malformed manifest', async () => {
    const refusal = async (dir: string) => {
      const loaded = await loadCliBundle(dir, commit);
      return loaded.ok ? null : loaded.error.message;
    };
    expect(await refusal(await bundleDir({ commit: 'another-commit', sha256: digest }))).toMatch(/built for commit another-commit, but this server runs us079-route-commit/u);
    expect(await refusal(await bundleDir({ commit, sha256: digest }, `${bundleText}tampered();\n`))).toMatch(/does not match the digest in its manifest/u);
    expect(await refusal(await bundleDir(undefined))).toMatch(/has no readable manifest\.json/u);
    expect(await refusal(await bundleDir('{"commit":'))).toMatch(/has no readable manifest\.json/u);
    expect(await refusal(await bundleDir({ commit, sha256: 'not-hex' }))).toMatch(/manifest .* is malformed/u);
    const directoryInPlace = await tempDir('ztab-cli-dir-');
    await mkdir(join(directoryInPlace, 'ztab.mjs'));
    const unreadable = await loadCliBundle(directoryInPlace, commit);
    expect(unreadable).toMatchObject({ ok: false, error: { code: 'validation', details: { reason: 'EISDIR' } } });
  });
});

describe('GET /api/cli/bundle', () => {
  it('serves the bundle of the running commit without authentication, and publishes a matching manifest', async () => {
    const response = await buildApp(served).request('/api/cli/bundle');
    expect(response.status).toBe(200);
    expect(Object.fromEntries(['content-type', 'cache-control', 'content-disposition'].map((name) => [name, response.headers.get(name)]))).toEqual({
      'content-type': 'text/javascript; charset=utf-8',
      'cache-control': 'no-store',
      'content-disposition': 'attachment; filename="ztab.mjs"',
    });
    expect(await response.text()).toBe(bundleText);
    expect(await bundleManifest(served)).toEqual({ commit, sha256: digest });
  });

  it('answers not_found for both bundle and manifest when no bundle of this commit is present', async () => {
    for (const deps of [absent, mismatched]) {
      const response = await buildApp(deps).request('/api/cli/bundle');
      expect(response.status).toBe(404);
      expect(envelopeSchema.parse(await response.json())).toMatchObject({ ok: false, error: { code: 'not_found', details: { reason: 'cli_bundle_absent' } } });
      expect((await buildApp(deps).request('/api/cli/manifest')).status).toBe(404);
    }
    expect(warnings).toHaveLength(1);
    expect(warnings[0]).toContain('cli_bundle.unavailable');
    expect(warnings[0]).not.toContain('another-commit');
  });
});
