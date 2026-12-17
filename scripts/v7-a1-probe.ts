import assert from 'node:assert/strict';
import { constants } from 'node:fs';
import { copyFile, lstat } from 'node:fs/promises';
import { join } from 'node:path';

import { z } from 'zod';

import { CLI_BUNDLE_FILE } from '#core/contract/index.js';
import { v7HealthSchema, v7RelayErrorSchema } from '#core/contract/v7-relay.ts';

import { a1ProbeEnvironment } from './v7-a1-rehearsal.ts';
import { updateTrialA1Client } from './v7-a1-update.ts';
import { a1FixturePath } from './v7-a1-https-fixture.ts';
import { runV7Process } from './v7-fixture.ts';
import { v7TrialHostExcluding } from './v7-trial-manifest.ts';

const callStatus = z.object({ ok: z.literal(true), data: z.object({ status: z.literal('executed'),
  result: z.object({ response: z.object({ status: z.literal(200), body: z.unknown() }) }),
}) });
const healthStatus = z.object({ ok: z.literal(true), data: z.object({ database: z.literal('up') }) });

try {
  const { ZTAB_A1_ORIGIN: a1Origin, ZTAB_A1_CLIENT_DIR: dir } = a1ProbeEnvironment.parse(process.env);
  const a1BaseUrl = `${a1Origin}/ztab`;
  const trialHost = v7TrialHostExcluding(new URL(a1Origin).hostname);
  const [mode, uid, tokenFile, fixtureHost, host] = z.tuple([z.enum(['baseline', 'update', 'updated', 'routes']),
    z.coerce.number().int().positive(), z.string().min(1), trialHost, trialHost]).parse(process.argv.slice(2));
  assert.equal(process.getuid?.(), uid);
  assert.equal(process.geteuid?.(), uid);
  const bundle = join(dir, CLI_BUNDLE_FILE);
  const folder = await lstat(dir);
  const token = await lstat(tokenFile);
  assert.ok(folder.isDirectory() && folder.uid === uid && token.isFile() && token.uid === uid && (token.mode & 0o777) === 0o600);
  if (mode === 'update') {
    await copyFile(bundle, join(dir, 'ztab-before-v7-trial.mjs'), constants.COPYFILE_EXCL);
    const { sha256 } = await updateTrialA1Client(a1BaseUrl, dir);
    process.stdout.write(`A1_DOWNLOAD_MATCHES_ORIGIN_SHA256=${sha256}\n`);
  } else if (mode === 'routes') {
    const request = (path: string, method: 'GET' | 'POST' = 'GET') => fetch(`https://${host}${path}`,
      { method, redirect: 'error', signal: AbortSignal.timeout(5000) });
    const health = await request('/v7/health');
    assert.equal(health.status, 200);
    v7HealthSchema.parse(await health.json());
    for (const path of ['/sign', '/v7/sign', '/ztab/sign']) {
      const denied = await request(path, 'POST');
      assert.equal(denied.status, 404);
      assert.equal(v7RelayErrorSchema.parse(await denied.json()).error, 'not_found');
    }
    process.stdout.write('A1_V7_RELAY_ROUTE_404=PASS\n');
  } else {
    const run = async (...args: string[]): Promise<unknown> => JSON.parse((await runV7Process(process.execPath,
      [bundle, '--json', ...args], { timeout: 20_000, env: { ZTAB_SERVER: a1BaseUrl, ZTAB_TOKEN_FILE: tokenFile }, maxBuffer: 1024 * 1024 })).stdout);
    healthStatus.parse(await run('health'));
    const response = callStatus.parse(await run('call', 'v7-trial/ha-fixture', 'GET', `https://${fixtureHost}${a1FixturePath}`, '--wait', '--wait-timeout', '5')).data.result.response;
    const states = z.union([z.array(z.unknown()), z.string().transform((text): unknown => JSON.parse(text)).pipe(z.array(z.unknown()))]).parse(response.body);
    assert.deepEqual(states, [{ entity_id: 'sensor.v7_synthetic_trial' }]);
    process.stdout.write(mode === 'baseline' ? 'A1_SYNTHETIC_BASELINE=PASS\n' : 'A1_SYNTHETIC_UPDATED=PASS\n');
  }
} catch {
  process.stderr.write('A1 probe refused\n');
  process.exitCode = 1;
}
