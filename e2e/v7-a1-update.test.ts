import { randomBytes } from 'node:crypto';
import { appendFile, chmod, copyFile, mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { expect, it } from 'vitest';
import { z } from 'zod';

import { CLI_BUNDLE_FILE } from '#core/contract/index.js';
import { updateTrialA1Client } from '../scripts/v7-a1-update.ts';
import { repoRoot, runV7Process } from '../scripts/v7-fixture.ts';

import { Bridge, unwrap } from './harness.ts';
import { exposedForms } from './scrub-oracle.ts';

it('keeps the legacy synthetic HA-shaped CLI read unchanged across its own attested client update', async () => {
  const root = await mkdtemp(join(tmpdir(), 'ztab-a1-v7-update-'));
  try {
    const released = join(root, 'release');
    await runV7Process(process.execPath, ['--import', 'tsx', 'scripts/build-cli.ts', '--out-dir', released],
      { cwd: repoRoot, env: { ...process.env, APP_COMMIT_SHA: 'e2e' }, timeout: 45_000 });
    const old = join(root, 'a1');
    await mkdir(old, { mode: 0o700 });
    const installed = join(old, CLI_BUNDLE_FILE);
    await copyFile(join(released, CLI_BUNDLE_FILE), installed);
    await chmod(installed, 0o700);
    await appendFile(installed, '\n;\n');
    const beforeUpdate = await readFile(installed);
    const host = 'ha-fixture.invalid';
    const fake = join(root, 'a1-fake-egress.json');
    await writeFile(fake, JSON.stringify({ hosts: { [host]: { addresses: ['192.0.43.11'], behaviour: { kind: 'respond',
      status: 200, headers: [['content-type', 'application/json']], body: '[{"entity_id":"sensor.v7_synthetic_trial"}]',
    } } } }), { mode: 0o600 });
    const bridge = await Bridge.start({ cliDistDir: released, fakeHttpStateFile: fake });
    try {
      const synthetic = `a1-v7-echo-${randomBytes(24).toString('hex')}`;
      const pool = unwrap(await bridge.owner.secretPoolCreate({ name: 'v7-trial' }));
      unwrap(await bridge.owner.secretCreate({ poolId: pool.id, name: 'ha-fixture', value: synthetic, approvalPolicy: 'auto',
        hosts: [{ host, scheme: 'https' }], placement: { kind: 'header', name: 'Authorization', scheme: 'bearer' } }));
      const { token } = unwrap(await bridge.owner.credentialIssue({ name: 'legacy updater', executionMode: 'auto', allowHighRiskAuto: true,
        grants: [{ operationId: 'http.request', constraints: {
          pool: { kind: 'exact', value: 'v7-trial', required: true }, secret: { kind: 'exact', value: 'ha-fixture', required: true },
          method: { kind: 'exact', value: 'GET', required: true }, host: { kind: 'exact', value: host, required: true }, path: { kind: 'exact', value: '/api/states', required: true },
        } }],
      }));
      const run = async (...args: string[]) => {
        const { stdout, stderr } = await runV7Process(process.execPath, [installed, '--json', ...args],
          { env: { ZTAB_SERVER: bridge.baseUrl, ZTAB_TOKEN: token }, timeout: 10_000 });
        expect(exposedForms(`${stdout}${stderr}`, [synthetic])).toEqual([]);
        return z.object({ ok: z.literal(true), data: z.unknown() }).parse(JSON.parse(stdout)).data;
      };
      const status = async () => {
        const health = z.object({ database: z.literal('up') }).parse(await run('health'));
        const call = await run('call', 'v7-trial/ha-fixture', 'GET', `https://${host}/api/states`, '--wait', '--wait-timeout', '5');
        const read = z.object({ status: z.literal('executed'), result: z.object({ response: z.object({ status: z.literal(200), body: z.unknown() }) }) }).parse(call);
        return { health, read };
      };
      const before = await status();
      const updated = await updateTrialA1Client(bridge.baseUrl, old);
      expect(updated.executable).toBe(installed);
      const afterUpdate = await readFile(updated.executable);
      expect(afterUpdate).toEqual(await readFile(join(released, CLI_BUNDLE_FILE)));
      expect(afterUpdate.equals(beforeUpdate)).toBe(false);
      expect(await status()).toEqual(before);
    } finally { await bridge.close(); }
  } finally { await rm(root, { force: true, recursive: true }); }
}, 90_000);
