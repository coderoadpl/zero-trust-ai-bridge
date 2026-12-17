import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { describe, expect, it, vi } from 'vitest';

import { a1ProbeEnvironment, a1TrialConfig, runA1Rehearsal } from './v7-a1-rehearsal.ts';
import { runV7Process } from './v7-fixture.ts';

const scope = async (execute: (marker: string) => Promise<void>) => {
  const root = await mkdtemp(join(tmpdir(), 'a1-guard-'));
  try { await execute(join(root, 'started')); } finally { await rm(root, { force: true, recursive: true }); }
};
const work = (marker: string) => ({
  verifyResources: vi.fn(async () => Promise.resolve()),
  baseline: vi.fn(async () => { await runV7Process(process.execPath, ['-e', 'require("node:fs").writeFileSync(process.argv[1], "old CLI ran")', marker]); }),
  update: vi.fn(async () => Promise.resolve()),
  updated: vi.fn(async () => Promise.resolve()),
  relayRoutes: vi.fn(async () => Promise.resolve()),
  signing: vi.fn(async () => Promise.resolve()),
});

describe('A1 input boundaries', () => {
  const config = { format: 7, updater: 'updater', administrator: 'administrator', executor: 'executor',
    host: 'trial.example.test', fixtureHost: 'fixture.example.test', tokenFile: '/client/token', node: '/bin/node',
    ownerBundle: '/seat/owner.mjs', deviceBundle: '/seat/device.mjs', executorStep: '/seat/step.mjs',
    ownerCustody: '/owner', executorCustody: '/executor', intentFile: '/intent.json' };

  it.each([undefined, '', 'https://legacy.example.test'])('requires an independent host pin: %s', (pin) => {
    expect(() => a1TrialConfig(pin)).toThrow();
  });

  it.each(['host', 'fixtureHost'] as const)('rejects the legacy host in %s', (role) => {
    expect(a1TrialConfig('legacy.example.test').safeParse({ ...config, [role]: 'LEGACY.EXAMPLE.TEST' }).success).toBe(false);
  });

  it('accepts distinct valid hosts only with the separate legacy pin', () => {
    expect(a1TrialConfig('legacy.example.test').parse(config)).toEqual(config);
  });

  it.each([undefined, '', '/', 'relative', '/client/', '/client/../other', '/client//nested', '/client/.'])('rejects a missing or non-normalized client path: %s', (dir) => {
    expect(a1ProbeEnvironment.safeParse({ ZTAB_A1_ORIGIN: 'https://legacy.example.test', ZTAB_A1_CLIENT_DIR: dir }).success).toBe(false);
  });

  it.each([undefined, '', 'http://legacy.example.test', 'https://legacy.example.test/', 'https://legacy.example.test/path',
    'https://user@legacy.example.test', 'https://legacy.example.test?query', 'https://legacy.example.test#fragment', 'https://LEGACY.EXAMPLE.TEST'])('rejects a missing or non-canonical HTTPS origin: %s', (origin) => {
    expect(a1ProbeEnvironment.safeParse({ ZTAB_A1_ORIGIN: origin, ZTAB_A1_CLIENT_DIR: '/client' }).success).toBe(false);
  });
});

describe('A1 guard precedes both CLI versions', () => {
  it.each(['baseline', 'update-and-verify'] as const)('does not even start the old CLI in %s if A1 can access protected material', (mode) => scope(async (marker) => {
    const actions = work(marker);
    actions.verifyResources.mockRejectedValue(new Error('A1 may read custody'));
    await expect(runA1Rehearsal(mode, actions)).rejects.toThrow('A1 may read custody');
    await expect(readFile(marker)).rejects.toMatchObject({ code: 'ENOENT' });
    expect(actions.baseline).not.toHaveBeenCalled();
  }));

  it('rechecks after replacing the CLI but before launching it, and does not attest the signing check on failure', () => scope(async (marker) => {
    const actions = work(marker);
    actions.verifyResources.mockResolvedValueOnce(undefined).mockRejectedValueOnce(new Error('A1 may replace a binary'));
    await expect(runA1Rehearsal('update-and-verify', actions)).rejects.toThrow('A1 may replace a binary');
    expect(await readFile(marker, 'utf8')).toBe('old CLI ran');
    expect(actions.update).toHaveBeenCalledOnce();
    expect(actions.updated).not.toHaveBeenCalled();
    expect(actions.signing).not.toHaveBeenCalled();
  }));

  it('treats relay 404s separately from actual local signing permission evidence', () => scope(async (marker) => {
    const actions = work(marker);
    actions.signing.mockRejectedValue(new Error('local signing permitted'));
    await expect(runA1Rehearsal('update-and-verify', actions)).rejects.toThrow('local signing permitted');
    expect(actions.relayRoutes).toHaveBeenCalledBefore(actions.signing);
  }));
});
