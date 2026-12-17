import { describe, expect, it } from 'vitest';

import { conflict, err, ok, type Credential, type Secret, type SecretReleaseMode } from '#core/domain/index.js';

import type { AuditAppendInput, LedgerRepositories, SecretState } from '../ports.js';

import { setSecretReleaseMode } from './releases.js';

type SetReleaseMode = LedgerRepositories['releases']['setReleaseMode'];

const now = '2026-11-20T08:00:00.000Z';
const secretId = '00000000-0000-4000-8000-000000000041';
const poolId = '00000000-0000-4000-8000-000000000031';
const owner = { actor: { kind: 'owner', authId: '00000000-0000-4000-8000-000000000002' } } as const;

const secret: Secret = {
  id: secretId,
  poolId,
  name: 'github-agent',
  description: '',
  placement: { kind: 'header', name: 'Authorization', scheme: 'bearer' },
  hosts: [{ host: 'api.github.com', scheme: 'https' }],
  extraRequestHeaders: [],
  approvalPolicy: 'batch',
  rateLimit: { callsPerMinute: 60, callsPerDay: 2000 },
  graceSeconds: 0,
  configVersion: 3,
  currentVersion: 1,
  createdAt: now,
  updatedAt: now,
  lastUsedAt: null,
  revokedAt: null,
};

const agentCredential: Credential = {
  id: '00000000-0000-4000-8000-000000000051',
  name: 'agent',
  connectionId: null,
  secretHash: 'hash',
  executionMode: 'approval',
  grants: [],
  expiresAt: null,
  rateLimit: { requestsPerMinute: 600, googleCallsPerMinute: 1_200, googleCallsPerDay: 20_000 },
  allowHighRiskAuto: false,
  revokedAt: null,
  createdAt: now,
  lastUsedAt: now,
};

const stateWith = (overrides: Partial<Secret> = {}): SecretState => ({ secret: { ...secret, ...overrides }, versions: [] });

interface Harness {
  calls: Parameters<SetReleaseMode>[0][];
  deps: Parameters<typeof setSecretReleaseMode>[0];
}

const harness = (states: readonly (SecretState | null)[], setReleaseMode?: SetReleaseMode): Harness => {
  const calls: Parameters<SetReleaseMode>[0][] = [];
  const reads = [...states];
  return {
    calls,
    deps: {
      secrets: {
        findById: () => Promise.resolve(reads.length > 1 ? (reads.shift() ?? null) : (reads[0] ?? null)),
        findPoolById: () => Promise.resolve({ id: poolId, name: 'dev', description: '', createdAt: now, updatedAt: now }),
      },
      releases: {
        setReleaseMode: (input) => {
          calls.push(input);
          return setReleaseMode?.(input) ?? Promise.resolve(ok({ secretId, before: 'off', after: input.releaseMode }));
        },
      },
      ids: { nextId: () => '00000000-0000-4000-8000-0000000000a1' },
      clock: { nowIso: () => now },
    },
  };
};

describe('setSecretReleaseMode', () => {
  it('changes the mode through the release repository with one owner audit event and no configVersion bump', async () => {
    const h = harness([stateWith(), stateWith({ releaseMode: 'approval' })]);
    const result = await setSecretReleaseMode(h.deps, owner, secretId, { releaseMode: 'approval' });

    expect(result).toMatchObject({ ok: true, value: { secret: { id: secretId, pool: 'dev', releaseMode: 'approval', configVersion: 3 }, warnings: [] } });
    expect(h.calls).toHaveLength(1);
    const call = h.calls[0];
    if (call === undefined) throw new Error('setReleaseMode was not called');
    expect(call).toMatchObject({ secretId, releaseMode: 'approval', updatedAt: now });
    const event: AuditAppendInput = call.auditEvent({ secretId, before: 'off', after: 'approval' });
    expect(event).toEqual({
      id: '00000000-0000-4000-8000-0000000000a1',
      at: now,
      actor: owner.actor,
      action: 'secret.release_mode_changed',
      subject: { secretId },
      callKind: null,
      payload: { secretId, before: 'off', after: 'approval' },
    });
  });

  it.each<[SecretReleaseMode, Partial<Secret>]>([
    ['off', {}],
    ['lease', { releaseMode: 'lease' }],
  ])('previews %s on a dry run without writing', async (releaseMode, expected) => {
    const h = harness([stateWith({ releaseMode: 'approval' })]);
    const result = await setSecretReleaseMode(h.deps, owner, secretId, { releaseMode, dryRun: true });
    expect(result.ok).toBe(true);
    if (!result.ok) throw new Error(result.error.message);
    expect(result.value.secret.releaseMode).toBe(expected.releaseMode);
    expect('releaseMode' in result.value.secret).toBe(releaseMode !== 'off');
    expect(h.calls).toEqual([]);
  });

  it('refuses an agent, an unknown secret and a revoked secret before any write', async () => {
    const agent = harness([stateWith()]);
    await expect(setSecretReleaseMode(agent.deps, { actor: { kind: 'agent', credential: agentCredential } }, secretId, { releaseMode: 'lease' })).resolves.toMatchObject({
      ok: false,
      error: { code: 'forbidden' },
    });
    const missing = harness([null]);
    await expect(setSecretReleaseMode(missing.deps, owner, secretId, { releaseMode: 'lease' })).resolves.toMatchObject({ ok: false, error: { code: 'not_found' } });
    const revoked = harness([stateWith({ revokedAt: now })]);
    await expect(setSecretReleaseMode(revoked.deps, owner, secretId, { releaseMode: 'off', dryRun: true })).resolves.toMatchObject({
      ok: false,
      error: { code: 'conflict', details: { reason: 'secret_revoked' } },
    });
    expect([...agent.calls, ...missing.calls, ...revoked.calls]).toEqual([]);
  });

  it('passes a repository refusal through and reports a secret gone after the write as not found', async () => {
    const refused = harness([stateWith()], () => Promise.resolve(err(conflict('Secret is revoked', { reason: 'secret_revoked' }))));
    await expect(setSecretReleaseMode(refused.deps, owner, secretId, { releaseMode: 'lease' })).resolves.toMatchObject({
      ok: false,
      error: { code: 'conflict', details: { reason: 'secret_revoked' } },
    });
    const vanished = harness([stateWith(), null]);
    await expect(setSecretReleaseMode(vanished.deps, owner, secretId, { releaseMode: 'lease' })).resolves.toMatchObject({ ok: false, error: { code: 'not_found' } });
    expect(vanished.calls).toHaveLength(1);
  });
});
