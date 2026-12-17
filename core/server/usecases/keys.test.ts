import { describe, expect, it } from 'vitest';

import { ok } from '#core/domain/index.js';

import type { UseCaseContext } from '../authorize.js';
import type { KeyRotationDeps } from './keys.js';
import { rotateKeys } from './keys.js';

const owner: UseCaseContext = { actor: { kind: 'owner', authId: null } };
const agent: UseCaseContext = {
  actor: {
    kind: 'agent',
    credential: {
      id: '00000000-0000-4000-8000-000000000001',
      name: 'agent',
      connectionId: '00000000-0000-4000-8000-000000000002',
      secretHash: 'hash',
      executionMode: 'approval',
      grants: [],
      expiresAt: null,
      rateLimit: { requestsPerMinute: 600, googleCallsPerMinute: 1200, googleCallsPerDay: 20_000 },
      allowHighRiskAuto: false,
      revokedAt: null,
      createdAt: '2026-09-22T08:00:00.000Z',
      lastUsedAt: '2026-09-22T08:00:00.000Z',
    },
  },
};

describe('key management use-cases', () => {
  const deps: KeyRotationDeps = {
    keyRotation: {
      rotate: (input) =>
        Promise.resolve(
          ok({
            dryRun: input.dryRun,
            kid: 'kid',
            counts: {
              googleConnectionRefreshTokens: 1,
              googleConnectionAccessTokens: 0,
              operationInputs: 0,
              operationPreStates: 0,
              operationPreviews: 0,
              operationResultPreviews: 0,
              operationResults: 0,
              auditPayloads: 0,
              secretValues: 0,
              total: 1,
            },
          }),
        ),
    },
  };

  it('rotates keys for the owner and denies agents', async () => {
    await expect(rotateKeys(deps, owner, { newKey: Buffer.alloc(32).toString('base64'), dryRun: true })).resolves.toEqual({
      ok: true,
      value: {
        dryRun: true,
        kid: 'kid',
        counts: {
          googleConnectionRefreshTokens: 1,
          googleConnectionAccessTokens: 0,
          operationInputs: 0,
          operationPreStates: 0,
          operationPreviews: 0,
          operationResultPreviews: 0,
          operationResults: 0,
          auditPayloads: 0,
          secretValues: 0,
          total: 1,
        },
      },
    });
    await expect(rotateKeys(deps, agent, { newKey: Buffer.alloc(32).toString('base64') })).resolves.toMatchObject({
      ok: false,
      error: { code: 'forbidden' },
    });
  });

  it('requires explicit confirmation for non-dry-run rotation', async () => {
    await expect(rotateKeys(deps, owner, { newKey: Buffer.alloc(32).toString('base64') })).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation', message: 'Non-dry-run key rotation requires confirmEnvUpdate' },
    });
    await expect(
      rotateKeys(deps, owner, {
        newKey: Buffer.alloc(32).toString('base64'),
        dryRun: false,
        confirmEnvUpdate: true,
      }),
    ).resolves.toMatchObject({
      ok: true,
      value: { dryRun: false, kid: 'kid' },
    });
  });
});
