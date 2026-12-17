import { describe, expect, it } from 'vitest';

import { API_ROUTE_DOCS, secretPublicSchema, secretUpdateInputSchema } from './index.js';

const now = '2026-11-20T08:00:00.000Z';

const secretPublic = {
  id: '00000000-0000-4000-8000-000000000041',
  pool: 'dev',
  name: 'github-agent',
  description: '',
  placement: { kind: 'header', name: 'Authorization', scheme: 'bearer' },
  hosts: [{ host: 'api.github.com', scheme: 'https' }],
  extraRequestHeaders: [],
  approvalPolicy: 'batch',
  rateLimit: { callsPerMinute: 60, callsPerDay: 2000 },
  graceSeconds: 0,
  configVersion: 1,
  currentVersion: 1,
  versions: [],
  createdAt: now,
  updatedAt: now,
  lastUsedAt: null,
  revokedAt: null,
};

describe('secret release mode in the contract', () => {
  it.each([
    [{ releaseMode: 'approval' }, true],
    [{ releaseMode: 'lease' }, true],
    [{ releaseMode: 'off', dryRun: true }, true],
    [{ releaseMode: 'auto' }, false],
    [{ releaseMode: 'lease', approvalPolicy: 'auto' }, false],
    [{ releaseMode: 'off', description: 'changed' }, false],
    [{ releaseMode: 'approval', hosts: [{ host: 'api.github.com', scheme: 'https' }] }, false],
    [{ releaseMode: 'approval', description: undefined }, true],
  ])('admits the secret update %j: %s', (input, valid) => {
    expect(secretUpdateInputSchema.safeParse(input).success).toBe(valid);
  });

  it('carries the mode of a releasable secret and encodes off as absence', () => {
    expect(secretPublicSchema.safeParse(secretPublic).success).toBe(true);
    expect(secretPublicSchema.safeParse({ ...secretPublic, releaseMode: 'approval' }).success).toBe(true);
    expect(secretPublicSchema.safeParse({ ...secretPublic, releaseMode: 'lease' }).success).toBe(true);
    expect(secretPublicSchema.safeParse({ ...secretPublic, releaseMode: 'off' }).success).toBe(false);
    expect(secretPublicSchema.safeParse({ ...secretPublic, releaseMode: 'auto' }).success).toBe(false);
  });

  it('documents that a release mode change does not bump configVersion', () => {
    expect(API_ROUTE_DOCS.find((doc) => doc.route === 'secretUpdate')?.purpose).toBe(
      'change a secret binding, which bumps configVersion, or on its own the release mode, which does not',
    );
  });
});
