import { describe, expect, it } from 'vitest';

import { CAPABILITIES, CAPABILITY_MATRIX, type Credential } from '#core/domain/index.js';

import { authorize, authorizeAgent, authorizeOwner } from './authorize.js';

const credential: Credential = {
  id: '00000000-0000-4000-8000-000000000001',
  name: 'agent',
  connectionId: '00000000-0000-4000-8000-000000000002',
  secretHash: 'hash',
  executionMode: 'approval',
  grants: [],
  expiresAt: null,
  rateLimit: {
    requestsPerMinute: 600,
    googleCallsPerMinute: 1200,
    googleCallsPerDay: 20000,
  },
  allowHighRiskAuto: false,
  revokedAt: null,
  createdAt: '2026-09-22T08:00:00.000Z',
  lastUsedAt: '2026-09-22T08:00:00.000Z',
};

describe('authorize', () => {
  it('denies every owner-only capability to bearer-authenticated agents', () => {
    const ownerOnlyCapabilities = CAPABILITIES.filter(
      (capability) =>
        CAPABILITY_MATRIX[capability].some((kind) => kind === 'owner') &&
        !CAPABILITY_MATRIX[capability].some((kind) => kind === 'agent'),
    );

    expect(ownerOnlyCapabilities).not.toHaveLength(0);
    for (const capability of ownerOnlyCapabilities) {
      expect(authorize({ actor: { kind: 'agent', credential } }, capability)).toMatchObject({
        ok: false,
        error: { code: 'forbidden' },
      });
    }
  });
});

describe('authorizeAgent', () => {
  it('narrows an agent actor to its credential', () => {
    expect(authorizeAgent({ actor: { kind: 'agent', credential } }, 'project:create')).toEqual({
      ok: true,
      value: { kind: 'agent', credential },
    });
  });

  it.each([{ kind: 'owner', authId: null }, { kind: 'system' }] as const)('denies the $kind actor an agent-only capability', (actor) => {
    expect(authorizeAgent({ actor }, 'project:create')).toMatchObject({
      ok: false,
      error: { code: 'forbidden' },
    });
  });

  it('denies a non-agent actor after a shared capability passes the matrix', () => {
    expect(authorizeAgent({ actor: { kind: 'owner', authId: null } }, 'project:read')).toMatchObject({
      ok: false,
      error: { code: 'forbidden' },
    });
  });

  it('denies a capability the actor kind does not hold at all', () => {
    expect(authorizeAgent({ actor: { kind: 'agent', credential } }, 'credential:issue')).toMatchObject({
      ok: false,
      error: { code: 'forbidden' },
    });
  });
});

describe('authorizeOwner', () => {
  it('narrows an owner actor and denies shared capabilities to non-owner actors', () => {
    expect(authorizeOwner({ actor: { kind: 'owner', authId: null } }, 'ops:manage')).toEqual({
      ok: true,
      value: { kind: 'owner', authId: null },
    });
    expect(authorizeOwner({ actor: { kind: 'system' } }, 'registry:read')).toMatchObject({
      ok: false,
      error: { code: 'forbidden' },
    });
  });
});

describe('use-case authorization surface', () => {
  it('opens every context-taking use-case with an authorization call', async () => {
    const { readdir, readFile } = await import('node:fs/promises');
    const directory = new URL('./usecases/', import.meta.url);
    const files = (await readdir(directory)).filter((name) => name.endsWith('.ts') && !name.endsWith('.test.ts'));
    const opening: string[] = [];

    for (const file of files) {
      const source = await readFile(new URL(file, directory), 'utf8');
      for (const match of source.matchAll(
        /^export const (\w+) = (?:async )?\([\s\S]*?ctx: UseCaseContext[\s\S]*?\)[^{]*\{\n([\s\S]*?)\n\};$/gmu,
      )) {
        const name = match[1] ?? '';
        const firstStatement = (match[2] ?? '').split('\n').find((line) => line.trim().length > 0) ?? '';
        opening.push(`${name}: ${/authorize/u.test(firstStatement) ? 'authorized' : firstStatement.trim()}`);
      }
    }

    expect(opening.length).toBeGreaterThan(10);
    expect(opening.filter((entry) => !entry.endsWith('authorized'))).toEqual([]);
  });
});
