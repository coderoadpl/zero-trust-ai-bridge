import { readFileSync } from 'node:fs';

import { describe, expect, it } from 'vitest';
import { z } from 'zod';

import { CAPABILITY_MATRIX } from '#core/domain/index.js';

import {
  API_ROUTE_DOCS,
  API_ROUTES,
  apiRouteCallers,
  credentialIssueInputSchema,
  credentialsListOutputSchema,
  releaseGrantPutInputSchema,
  releaseProfileChangeOutputSchema,
  releaseProfileCreateInputSchema,
  releaseProfileUpdateInputSchema,
} from './index.js';

const connectionId = '00000000-0000-4000-8000-000000000001';
const id = '00000000-0000-4000-8000-000000000002';
const now = '2026-11-20T08:00:00.000Z';

const propertyNames = (node: unknown): readonly string[] => {
  if (Array.isArray(node)) return node.flatMap(propertyNames);
  if (typeof node !== 'object' || node === null) return [];
  return Object.entries(node).flatMap(([key, child]: [string, unknown]) =>
    key === 'properties' && typeof child === 'object' && child !== null
      ? Object.entries(child).flatMap(([name, nested]: [string, unknown]) => [name, ...propertyNames(nested)])
      : propertyNames(child),
  );
};

describe('release profile contract', () => {
  it('documents the profile and grant routes with release:manage and release:read', () => {
    expect(
      API_ROUTE_DOCS.filter((doc) => doc.route.startsWith('releaseProfile') || doc.route.startsWith('releaseGrant')).map((doc) => [API_ROUTES[doc.route].method, API_ROUTES[doc.route].path, doc.capability]),
    ).toEqual([
      ['GET', '/api/release-profiles', 'release:read'],
      ['POST', '/api/release-profiles', 'release:manage'],
      ['GET', '/api/release-profiles/:id', 'release:read'],
      ['PATCH', '/api/release-profiles/:id', 'release:manage'],
      ['DELETE', '/api/release-profiles/:id', 'release:manage'],
      ['PUT', '/api/release-profiles/:id/grants/:credentialId', 'release:manage'],
      ['DELETE', '/api/release-profiles/:id/grants/:credentialId', 'release:manage'],
      ['POST', '/api/release-profiles/:id/grants/:credentialId/end-lease', 'release:manage'],
    ]);
  });

  it('documents the owner-only profile reads with the owner as the only caller, here and in docs/http-api.md', () => {
    const docOf = (route: string) => API_ROUTE_DOCS.find((doc) => doc.route === route);
    expect(['releaseProfilesList', 'releaseProfileGet'].map((route) => apiRouteCallers(docOf(route) ?? { capability: null }))).toEqual([['owner'], ['owner']]);
    expect(apiRouteCallers({ capability: 'project:read' })).toEqual(['agent', 'owner']);
    expect(apiRouteCallers({ capability: null })).toBe('public');
    for (const doc of API_ROUTE_DOCS) {
      const callers = apiRouteCallers(doc);
      if (callers === 'public' || doc.capability === null) continue;
      const allowed: readonly string[] = CAPABILITY_MATRIX[doc.capability];
      expect(callers.every((kind) => allowed.includes(kind)), doc.route).toBe(true);
    }
    const lines = readFileSync(new URL('../../docs/http-api.md', import.meta.url), 'utf8').split('\n');
    expect(lines.filter((line) => line.startsWith('| `GET /api/release-profiles')).map((line) => line.split(' | ')[2])).toEqual(['owner', 'owner']);
  });

  it('admits an empty grant list only for a connection-less credential', () => {
    const issue = { name: 'device', executionMode: 'approval', grants: [] };
    expect(credentialIssueInputSchema.safeParse(issue).success).toBe(true);
    expect(credentialIssueInputSchema.safeParse({ ...issue, connectionId }).success).toBe(false);
    expect(credentialIssueInputSchema.safeParse({ ...issue, connectionId, grants: [{ operationId: 'gmail.labels.list', constraints: {} }] }).success).toBe(true);
  });

  it('carries no value in any profile, grant or credential listing field', () => {
    const forbidden = /^(?:value|values|password|plaintext|token|secretValue|rawValue|valueCipher|cipher|material)$/u;
    const names = [releaseProfileChangeOutputSchema, credentialsListOutputSchema.element.shape.releaseGrants, releaseProfileCreateInputSchema, releaseGrantPutInputSchema].flatMap((schema) =>
      propertyNames(z.toJSONSchema(schema, { unrepresentable: 'any', io: 'output' })),
    );
    expect(names).toEqual(expect.arrayContaining(['profile', 'grants', 'leaseLive', 'target', 'command']));
    expect(names.filter((name) => forbidden.test(name))).toEqual([]);
    expect(releaseProfileCreateInputSchema.safeParse({ name: 'gh', secretId: id, target: { kind: 'stdout' }, value: 'planted-release-VALUE-0123' }).success).toBe(false);
  });

  it('leaves the environment name and the executable path to the profile validator so they get their reasons', () => {
    expect(releaseProfileCreateInputSchema.safeParse({ name: 'gh', secretId: id, target: { kind: 'env', name: 'LD_PRELOAD' } }).success).toBe(true);
    expect(
      releaseProfileCreateInputSchema.safeParse({
        name: 'gh',
        secretId: id,
        target: { kind: 'env', name: 'GH_TOKEN' },
        command: { executable: 'gh', sha256: null, fixedArgs: [], freeArgs: 'none', maxRunSeconds: null },
      }).success,
    ).toBe(true);
    expect(releaseProfileCreateInputSchema.safeParse({ name: 'gh', secretId: id, target: { kind: 'shell' } }).success).toBe(false);
    expect(releaseProfileUpdateInputSchema.safeParse({}).success).toBe(false);
    expect(releaseProfileUpdateInputSchema.safeParse({ command: null }).success).toBe(true);
    expect(releaseGrantPutInputSchema.safeParse({ mode: 'auto' }).success).toBe(false);
    expect(releaseGrantPutInputSchema.safeParse({ mode: 'lease', leaseSeconds: 600, releasesPerDay: 0 }).success).toBe(false);
  });

  it('shows release grants on a listed credential only when it holds one', () => {
    const credential = {
      id,
      name: 'device',
      connectionId: null,
      executionMode: 'approval',
      grants: [],
      expiresAt: null,
      rateLimit: { requestsPerMinute: 600, googleCallsPerMinute: 1200, googleCallsPerDay: 20000 },
      allowHighRiskAuto: false,
      revokedAt: null,
      createdAt: now,
      lastUsedAt: now,
    };
    const grant = { profileId: id, profile: 'gh-fleet', mode: 'lease', releasesPerDay: 500, leaseUntil: now };
    expect(credentialsListOutputSchema.safeParse([credential]).success).toBe(true);
    expect(credentialsListOutputSchema.safeParse([{ ...credential, releaseGrants: [grant] }]).success).toBe(true);
    expect(credentialsListOutputSchema.safeParse([{ ...credential, releaseGrants: [] }]).success).toBe(false);
  });
});
