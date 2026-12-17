import { describe, expect, it } from 'vitest';
import { z } from 'zod';

import {
  API_ROUTE_DOCS,
  API_ROUTES,
  apiRouteCallers,
  notificationPayloadSchema,
  registryReleasesOutputSchema,
  releaseAgentDetailOutputSchema,
  releaseApproveInputSchema,
  releaseCollectOutputSchema,
  releaseDetailOutputSchema,
  releaseGetOutputSchema,
  releasePublicSchema,
  releaseReportInputSchema,
  releaseRequestInputSchema,
  releasesListInputSchema,
  releasesListOutputSchema,
  STORED_NOTIFICATION_EVENTS,
} from './index.js';

const id = '00000000-0000-4000-8000-000000000002';
const at = '2026-11-20T08:00:00.000Z';
const claim = { freeArgs: [], hostname: 'node-exec', cwd: '/home/user', cliVersion: '0.1.0', subcommand: 'print' };

const propertyNames = (node: unknown): readonly string[] => {
  if (Array.isArray(node)) return node.flatMap(propertyNames);
  if (typeof node !== 'object' || node === null) return [];
  return Object.entries(node).flatMap(([key, child]: [string, unknown]) =>
    key === 'properties' && typeof child === 'object' && child !== null
      ? Object.entries(child).flatMap(([name, nested]: [string, unknown]) => [name, ...propertyNames(nested)])
      : propertyNames(child),
  );
};

const namesOf = (schema: z.ZodType): readonly string[] => propertyNames(z.toJSONSchema(schema, { unrepresentable: 'any', io: 'output' }));

const valueField = /^(?:value|values|password|plaintext|token|secretValue|rawValue|valueCipher|cipher|material)$/u;

describe('release lifecycle contract', () => {
  it('documents the lifecycle routes with their capabilities and callers', () => {
    const lifecycle = ['releasesList', 'releaseGet', 'releaseApprove', 'releaseReject', 'releaseCancel', 'registryReleases', 'releaseRequest', 'releaseCollect', 'releaseReport'];
    expect(
      API_ROUTE_DOCS.filter((doc) => lifecycle.includes(doc.route)).map((doc) => [API_ROUTES[doc.route].method, API_ROUTES[doc.route].path, doc.capability, apiRouteCallers(doc)]),
    ).toEqual([
      ['GET', '/api/releases', 'release:read', ['agent', 'owner']],
      ['GET', '/api/releases/:id', 'release:read', ['agent', 'owner']],
      ['POST', '/api/releases/:id/approve', 'release:approve', ['owner']],
      ['POST', '/api/releases/:id/reject', 'release:approve', ['owner']],
      ['POST', '/api/releases/:id/cancel', 'release:read', ['agent', 'owner']],
      ['GET', '/api/registry/releases', 'release:request', ['agent']],
      ['POST', '/api/releases', 'release:request', ['agent']],
      ['POST', '/api/releases/:id/collect', 'release:request', ['agent']],
      ['POST', '/api/releases/:id/report', 'release:request', ['agent']],
    ]);
  });

  it('carries a value in the collect output and in no other lifecycle schema', () => {
    for (const schema of [releasePublicSchema, releaseDetailOutputSchema, releaseGetOutputSchema, releasesListOutputSchema, registryReleasesOutputSchema, releaseRequestInputSchema, releaseApproveInputSchema, releaseReportInputSchema]) {
      expect(namesOf(schema).filter((name) => valueField.test(name))).toEqual([]);
    }
    expect(namesOf(releaseCollectOutputSchema).filter((name) => valueField.test(name)).sort()).toEqual(['password', 'value', 'value']);
    expect(namesOf(releaseDetailOutputSchema)).toEqual(expect.arrayContaining(['bindingHash', 'leaseWouldOpen', 'effectiveMode', 'claim', 'refusal']));
  });

  it('gives an agent its release and the registry entry of the profile, nothing of the current secret or grant rows', () => {
    const agentNames = new Set(namesOf(releaseAgentDetailOutputSchema));
    const known = new Set([...namesOf(releasePublicSchema), ...namesOf(registryReleasesOutputSchema)]);
    expect([...known].filter((name) => !agentNames.has(name))).toEqual([]);
    expect([...agentNames].filter((name) => !known.has(name))).toEqual(['release']);
  });

  it('parses a release request strictly and leaves its sizes to the request check', () => {
    expect(releaseRequestInputSchema.safeParse({ profile: 'kube-test-1', claim }).success).toBe(true);
    expect(releaseRequestInputSchema.safeParse({ profile: 'kube-test-1', claim: { ...claim, cwd: 'x'.repeat(9000), freeArgs: Array.from({ length: 100 }, () => 'a') } }).success).toBe(true);
    expect(releaseRequestInputSchema.safeParse({ profile: 'kube-test-1', claim: { ...claim, hostname: 'a\u0000b' } }).success).toBe(false);
    expect(releaseRequestInputSchema.safeParse({ profile: 'kube-test-1', claim, value: 'planted' }).success).toBe(false);
    expect(releaseRequestInputSchema.safeParse({ profile: 'Kube Test', claim }).success).toBe(false);
    expect(releaseRequestInputSchema.safeParse({ profile: 'kube-test-1', claim: { ...claim, subcommand: 'shell' } }).success).toBe(false);
    expect(releaseRequestInputSchema.safeParse({ profile: 'kube-test-1', claim, clientRef: '' }).success).toBe(false);
    expect(releaseApproveInputSchema.safeParse({ expectedReleaseHash: 'h', openLease: true }).success).toBe(true);
    expect(releaseApproveInputSchema.safeParse({ openLease: true }).success).toBe(false);
    expect(releaseReportInputSchema.safeParse({ exitCode: 0, signal: null, durationMs: 10 }).success).toBe(true);
    expect(releaseReportInputSchema.safeParse({ exitCode: 300, signal: null, durationMs: 10 }).success).toBe(false);
    expect(releasesListInputSchema.safeParse({ status: 'pending', profile: id }).success).toBe(true);
    expect(releasesListInputSchema.safeParse({ status: 'lost' }).success).toBe(false);
  });

  it('notifies a release awaiting approval with ids only', () => {
    const payload = { v: 1, deliveryId: id, at, event: 'release.awaiting_approval', releaseId: id, profileId: id, credentialId: id };
    expect(notificationPayloadSchema.parse(payload)).toEqual(payload);
    expect(notificationPayloadSchema.safeParse({ ...payload, hostname: 'node-exec' }).success).toBe(false);
    expect(notificationPayloadSchema.safeParse({ ...payload, freeArgs: ['--all'] }).success).toBe(false);
    expect(STORED_NOTIFICATION_EVENTS.at(-1)).toBe('release.awaiting_approval');
  });
});
