import { afterEach, describe, expect, it, vi } from 'vitest';
import { z } from 'zod';

import { ok, type Secret } from '#core/domain/index.js';
import type { EgressCall, PreparedRequest } from '#core/server/index.js';

import { publicAddressPolicy } from './address-policy.js';
import { createEgressClient, type EgressResolver, type TransportOutcome, type TransportRequest } from './egress-client.js';
import { prepareRequest } from './operations/prepare-request.js';
import { sentUrlMatches } from './sent-url.js';

vi.mock(import('./sent-url.js'), async (importOriginal) => {
  const actual = await importOriginal();
  return { ...actual, sentUrlMatches: vi.fn(actual.sentUrlMatches) };
});

afterEach(() => {
  vi.mocked(sentUrlMatches).mockReset();
});

const now = '2026-11-14T10:00:00.000Z';
const secretId = '00000000-0000-4000-8000-0000000000a1';
const token = 'tok_live_9f8e7d6c5b4a3210';

const secret: Secret = {
  id: secretId,
  poolId: '00000000-0000-4000-8000-0000000000b1',
  name: 'todoist',
  description: '',
  placement: { kind: 'header', name: 'Authorization', scheme: 'bearer' },
  hosts: [{ host: 'api.example.com', scheme: 'https' }],
  extraRequestHeaders: [],
  approvalPolicy: 'batch',
  rateLimit: { callsPerMinute: 60, callsPerDay: 2000 },
  graceSeconds: 0,
  configVersion: 1,
  currentVersion: 2,
  createdAt: now,
  updatedAt: now,
  lastUsedAt: null,
  revokedAt: null,
};

const detailsSchema = z.object({ reason: z.string(), requestSent: z.boolean().optional() }).loose();

describe('the re-parse check of the sent URL', () => {
  it('makes prepareRequest refuse with path_invalid when the parsed URL does not match', () => {
    const input = { pool: 'apis', secret: 'todoist', method: 'GET', host: 'api.example.com', path: '/api/v1/tasks' };
    const binding = { pool: 'apis', secret };
    const limits = { maxRequestBytes: 1024 };

    expect(prepareRequest(input, binding, limits).ok).toBe(true);

    vi.mocked(sentUrlMatches).mockReturnValueOnce(false);
    const refused = prepareRequest(input, binding, limits);

    expect(refused.ok).toBe(false);
    if (refused.ok) return;
    expect(refused.error.code).toBe('validation');
    expect(detailsSchema.parse(refused.error.details).reason).toBe('path_invalid');
    expect(sentUrlMatches).toHaveBeenCalledTimes(2);
  });

  it('makes the egress client refuse before any transport request when the parsed URL does not match', async () => {
    const requests: TransportRequest[] = [];
    const resolver: EgressResolver = {
      resolve: () => Promise.resolve([{ address: '192.0.43.10', family: 4 }]),
    };
    const client = createEgressClient({
      resolver,
      addressPolicy: publicAddressPolicy,
      transport: {
        exchange: (request): Promise<TransportOutcome> => {
          requests.push(request);
          return Promise.resolve({
            ok: true,
            response: { status: 200, headers: [], body: { [Symbol.asyncIterator]: async function* empty() {} }, tls: 'TLSv1.3', close: () => undefined },
          });
        },
      },
      material: {
        read: () => Promise.resolve(ok({ pool: 'apis', secret, version: secret.currentVersion, value: { kind: 'token', value: token }, scrubValues: [{ kind: 'token', value: token }] })),
      },
      connectTimeoutMs: 1000,
      timeoutMs: 2000,
      maxRequestBytes: 4096,
      maxResponseBytes: 1024,
      userAgent: 'zero-trust-ai-bridge/test',
    });
    const request: PreparedRequest = {
      configVersion: 1,
      method: 'GET',
      scheme: 'https',
      host: 'api.example.com',
      port: 443,
      path: '/api/v1/tasks',
      query: [],
      headers: [],
      body: null,
    };

    const sent: EgressCall = await client.send(request, { secretId });
    expect(sent.outcome.ok).toBe(true);
    expect(requests).toHaveLength(1);

    vi.mocked(sentUrlMatches).mockReturnValueOnce(false);
    const refused = await client.send(request, { secretId });

    expect(requests).toHaveLength(1);
    expect(refused.outcome.ok).toBe(false);
    if (refused.outcome.ok) return;
    expect(refused.outcome.error.code).toBe('validation');
    expect(detailsSchema.parse(refused.outcome.error.details)).toMatchObject({ reason: 'path_invalid', requestSent: false });
    expect(refused.record.requestSent).toBe(false);
    expect(JSON.stringify(refused)).not.toContain(token);
    expect(sentUrlMatches).toHaveBeenCalledTimes(2);
  });
});
