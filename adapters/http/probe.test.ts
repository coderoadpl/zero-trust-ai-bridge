import { describe, expect, it } from 'vitest';
import { z } from 'zod';

import { ok, type AppError, type Result, type Secret, type SecretValue } from '#core/domain/index.js';
import type { AuditAppendInput, EgressPort, PreparedRequest, SecretProbePort } from '#core/server/index.js';

import type { SecretMaterialReader } from './egress-client.js';
import { createFakeEgress } from './fake.js';
import { createSecretProbe } from './probe.js';
import { exposedForms } from '../../e2e/scrub-oracle.js';

const secretId = '00000000-0000-4000-8000-0000000000d1';
const token = 'probe-token-0123456789abcdef';
const marker = '[ztab-secret:smoke/echo]';
const now = '2026-11-14T10:00:00.000Z';

const secretWith = (overrides: Partial<Secret> = {}): Secret => ({
  id: secretId,
  poolId: '00000000-0000-4000-8000-0000000000d2',
  name: 'echo',
  description: '',
  placement: { kind: 'header', name: 'Authorization', scheme: 'bearer' },
  hosts: [{ host: 'echo.smoke.test', scheme: 'https' }],
  extraRequestHeaders: [],
  approvalPolicy: 'batch',
  rateLimit: { callsPerMinute: 60, callsPerDay: 2000 },
  graceSeconds: 0,
  configVersion: 1,
  currentVersion: 1,
  createdAt: now,
  updatedAt: now,
  lastUsedAt: null,
  revokedAt: null,
  ...overrides,
});

const material = (bound: Secret): SecretMaterialReader => {
  const value: SecretValue = { kind: 'token', value: token };
  return { read: () => Promise.resolve(ok({ pool: 'smoke', secret: bound, version: 1, value, scrubValues: [value] })) };
};

const fakeOptions = { connectTimeoutMs: 1000, timeoutMs: 2000, maxRequestBytes: 262_144, maxResponseBytes: 262_144, userAgent: 'zero-trust-ai-bridge/test' };

const probeWith = (bound: Secret, egress: EgressPort = createFakeEgress({ ...fakeOptions, material: material(bound) })) => {
  const events: AuditAppendInput[] = [];
  const used: unknown[] = [];
  let id = 0;
  const probe = createSecretProbe({
    egress,
    auditEvents: {
      append: (event) => {
        events.push(event);
        return Promise.resolve(event);
      },
    },
    clock: { nowIso: () => now },
    ids: { nextId: () => `00000000-0000-4000-8000-${String((id += 1)).padStart(12, '0')}` },
    maxRequestBytes: 1024,
    secretUse: {
      markUsed: (input) => {
        used.push(input);
        return Promise.resolve();
      },
    },
  });
  return { probe, events, used };
};

const run = (probe: SecretProbePort, bound: Secret, request: Parameters<SecretProbePort['probe']>[0]['request']) =>
  probe.probe({ pool: 'smoke', secret: bound, request });

const reason = (result: Result<unknown, AppError>): { code: string; reason: unknown } => {
  if (result.ok) throw new Error('expected a refusal');
  return { code: result.error.code, reason: z.object({ reason: z.unknown() }).loose().parse(result.error.details).reason };
};

describe('owner secret probe', () => {
  it('calls the allowlisted host through prepareRequest and the audited egress and returns a scrubbed result', async () => {
    const bound = secretWith();
    const { probe, events, used } = probeWith(bound);

    const result = await run(probe, bound, { method: 'GET', path: '/echo', query: [['q', '1']] });

    if (!result.ok) throw new Error(`probe failed: ${result.error.code}`);
    expect(result.value.request).toMatchObject({ method: 'GET', url: 'https://echo.smoke.test/echo?q=1', headers: { authorization: marker } });
    expect(result.value.response.status).toBe(200);
    expect(JSON.stringify(result.value.response.body)).toContain(marker);
    expect(result.value.response.scrubbed).toBeGreaterThan(0);
    expect(exposedForms(JSON.stringify(result), [token])).toEqual([]);
    expect(events).toHaveLength(1);
    expect(events[0]).toMatchObject({
      action: 'http.call',
      actor: { kind: 'system' },
      callKind: 'probe',
      subject: { secretId },
      payload: { secretId, executionMode: null, requestSent: true },
    });
    expect(events[0]?.subject).not.toHaveProperty('operationRecordId');
    expect(exposedForms(JSON.stringify(events), [token])).toEqual([]);
    expect(used).toEqual([{ secretId, usedAt: now }]);
  });

  it('sends HEAD as well as GET', async () => {
    const bound = secretWith();
    const sent: PreparedRequest[] = [];
    const inner = createFakeEgress({ ...fakeOptions, material: material(bound) });
    const { probe } = probeWith(bound, {
      send: (prepared, target) => {
        sent.push(prepared);
        return inner.send(prepared, target);
      },
    });

    await run(probe, bound, { method: 'HEAD', path: '/echo' });

    expect(sent.map((prepared) => prepared.method)).toEqual(['HEAD']);
  });

  it('defaults to the first host rule, prefers https for a named host and uses the rule port', async () => {
    const bound = secretWith({
      hosts: [
        { host: 'echo.smoke.test', port: 8443, scheme: 'https' },
        { host: 'echo.fake.test', scheme: 'http' },
        { host: 'echo.fake.test', scheme: 'https' },
      ],
    });
    const sent: PreparedRequest[] = [];
    const { probe } = probeWith(bound, {
      send: (prepared) => {
        sent.push(prepared);
        return Promise.resolve({ outcome: ok({ secret: { id: secretId, version: 1, configVersion: 1, approvalPolicy: 'batch' }, request: { method: 'GET', url: '', headers: {} }, response: { status: 204, headers: {}, body: null, bodyOmitted: null, scrubbed: 0 }, egress: { address: '192.0.43.10', port: 443, tls: null, durationMs: 1 } }), record: { secretId, secret: null, request: null, response: null, egress: null, requestSent: true } });
      },
    });

    await run(probe, bound, { method: 'GET', path: '/a' });
    await run(probe, bound, { method: 'GET', host: 'echo.fake.test', path: '/b' });

    expect(sent.map(({ scheme, host, port, path }) => ({ scheme, host, port, path }))).toEqual([
      { scheme: 'https', host: 'echo.smoke.test', port: 8443, path: '/a' },
      { scheme: 'https', host: 'echo.fake.test', port: 443, path: '/b' },
    ]);
  });

  it('refuses a host outside the allowlist and an invalid path before any outbound attempt', async () => {
    const bound = secretWith();
    const sent: PreparedRequest[] = [];
    const { probe, events } = probeWith(bound, {
      send: (prepared) => {
        sent.push(prepared);
        return Promise.reject(new Error('must not send'));
      },
    });

    expect(reason(await run(probe, bound, { method: 'GET', host: 'evil.example.com', path: '/echo' }))).toEqual({
      code: 'constraint_violation',
      reason: 'host_not_allowed',
    });
    expect(reason(await run(probe, bound, { method: 'GET', path: '/a/../admin' }))).toEqual({ code: 'validation', reason: 'path_invalid' });
    expect(sent).toEqual([]);
    expect(events).toEqual([]);
  });

  it('audits a refused outbound attempt as a probe and returns the egress error', async () => {
    const bound = secretWith({ hosts: [{ host: 'private.fake.test', scheme: 'https' }] });
    const { probe, events, used } = probeWith(bound);

    expect(reason(await run(probe, bound, { method: 'GET', path: '/echo' }))).toEqual({ code: 'egress_refused', reason: 'blocked_address' });
    expect(events).toHaveLength(1);
    expect(events[0]).toMatchObject({ action: 'http.call', callKind: 'probe', payload: { requestSent: false, error: { code: 'egress_refused' } } });
    expect(used).toEqual([]);
  });
});
