import { describe, expect, it } from 'vitest';

import { SecretSchema, err, ok, rateLimited } from '#core/domain/index.js';
import type { SecretState, SecretsProviderCtx } from '#core/server/index.js';

import { createWebsocketOperation, createWebsocketPermits } from './websocket.js';

const permit = { secretId: 'secret-id', configVersion: 1, origin: 'wss://ha.example.test', path: '/api/websocket' };

describe('WebSocket permits', () => {
  it('bounds unclaimed permits and prunes them at the exact expiry', () => {
    let now = 0;
    const permits = createWebsocketPermits(() => now);
    const first = permits.issue(permit);
    if (!first.ok) throw new Error('Expected test receipt');
    for (let index = 1; index < 1024; index++) expect(permits.issue(permit).ok).toBe(true);
    expect(permits.issue(permit)).toMatchObject({ ok: false, error: { code: 'rate_limited' } });
    now = 120_000;
    expect(permits.claim(first.value.receipt)).toMatchObject({ ok: false, error: { code: 'approval_invalid' } });
    const renewed = permits.issue(permit);
    if (!renewed.ok) throw new Error('Expected renewed test receipt');
    expect(permits.claim(renewed.value.receipt)).toEqual({ ok: true, value: permit });
    expect(permits.claim(renewed.value.receipt)).toMatchObject({ ok: false, error: { code: 'approval_invalid' } });
  });

  it('binds only a usable token secret and rechecks the approved state and quota', async () => {
    const at = '2026-12-03T08:00:00.000Z';
    const secretId = '00000000-0000-4000-8000-000000000011';
    const pool = { id: '00000000-0000-4000-8000-000000000012', name: 'apis', description: '', createdAt: at, updatedAt: at };
    const secret = SecretSchema.parse({
      id: secretId, poolId: pool.id, name: 'ha', description: '', placement: { kind: 'header', name: 'Authorization', scheme: 'bearer' },
      hosts: [{ host: 'ha.example.test', scheme: 'https' }], extraRequestHeaders: [], approvalPolicy: 'auto',
      rateLimit: { callsPerMinute: 60, callsPerDay: 2000 }, graceSeconds: 0, configVersion: 1, currentVersion: 1, createdAt: at, updatedAt: at,
      lastUsedAt: null, revokedAt: null,
    });
    const version = { secretId, version: 1, valueLength: 32, createdAt: at, supersededAt: null, usableUntil: null, destroyedAt: null };
    const current: SecretState = { secret, versions: [version] };
    let state: SecretState | null = current;
    let havePool = true;
    let quotaAvailable = true;
    const ctx: SecretsProviderCtx = {
      secrets: {
        findPoolByName: () => Promise.resolve(havePool ? pool : null),
        findById: () => Promise.resolve(state),
        findByName: () => Promise.resolve(state),
      },
      executionMode: 'auto',
      egress: { send: () => Promise.reject(new Error('Approval must not connect upstream')) },
      audit: { providerCall: () => Promise.resolve(ok(undefined)) },
      quota: {
        consumeOutboundCall: () => Promise.resolve(ok(undefined)),
        consumeSecretCall: () => Promise.resolve(quotaAvailable ? ok(undefined) : err(rateLimited())),
      },
    };
    const { handlers } = createWebsocketOperation(createWebsocketPermits());
    const input = { pool: pool.name, secret: secret.name, origin: permit.origin, path: permit.path };
    const anchor = { ...permit, secretId };
    expect(await handlers.preview(ctx, input)).toMatchObject({ ok: true });
    quotaAvailable = false;
    expect(await handlers.execute(ctx, input, anchor)).toMatchObject({ ok: false, error: { code: 'rate_limited' } });
    quotaAvailable = true;
    state = { ...current, secret: { ...secret, configVersion: 2 } };
    expect(await handlers.execute(ctx, input, anchor)).toMatchObject({ ok: false, error: { code: 'stale_target' } });
    state = { ...current, secret: { ...secret, placement: { kind: 'basic' } } };
    expect(await handlers.preview(ctx, input)).toMatchObject({ ok: false, error: { code: 'constraint_violation' } });
    state = { ...current, secret: { ...secret, revokedAt: at } };
    expect(await handlers.autoAllowed?.(ctx, input)).toMatchObject({ ok: false, error: { code: 'forbidden' } });
    state = { ...current, versions: [{ ...version, destroyedAt: at }] };
    expect(await handlers.execute(ctx, input, anchor)).toMatchObject({ ok: false, error: { code: 'forbidden' } });
    state = null;
    expect(await handlers.preview(ctx, input)).toMatchObject({ ok: false, error: { code: 'not_found' } });
    havePool = false;
    expect(await handlers.captureState?.(ctx, input)).toMatchObject({ ok: false, error: { code: 'not_found' } });
  });

});
