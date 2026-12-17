import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterEach, describe, expect, it, vi } from 'vitest';
import { z } from 'zod';

import { migrate } from '#adapters/db/migrate.js';
import { secretPublicSchema } from '#core/contract/index.js';
import { serverEnvSchema } from '#core/server/index.js';

import { buildApp } from './app.js';
import { compose, type AppDeps } from './composition.js';
import { startProjectSweep } from './sweeper.js';

const masterKey = Buffer.alloc(32).toString('base64');
const planted = 'planted-secret-VALUE-0123456789abcdef';
const replacement = 'replacement-secret-VALUE-9876543210';
const third = 'third-secret-VALUE-abcdefghijklmnop';
const start = '2026-11-13T08:00:00.000Z';

const envelopeSchema = z.discriminatedUnion('ok', [
  z.object({ ok: z.literal(true), data: z.unknown() }),
  z.object({ ok: z.literal(false), error: z.object({ code: z.string(), message: z.string(), details: z.unknown().optional() }) }),
]);
const reasonSchema = z.looseObject({ reason: z.string() });
const poolSchema = z.object({ id: z.uuid(), name: z.string() });
const withWarningsSchema = z.object({ secret: secretPublicSchema, warnings: z.object({ reason: z.string(), message: z.string() }).array() });
const secretOnlySchema = z.object({ secret: secretPublicSchema });

interface Harness {
  deps: AppDeps;
  app: ReturnType<typeof buildApp>;
  at: (iso: string) => void;
  call: (method: string, path: string, body?: unknown) => Promise<{ status: number; text: string; envelope: z.output<typeof envelopeSchema> }>;
}

const cleanups: (() => Promise<void>)[] = [];

afterEach(async () => {
  vi.restoreAllMocks();
  for (const cleanup of cleanups.splice(0).reverse()) await cleanup();
});

const harness = async (override: (deps: AppDeps) => Partial<AppDeps> = () => ({}), extraEnv: Record<string, string> = {}): Promise<Harness> => {
  const dataDir = await mkdtemp(join(tmpdir(), 'ztab-secret-routes-'));
  const env = serverEnvSchema.parse({
    ZTAB_MASTER_KEY: masterKey,
    ZTAB_DB_PATH: dataDir,
    ZTAB_GMAIL_ADAPTER: 'fake',
    ZTAB_DRIVE_ADAPTER: 'fake',
    ZTAB_SECRET_MAX_GRACE_HOURS: '2',
    ...extraEnv,
  });
  await migrate(env);
  const composed = await compose(env);
  cleanups.push(async () => {
    await composed.close();
    await rm(dataDir, { recursive: true, force: true });
  });
  let now = start;
  const base: AppDeps = { ...composed, clock: { nowIso: () => now }, peerAddress: () => '127.0.0.1' };
  const deps: AppDeps = { ...base, ...override(base) };
  const app = buildApp(deps);
  const setupCode = (await readFile(deps.ownerSetupCodeFile, 'utf8')).trim();
  const init = await app.request('/api/owner/init', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ setupCode }),
  });
  const ownerToken = z.object({ data: z.object({ ownerToken: z.string() }) }).parse(await init.json()).data.ownerToken;
  return {
    deps,
    app,
    at: (iso) => {
      now = iso;
    },
    call: async (method, path, body) => {
      const response = await app.request(path, {
        method,
        headers: { authorization: `Bearer ${ownerToken}`, ...(body === undefined ? {} : { 'content-type': 'application/json' }) },
        ...(body === undefined ? {} : { body: JSON.stringify(body) }),
      });
      const text = await response.text();
      return { status: response.status, text, envelope: envelopeSchema.parse(JSON.parse(text)) };
    },
  };
};

const data = <Schema extends z.ZodType>(result: Awaited<ReturnType<Harness['call']>>, schema: Schema): z.output<Schema> => {
  if (!result.envelope.ok) throw new Error(`expected ok, got ${result.text}`);
  return schema.parse(result.envelope.data);
};

const failure = (result: Awaited<ReturnType<Harness['call']>>): { status: number; code: string; reason: string | undefined } => {
  if (result.envelope.ok) throw new Error(`expected an error, got ${result.text}`);
  return { status: result.status, code: result.envelope.error.code, reason: reasonSchema.safeParse(result.envelope.error.details).data?.reason };
};

const createPool = async (h: Harness, name = 'personal-apis') => data(await h.call('POST', '/api/secret-pools', { name }), poolSchema);

const createSecret = async (h: Harness, poolId: string, extra: Record<string, unknown> = {}) =>
  h.call('POST', '/api/secrets', {
    poolId,
    name: 'todoist',
    value: planted,
    placement: { kind: 'header', name: 'Authorization', scheme: 'bearer' },
    hosts: [{ host: 'api.todoist.com', scheme: 'https' }],
    ...extra,
  });

const versionStates = (secret: z.output<typeof secretPublicSchema>) =>
  secret.versions.map((version) => ({
    version: version.version,
    superseded: version.supersededAt !== null,
    usableUntil: version.usableUntil,
    destroyed: version.destroyedAt !== null,
  }));

describe('owner secret routes over a real PGlite repository', () => {
  it('creates, rotates with and without grace, rolls back inside the window and revokes', async () => {
    const h = await harness();
    const pool = await createPool(h);
    const created = data(await createSecret(h, pool.id), withWarningsSchema);
    expect(created.warnings).toEqual([]);
    expect(created.secret).toMatchObject({ pool: 'personal-apis', name: 'todoist', currentVersion: 1, configVersion: 1, graceSeconds: 0 });
    expect(created.secret.rateLimit).toEqual({ callsPerMinute: 60, callsPerDay: 2000 });
    const id = created.secret.id;

    h.at('2026-11-13T08:01:00.000Z');
    const rotatedNoGrace = data(await h.call('POST', `/api/secrets/${id}/rotate`, { value: replacement }), secretOnlySchema).secret;
    expect(rotatedNoGrace.currentVersion).toBe(2);
    expect(versionStates(rotatedNoGrace)).toEqual([
      { version: 1, superseded: true, usableUntil: '2026-11-13T08:01:00.000Z', destroyed: true },
      { version: 2, superseded: false, usableUntil: null, destroyed: false },
    ]);

    h.at('2026-11-13T08:02:00.000Z');
    const rotatedWithGrace = data(await h.call('POST', `/api/secrets/${id}/rotate`, { value: third, graceSeconds: 3600 }), secretOnlySchema).secret;
    expect(rotatedWithGrace.currentVersion).toBe(3);
    expect(versionStates(rotatedWithGrace).slice(1)).toEqual([
      { version: 2, superseded: true, usableUntil: '2026-11-13T09:02:00.000Z', destroyed: false },
      { version: 3, superseded: false, usableUntil: null, destroyed: false },
    ]);

    h.at('2026-11-13T08:32:00.000Z');
    const rolledBack = data(await h.call('POST', `/api/secrets/${id}/rollback`), secretOnlySchema).secret;
    expect(rolledBack.currentVersion).toBe(4);
    expect(rolledBack.versions.at(-1)?.valueLength).toBe(replacement.length);
    expect(versionStates(rolledBack).slice(2)).toEqual([
      { version: 3, superseded: true, usableUntil: '2026-11-13T08:32:00.000Z', destroyed: true },
      { version: 4, superseded: false, usableUntil: null, destroyed: false },
    ]);
    expect(failure(await h.call('POST', `/api/secrets/${id}/rollback`))).toEqual({ status: 409, code: 'conflict', reason: 'grace_expired' });

    const revoked = data(await h.call('POST', `/api/secrets/${id}/revoke`), secretOnlySchema).secret;
    expect(revoked.revokedAt).toBe('2026-11-13T08:32:00.000Z');
    expect(revoked.versions.every((version) => version.destroyedAt !== null)).toBe(true);
    expect(failure(await h.call('POST', `/api/secrets/${id}/revoke`))).toMatchObject({ status: 409, code: 'conflict' });
    expect(failure(await h.call('POST', `/api/secrets/${id}/rotate`, { value: planted }))).toMatchObject({ status: 409, code: 'conflict' });
    expect(failure(await createSecret(h, pool.id))).toMatchObject({ status: 409, code: 'conflict' });
    expect(failure(await h.call('GET', '/api/secrets/00000000-0000-4000-8000-00000000dead'))).toMatchObject({ status: 404, code: 'not_found' });
  }, 60_000);

  it('refuses a rollback once the grace window has passed', async () => {
    const h = await harness();
    const pool = await createPool(h);
    const id = data(await createSecret(h, pool.id), withWarningsSchema).secret.id;
    data(await h.call('POST', `/api/secrets/${id}/rotate`, { value: replacement, graceSeconds: 60 }), secretOnlySchema);

    h.at('2026-11-13T08:01:00.000Z');
    expect(failure(await h.call('POST', `/api/secrets/${id}/rollback`))).toEqual({ status: 409, code: 'conflict', reason: 'grace_expired' });
    expect(failure(await h.call('POST', `/api/secrets/${id}/rotate`, { value: third, graceSeconds: 7201 }))).toEqual({
      status: 400,
      code: 'validation',
      reason: 'grace_too_long',
    });
  }, 60_000);

  it('lets the sweeper destroy expired versions at boot and on its interval', async () => {
    const h = await harness();
    const pool = await createPool(h);
    const id = data(await createSecret(h, pool.id), withWarningsSchema).secret.id;
    data(await h.call('POST', `/api/secrets/${id}/rotate`, { value: replacement, graceSeconds: 600 }), secretOnlySchema);
    const destroyedAt = async (version: number) =>
      data(await h.call('GET', `/api/secrets/${id}`), secretPublicSchema).versions.find((entry) => entry.version === version)?.destroyedAt;

    vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] });
    try {
      h.at('2026-11-13T08:05:00.000Z');
      const early = startProjectSweep(h.deps, 60);
      await vi.waitFor(async () => {
        expect((await h.deps.auditEvents.list()).filter((event) => event.action === 'secret.version_destroyed')).toHaveLength(0);
      });
      expect(await destroyedAt(1)).toBeNull();

      h.at('2026-11-13T08:10:00.000Z');
      vi.advanceTimersByTime(60_000);
      await vi.waitFor(async () => {
        expect(await destroyedAt(1)).toBe('2026-11-13T08:10:00.000Z');
      });
      early.close();

      data(await h.call('POST', `/api/secrets/${id}/rotate`, { value: third, graceSeconds: 60 }), secretOnlySchema);
      h.at('2026-11-13T08:12:00.000Z');
      const boot = startProjectSweep(h.deps, 3600);
      await vi.waitFor(async () => {
        expect(await destroyedAt(2)).toBe('2026-11-13T08:12:00.000Z');
      });
      boot.close();
    } finally {
      vi.useRealTimers();
    }
    const destroyedEvents = (await h.deps.auditEvents.list()).filter((event) => event.action === 'secret.version_destroyed');
    expect(destroyedEvents.map((event) => [event.actor, event.subject, event.payload])).toEqual([
      [{ kind: 'system' }, { secretId: id }, { secretId: id, version: 1 }],
      [{ kind: 'system' }, { secretId: id }, { secretId: id, version: 2 }],
    ]);
  }, 60_000);

  it('bumps configVersion on binding changes only, warns about risky bindings and refuses forbidden extra headers', async () => {
    const h = await harness();
    const pool = await createPool(h);
    const other = await createPool(h, 'dev');
    const risky = data(
      await createSecret(h, pool.id, {
        name: 'legacy',
        placement: { kind: 'query', name: 'api_key' },
        hosts: [{ host: 'legacy.example.com', scheme: 'http' }],
        approvalPolicy: 'auto',
      }),
      withWarningsSchema,
    );
    expect(risky.warnings.map((warning) => warning.reason)).toEqual(['query_placement', 'insecure_transport', 'auto_policy']);

    const id = data(await createSecret(h, pool.id), withWarningsSchema).secret.id;
    const described = data(await h.call('PATCH', `/api/secrets/${id}`, { description: 'Todoist token' }), withWarningsSchema);
    expect(described.secret).toMatchObject({ description: 'Todoist token', configVersion: 1 });
    const auto = data(await h.call('PATCH', `/api/secrets/${id}`, { approvalPolicy: 'auto' }), withWarningsSchema);
    expect(auto.secret.configVersion).toBe(2);
    expect(auto.warnings.map((warning) => warning.reason)).toEqual(['auto_policy']);
    const moved = data(
      await h.call('PATCH', `/api/secrets/${id}`, { poolId: other.id, extraRequestHeaders: ['X-Api-Version'], graceSeconds: 120 }),
      withWarningsSchema,
    );
    expect(moved.secret).toMatchObject({ pool: 'dev', configVersion: 3, extraRequestHeaders: ['X-Api-Version'], graceSeconds: 120 });

    for (const header of ['Range', 'authorization', 'X-HTTP-Method-Override', 'accept-encoding']) {
      expect(failure(await h.call('PATCH', `/api/secrets/${id}`, { extraRequestHeaders: [header] }))).toEqual({
        status: 400,
        code: 'validation',
        reason: 'forbidden_header',
      });
    }
    expect(failure(await h.call('PATCH', `/api/secrets/${id}`, {}))).toMatchObject({ status: 400, code: 'validation' });
    expect(failure(await h.call('PATCH', `/api/secrets/${id}`, { graceSeconds: 7201 }))).toMatchObject({ reason: 'grace_too_long' });
    expect(failure(await h.call('PATCH', `/api/secrets/${id}`, { poolId: '00000000-0000-4000-8000-00000000dead' }))).toMatchObject({
      status: 404,
    });
    const configChanges = (await h.deps.auditEvents.list()).filter((event) => event.action === 'secret.config_changed');
    expect(configChanges).toHaveLength(3);
    expect(configChanges[1]?.payload).toMatchObject({
      secretId: id,
      configVersion: 2,
      changes: { approvalPolicy: { before: 'batch', after: 'auto' } },
      credentialsGained: [],
      credentialsLost: [],
    });
  }, 60_000);

  it('runs the repository checks in a dry run, so it refuses what the confirmed change refuses, and writes nothing', async () => {
    const h = await harness();
    const pool = await createPool(h);
    const other = await createPool(h, 'dev');
    const id = data(await createSecret(h, pool.id, { value: 'semi;colon-value-0123456789' }), withWarningsSchema).secret.id;
    data(await createSecret(h, other.id), withWarningsSchema);
    const auditedBefore = (await h.deps.auditEvents.list()).length;
    const cookie = { placement: { kind: 'cookie', name: 'session' } };

    for (const dryRun of [true, undefined]) {
      expect(failure(await h.call('PATCH', `/api/secrets/${id}`, { poolId: other.id, dryRun }))).toMatchObject({ status: 409, code: 'conflict' });
      expect(failure(await h.call('PATCH', `/api/secrets/${id}`, { ...cookie, dryRun }))).toMatchObject({ code: 'validation', reason: 'value_not_encodable' });
    }
    const previewed = data(await h.call('PATCH', `/api/secrets/${id}`, { approvalPolicy: 'auto', dryRun: true }), withWarningsSchema);

    expect(previewed.secret).toMatchObject({ pool: 'personal-apis', approvalPolicy: 'batch', configVersion: 1 });
    expect(previewed.warnings.map((warning) => warning.reason)).toEqual(['auto_policy']);
    expect(data(await h.call('GET', `/api/secrets/${id}`), secretPublicSchema)).toMatchObject({ pool: 'personal-apis', approvalPolicy: 'batch', configVersion: 1 });
    expect(await h.deps.auditEvents.list()).toHaveLength(auditedBefore);
  }, 60_000);

  it('lists pools with counts and deletes only empty ones', async () => {
    const h = await harness();
    const pool = await createPool(h);
    const empty = await createPool(h, 'empty');
    data(await createSecret(h, pool.id), withWarningsSchema);
    expect(failure(await h.call('POST', '/api/secret-pools', { name: 'personal-apis' }))).toMatchObject({ status: 409, code: 'conflict' });
    expect(failure(await h.call('POST', '/api/secret-pools', { name: 'Not A Slug' }))).toMatchObject({ status: 400, code: 'validation' });
    const pools = data(await h.call('GET', '/api/secret-pools'), z.object({ name: z.string(), secretCount: z.number() }).array());
    expect(pools.map((entry) => [entry.name, entry.secretCount])).toEqual([
      ['empty', 0],
      ['personal-apis', 1],
    ]);
    expect(failure(await h.call('DELETE', `/api/secret-pools/${pool.id}`))).toEqual({ status: 409, code: 'conflict', reason: 'pool_not_empty' });
    expect(data(await h.call('DELETE', `/api/secret-pools/${empty.id}`), z.object({ pool: poolSchema })).pool.name).toBe('empty');
    expect(failure(await h.call('DELETE', `/api/secret-pools/${empty.id}`))).toMatchObject({ status: 404, code: 'not_found' });
    const secrets = data(await h.call('GET', '/api/secrets'), secretPublicSchema.array());
    expect(secrets.map((secret) => `${secret.pool}/${secret.name}`)).toEqual(['personal-apis/todoist']);
    expect(failure(await createSecret(h, '00000000-0000-4000-8000-00000000dead'))).toMatchObject({ status: 404, code: 'not_found' });
  }, 60_000);

  it('reports outbound-call usage records and bucket state for a secret', async () => {
    const h = await harness();
    const pool = await createPool(h);
    const id = data(await createSecret(h, pool.id), withWarningsSchema).secret.id;
    await h.deps.auditEvents.append({
      id: h.deps.ids.nextId(),
      at: start,
      actor: { kind: 'owner', authId: null },
      action: 'http.call',
      subject: { secretId: id },
      callKind: 'probe',
      payload: { secretId: id, requestSent: true },
    });
    const usageSchema = z.object({
      secretId: z.uuid(),
      records: z.object({ callKind: z.string().nullable(), operationRecordId: z.string().nullable() }).array(),
      nextCursor: z.number().nullable(),
      credentials: z.unknown().array(),
      buckets: z.object({ callsPerMinute: z.object({ limit: z.number(), used: z.number() }), callsPerDay: z.object({ limit: z.number(), used: z.number() }) }),
    });
    const usage = data(await h.call('GET', `/api/secrets/${id}/usage?limit=10`), usageSchema);
    expect(usage).toEqual({
      secretId: id,
      records: [expect.objectContaining({ callKind: 'probe', operationRecordId: null })],
      nextCursor: null,
      credentials: [],
      buckets: { callsPerMinute: { limit: 60, used: 0 }, callsPerDay: { limit: 2000, used: 0 } },
    });
    expect(failure(await h.call('GET', `/api/secrets/${id}/usage?limit=0`))).toMatchObject({ status: 400, code: 'validation' });
    expect(failure(await h.call('GET', '/api/secrets/00000000-0000-4000-8000-00000000dead/usage'))).toMatchObject({ status: 404 });
  }, 60_000);
});

describe('owner secret probe route over the fake egress adapter', () => {
  const marker = '[ztab-secret:smoke/echo]';
  const probeSchema = z.object({
    secret: z.object({ id: z.uuid(), version: z.number() }),
    request: z.object({ method: z.string(), url: z.string(), headers: z.record(z.string(), z.string()) }),
    response: z.object({ status: z.number(), body: z.unknown(), scrubbed: z.number() }),
    egress: z.object({ address: z.string(), port: z.number() }),
  });
  const auditSchema = z.object({ action: z.string(), callKind: z.string().nullable(), subject: z.object({ secretId: z.string().optional() }).loose() }).loose();

  const echoSecret = async (h: Harness, host = 'echo.smoke.test') => {
    const pool = await createPool(h, 'smoke');
    return data(await createSecret(h, pool.id, { name: 'echo', hosts: [{ host, scheme: 'https' }] }), withWarningsSchema).secret.id;
  };

  it('returns a scrubbed result, audits one probe call and leaves the buckets untouched', async () => {
    const h = await harness(() => ({}), { ZTAB_HTTP_ADAPTER: 'fake' });
    const id = await echoSecret(h);

    const probed = await h.call('POST', `/api/secrets/${id}/probe`, { method: 'GET', path: '/echo', query: [['q', '1']] });

    expect(probed.status).toBe(200);
    expect(data(probed, probeSchema)).toMatchObject({
      secret: { id, version: 1 },
      request: { method: 'GET', url: 'https://echo.smoke.test/echo?q=1', headers: { authorization: marker } },
      response: { status: 200 },
      egress: { address: '192.0.43.10', port: 443 },
    });
    expect(probed.text).toContain(marker);
    expect(probed.text).not.toContain(planted);
    const calls = (await h.deps.auditEvents.list()).map((event) => auditSchema.parse(event)).filter((event) => event.action === 'http.call');
    expect(calls).toEqual([expect.objectContaining({ callKind: 'probe', subject: { secretId: id } })]);
    expect(JSON.stringify(await h.deps.auditEvents.list())).not.toContain(planted);
    await expect(h.deps.rateLimits.secretBucketUsage?.(id, start)).resolves.toEqual({ callsPerMinute: 0, callsPerDay: 0 });
    const usage = data(await h.call('GET', `/api/secrets/${id}/usage`), z.object({ buckets: z.unknown() }).loose());
    expect(usage.buckets).toEqual({ callsPerMinute: { limit: 60, used: 0 }, callsPerDay: { limit: 2000, used: 0 } });
  }, 60_000);

  it('accepts GET and HEAD only and refuses unknown secrets, blocked hosts and an unlisted host', async () => {
    const h = await harness(() => ({}), { ZTAB_HTTP_ADAPTER: 'fake' });
    const id = await echoSecret(h);
    const privatePool = data(await h.call('POST', '/api/secret-pools', { name: 'private' }), poolSchema);
    const blocked = data(
      await createSecret(h, privatePool.id, { name: 'internal', hosts: [{ host: 'private.fake.test', scheme: 'https' }] }),
      withWarningsSchema,
    ).secret.id;

    expect((await h.call('POST', `/api/secrets/${id}/probe`, { method: 'HEAD', path: '/echo' })).status).toBe(200);
    expect(failure(await h.call('POST', `/api/secrets/${id}/probe`, { method: 'POST', path: '/echo' }))).toMatchObject({ status: 400, code: 'validation' });
    expect(failure(await h.call('POST', `/api/secrets/${id}/probe`, { method: 'DELETE', path: '/echo' }))).toMatchObject({ status: 400, code: 'validation' });
    expect(failure(await h.call('POST', `/api/secrets/${id}/probe`, { method: 'GET', path: '/echo', headers: { Range: 'bytes=0-1' } }))).toMatchObject({
      status: 400,
      code: 'validation',
    });
    expect(failure(await h.call('POST', '/api/secrets/00000000-0000-4000-8000-00000000dead/probe', { method: 'GET', path: '/' }))).toMatchObject({
      status: 404,
      code: 'not_found',
    });
    expect(failure(await h.call('POST', `/api/secrets/${blocked}/probe`, { method: 'GET', path: '/' }))).toMatchObject({
      status: 403,
      code: 'egress_refused',
      reason: 'blocked_address',
    });
    expect(failure(await h.call('POST', `/api/secrets/${id}/probe`, { method: 'GET', host: 'evil.example.com', path: '/' }))).toMatchObject({
      code: 'constraint_violation',
      reason: 'host_not_allowed',
    });
  }, 60_000);

  it('runs under ZTAB_KILL_SWITCH=agent-writes and is refused under all', async () => {
    const writesStopped = await harness(() => ({ killSwitch: 'agent-writes' }), { ZTAB_HTTP_ADAPTER: 'fake' });
    const allStopped = await harness(() => ({ killSwitch: 'all' }), { ZTAB_HTTP_ADAPTER: 'fake' });

    expect((await writesStopped.call('POST', `/api/secrets/${await echoSecret(writesStopped)}/probe`, { method: 'GET', path: '/echo' })).status).toBe(200);
    expect(failure(await allStopped.call('POST', `/api/secrets/${await echoSecret(allStopped)}/probe`, { method: 'GET', path: '/echo' }))).toMatchObject({
      status: 403,
      code: 'forbidden',
    });
    expect((await allStopped.deps.auditEvents.list()).filter((event) => event.action === 'http.call')).toEqual([]);
  }, 60_000);
});

describe('planted secret values', () => {
  const captureProcessOutput = (): (() => string) => {
    const written: string[] = [];
    const capture = (chunk: unknown): boolean => {
      written.push(String(chunk));
      return true;
    };
    vi.spyOn(process.stdout, 'write').mockImplementation(capture);
    vi.spyOn(process.stderr, 'write').mockImplementation(capture);
    return () => written.join('');
  };

  it('never reach request logs, responses or audit payloads on create and rotate, including failures', async () => {
    let failNextCreate = false;
    const h = await harness((base) => ({
      secrets: {
        ...base.secrets,
        create: (input) => {
          if (!failNextCreate) return base.secrets.create(input);
          failNextCreate = false;
          return Promise.reject(new Error(`database refused ${planted}`));
        },
        rotate: (input) =>
          input.value.kind === 'token' && input.value.value === third
            ? Promise.reject(new Error(`database refused ${third}`))
            : base.secrets.rotate(input),
      },
    }));
    const pool = await createPool(h);
    const logs = captureProcessOutput();
    const responses = [
      await createSecret(h, pool.id),
      await createSecret(h, pool.id, { name: 'short', value: 'too-short' }),
      await createSecret(h, pool.id, { name: 'bad-placement', placement: { kind: 'header', name: 'Host', scheme: 'raw' } }),
      await createSecret(h, pool.id, { name: 'cookie', placement: { kind: 'cookie', name: 'sid' }, value: `${planted};x` }),
    ];
    failNextCreate = true;
    responses.push(await createSecret(h, pool.id, { name: 'thrown' }));
    const id = data(responses[0] ?? (await createSecret(h, pool.id)), withWarningsSchema).secret.id;
    responses.push(await h.call('POST', `/api/secrets/${id}/rotate`, { value: replacement, graceSeconds: 60 }));
    responses.push(await h.call('POST', `/api/secrets/${id}/rotate`, { value: third }));
    responses.push(await h.call('POST', `/api/secrets/${id}/rotate`, { value: `${planted} space` }));
    responses.push(await h.call('GET', `/api/secrets/${id}`));
    responses.push(await h.call('GET', '/api/secrets'));

    expect(responses.map((response) => response.status)).toEqual([200, 400, 400, 400, 500, 200, 500, 400, 200, 200]);
    const logged = logs();
    expect(logged).toContain('Secret value request failed');
    for (const value of [planted, replacement, third]) {
      expect(logged).not.toContain(value);
      for (const response of responses) expect(response.text).not.toContain(value);
      expect(JSON.stringify(await h.deps.auditEvents.list())).not.toContain(value);
    }
  }, 60_000);
});
