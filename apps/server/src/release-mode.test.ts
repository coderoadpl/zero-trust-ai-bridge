import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterEach, describe, expect, it } from 'vitest';
import { z } from 'zod';

import { migrate } from '#adapters/db/migrate.js';
import { ok } from '#core/domain/index.js';
import { executeProject, serverEnvSchema } from '#core/server/index.js';

import { exposedForms } from '../../../e2e/scrub-oracle.js';

import { buildApp } from './app.js';
import { compose, type AppDeps } from './composition.js';

const masterKey = Buffer.alloc(32).toString('base64');
const planted = 'planted-release-mode-VALUE-0123456789';
const start = '2026-11-20T08:00:00.000Z';
const fakeHosts = { 'echo.fake.test': { addresses: ['192.0.43.11'], behaviour: { kind: 'echo' } } };

const envelopeSchema = z.discriminatedUnion('ok', [
  z.object({ ok: z.literal(true), data: z.unknown() }),
  z.object({ ok: z.literal(false), error: z.object({ code: z.string(), message: z.string(), details: z.unknown().optional() }) }),
]);
const idSchema = z.looseObject({ id: z.uuid() });
const secretViewSchema = z.looseObject({ id: z.uuid(), configVersion: z.number(), releaseMode: z.string().optional() });
const updatedSchema = z.looseObject({ secret: secretViewSchema, warnings: z.unknown().array() });
const issuedSchema = z.looseObject({ token: z.string() });
const projectSchema = z.looseObject({ project: z.looseObject({ id: z.uuid(), projectHash: z.string().nullable() }) });
const proposedSchema = z.looseObject({ records: idSchema.array().min(1) });
const recordSchema = z.looseObject({ status: z.string(), result: z.unknown(), error: z.unknown() });
const checksSchema = z.looseObject({ checks: z.looseObject({ id: z.string(), status: z.string() }).array() });

type Call = Awaited<ReturnType<Harness['owner']>>;

interface Harness {
  deps: AppDeps;
  owner: (method: string, path: string, body?: unknown) => Promise<{ status: number; text: string; envelope: z.output<typeof envelopeSchema> }>;
  agent: (token: string, method: string, path: string, body?: unknown) => ReturnType<Harness['owner']>;
  rebuild: (deps: AppDeps) => Harness['owner'];
}

const cleanups: (() => Promise<void>)[] = [];

afterEach(async () => {
  for (const cleanup of cleanups.splice(0).reverse()) await cleanup();
});

const harness = async (extraEnv: Record<string, string> = {}): Promise<Harness> => {
  const dataDir = await mkdtemp(join(tmpdir(), 'ztab-release-mode-'));
  const stateFile = join(dataDir, 'http-state.json');
  await writeFile(stateFile, JSON.stringify({ hosts: fakeHosts }), { mode: 0o600 });
  const env = serverEnvSchema.parse({
    ZTAB_MASTER_KEY: masterKey,
    ZTAB_DB_PATH: dataDir,
    ZTAB_GMAIL_ADAPTER: 'fake',
    ZTAB_DRIVE_ADAPTER: 'fake',
    ZTAB_HTTP_ADAPTER: 'fake',
    ZTAB_FAKE_HTTP_STATE_FILE: stateFile,
    ZTAB_APPROVAL_TTL_MINUTES: '600',
    ZTAB_GLOBAL_OWNER_REQUESTS_PER_MINUTE: '100000',
    ZTAB_GLOBAL_REQUESTS_PER_MINUTE: '100000',
    ...extraEnv,
  });
  await migrate(env);
  const composed = await compose(env);
  cleanups.push(async () => {
    await composed.close();
    await rm(dataDir, { recursive: true, force: true });
  });
  const deps: AppDeps = {
    ...composed,
    clock: { nowIso: () => start },
    peerAddress: () => '127.0.0.1',
    executorQueue: { enqueueProject: () => Promise.resolve(ok(undefined)) },
  };
  const app = buildApp(deps);
  const setupCode = (await readFile(deps.ownerSetupCodeFile, 'utf8')).trim();
  const init = await app.request('/api/owner/init', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ setupCode }) });
  const ownerToken = z.object({ data: z.object({ ownerToken: z.string() }) }).parse(await init.json()).data.ownerToken;
  const requester = (target: ReturnType<typeof buildApp>) => async (token: string, method: string, path: string, body?: unknown) => {
    const response = await target.request(path, {
      method,
      headers: { authorization: `Bearer ${token}`, ...(body === undefined ? {} : { 'content-type': 'application/json' }) },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });
    const text = await response.text();
    return { status: response.status, text, envelope: envelopeSchema.parse(JSON.parse(text)) };
  };
  const request = requester(app);
  return {
    deps,
    owner: (method, path, body) => request(ownerToken, method, path, body),
    agent: request,
    rebuild: (rebuilt) => (method, path, body) => requester(buildApp(rebuilt))(ownerToken, method, path, body),
  };
};

const data = <Schema extends z.ZodType>(result: Call, schema: Schema): z.output<Schema> => {
  if (!result.envelope.ok) throw new Error(`expected ok, got ${result.text}`);
  return schema.parse(result.envelope.data);
};

const failure = (result: Call): { status: number; code: string; reason: unknown } => {
  if (result.envelope.ok) throw new Error(`expected an error, got ${result.text}`);
  return { status: result.status, code: result.envelope.error.code, reason: z.looseObject({ reason: z.unknown() }).safeParse(result.envelope.error.details).data?.reason };
};

const withSecret = async (extraEnv: Record<string, string> = {}) => {
  const h = await harness(extraEnv);
  const pool = data(await h.owner('POST', '/api/secret-pools', { name: 'apis' }), idSchema);
  const created = data(
    await h.owner('POST', '/api/secrets', {
      poolId: pool.id,
      name: 'echo',
      value: planted,
      placement: { kind: 'header', name: 'Authorization', scheme: 'bearer' },
      hosts: [{ host: 'echo.fake.test', scheme: 'https' }],
    }),
    updatedSchema,
  ).secret;
  return { h, poolId: pool.id, secret: created };
};

const issueDevice = async (h: Harness): Promise<string> =>
  data(
    await h.owner('POST', '/api/credentials', {
      name: 'device',
      executionMode: 'approval',
      grants: [
        {
          operationId: 'http.request',
          constraints: {
            pool: { kind: 'exact', value: 'apis', required: true },
            secret: { kind: 'exact', value: 'echo', required: true },
            method: { kind: 'pattern', regex: '.+' },
            host: { kind: 'pattern', regex: '.+' },
            path: { kind: 'pattern', regex: '.+' },
          },
        },
      ],
    }),
    issuedSchema,
  ).token;

const approvedCall = async (h: Harness) => {
  const token = await issueDevice(h);
  const projectId = data(await h.agent(token, 'POST', '/api/projects', { name: 'call' }), projectSchema).project.id;
  const proposed = data(
    await h.agent(token, 'POST', `/api/projects/${projectId}/operations`, {
      operationId: 'http.request',
      input: { pool: 'apis', secret: 'echo', method: 'GET', host: 'echo.fake.test', path: '/echo' },
    }),
    proposedSchema,
  );
  data(await h.agent(token, 'POST', `/api/projects/${projectId}/submit`), z.unknown());
  const preview = data(await h.owner('GET', `/api/projects/${projectId}/preview`), projectSchema);
  data(await h.owner('POST', `/api/projects/${projectId}/approve`, { expectedProjectHash: preview.project.projectHash }), z.unknown());
  const recordId = proposed.records[0]?.id ?? '';
  return { token, projectId, recordId };
};

const releaseModeEvents = async (h: Harness) => (await h.deps.auditEvents.list()).filter((event) => event.action === 'secret.release_mode_changed');

describe('PATCH /api/secrets/:id with a release mode', () => {
  it('keeps the configVersion, so an approved http.request queued before the change still executes', async () => {
    const { h, secret } = await withSecret();
    const call = await approvedCall(h);

    const changed = await h.owner('PATCH', `/api/secrets/${secret.id}`, { releaseMode: 'lease' });
    expect(data(changed, updatedSchema)).toMatchObject({ secret: { id: secret.id, configVersion: 1, releaseMode: 'lease' }, warnings: [] });
    const executed = await executeProject(h.deps, call.projectId);
    expect(executed.ok).toBe(true);
    const stored = data(await h.owner('GET', `/api/operations/${call.recordId}`), recordSchema);
    expect(stored).toMatchObject({ status: 'executed', error: null, result: { secret: { configVersion: 1 } } });

    const events = await releaseModeEvents(h);
    expect(events.map((event) => [event.actor.kind, event.subject, event.payload])).toEqual([['owner', { secretId: secret.id }, { secretId: secret.id, before: 'off', after: 'lease' }]]);
    expect((await h.deps.auditEvents.list()).filter((event) => event.action === 'secret.config_changed')).toEqual([]);
    for (const surface of [changed.text, JSON.stringify(await h.deps.auditEvents.list()), (await h.owner('GET', `/api/secrets/${secret.id}`)).text]) {
      expect(exposedForms(surface, [planted])).toEqual([]);
    }
  }, 120_000);

  it('sets, previews and clears the mode for the owner only and refuses it beside a binding change', async () => {
    const { h, poolId, secret } = await withSecret();
    const path = `/api/secrets/${secret.id}`;

    expect(data(await h.owner('GET', path), secretViewSchema)).not.toHaveProperty('releaseMode');
    expect(data(await h.owner('PATCH', path, { releaseMode: 'approval', dryRun: true }), updatedSchema).secret.releaseMode).toBe('approval');
    expect(await releaseModeEvents(h)).toEqual([]);
    expect(data(await h.owner('PATCH', path, { releaseMode: 'approval' }), updatedSchema).secret).toMatchObject({ releaseMode: 'approval', configVersion: 1 });
    expect(data(await h.owner('GET', '/api/secrets'), secretViewSchema.array())[0]?.releaseMode).toBe('approval');
    expect(data(await h.owner('PATCH', path, { releaseMode: 'approval' }), updatedSchema).secret.releaseMode).toBe('approval');
    expect(await releaseModeEvents(h)).toHaveLength(1);
    expect(data(await h.owner('PATCH', path, { releaseMode: 'off' }), updatedSchema).secret).not.toHaveProperty('releaseMode');
    expect(await releaseModeEvents(h)).toHaveLength(2);

    expect(failure(await h.owner('PATCH', path, { releaseMode: 'lease', approvalPolicy: 'auto' }))).toMatchObject({ status: 400, code: 'validation' });
    expect(failure(await h.owner('PATCH', path, { releaseMode: 'auto' }))).toMatchObject({ status: 400, code: 'validation' });
    expect(failure(await h.owner('PATCH', '/api/secrets/00000000-0000-4000-8000-0000000000ff', { releaseMode: 'lease' }))).toMatchObject({ status: 404, code: 'not_found' });
    expect(failure(await h.agent(await issueDevice(h), 'PATCH', path, { releaseMode: 'lease' }))).toMatchObject({ status: 403, code: 'forbidden' });

    const gone = data(
      await h.owner('POST', '/api/secrets', {
        poolId,
        name: 'gone',
        value: planted,
        placement: { kind: 'header', name: 'Authorization', scheme: 'bearer' },
        hosts: [{ host: 'echo.fake.test', scheme: 'https' }],
      }),
      updatedSchema,
    ).secret;
    data(await h.owner('POST', `/api/secrets/${gone.id}/revoke`), z.unknown());
    expect(failure(await h.owner('PATCH', `/api/secrets/${gone.id}`, { releaseMode: 'lease' }))).toMatchObject({ status: 409, code: 'conflict', reason: 'secret_revoked' });
    expect(await releaseModeEvents(h)).toHaveLength(2);

    const withoutStore = h.rebuild({ ...h.deps, releases: undefined });
    expect(failure(await withoutStore('PATCH', path, { releaseMode: 'lease' }))).toMatchObject({ status: 500, code: 'internal' });
    expect(data(await withoutStore('PATCH', path, { description: 'still a binding edit' }), updatedSchema).secret).not.toHaveProperty('releaseMode');
  }, 120_000);
});

describe('GET /api/registry/secrets with a release mode', () => {
  it('names the mode only for a releasable secret, keeps an off secret as in v3 and lists the same secrets in every mode', async () => {
    const { h, poolId, secret } = await withSecret();
    const unlisted = data(
      await h.owner('POST', '/api/secrets', {
        poolId,
        name: 'not-granted',
        value: planted,
        placement: { kind: 'header', name: 'Authorization', scheme: 'bearer' },
        hosts: [{ host: 'echo.fake.test', scheme: 'https' }],
      }),
      updatedSchema,
    ).secret;
    const token = await issueDevice(h);
    const available = async () => data(await h.agent(token, 'GET', '/api/registry/secrets'), z.record(z.string(), z.unknown()).array());
    const v3Item = { pool: 'apis', name: 'echo', placement: { kind: 'header', name: 'Authorization', scheme: 'bearer' }, hosts: [{ host: 'echo.fake.test', scheme: 'https' }], approvalPolicy: 'batch', effectiveApproval: 'owner' };
    expect(await available()).toEqual([v3Item]);
    for (const mode of ['approval', 'lease', 'off'] as const) {
      for (const id of [secret.id, unlisted.id]) data(await h.owner('PATCH', `/api/secrets/${id}`, { releaseMode: mode }), z.unknown());
      expect(await available()).toEqual([mode === 'off' ? v3Item : { ...v3Item, releaseMode: mode }]);
    }
  }, 120_000);
});

describe('doctor release.enabled', () => {
  it.each([
    ['unset', 'ok', {}],
    ['true', 'warn', { ZTAB_RELEASE_ENABLED: 'true' }],
  ])('reports the server switch %s as %s', async (_label, status, extraEnv) => {
    const h = await harness(extraEnv);
    expect(h.deps.releaseEnabled).toBe(status === 'warn');
    const doctor = data(await h.owner('GET', '/api/owner/doctor'), checksSchema);
    expect(doctor.checks.find((entry) => entry.id === 'release.enabled')?.status).toBe(status);
  }, 120_000);
});

describe('doctor release configuration checks through composition', () => {
  it('warns about a stdout profile and a lease grant by name, from the live release store', async () => {
    const { h, secret } = await withSecret();
    data(await h.owner('PATCH', `/api/secrets/${secret.id}`, { releaseMode: 'lease' }), updatedSchema);
    const profile = data(await h.owner('POST', '/api/release-profiles', { name: 'doctor-print', secretId: secret.id, target: { kind: 'stdout' } }), z.looseObject({ profile: idSchema }));
    const device = data(await h.owner('POST', '/api/credentials', { name: 'doctor-device', executionMode: 'approval', grants: [] }), z.looseObject({ credential: idSchema }));
    data(await h.owner('PUT', `/api/release-profiles/${profile.profile.id}/grants/${device.credential.id}`, { mode: 'lease', leaseSeconds: 3600 }), z.unknown());

    const doctor = data(await h.owner('GET', '/api/owner/doctor'), z.looseObject({ checks: z.looseObject({ id: z.string(), status: z.string(), message: z.string() }).array() }));
    const byId = new Map(doctor.checks.map((entry) => [entry.id, entry]));
    expect([byId.get('release.lease')?.status, byId.get('release.stdout')?.status]).toEqual(['warn', 'warn']);
    expect(byId.get('release.lease')?.message).toContain('doctor-print/doctor-device');
    expect(byId.get('release.stdout')?.message).toContain('doctor-print');
    expect(byId.get('release.argv')?.status).toBe('ok');
    expect(byId.get('release.overdue')?.status).toBe('ok');
    expect(exposedForms(JSON.stringify(doctor), [planted])).toEqual([]);
  }, 120_000);
});
