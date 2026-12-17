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
const planted = 'planted-http-VALUE-0123456789abcdef';
const rotated = 'rotated-http-VALUE-9876543210fedcba';
const third = 'third-http-VALUE-abcdefghijklmnopq';
const start = '2026-11-14T08:00:00.000Z';
const marker = '[ztab-secret:apis/echo]';

const echo = { kind: 'echo' };
const fakeHosts: Record<string, unknown> = {
  'echo.fake.test': { addresses: ['192.0.43.11'], behaviour: echo },
  'other.fake.test': { addresses: ['192.0.43.16'], behaviour: echo },
  'private.fake.test': { addresses: ['10.0.0.7'], behaviour: echo },
  'flaky.fake.test': { addresses: ['192.0.43.13'], behaviour: echo, queue: [{ kind: 'tls_failure' }] },
  'timeout.fake.test': { addresses: ['192.0.43.15'], behaviour: { kind: 'timeout_after_send' } },
  'error.fake.test': { addresses: ['192.0.43.17'], behaviour: { kind: 'respond', status: 503, headers: [['content-type', 'text/plain']], body: 'upstream down' } },
  'big.fake.test': { addresses: ['192.0.43.18'], behaviour: { kind: 'respond', status: 200, headers: [['content-type', 'text/plain']], body: 'x'.repeat(4096) } },
  'binary.fake.test': { addresses: ['192.0.43.19'], behaviour: { kind: 'respond', status: 200, headers: [['content-type', 'image/png']], body: 'iVBORw0KGgo=', bodyEncoding: 'base64' } },
};
const hostRules = Object.keys(fakeHosts)
  .concat('nowhere.fake.test')
  .map((host) => ({ host, scheme: 'https' }));

const envelopeSchema = z.discriminatedUnion('ok', [
  z.object({ ok: z.literal(true), data: z.unknown() }),
  z.object({ ok: z.literal(false), error: z.object({ code: z.string(), message: z.string(), details: z.unknown().optional() }) }),
]);
const reasonSchema = z.looseObject({ reason: z.string() });
const idSchema = z.looseObject({ id: z.uuid() });
const secretSchema = z.looseObject({ secret: z.looseObject({ id: z.uuid(), configVersion: z.number(), currentVersion: z.number() }) });
const issuedSchema = z.looseObject({ token: z.string(), credential: idSchema, warnings: z.looseObject({ reason: z.string(), message: z.string() }).array() });
const projectSchema = z.looseObject({ project: z.looseObject({ id: z.uuid(), projectHash: z.string().nullable() }) });
const proposedSchema = z.looseObject({ records: idSchema.array() });
const recordSchema = z.looseObject({
  id: z.uuid(),
  status: z.string(),
  attempts: z.number(),
  preview: z.unknown(),
  resultPreview: z.unknown(),
  result: z.unknown(),
  error: z.looseObject({ code: z.string(), message: z.string(), details: z.unknown().optional() }).nullable(),
});
const resultSchema = z.looseObject({
  secret: z.looseObject({ version: z.number(), configVersion: z.number(), approvalPolicy: z.string(), executionMode: z.string().nullable() }),
  response: z.looseObject({ status: z.number(), body: z.unknown(), bodyOmitted: z.looseObject({ reason: z.string(), bytesRead: z.number() }).nullable() }),
});
const callPayloadSchema = z.looseObject({ secretVersion: z.number().nullable(), requestSent: z.boolean() });

type Response = Awaited<ReturnType<Harness['owner']>>;

interface Harness {
  deps: AppDeps;
  queued: string[];
  at: (iso: string) => void;
  owner: (method: string, path: string, body?: unknown) => Promise<{ status: number; text: string; envelope: z.output<typeof envelopeSchema> }>;
  agent: (token: string, method: string, path: string, body?: unknown) => ReturnType<Harness['owner']>;
  run: (projectId: string) => Promise<void>;
  callLog: () => Promise<readonly unknown[]>;
}

const cleanups: (() => Promise<void>)[] = [];

afterEach(async () => {
  for (const cleanup of cleanups.splice(0).reverse()) await cleanup();
});

const harness = async (extraEnv: Record<string, string> = {}): Promise<Harness> => {
  const dataDir = await mkdtemp(join(tmpdir(), 'ztab-http-request-'));
  const stateFile = join(dataDir, 'http-state.json');
  const callLogFile = join(dataDir, 'http-calls.ndjson');
  await writeFile(stateFile, JSON.stringify({ hosts: fakeHosts }), { mode: 0o600 });
  const env = serverEnvSchema.parse({
    ZTAB_MASTER_KEY: masterKey,
    ZTAB_DB_PATH: dataDir,
    ZTAB_GMAIL_ADAPTER: 'fake',
    ZTAB_DRIVE_ADAPTER: 'fake',
    ZTAB_HTTP_ADAPTER: 'fake',
    ZTAB_FAKE_HTTP_STATE_FILE: stateFile,
    ZTAB_FAKE_HTTP_CALL_LOG: callLogFile,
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
  let now = start;
  const queued: string[] = [];
  const deps: AppDeps = {
    ...composed,
    clock: { nowIso: () => now },
    peerAddress: () => '127.0.0.1',
    executorQueue: {
      enqueueProject: (projectId) => {
        queued.push(projectId);
        return Promise.resolve(ok(undefined));
      },
    },
  };
  const app = buildApp(deps);
  const setupCode = (await readFile(deps.ownerSetupCodeFile, 'utf8')).trim();
  const init = await app.request('/api/owner/init', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ setupCode }),
  });
  const ownerToken = z.object({ data: z.object({ ownerToken: z.string() }) }).parse(await init.json()).data.ownerToken;
  const request = async (token: string, method: string, path: string, body?: unknown) => {
    const response = await app.request(path, {
      method,
      headers: { authorization: `Bearer ${token}`, ...(body === undefined ? {} : { 'content-type': 'application/json' }) },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });
    const text = await response.text();
    return { status: response.status, text, envelope: envelopeSchema.parse(JSON.parse(text)) };
  };
  return {
    deps,
    queued,
    at: (iso) => {
      now = iso;
    },
    owner: (method, path, body) => request(ownerToken, method, path, body),
    agent: request,
    run: async (projectId) => {
      const executed = await executeProject(deps, projectId);
      if (!executed.ok) throw new Error(`executor failed: ${executed.error.code}`);
    },
    callLog: async () =>
      (await readFile(callLogFile, 'utf8').catch(() => ''))
        .split('\n')
        .filter((line) => line.length > 0)
        .map((line): unknown => JSON.parse(line)),
  };
};

const data = <Schema extends z.ZodType>(result: Response, schema: Schema): z.output<Schema> => {
  if (!result.envelope.ok) throw new Error(`expected ok, got ${result.text}`);
  return schema.parse(result.envelope.data);
};

const failure = (result: Response): { status: number; code: string; reason: string | undefined } => {
  if (result.envelope.ok) throw new Error(`expected an error, got ${result.text}`);
  return { status: result.status, code: result.envelope.error.code, reason: reasonSchema.safeParse(result.envelope.error.details).data?.reason };
};

const createSecret = async (h: Harness, poolId: string, name: string, extra: Record<string, unknown> = {}) =>
  data(
    await h.owner('POST', '/api/secrets', {
      poolId,
      name,
      value: planted,
      placement: { kind: 'header', name: 'Authorization', scheme: 'bearer' },
      hosts: hostRules,
      ...extra,
    }),
    secretSchema,
  ).secret;

const scopedGrant = (secret: Record<string, unknown> = { kind: 'pattern', regex: '.+', required: true }) => ({
  operationId: 'http.request',
  constraints: {
    pool: { kind: 'exact', value: 'apis', required: true },
    secret,
    method: { kind: 'pattern', regex: '.+' },
    host: { kind: 'pattern', regex: '.+' },
    path: { kind: 'pattern', regex: '.+' },
  },
});

const issue = async (h: Harness, name: string, extra: Record<string, unknown> = {}) =>
  data(await h.owner('POST', '/api/credentials', { name, executionMode: 'approval', grants: [scopedGrant()], ...extra }), issuedSchema).token;

const callInput = (overrides: Record<string, unknown> = {}) => ({
  pool: 'apis',
  secret: 'echo',
  method: 'GET',
  host: 'echo.fake.test',
  path: '/echo',
  ...overrides,
});

const propose = async (h: Harness, token: string, input: Record<string, unknown> = callInput()) => {
  const projectId = data(await h.agent(token, 'POST', '/api/projects', { name: 'call' }), projectSchema).project.id;
  const proposed = await h.agent(token, 'POST', `/api/projects/${projectId}/operations`, { operationId: 'http.request', input });
  return { projectId, proposed };
};

const proposedCall = async (h: Harness, token: string, input: Record<string, unknown> = callInput()) => {
  const { projectId, proposed } = await propose(h, token, input);
  const [record] = data(proposed, proposedSchema).records;
  if (record === undefined) throw new Error('no record proposed');
  return { projectId, recordId: record.id };
};

const submitted = async (h: Harness, token: string, input: Record<string, unknown> = callInput()) => {
  const call = await proposedCall(h, token, input);
  data(await h.agent(token, 'POST', `/api/projects/${call.projectId}/submit`), z.unknown());
  return call;
};

const approved = async (h: Harness, token: string, input: Record<string, unknown> = callInput(), approval: Record<string, unknown> = {}) => {
  const call = await submitted(h, token, input);
  const preview = data(await h.owner('GET', `/api/projects/${call.projectId}/preview`), projectSchema);
  data(await h.owner('POST', `/api/projects/${call.projectId}/approve`, { expectedProjectHash: preview.project.projectHash, ...approval }), z.unknown());
  return call;
};

const record = async (h: Harness, id: string) => data(await h.owner('GET', `/api/operations/${id}`), recordSchema);

const resultOf = async (h: Harness, id: string) => resultSchema.parse((await record(h, id)).result);

const errorOf = async (h: Harness, id: string) => {
  const stored = await record(h, id);
  return { status: stored.status, code: stored.error?.code, details: z.looseObject({}).parse(stored.error?.details ?? {}) };
};

const httpCalls = async (h: Harness) => (await h.deps.auditEvents.list()).filter((event) => event.action === 'http.call');

const setup = async (extraEnv: Record<string, string> = {}) => {
  const h = await harness(extraEnv);
  const pool = data(await h.owner('POST', '/api/secret-pools', { name: 'apis' }), idSchema);
  const secret = await createSecret(h, pool.id, 'echo');
  return { h, poolId: pool.id, secret };
};

describe('http.request through proposal, approval, the executor and the ledger', () => {
  it('registers http.request and runs an approval credential call into the §3.36 ledger shape with §3.37 previews and no undo', async () => {
    const { h, secret } = await setup();
    const catalog = data(await h.owner('GET', '/api/registry/operations'), z.looseObject({ id: z.string(), provider: z.string() }).array());
    expect(catalog.find((item) => item.id === 'http.request')).toMatchObject({ provider: 'http', riskClass: 'irreversible', reversible: false });
    const token = await issue(h, 'approval-agent');

    const call = await approved(h, token, callInput({ query: [['q', '1']], headers: { Accept: 'application/json' } }));
    const previewed = await record(h, call.recordId);
    expect(previewed.preview).toEqual({
      block: {
        kind: 'group',
        blocks: [
          {
            kind: 'resource',
            role: 'Secret',
            provider: 'http',
            id: 'apis/echo',
            title: 'apis/echo',
            meta: { placement: 'header', currentVersion: '1', approvalPolicy: 'batch', configVersion: '1' },
          },
          { kind: 'resource', role: 'Host', provider: 'http', id: 'echo.fake.test:443', title: 'echo.fake.test:443', meta: { scheme: 'https' } },
          { kind: 'text', label: 'Method', value: 'GET' },
          { kind: 'count', label: 'request body bytes', value: 0 },
        ],
      },
      untrusted: [
        { label: 'Path', value: '/echo' },
        { label: 'Query', value: 'q=1' },
        { label: 'Headers', value: 'Accept: application/json' },
      ],
    });
    expect(h.queued).toEqual([call.projectId]);
    await h.run(call.projectId);

    const executed = await record(h, call.recordId);
    expect(executed.status).toBe('executed');
    expect(executed.result).toMatchObject({
      secret: { id: secret.id, version: 1, configVersion: 1, approvalPolicy: 'batch', executionMode: 'approval' },
      request: { method: 'GET', url: 'https://echo.fake.test/echo?q=1', headers: { accept: 'application/json', authorization: marker } },
      response: { status: 200, headers: { 'content-type': 'application/json' }, body: { encoding: 'json' }, bodyOmitted: null },
      egress: { address: '192.0.43.11', port: 443, tls: 'TLSv1.3' },
    });
    expect(resultSchema.parse(executed.result).response).toMatchObject({ status: 200 });
    expect(JSON.stringify(executed.result)).toContain(marker);
    expect(executed.resultPreview).toMatchObject({
      block: { kind: 'group', blocks: [{ kind: 'text', label: 'Status', value: '200' }, { kind: 'count', label: 'scrubbed' }] },
      untrusted: [{ label: 'Response headers', value: 'content-type: application/json' }, { label: 'Response body' }],
    });
    const calls = await httpCalls(h);
    expect(calls).toHaveLength(1);
    expect(calls[0]).toMatchObject({
      callKind: 'execute',
      subject: { secretId: secret.id, operationRecordId: call.recordId },
      payload: { secretId: secret.id, secretVersion: 1, approvalPolicy: 'batch', executionMode: 'approval', requestSent: true },
    });
    const agentView = await h.agent(token, 'GET', `/api/operations/${call.recordId}`);
    for (const surface of [JSON.stringify(executed), JSON.stringify(await h.deps.auditEvents.list()), agentView.text, JSON.stringify(await h.callLog())]) {
      expect(exposedForms(surface, [planted])).toEqual([]);
    }

    expect(failure(await h.owner('POST', `/api/operations/${call.recordId}/undo`))).toMatchObject({ code: 'not_reversible' });
    expect(data(await h.owner('POST', `/api/projects/${call.projectId}/undo`), z.looseObject({ undone: z.unknown().array(), skipped: z.unknown().array() }))).toEqual({
      undone: [],
      skipped: [{ operationRecordId: call.recordId, reason: 'not_reversible' }],
    });
  }, 120_000);

  it('refuses names outside the grant before any lookup and runs the step 6a checks for granted names', async () => {
    const { h, poolId } = await setup();
    const other = await createSecret(h, poolId, 'other');
    const narrow = await issue(h, 'narrow', { grants: [scopedGrant({ kind: 'exact', value: 'echo', required: true })] });
    const wide = await issue(h, 'wide');

    const existing = (await propose(h, narrow, callInput({ secret: 'other' }))).proposed;
    const missing = (await propose(h, narrow, callInput({ secret: 'missing' }))).proposed;
    expect(failure(existing)).toMatchObject({ code: 'constraint_violation' });
    expect(existing.status).toBe(missing.status);
    expect(existing.text.replaceAll('"other"', '"missing"')).toBe(missing.text);

    expect(failure((await propose(h, wide, callInput({ secret: 'missing' }))).proposed)).toMatchObject({ code: 'not_found', reason: 'secret_not_found' });
    expect(failure((await propose(h, wide, callInput({ host: 'unlisted.fake.test' }))).proposed)).toMatchObject({
      code: 'constraint_violation',
      reason: 'host_not_allowed',
    });
    expect(failure((await propose(h, wide, callInput({ headers: { Range: 'bytes=0-4' } }))).proposed)).toMatchObject({
      code: 'validation',
      reason: 'forbidden_header',
    });
    data(await h.owner('POST', `/api/secrets/${other.id}/revoke`), z.unknown());
    expect(failure((await propose(h, wide, callInput({ secret: 'other' }))).proposed)).toMatchObject({ code: 'forbidden', reason: 'secret_revoked' });
    expect(await httpCalls(h)).toEqual([]);
  }, 120_000);

  it('routes by credential mode and secret policy and re-checks the policy in the executor', async () => {
    const { h, secret } = await setup();
    expect(failure(await h.owner('POST', '/api/credentials', { name: 'auto-plain', executionMode: 'auto', grants: [scopedGrant()] }))).toMatchObject({
      code: 'validation',
    });
    const auto = await issue(h, 'auto-agent', { executionMode: 'auto', allowHighRiskAuto: true });
    const approval = await issue(h, 'approval-agent');

    expect(failure((await propose(h, auto, callInput())).proposed)).toMatchObject({ code: 'approval_required', reason: 'secret_policy_batch' });

    data(await h.owner('PATCH', `/api/secrets/${secret.id}`, { approvalPolicy: 'auto' }), secretSchema);
    const unattended = await submitted(h, auto);
    expect(h.queued).toEqual([unattended.projectId]);
    await h.run(unattended.projectId);
    expect(await resultOf(h, unattended.recordId)).toMatchObject({ secret: { approvalPolicy: 'auto', executionMode: 'auto' } });

    const queuedForOwner = await h.agent(approval, 'POST', `/api/projects/${(await proposedCall(h, approval)).projectId}/submit`);
    expect(data(queuedForOwner, z.looseObject({ awaiting: z.string(), executorEnqueued: z.boolean() }))).toMatchObject({ awaiting: 'owner', executorEnqueued: false });

    const switchedBeforeSubmit = await proposedCall(h, auto);
    data(await h.owner('PATCH', `/api/secrets/${secret.id}`, { approvalPolicy: 'batch' }), secretSchema);
    expect(failure(await h.agent(auto, 'POST', `/api/projects/${switchedBeforeSubmit.projectId}/submit`))).toMatchObject({
      code: 'approval_required',
      reason: 'secret_policy_batch',
    });

    data(await h.owner('PATCH', `/api/secrets/${secret.id}`, { approvalPolicy: 'auto' }), secretSchema);
    const switchedAfterSubmit = await submitted(h, auto);
    data(await h.owner('PATCH', `/api/secrets/${secret.id}`, { approvalPolicy: 'batch' }), secretSchema);
    await h.run(switchedAfterSubmit.projectId);
    expect(await errorOf(h, switchedAfterSubmit.recordId)).toMatchObject({
      status: 'failed',
      code: 'approval_required',
      details: { reason: 'secret_policy_batch' },
    });
    expect(await httpCalls(h)).toHaveLength(1);
  }, 120_000);

  it('fails an approved item whose binding changed with secret_config_changed unless allowStale, and a removed host rule regardless', async () => {
    const { h, secret } = await setup();
    const token = await issue(h, 'approval-agent');
    const stale = await approved(h, token);
    const overridden = await approved(h, token, callInput(), { allowStale: true });
    const removedHost = await approved(h, token, callInput(), { allowStale: true });

    data(await h.owner('PATCH', `/api/secrets/${secret.id}`, { rateLimit: { callsPerMinute: 30, callsPerDay: 300 } }), secretSchema);
    await h.run(stale.projectId);
    await h.run(overridden.projectId);
    data(await h.owner('PATCH', `/api/secrets/${secret.id}`, { hosts: hostRules.filter((rule) => rule.host !== 'echo.fake.test') }), secretSchema);
    await h.run(removedHost.projectId);

    expect(await errorOf(h, stale.recordId)).toMatchObject({ status: 'failed', code: 'stale_target', details: { reason: 'secret_config_changed', requestSent: false } });
    expect(data(await h.owner('POST', `/api/operations/${stale.recordId}/retry`, {}), recordSchema)).toMatchObject({
      status: 'failed',
      error: { code: 'constraint_violation', details: { reason: 'host_not_allowed', requestSent: false } },
    });
    expect(await resultOf(h, overridden.recordId)).toMatchObject({ secret: { configVersion: 2 } });
    expect(await errorOf(h, removedHost.recordId)).toMatchObject({ status: 'failed', code: 'constraint_violation', details: { reason: 'host_not_allowed', requestSent: false } });
    expect(await httpCalls(h)).toHaveLength(1);
  }, 120_000);

  it('executes an item approved before a rotation with the previous version inside the grace window and the current one after it', async () => {
    const { h, secret } = await setup();
    const token = await issue(h, 'approval-agent');
    const insideWindow = await approved(h, token);
    const afterWindow = await approved(h, token);
    h.at('2026-11-14T08:05:00.000Z');
    data(await h.owner('POST', `/api/secrets/${secret.id}/rotate`, { value: rotated, graceSeconds: 3600 }), secretSchema);
    h.at('2026-11-14T08:10:00.000Z');
    const approvedAfterRotation = await approved(h, token);

    h.at('2026-11-14T08:35:00.000Z');
    await h.run(insideWindow.projectId);
    await h.run(approvedAfterRotation.projectId);
    h.at('2026-11-14T09:10:00.000Z');
    await h.run(afterWindow.projectId);

    expect((await resultOf(h, insideWindow.recordId)).secret.version).toBe(1);
    expect((await resultOf(h, approvedAfterRotation.recordId)).secret.version).toBe(2);
    expect((await resultOf(h, afterWindow.recordId)).secret.version).toBe(2);

    const withoutGrace = await approved(h, token);
    h.at('2026-11-14T09:15:00.000Z');
    data(await h.owner('POST', `/api/secrets/${secret.id}/rotate`, { value: third }), secretSchema);
    await h.run(withoutGrace.projectId);
    expect((await resultOf(h, withoutGrace.recordId)).secret.version).toBe(3);
    const surfaces = [JSON.stringify(await h.deps.auditEvents.list()), JSON.stringify(await h.callLog())];
    for (const id of [insideWindow, approvedAfterRotation, afterWindow, withoutGrace].map((call) => call.recordId)) {
      surfaces.push(JSON.stringify(await record(h, id)), (await h.agent(token, 'GET', `/api/operations/${id}`)).text);
    }
    for (const surface of surfaces) expect(exposedForms(surface, [planted, rotated, third])).toEqual([]);
  }, 120_000);

  it('retries a failure that sent nothing without confirmation and with the current version, and still asks for confirmation otherwise', async () => {
    const { h, secret } = await setup();
    const token = await issue(h, 'approval-agent');
    const flaky = await approved(h, token, callInput({ host: 'flaky.fake.test' }));
    const timedOut = await approved(h, token, callInput({ host: 'timeout.fake.test' }));
    h.at('2026-11-14T08:05:00.000Z');
    data(await h.owner('POST', `/api/secrets/${secret.id}/rotate`, { value: rotated, graceSeconds: 3600 }), secretSchema);
    h.at('2026-11-14T08:06:00.000Z');
    await h.run(flaky.projectId);
    await h.run(timedOut.projectId);

    expect(await errorOf(h, flaky.recordId)).toMatchObject({ status: 'failed', code: 'provider_error', details: { reason: 'tls_failed', requestSent: false } });
    expect(await errorOf(h, timedOut.recordId)).toMatchObject({ status: 'failed', code: 'uncertain_outcome', details: { requestSent: true } });
    expect(callPayloadSchema.parse((await httpCalls(h))[0]?.payload)).toMatchObject({ secretVersion: 1, requestSent: false });

    data(await h.owner('POST', `/api/operations/${flaky.recordId}/retry`, {}), z.unknown());
    expect(await record(h, flaky.recordId)).toMatchObject({ status: 'executed', attempts: 2 });
    expect((await resultOf(h, flaky.recordId)).secret.version).toBe(2);

    expect(failure(await h.owner('POST', `/api/operations/${timedOut.recordId}/retry`, {}))).toMatchObject({ code: 'conflict' });
    data(await h.owner('POST', `/api/operations/${timedOut.recordId}/retry`, { confirmedOutcome: true }), z.unknown());
    expect(await record(h, timedOut.recordId)).toMatchObject({ status: 'failed', attempts: 2 });
  }, 120_000);

  it('checks the shared per-secret buckets and the credential outbound bucket before the call and exempts the owner probe', async () => {
    const { h, poolId, secret } = await setup();
    data(await h.owner('PATCH', `/api/secrets/${secret.id}`, { approvalPolicy: 'auto', rateLimit: { callsPerMinute: 1, callsPerDay: 10 } }), secretSchema);
    const roomy = await createSecret(h, poolId, 'roomy', { approvalPolicy: 'auto' });
    const first = await issue(h, 'auto-one', { executionMode: 'auto', allowHighRiskAuto: true });
    const second = await issue(h, 'auto-two', { executionMode: 'auto', allowHighRiskAuto: true });
    const thrifty = await issue(h, 'thrifty', { executionMode: 'auto', allowHighRiskAuto: true, rateLimit: { googleCallsPerMinute: 1 } });

    const allowed = await submitted(h, first);
    const sharedBucket = await submitted(h, second);
    await h.run(allowed.projectId);
    await h.run(sharedBucket.projectId);
    const probe = await h.owner('POST', `/api/secrets/${secret.id}/probe`, { method: 'GET', path: '/echo' });

    expect(await record(h, allowed.recordId)).toMatchObject({ status: 'executed' });
    expect(await errorOf(h, sharedBucket.recordId)).toMatchObject({ code: 'rate_limited', details: { bucket: 'secret_calls_per_minute', requestSent: false } });
    expect(probe.envelope.ok).toBe(true);
    h.at('2026-11-14T08:01:00.000Z');
    const nextWindow = await submitted(h, second);
    await h.run(nextWindow.projectId);
    expect(await record(h, nextWindow.recordId)).toMatchObject({ status: 'executed' });

    const firstThrifty = await submitted(h, thrifty, callInput({ secret: 'roomy' }));
    const secondThrifty = await submitted(h, thrifty, callInput({ secret: 'roomy' }));
    await h.run(firstThrifty.projectId);
    await h.run(secondThrifty.projectId);
    expect(await record(h, firstThrifty.recordId)).toMatchObject({ status: 'executed' });
    expect(await errorOf(h, secondThrifty.recordId)).toMatchObject({ code: 'rate_limited', details: { bucket: 'google_calls_per_minute', requestSent: false } });
    expect((await httpCalls(h)).filter((event) => event.subject.secretId === roomy.id)).toHaveLength(1);
  }, 120_000);

  it('sets the secret last use on an executed call and an owner probe, never on a refusal before send', async () => {
    const { h, secret } = await setup();
    data(await h.owner('PATCH', `/api/secrets/${secret.id}`, { approvalPolicy: 'auto' }), secretSchema);
    const token = await issue(h, 'auto-agent', { executionMode: 'auto', allowHighRiskAuto: true });
    const lastUsedAt = async () => data(await h.owner('GET', `/api/secrets/${secret.id}`), z.looseObject({ lastUsedAt: z.string().nullable() })).lastUsedAt;

    h.at('2026-11-14T08:01:00.000Z');
    const blocked = await submitted(h, token, callInput({ host: 'private.fake.test' }));
    await h.run(blocked.projectId);
    expect(await errorOf(h, blocked.recordId)).toMatchObject({ details: { requestSent: false } });
    expect(await lastUsedAt()).toBeNull();

    h.at('2026-11-14T08:02:00.000Z');
    const executed = await submitted(h, token);
    await h.run(executed.projectId);
    expect(await record(h, executed.recordId)).toMatchObject({ status: 'executed' });
    expect(await lastUsedAt()).toBe('2026-11-14T08:02:00.000Z');

    const beforeProbe = new Date().toISOString();
    expect((await h.owner('POST', `/api/secrets/${secret.id}/probe`, { method: 'GET', path: '/echo' })).envelope.ok).toBe(true);
    const afterProbe = new Date().toISOString();
    expect((await httpCalls(h)).at(-1)).toMatchObject({ callKind: 'probe', payload: { requestSent: true } });
    const probedAt = await lastUsedAt();
    expect(probedAt !== null && probedAt >= beforeProbe && probedAt <= afterProbe).toBe(true);

    expect((await h.owner('POST', `/api/secrets/${secret.id}/probe`, { method: 'GET', path: '/echo', host: 'private.fake.test' })).envelope.ok).toBe(false);
    expect((await httpCalls(h)).at(-1)).toMatchObject({ callKind: 'probe', payload: { requestSent: false } });
    expect(await lastUsedAt()).toBe(probedAt);
  }, 120_000);

  it('names in secret.revoked the queued items of that secret that the revoke will fail', async () => {
    const { h, poolId, secret } = await setup();
    await createSecret(h, poolId, 'other');
    const token = await issue(h, 'approval-agent');
    const approvedCall = await approved(h, token);
    const proposedOnly = await proposedCall(h, token);
    const otherSecret = await approved(h, token, callInput({ secret: 'other' }));
    const executed = await approved(h, token);
    await h.run(executed.projectId);

    data(await h.owner('POST', `/api/secrets/${secret.id}/revoke`), z.unknown());

    const revoked = (await h.deps.auditEvents.list()).filter((event) => event.action === 'secret.revoked');
    expect(revoked).toHaveLength(1);
    expect(revoked[0]?.payload).toMatchObject({ secretId: secret.id, itemsThatWillFail: [approvedCall.recordId, proposedOnly.recordId].sort() });
    expect(JSON.stringify(revoked[0]?.payload)).not.toContain(otherSecret.recordId);
    expect(JSON.stringify(revoked[0]?.payload)).not.toContain(executed.recordId);
  }, 120_000);

  it('names the acting credential of each executed call in the usage records and none for an owner probe', async () => {
    const { h, secret } = await setup();
    data(await h.owner('PATCH', `/api/secrets/${secret.id}`, { approvalPolicy: 'auto' }), secretSchema);
    const first = await h.owner('POST', '/api/credentials', { name: 'auto-one', executionMode: 'auto', allowHighRiskAuto: true, grants: [scopedGrant()] });
    const second = await h.owner('POST', '/api/credentials', { name: 'auto-two', executionMode: 'auto', allowHighRiskAuto: true, grants: [scopedGrant()] });
    const [one, two] = [data(first, issuedSchema), data(second, issuedSchema)];

    for (const token of [one.token, two.token]) {
      const call = await submitted(h, token);
      await h.run(call.projectId);
      expect(await record(h, call.recordId)).toMatchObject({ status: 'executed' });
    }
    expect((await h.owner('POST', `/api/secrets/${secret.id}/probe`, { method: 'GET', path: '/echo' })).envelope.ok).toBe(true);

    const usage = data(
      await h.owner('GET', `/api/secrets/${secret.id}/usage`),
      z.looseObject({ records: z.looseObject({ callKind: z.string(), credentialId: z.string().nullable() }).array() }),
    );
    expect(usage.records.map((entry) => [entry.callKind, entry.credentialId])).toEqual([
      ['execute', one.credential.id],
      ['execute', two.credential.id],
      ['probe', null],
    ]);
  }, 120_000);

  it('records upstream errors as executed, omits oversize and undecodable bodies and audits exactly one http.call per send attempt (G13)', async () => {
    const { h, secret } = await setup({ ZTAB_HTTP_MAX_RESPONSE_BYTES: '1024' });
    data(await h.owner('PATCH', `/api/secrets/${secret.id}`, { approvalPolicy: 'auto' }), secretSchema);
    const token = await issue(h, 'auto-agent', { executionMode: 'auto', allowHighRiskAuto: true });
    const run = async (host: string, overrides: Record<string, unknown> = {}) => {
      const call = await submitted(h, token, callInput({ host, ...overrides }));
      await h.run(call.projectId);
      return call.recordId;
    };

    const upstream = await run('error.fake.test');
    const big = await run('big.fake.test');
    const binary = await run('binary.fake.test');
    const blocked = await run('private.fake.test');
    const unresolved = await run('nowhere.fake.test');
    const echoed = await run('echo.fake.test', { method: 'POST', body: { kind: 'json', value: { note: 'hello' } } });

    expect(await record(h, upstream)).toMatchObject({ status: 'executed', result: { response: { status: 503, body: { encoding: 'text', value: 'upstream down' } } } });
    expect((await resultOf(h, big)).response).toMatchObject({ status: 200, body: null, bodyOmitted: { reason: 'too_large' } });
    expect((await resultOf(h, binary)).response).toMatchObject({ status: 200, body: null, bodyOmitted: { reason: 'unsupported_type' } });
    expect(await errorOf(h, blocked)).toMatchObject({ status: 'failed', code: 'egress_refused', details: { reason: 'blocked_address', requestSent: false } });
    expect(await errorOf(h, unresolved)).toMatchObject({ status: 'failed', code: 'provider_error', details: { reason: 'dns_failed', requestSent: false } });
    expect(await record(h, echoed)).toMatchObject({ status: 'executed' });

    const attempts = await h.callLog();
    const calls = await httpCalls(h);
    expect(attempts).toHaveLength(6);
    expect(calls).toHaveLength(attempts.length);
    expect(calls.map((event) => event.callKind)).toEqual(Array.from({ length: 6 }, () => 'execute'));
    expect(calls.map((event) => callPayloadSchema.parse(event.payload).requestSent)).toEqual([true, true, true, false, false, true]);
    const surfaces = [JSON.stringify(await h.deps.auditEvents.list()), JSON.stringify(attempts)];
    for (const id of [upstream, big, binary, blocked, unresolved, echoed]) surfaces.push(JSON.stringify(await record(h, id)));
    for (const surface of surfaces) expect(exposedForms(surface, [planted])).toEqual([]);
  }, 120_000);

  it('lists to the agent, under GET /api/registry/secrets, only the secrets its grant admits on some host rule, and refuses the owner', async () => {
    const { h, poolId } = await setup();
    await createSecret(h, poolId, 'narrow', { hosts: [{ host: 'other.fake.test', scheme: 'https' }], approvalPolicy: 'auto', description: 'never listed' });
    await createSecret(h, poolId, 'offhost', { hosts: [{ host: 'private.fake.test', scheme: 'https' }] });
    const revoked = await createSecret(h, poolId, 'gone');
    data(await h.owner('POST', `/api/secrets/${revoked.id}/revoke`), z.unknown());
    const grant = scopedGrant();
    const token = await issue(h, 'discovering', {
      grants: [{ ...grant, constraints: { ...grant.constraints, host: { kind: 'one_of', values: ['echo.fake.test', 'other.fake.test'] } } }],
    });

    const listed = await h.agent(token, 'GET', '/api/registry/secrets');
    const forOwner = await h.owner('GET', '/api/registry/secrets');
    const anonymous = await h.agent('ztab_not-a-token', 'GET', '/api/registry/secrets');

    expect(data(listed, z.unknown())).toEqual([
      { pool: 'apis', name: 'echo', placement: { kind: 'header', name: 'Authorization', scheme: 'bearer' }, hosts: hostRules, approvalPolicy: 'batch', effectiveApproval: 'owner' },
      {
        pool: 'apis',
        name: 'narrow',
        placement: { kind: 'header', name: 'Authorization', scheme: 'bearer' },
        hosts: [{ host: 'other.fake.test', scheme: 'https' }],
        approvalPolicy: 'auto',
        effectiveApproval: 'owner',
      },
    ]);
    expect(listed.text).not.toContain('never listed');
    expect(exposedForms(listed.text, [planted])).toEqual([]);
    expect(failure(forOwner)).toMatchObject({ status: 403, code: 'forbidden' });
    expect(failure(anonymous)).toMatchObject({ status: 401, code: 'unauthorized' });
  }, 120_000);

  it('warns at issuance about the pairs a per-argument grant admits and records the admitted pairs', async () => {
    const { h, poolId } = await setup();
    await createSecret(h, poolId, 'other');
    const dev = data(await h.owner('POST', '/api/secret-pools', { name: 'dev' }), idSchema);
    await createSecret(h, dev.id, 'echo');
    const grant = {
      ...scopedGrant({ kind: 'one_of', values: ['echo', 'other'], required: true }),
      constraints: {
        ...scopedGrant().constraints,
        pool: { kind: 'one_of', values: ['apis', 'dev'], required: true },
        secret: { kind: 'one_of', values: ['echo', 'other'], required: true },
      },
    };

    const issued = data(await h.owner('POST', '/api/credentials', { name: 'cross', executionMode: 'approval', grants: [grant] }), issuedSchema);
    const single = data(await h.owner('POST', '/api/credentials', { name: 'single', executionMode: 'approval', grants: [scopedGrant({ kind: 'exact', value: 'echo', required: true })] }), issuedSchema);

    expect(issued.warnings.filter((warning) => warning.reason === 'secret_cross_product')).toEqual([
      {
        operationId: 'http.request',
        path: 'pool/secret',
        reason: 'secret_cross_product',
        message: 'secret_cross_product: constraints apply per argument, so this grant admits every combination: apis/echo, apis/other, dev/echo, dev/other',
      },
    ]);
    expect(single.warnings.map((warning) => warning.reason)).not.toContain('secret_cross_product');
    const issuedEvent = (await h.deps.auditEvents.list()).find((event) => event.action === 'credential.issued' && event.subject.credentialId === issued.credential.id);
    expect(issuedEvent?.payload).toMatchObject({ allowHighRiskAuto: false, secretPairs: { 'http.request': ['apis/echo', 'apis/other', 'dev/echo'] } });
  }, 120_000);
});
