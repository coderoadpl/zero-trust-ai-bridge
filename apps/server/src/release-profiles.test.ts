import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterEach, describe, expect, it } from 'vitest';
import { z } from 'zod';

import { migrate } from '#adapters/db/migrate.js';
import {
  credentialIssueOutputSchema,
  credentialsListOutputSchema,
  releaseGrantOutputSchema,
  releaseProfileChangeOutputSchema,
  releaseProfileGetOutputSchema,
  releaseProfilesListOutputSchema,
} from '#core/contract/index.js';
import { ok } from '#core/domain/index.js';
import { serverEnvSchema } from '#core/server/index.js';

import { exposedForms } from '../../../e2e/scrub-oracle.js';

import { buildApp } from './app.js';
import { compose, type AppDeps } from './composition.js';

const masterKey = Buffer.alloc(32).toString('base64');
const planted = 'planted-release-profile-VALUE-0123456789';
const plantedPassword = 'planted-release-basic-PASSWORD-0123456789';
const start = '2026-11-20T08:00:00.000Z';
const missingId = '00000000-0000-4000-8000-0000000000ff';

const envelopeSchema = z.discriminatedUnion('ok', [
  z.object({ ok: z.literal(true), data: z.unknown() }),
  z.object({ ok: z.literal(false), error: z.object({ code: z.string(), message: z.string(), details: z.unknown().optional() }) }),
]);
const idSchema = z.looseObject({ id: z.uuid() });
const createdSecretSchema = z.looseObject({ secret: idSchema });

interface Call {
  status: number;
  text: string;
  envelope: z.output<typeof envelopeSchema>;
}

interface Harness {
  deps: AppDeps;
  owner: (method: string, path: string, body?: unknown) => Promise<Call>;
  agent: (token: string, method: string, path: string, body?: unknown) => Promise<Call>;
  rebuild: (deps: AppDeps) => Harness['owner'];
  surfaces: string[];
}

const cleanups: (() => Promise<void>)[] = [];

afterEach(async () => {
  for (const cleanup of cleanups.splice(0).reverse()) await cleanup();
});

const harness = async (): Promise<Harness> => {
  const dataDir = await mkdtemp(join(tmpdir(), 'ztab-release-profiles-'));
  const env = serverEnvSchema.parse({
    ZTAB_MASTER_KEY: masterKey,
    ZTAB_DB_PATH: dataDir,
    ZTAB_GMAIL_ADAPTER: 'fake',
    ZTAB_DRIVE_ADAPTER: 'fake',
    ZTAB_HTTP_ADAPTER: 'fake',
    ZTAB_GLOBAL_OWNER_REQUESTS_PER_MINUTE: '100000',
    ZTAB_GLOBAL_REQUESTS_PER_MINUTE: '100000',
    ZTAB_RELEASE_MAX_LEASE_SECONDS: '7200',
    ZTAB_RELEASE_DEFAULT_PER_DAY: '40',
  });
  await migrate(env);
  const composed = await compose(env);
  cleanups.push(async () => {
    await composed.close();
    await rm(dataDir, { recursive: true, force: true });
  });
  const deps: AppDeps = { ...composed, clock: { nowIso: () => start }, peerAddress: () => '127.0.0.1', executorQueue: { enqueueProject: () => Promise.resolve(ok(undefined)) } };
  const app = buildApp(deps);
  const setupCode = (await readFile(deps.ownerSetupCodeFile, 'utf8')).trim();
  const init = await app.request('/api/owner/init', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ setupCode }) });
  const ownerToken = z.object({ data: z.object({ ownerToken: z.string() }) }).parse(await init.json()).data.ownerToken;
  const surfaces: string[] = [];
  const requester = (target: ReturnType<typeof buildApp>) => async (token: string, method: string, path: string, body?: unknown) => {
    const response = await target.request(path, {
      method,
      headers: { authorization: `Bearer ${token}`, ...(body === undefined ? {} : { 'content-type': 'application/json' }) },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });
    const text = await response.text();
    surfaces.push(text);
    return { status: response.status, text, envelope: envelopeSchema.parse(JSON.parse(text)) };
  };
  const request = requester(app);
  return {
    deps,
    owner: (method, path, body) => request(ownerToken, method, path, body),
    agent: request,
    rebuild: (rebuilt) => (method, path, body) => requester(buildApp(rebuilt))(ownerToken, method, path, body),
    surfaces,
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

const setup = async () => {
  const h = await harness();
  const pool = data(await h.owner('POST', '/api/secret-pools', { name: 'fleet-test' }), idSchema);
  const secret = async (name: string, value: unknown, placement: unknown) =>
    data(await h.owner('POST', '/api/secrets', { poolId: pool.id, name, value, placement, hosts: [{ host: 'api.example.com', scheme: 'https' }] }), createdSecretSchema).secret.id;
  const tokenSecret = await secret('github-agent', planted, { kind: 'header', name: 'Authorization', scheme: 'bearer' });
  const basicSecret = await secret('registry', { username: 'agent', password: plantedPassword }, { kind: 'basic' });
  const device = data(await h.owner('POST', '/api/credentials', { name: 'node-exec', executionMode: 'approval', grants: [] }), credentialIssueOutputSchema);
  return { h, tokenSecret, basicSecret, device };
};

const ghProfile = (secretId: string) => ({
  name: 'gh-fleet',
  secretId,
  description: 'gh on the fleet devices',
  target: { kind: 'env', name: 'GH_TOKEN' },
  command: { executable: '/usr/bin/gh', sha256: null, fixedArgs: [], freeArgs: 'any', maxRunSeconds: null },
});

const releaseEvents = async (h: Harness) => (await h.deps.auditEvents.list()).filter((event) => event.action.startsWith('release.'));

describe('release profile routes', () => {
  it('creates, lists, shows, changes and deletes a profile for the owner, with warnings and audit events', async () => {
    const { h, tokenSecret, device } = await setup();
    const created = data(await h.owner('POST', '/api/release-profiles', ghProfile(tokenSecret)), releaseProfileChangeOutputSchema);
    expect(created.profile).toMatchObject({ name: 'gh-fleet', secret: { id: tokenSecret, pool: 'fleet-test', name: 'github-agent' }, configVersion: 1, grants: [], deletedAt: null });
    expect(created.warnings.map((warning) => warning.reason)).toEqual(['free_args_any']);
    const path = `/api/release-profiles/${created.profile.id}`;

    expect(data(await h.owner('GET', '/api/release-profiles'), releaseProfilesListOutputSchema).map((profile) => profile.name)).toEqual(['gh-fleet']);
    expect(data(await h.owner('GET', path), releaseProfileGetOutputSchema)).toMatchObject({ profile: { id: created.profile.id }, releases: [] });

    data(await h.owner('PUT', `${path}/grants/${device.credential.id}`, { mode: 'approval' }), releaseGrantOutputSchema);
    const described = data(await h.owner('PATCH', path, { description: 'gh, read-only use' }), releaseProfileChangeOutputSchema);
    expect(described).toMatchObject({ profile: { configVersion: 1, description: 'gh, read-only use' }, warnings: [{ reason: 'free_args_any' }] });
    const unchanged = data(await h.owner('PATCH', path, { argvAcknowledged: false }), releaseProfileChangeOutputSchema);
    expect(unchanged.profile.configVersion).toBe(1);
    const retargeted = data(
      await h.owner('PATCH', path, { command: { executable: '/usr/local/bin/gh', sha256: null, fixedArgs: ['api'], freeArgs: 'none', maxRunSeconds: 600 } }),
      releaseProfileChangeOutputSchema,
    );
    expect(retargeted.profile).toMatchObject({ configVersion: 2, command: { executable: '/usr/local/bin/gh', fixedArgs: ['api'] } });
    expect(retargeted.warnings.map((warning) => [warning.reason, warning.credentials])).toEqual([['grants_affected', ['node-exec']]]);
    expect(failure(await h.owner('PATCH', path, { target: { kind: 'stdout' } }))).toMatchObject({ status: 400, code: 'validation', reason: 'command_mismatch' });
    const printed = data(await h.owner('PATCH', path, { target: { kind: 'stdout' }, command: null }), releaseProfileChangeOutputSchema);
    expect(printed).toMatchObject({ profile: { configVersion: 3, command: null }, warnings: [{ reason: 'stdout_read' }, { reason: 'grants_affected' }] });

    const deleted = data(await h.owner('DELETE', path), releaseProfileChangeOutputSchema);
    expect(deleted).toMatchObject({ profile: { grants: [], deletedAt: start }, warnings: [{ reason: 'grants_affected', credentials: ['node-exec'] }] });
    expect(data(await h.owner('GET', '/api/release-profiles'), releaseProfilesListOutputSchema)).toEqual([]);
    expect(data(await h.owner('GET', path), releaseProfileGetOutputSchema).profile.deletedAt).toBe(start);
    expect(failure(await h.owner('PATCH', path, { description: 'gone' }))).toMatchObject({ status: 404, code: 'not_found' });
    expect(failure(await h.owner('DELETE', path))).toMatchObject({ status: 404, code: 'not_found' });
    expect(failure(await h.owner('POST', '/api/release-profiles', ghProfile(tokenSecret)))).toMatchObject({ status: 409, code: 'conflict', reason: 'profile_name_taken' });

    expect((await releaseEvents(h)).map((event) => [event.action, event.actor.kind])).toEqual([
      ['release.profile_created', 'owner'],
      ['release.grant_added', 'owner'],
      ['release.profile_changed', 'owner'],
      ['release.profile_changed', 'owner'],
      ['release.profile_changed', 'owner'],
      ['release.grant_removed', 'owner'],
      ['release.profile_deleted', 'owner'],
    ]);
    for (const surface of [...h.surfaces, JSON.stringify(await h.deps.auditEvents.list())]) expect(exposedForms(surface, [planted, plantedPassword])).toEqual([]);
  }, 120_000);

  it.each([
    ['a child target without a command', { target: { kind: 'env', name: 'GH_TOKEN' }, command: null }, 'command_mismatch'],
    ['a helper target with a command', { target: { kind: 'stdout' } }, 'command_mismatch'],
    ['a relative executable', { command: { executable: 'gh', sha256: null, fixedArgs: [], freeArgs: 'none', maxRunSeconds: null } }, 'executable_not_absolute'],
    ['an arg target without the acknowledgement', { target: { kind: 'arg' }, command: { executable: '/usr/bin/x', sha256: null, fixedArgs: ['{{ztab:value}}'], freeArgs: 'none', maxRunSeconds: null } }, 'argv_unacknowledged'],
    ['an arg target without the placeholder', { target: { kind: 'arg' }, argvAcknowledged: true }, 'argv_unacknowledged'],
    ['an environment name that changes how the child loads', { target: { kind: 'env', name: 'LD_PRELOAD' } }, 'env_name_refused'],
    ['an environment name of the CLI', { target: { kind: 'file', pathEnv: 'ZTAB_TOKEN_FILE' } }, 'env_name_refused'],
    ['a lower-case environment name', { target: { kind: 'env', name: 'gh_token' } }, 'env_name_refused'],
  ])('refuses %s with its reason', async (_label, overrides, reason) => {
    const { h, tokenSecret } = await setup();
    expect(failure(await h.owner('POST', '/api/release-profiles', { ...ghProfile(tokenSecret), ...overrides }))).toEqual({ status: 400, code: 'validation', reason });
    expect(await releaseEvents(h)).toEqual([]);
  }, 120_000);

  it('refuses a target that cannot carry the value kind, and admits the targets that can, with their warnings', async () => {
    const { h, tokenSecret, basicSecret } = await setup();
    const helper = { command: null };
    expect(failure(await h.owner('POST', '/api/release-profiles', { ...ghProfile(basicSecret), name: 'basic-env' }))).toMatchObject({ reason: 'target_value_kind' });
    expect(failure(await h.owner('POST', '/api/release-profiles', { ...ghProfile(tokenSecret), name: 'git-token', target: { kind: 'git_credential', host: 'git.example.com' }, ...helper }))).toMatchObject({
      reason: 'target_value_kind',
    });
    const admitted = [
      [{ name: 'basic-file', secretId: basicSecret, target: { kind: 'file', pathEnv: 'REGISTRY_AUTH_FILE' } }, []],
      [{ name: 'basic-git', secretId: basicSecret, target: { kind: 'git_credential', host: 'git.example.com' }, ...helper }, []],
      [{ name: 'token-git', target: { kind: 'git_credential', host: 'git.example.com', username: 'agent' }, ...helper }, []],
      [{ name: 'kube', description: undefined, target: { kind: 'kubectl_exec_credential', expirySeconds: 600 }, ...helper }, []],
      [{ name: 'print', secretId: basicSecret, target: { kind: 'stdout' }, ...helper }, ['stdout_read']],
      [
        {
          name: 'argv',
          target: { kind: 'arg' },
          argvAcknowledged: true,
          command: { executable: '/usr/bin/x', sha256: 'a'.repeat(64), fixedArgs: ['--token={{ztab:value}}'], freeArgs: 'none', maxRunSeconds: 60 },
        },
        ['argv_visible'],
      ],
    ] as const;
    for (const [overrides, reasons] of admitted) {
      const created = data(await h.owner('POST', '/api/release-profiles', { ...ghProfile(tokenSecret), command: { ...ghProfile(tokenSecret).command, freeArgs: 'none' }, ...overrides }), releaseProfileChangeOutputSchema);
      expect([overrides.name, created.warnings.map((warning) => warning.reason)]).toEqual([overrides.name, reasons]);
    }
    expect(failure(await h.owner('POST', '/api/release-profiles', { ...ghProfile(missingId), name: 'nowhere' }))).toMatchObject({ status: 404, code: 'not_found' });
    expect(failure(await h.owner('POST', '/api/release-profiles', { ...ghProfile(tokenSecret), name: 'Not A Slug' }))).toMatchObject({ status: 400, code: 'validation' });
    data(await h.owner('POST', `/api/secrets/${tokenSecret}/revoke`), z.unknown());
    expect(failure(await h.owner('POST', '/api/release-profiles', { ...ghProfile(tokenSecret), name: 'revoked' }))).toMatchObject({ status: 409, reason: 'secret_revoked' });
  }, 120_000);

  it('keeps every profile and grant route away from agent credentials and works only with a release store', async () => {
    const { h, tokenSecret, device } = await setup();
    const created = data(await h.owner('POST', '/api/release-profiles', ghProfile(tokenSecret)), releaseProfileChangeOutputSchema);
    const path = `/api/release-profiles/${created.profile.id}`;
    const grant = `${path}/grants/${device.credential.id}`;
    const routes = [
      ['GET', '/api/release-profiles', undefined],
      ['POST', '/api/release-profiles', { ...ghProfile(tokenSecret), name: 'agent-made' }],
      ['GET', path, undefined],
      ['PATCH', path, { description: 'agent' }],
      ['DELETE', path, undefined],
      ['PUT', grant, { mode: 'approval' }],
      ['DELETE', grant, undefined],
      ['POST', `${grant}/end-lease`, undefined],
    ] as const;
    for (const [method, route, body] of routes) {
      expect([method, route, failure(await h.agent(device.token, method, route, body))]).toEqual([method, route, { status: 403, code: 'forbidden', reason: undefined }]);
    }
    expect(data(await h.owner('GET', '/api/release-profiles'), releaseProfilesListOutputSchema)).toHaveLength(1);
    const withoutStore = h.rebuild({ ...h.deps, releases: undefined });
    for (const [method, route, body] of routes) {
      expect([method, route, failure(await withoutStore(method, route, body)).status]).toEqual([method, route, 500]);
    }
    for (const [method, route] of [
      ['GET', '/api/release-profiles/not-a-uuid'],
      ['PUT', `${path}/grants/not-a-uuid`],
      ['DELETE', `/api/release-profiles/not-a-uuid/grants/${device.credential.id}`],
      ['POST', `${path}/grants/not-a-uuid/end-lease`],
    ] as const) {
      expect(failure(await h.owner(method, route, method === 'PUT' ? { mode: 'approval' } : undefined)).status).toBe(404);
    }
    expect(failure(await h.owner('PUT', grant, { mode: 'sometimes' }))).toMatchObject({ status: 400, code: 'validation' });
    expect(failure(await h.owner('PATCH', path, {}))).toMatchObject({ status: 400, code: 'validation' });
  }, 120_000);
});

describe('release grant routes', () => {
  it('grants a profile to a connection-less credential, bounds the lease, shows the grant on the credential and removes it', async () => {
    const { h, tokenSecret, device } = await setup();
    const profile = data(await h.owner('POST', '/api/release-profiles', ghProfile(tokenSecret)), releaseProfileChangeOutputSchema).profile;
    const grant = `/api/release-profiles/${profile.id}/grants/${device.credential.id}`;

    const approval = data(await h.owner('PUT', grant, { mode: 'approval' }), releaseGrantOutputSchema);
    expect(approval.grant).toMatchObject({ credential: 'node-exec', mode: 'approval', leaseSeconds: null, releasesPerDay: 40, leaseLive: false, removedAt: null });
    expect(approval.profile.grants).toHaveLength(1);
    expect(failure(await h.owner('PUT', grant, { mode: 'approval', leaseSeconds: 600 }))).toMatchObject({ status: 400, reason: 'lease_seconds_refused' });
    expect(failure(await h.owner('PUT', grant, { mode: 'lease', leaseSeconds: 3600 }))).toMatchObject({ status: 400, reason: 'lease_not_admitted' });

    data(await h.owner('PATCH', `/api/secrets/${tokenSecret}`, { releaseMode: 'lease' }), z.unknown());
    expect(failure(await h.owner('PUT', grant, { mode: 'lease' }))).toMatchObject({ status: 400, reason: 'lease_seconds_required' });
    expect(failure(await h.owner('PUT', grant, { mode: 'lease', leaseSeconds: 59 }))).toMatchObject({ status: 400, reason: 'lease_seconds_out_of_range' });
    expect(failure(await h.owner('PUT', grant, { mode: 'lease', leaseSeconds: 7201 }))).toMatchObject({ status: 400, reason: 'lease_seconds_out_of_range' });
    const lease = data(await h.owner('PUT', grant, { mode: 'lease', leaseSeconds: 7200, releasesPerDay: 9 }), releaseGrantOutputSchema);
    expect(lease.grant).toMatchObject({ mode: 'lease', leaseSeconds: 7200, releasesPerDay: 9, leaseUntil: null });
    expect(data(await h.owner('POST', `${grant}/end-lease`), releaseGrantOutputSchema).grant).toMatchObject({ mode: 'lease', leaseUntil: null });

    const listed = data(await h.owner('GET', '/api/credentials'), credentialsListOutputSchema).find((credential) => credential.id === device.credential.id);
    expect(listed?.releaseGrants).toEqual([{ profileId: profile.id, profile: 'gh-fleet', mode: 'lease', releasesPerDay: 9, leaseUntil: null }]);

    const removed = data(await h.owner('DELETE', grant), releaseGrantOutputSchema);
    expect(removed).toMatchObject({ grant: { removedAt: start }, profile: { grants: [] } });
    expect(failure(await h.owner('DELETE', grant))).toMatchObject({ status: 404, code: 'not_found' });
    expect(failure(await h.owner('POST', `${grant}/end-lease`))).toMatchObject({ status: 404, code: 'not_found' });
    expect(data(await h.owner('GET', '/api/credentials'), credentialsListOutputSchema).find((credential) => credential.id === device.credential.id)).not.toHaveProperty('releaseGrants');
    expect((await releaseEvents(h)).map((event) => [event.action, event.subject])).toEqual([
      ['release.profile_created', { profileId: profile.id, secretId: tokenSecret }],
      ['release.grant_added', { profileId: profile.id, credentialId: device.credential.id, secretId: tokenSecret }],
      ['release.grant_added', { profileId: profile.id, credentialId: device.credential.id, secretId: tokenSecret }],
      ['release.grant_removed', { profileId: profile.id, credentialId: device.credential.id, secretId: tokenSecret }],
    ]);
  }, 120_000);

  it('refuses a grant to a credential with a connection, a revoked or expired credential and an unknown credential or profile', async () => {
    const { h, tokenSecret, device } = await setup();
    const profile = data(await h.owner('POST', '/api/release-profiles', ghProfile(tokenSecret)), releaseProfileChangeOutputSchema).profile;
    const connected = await h.deps.credentials.create({ ...device.credential, id: '00000000-0000-4000-8000-0000000000c1', connectionId: '00000000-0000-4000-8000-0000000000c2', secretHash: 'hash' });
    const expired = await h.deps.credentials.create({ ...device.credential, id: '00000000-0000-4000-8000-0000000000c3', expiresAt: start, secretHash: 'hash' });
    const revoked = data(await h.owner('POST', '/api/credentials', { name: 'retired', executionMode: 'approval', grants: [] }), credentialIssueOutputSchema).credential;
    data(await h.owner('POST', `/api/credentials/${revoked.id}/revoke`), z.unknown());
    const put = async (credentialId: string, profileId = profile.id) => failure(await h.owner('PUT', `/api/release-profiles/${profileId}/grants/${credentialId}`, { mode: 'approval' }));
    expect(await put(connected.id)).toEqual({ status: 400, code: 'validation', reason: 'credential_has_connection' });
    expect(await put(revoked.id)).toEqual({ status: 400, code: 'validation', reason: 'credential_revoked' });
    expect(await put(expired.id)).toEqual({ status: 400, code: 'validation', reason: 'credential_expired' });
    expect(await put(missingId)).toMatchObject({ status: 404, code: 'not_found' });
    expect(await put(device.credential.id, missingId)).toMatchObject({ status: 404, code: 'not_found' });
    expect((await releaseEvents(h)).map((event) => event.action)).toEqual(['release.profile_created']);
  }, 120_000);
});

describe('connection-less credentials without grants', () => {
  it('issues a connection-less credential with an empty grant list and refuses one that names a connection', async () => {
    const { h, device } = await setup();
    expect(device.credential).toMatchObject({ connectionId: null, grants: [] });
    expect(failure(await h.owner('POST', '/api/credentials', { name: 'connected', connectionId: missingId, executionMode: 'approval', grants: [] }))).toMatchObject({
      status: 400,
      code: 'validation',
    });
    expect((await h.deps.auditEvents.list()).filter((event) => event.action === 'credential.issued')).toHaveLength(1);
  }, 120_000);
});
