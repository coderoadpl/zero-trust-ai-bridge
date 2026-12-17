import { readFileSync } from 'node:fs';

import { describe, expect, it } from 'vitest';
import { z } from 'zod';

import { auditRestoreMarkerLine } from '#core/contract/index.js';
import { ok, type Credential } from '#core/domain/index.js';

import type { ConnectionOperationDescriptor } from '../ports.js';

import { doctor } from './doctor.js';
import type { ReleaseHealthFacts } from './releases.js';
import type { SecretHealthFacts } from './secrets.js';

type DoctorDeps = Parameters<typeof doctor>[0];
type Connection = Awaited<ReturnType<DoctorDeps['connections']['list']>>[number];

const now = '2026-09-22T08:00:00.000Z';
const owner = { actor: { kind: 'owner', authId: 'owner-token' } } as const;
const agentCredential: Credential = {
  id: '00000000-0000-4000-8000-000000000001',
  name: 'agent',
  connectionId: '00000000-0000-4000-8000-000000000002',
  secretHash: 'hash',
  executionMode: 'approval',
  grants: [],
  expiresAt: null,
  rateLimit: { requestsPerMinute: 600, googleCallsPerMinute: 1_200, googleCallsPerDay: 20_000 },
  allowHighRiskAuto: false,
  revokedAt: null,
  createdAt: now,
  lastUsedAt: now,
};

const patternDescriptor = {
  meta: {
    id: 'fixture.read',
    provider: 'fixture',
    version: '1',
    title: 'Read',
    scopes: ['fixture.read'],
    input: z.strictObject({ q: z.string().optional(), label: z.string().optional() }),
    constrainable: [{ path: 'q' }, { path: 'label' }],
    idempotent: true,
    custody: 'google',
    readOnly: true,
    riskClass: 'low',
  },
  handlers: {
    resourceSelector: () => [],
    execute: () => Promise.resolve(ok({})),
    preview: () => Promise.resolve(ok({ block: { kind: 'count', label: 'Fixture', value: 1 }, untrusted: [] })),
  },
} satisfies ConnectionOperationDescriptor;

const pathFacts = {
  exists: true,
  mode: 0o600,
  uid: 501,
  stDev: 1,
  mtimeIso: now,
  kind: 'file',
} as const;

const healthyFacts: SecretHealthFacts = { insecureTransportRules: 0, queryPlacements: 0, overdueGraceVersions: 0, autoPolicyUsable: [] };

const withFacts = (facts: Partial<SecretHealthFacts>): Partial<DoctorDeps> => ({
  secretHealth: () => Promise.resolve({ ...healthyFacts, ...facts }),
});

const deps = (overrides: Partial<DoctorDeps> = {}): DoctorDeps => ({
  auditAnchorFile: '/anchor',
  auditAnchorParentDir: '/anchor-parent',
  auditEvents: { findBySeq: () => Promise.resolve(null) },
  auditHead: { seq: 1, hash: 'audit-head' },
  backupDir: '/backups',
  clock: { nowIso: () => now },
  connections: { list: () => Promise.resolve([]) },
  credentials: { list: () => Promise.resolve([]) },
  codeRoot: '/code',
  currentMasterKeyKid: () => 'kid-current',
  dbPath: '/data',
  doctorFs: {
    pathFacts: (path) => Promise.resolve({ ...pathFacts, stDev: path === '/data' ? 2 : 1 }),
    readText: () => Promise.resolve(JSON.stringify({ seq: 1, hash: 'audit-head' })),
    newestBackupManifest: () => Promise.resolve({ createdAt: now }),
  },
  oauthClientConfigured: true,
  patternEngine: { compile: () => ok({ test: () => true }) },
  registry: { get: () => patternDescriptor },
  killSwitch: 'off',
  ledgerRetentionDays: 30,
  maintenance: { encryptedBlobKeyIds: () => Promise.resolve(['kid-current']) },
  notificationSecretFile: undefined,
  notificationWebhookUrl: undefined,
  oauthAppStatus: 'testing',
  ownerAuthStatus: 'initialised',
  serverUid: 501,
  attestation: { version: '0.1.0', sha: 'local' },
  secretHealth: () => Promise.resolve(healthyFacts),
  tlsEnvironment: { rejectUnauthorizedDisabled: false, extraCaCertsSet: false },
  ...overrides,
});

const byId = async (overrides: Partial<DoctorDeps>, id: string) => {
  const result = await doctor(deps(overrides), owner, { includeServerUid: true });
  expect(result.ok).toBe(true);
  if (!result.ok) throw new Error(result.error.message);
  const check = result.value.checks.find((entry) => entry.id === id);
  if (check === undefined) throw new Error(`missing ${id}`);
  return check;
};

const connection = (overrides: Partial<Connection> = {}): Connection => ({
  id: '123e4567-e89b-42d3-a456-426614174001',
  label: 'personal',
  accountEmail: 'owner@example.com',
  providers: ['gmail'],
  grantedScopes: ['scope'],
  refreshToken: 'stored',
  accessToken: null,
  accessTokenExpiresAt: null,
  status: 'active',
  refreshTokenIssuedAt: now,
  createdAt: now,
  lastRefreshedAt: now,
  lastUsedAt: now,
  ...overrides,
});

describe('doctor use-case', () => {
  it('reports only invalid stored grant paths without exposing pattern text', async () => {
    const badGrant = {
      operationId: 'fixture.read',
      constraints: {
        q: { kind: 'pattern', regex: 'secret-pattern', flags: 'u' },
        label: { kind: 'pattern', regex: 'valid-pattern' },
      },
    } as const;
    const validGrant = { operationId: 'fixture.read', constraints: { q: { kind: 'pattern', regex: 'valid-pattern' } } } as const;
    const active = { ...agentCredential, grants: [badGrant, validGrant] };
    const revoked = { ...agentCredential, id: '00000000-0000-4000-8000-000000000003', grants: [badGrant], revokedAt: now };
    const credentials = { list: () => Promise.resolve([active, revoked]) };
    const warning = await byId({ credentials }, 'grants.patterns');
    expect(warning).toMatchObject({ status: 'warn', remedy: 'revoke and reissue the listed credentials with RE2 patterns' });
    expect(warning.message).toBe(`1 stored grant constraint(s) no longer compile: ${active.id}:fixture.read:q`);
    expect(JSON.stringify(warning)).not.toContain('secret-pattern');
    expect(JSON.stringify(warning)).not.toContain(agentCredential.name);
    await expect(byId({ credentials: { list: () => Promise.resolve([{ ...active, grants: [validGrant] }]) } }, 'grants.patterns'))
      .resolves.toMatchObject({ status: 'ok' });
    await expect(byId({ credentials: { list: () => Promise.resolve([revoked]) } }, 'grants.patterns'))
      .resolves.toMatchObject({ status: 'ok' });
  });

  it('reports ok checks without exposing token-shaped values', async () => {
    const result = await doctor(deps(), owner, { includeServerUid: true });
    expect(result).toMatchObject({ ok: true, value: { worst: 'ok', serverUid: 501 } });
    expect(JSON.stringify(result)).not.toMatch(/ztab_|ztabo_|ztabs_|refreshToken|accessToken|ZTAB_MASTER_KEY/u);
  });

  it.each([
    ['owner.initialised', { ownerAuthStatus: 'not_initialised' }, 'fail'],
    ['oauth.client', { oauthClientConfigured: false }, 'warn'],
    ['kill_switch', { killSwitch: 'agent-writes' }, 'warn'],
    ['retention', { ledgerRetentionDays: 0 }, 'warn'],
    ['backups', { backupDir: undefined }, 'warn'],
  ] satisfies ReadonlyArray<readonly [string, Partial<DoctorDeps>, string]>)(
    'maps %s to %s',
    async (id, overrides, status) => {
      await expect(byId(overrides, id)).resolves.toMatchObject({ status });
    },
  );

  it('warns and fails for testing refresh token age thresholds', async () => {
    const issuedSixDaysAgo = new Date(Date.parse(now) - 6 * 24 * 60 * 60 * 1000).toISOString();
    const issuedSevenDaysAgo = new Date(Date.parse(now) - 7 * 24 * 60 * 60 * 1000).toISOString();
    const warning = await byId({
      connections: {
        list: () => Promise.resolve([
          connection({
            refreshTokenIssuedAt: issuedSixDaysAgo,
            createdAt: issuedSixDaysAgo,
            lastRefreshedAt: issuedSixDaysAgo,
            lastUsedAt: issuedSixDaysAgo,
          }),
        ]),
      },
    }, 'refresh_token.age');
    expect(warning.status).toBe('warn');
    expect(warning.remedy).toContain('publish the OAuth app');
    await expect(
      byId({
        connections: {
          list: () => Promise.resolve([
            connection({
              refreshTokenIssuedAt: issuedSevenDaysAgo,
              createdAt: issuedSevenDaysAgo,
              lastRefreshedAt: issuedSevenDaysAgo,
              lastUsedAt: issuedSevenDaysAgo,
            }),
          ]),
        },
      }, 'refresh_token.age'),
    ).resolves.toMatchObject({ status: 'fail' });
  });

  it('maps additional server preflight warnings and failures', async () => {
    await expect(byId({ maintenance: {} }, 'master_key')).resolves.toMatchObject({ status: 'ok' });
    await expect(byId({}, 'code.writable')).resolves.toMatchObject({ status: 'ok' });
    const groupWritableCode = await byId(
      {
        doctorFs: {
          pathFacts: (path) => Promise.resolve({ ...pathFacts, mode: path === '/code' ? 0o775 : 0o600, stDev: path === '/data' ? 2 : 1 }),
          readText: () => Promise.resolve(JSON.stringify({ seq: 1, hash: 'audit-head' })),
          newestBackupManifest: () => Promise.resolve({ createdAt: now }),
        },
      },
      'code.writable',
    );
    expect(groupWritableCode).toMatchObject({ status: 'warn' });
    expect(groupWritableCode.remedy).toContain('SR-23');
    await expect(
      byId({
        doctorFs: {
          pathFacts: (path) => Promise.resolve({ ...pathFacts, mode: path === '/code/node_modules' ? 0o777 : 0o600, stDev: path === '/data' ? 2 : 1 }),
          readText: () => Promise.resolve(JSON.stringify({ seq: 1, hash: 'audit-head' })),
          newestBackupManifest: () => Promise.resolve({ createdAt: now }),
        },
      }, 'code.writable'),
    ).resolves.toMatchObject({ status: 'warn' });
    await expect(
      byId({
        doctorFs: {
          pathFacts: (path) => Promise.resolve({ ...pathFacts, uid: path === '/code/core' ? 502 : 501, stDev: path === '/data' ? 2 : 1 }),
          readText: () => Promise.resolve(JSON.stringify({ seq: 1, hash: 'audit-head' })),
          newestBackupManifest: () => Promise.resolve({ createdAt: now }),
        },
      }, 'code.writable'),
    ).resolves.toMatchObject({ status: 'warn' });
    await expect(
      byId({ maintenance: { encryptedBlobKeyIds: () => Promise.resolve(['kid-current', 'kid-old']) } }, 'master_key'),
    ).resolves.toMatchObject({ status: 'warn' });
    await expect(
      byId({ maintenance: { encryptedBlobKeyIds: () => Promise.resolve(['kid-old']) } }, 'master_key'),
    ).resolves.toMatchObject({ status: 'fail' });
    await expect(
      byId({
        doctorFs: {
          pathFacts: (path) => Promise.resolve({ ...pathFacts, mode: path === '/backups' ? 0o755 : 0o600, stDev: path === '/data' ? 2 : 1 }),
          readText: () => Promise.resolve(JSON.stringify({ seq: 1, hash: 'audit-head' })),
          newestBackupManifest: () => Promise.resolve({ createdAt: now }),
        },
      }, 'paths.mode'),
    ).resolves.toMatchObject({ status: 'warn' });
    await expect(
      byId({
        connections: { list: () => Promise.resolve([connection({ status: 'needs_reconnect' })]) },
      }, 'connections'),
    ).resolves.toMatchObject({ status: 'warn' });
    await expect(
      byId({
        oauthAppStatus: 'production',
        connections: { list: () => Promise.resolve([connection()]) },
      }, 'refresh_token.age'),
    ).resolves.toMatchObject({ status: 'ok', message: 'OAuth app status is production' });
    await expect(
      byId({
        connections: {
          list: () => {
            const withoutIssued = connection({
              createdAt: new Date(Date.parse(now) - 6 * 24 * 60 * 60 * 1000).toISOString(),
            });
            delete withoutIssued.refreshTokenIssuedAt;
            return Promise.resolve([withoutIssued]);
          },
        },
      }, 'refresh_token.age'),
    ).resolves.toMatchObject({ status: 'warn' });
    await expect(byId({ backupDir: undefined, auditAnchorParentDir: undefined }, 'paths.mode')).resolves.toMatchObject({ status: 'ok' });
    await expect(
      byId({
        doctorFs: {
          pathFacts: (path) => Promise.resolve({ ...pathFacts, exists: path !== '/backups', mode: path === '/anchor-parent' ? null : 0o600, stDev: path === '/data' ? 2 : 1 }),
          readText: () => Promise.resolve(JSON.stringify({ seq: 1, hash: 'audit-head' })),
          newestBackupManifest: () => Promise.resolve({ createdAt: now }),
        },
      }, 'paths.mode'),
    ).resolves.toMatchObject({ status: 'warn' });
    await expect(
      byId({
        notificationWebhookUrl: 'https://notify.example/hooks',
      }, 'notifications'),
    ).resolves.toMatchObject({ status: 'fail' });
    await expect(
      byId({
        notificationWebhookUrl: 'https://notify.example/hooks',
        notificationSecretFile: '/secret',
        doctorFs: {
          pathFacts: (path) => Promise.resolve({ ...pathFacts, exists: path !== '/secret', kind: path === '/secret' ? 'file' : 'directory', stDev: path === '/data' ? 2 : 1 }),
          readText: () => Promise.resolve(JSON.stringify({ seq: 1, hash: 'audit-head' })),
          newestBackupManifest: () => Promise.resolve({ createdAt: now }),
        },
      }, 'notifications'),
    ).resolves.toMatchObject({ status: 'fail' });
    await expect(
      byId({
        notificationWebhookUrl: 'https://notify.example/hooks',
        notificationSecretFile: '/secret',
      }, 'notifications'),
    ).resolves.toMatchObject({ status: 'ok' });
    await expect(
      byId({
        notificationWebhookUrl: 'https://notify.example/hooks',
        notificationSecretFile: '/secret',
        notifier: { lastDeliveryFailed: () => Promise.resolve(false) },
      }, 'notifications'),
    ).resolves.toMatchObject({ status: 'ok' });
    await expect(
      byId({
        notificationWebhookUrl: 'https://notify.example/hooks',
        notificationSecretFile: '/secret',
        notifier: { lastDeliveryFailed: () => Promise.resolve(true) },
      }, 'notifications'),
    ).resolves.toMatchObject({ status: 'warn', message: 'the last notification delivery attempt failed' });
    await expect(
      byId({
        doctorFs: {
          pathFacts: (path) => Promise.resolve({ ...pathFacts, stDev: path === '/data' ? 2 : 1 }),
          readText: () => Promise.resolve(JSON.stringify({ seq: 1, hash: 'audit-head' })),
          newestBackupManifest: () => Promise.resolve(null),
        },
      }, 'backups'),
    ).resolves.toMatchObject({ status: 'warn' });
    await expect(
      byId({
        doctorFs: {
          pathFacts: (path) => Promise.resolve({ ...pathFacts, stDev: path === '/data' ? 2 : 1 }),
          readText: () => Promise.resolve(JSON.stringify({ seq: 1, hash: 'audit-head' })),
          newestBackupManifest: () => Promise.resolve({ createdAt: new Date(Date.parse(now) - 8 * 24 * 60 * 60 * 1000).toISOString() }),
        },
      }, 'backups'),
    ).resolves.toMatchObject({ status: 'warn' });
  });

  it('maps anchor edge cases without reading token material', async () => {
    await expect(byId({ auditAnchorFile: undefined }, 'anchor')).resolves.toMatchObject({ status: 'warn' });
    await expect(
      byId({
        doctorFs: {
          pathFacts: () => Promise.resolve(pathFacts),
          readText: () => Promise.resolve(JSON.stringify({ seq: 1, hash: 'audit-head' })),
          newestBackupManifest: () => Promise.resolve({ createdAt: now }),
        },
      }, 'anchor'),
    ).resolves.toMatchObject({ status: 'warn' });
    await expect(
      byId({
        doctorFs: {
          pathFacts: (path) => Promise.resolve({ ...pathFacts, stDev: path === '/data' ? 2 : 1 }),
          readText: () => Promise.resolve(null),
          newestBackupManifest: () => Promise.resolve({ createdAt: now }),
        },
      }, 'anchor'),
    ).resolves.toMatchObject({ status: 'ok' });
    await expect(
      byId({
        auditHead: { seq: 2, hash: 'audit-head' },
        auditEvents: {
          findBySeq: () =>
            Promise.resolve({
              id: '123e4567-e89b-42d3-a456-426614174099',
              seq: 1,
              at: now,
              actor: { kind: 'system' },
              action: 'owner.initialised',
              subject: {},
              callKind: null,
              payload: null,
              payloadHash: 'payload-hash',
              prevHash: 'previous-hash',
              hash: 'row-hash',
            }),
        },
        doctorFs: {
          pathFacts: (path) => Promise.resolve({ ...pathFacts, stDev: path === '/data' ? 2 : 1 }),
          readText: () => Promise.resolve(JSON.stringify({ seq: 1, hash: 'row-hash' })),
          newestBackupManifest: () => Promise.resolve({ createdAt: now }),
        },
      }, 'anchor'),
    ).resolves.toMatchObject({ status: 'ok' });
    await expect(
      byId({
        doctorFs: {
          pathFacts: (path) => Promise.resolve({ ...pathFacts, stDev: path === '/data' ? 2 : 1 }),
          readText: () =>
            Promise.resolve(
              `${auditRestoreMarkerLine({
                kind: 'restore',
                at: now,
                from: '/backups/one',
                forced: true,
                seq: 1,
                hash: 'audit-head',
              })}${JSON.stringify({ seq: 1, hash: 'audit-head' })}`,
            ),
          newestBackupManifest: () => Promise.resolve({ createdAt: now }),
        },
      }, 'anchor'),
    ).resolves.toMatchObject({ status: 'warn' });
  });

  it('fails when the stored anchor contradicts the live chain', async () => {
    await expect(
      byId({
        auditHead: { seq: 2, hash: 'new-head' },
        doctorFs: {
          pathFacts: (path) => Promise.resolve({ ...pathFacts, stDev: path === '/data' ? 2 : 1 }),
          readText: () => Promise.resolve(JSON.stringify({ seq: 2, hash: 'old-head' })),
          newestBackupManifest: () => Promise.resolve({ createdAt: now }),
        },
      }, 'anchor'),
    ).resolves.toMatchObject({ status: 'fail' });
  });

  it('fails a contradicted same-device anchor instead of downgrading it to the device warning', async () => {
    const result = await doctor(
      deps({
        auditHead: { seq: 2, hash: 'new-head' },
        doctorFs: {
          pathFacts: () => Promise.resolve(pathFacts),
          readText: () => Promise.resolve(JSON.stringify({ seq: 2, hash: 'old-head' })),
          newestBackupManifest: () => Promise.resolve({ createdAt: now }),
        },
      }),
      owner,
      { includeServerUid: true },
    );

    expect(result.ok ? result.value.checks.find((entry) => entry.id === 'anchor') : null).toMatchObject({ status: 'fail' });
    expect(result).toMatchObject({ ok: true, value: { worst: 'fail' } });
  });

  it('omits the server uid for a non-loopback caller', async () => {
    const result = await doctor(deps(), owner, { includeServerUid: false });
    expect(result.ok).toBe(true);
    if (!result.ok) throw new Error(result.error.message);
    expect(result.value.worst).toBe('ok');
    expect('serverUid' in result.value).toBe(false);
  });

  it('requires an owner with ops manage capability', async () => {
    const result = await doctor(deps(), { actor: { kind: 'agent', credential: agentCredential } }, { includeServerUid: true });
    expect(result.ok).toBe(false);
    if (result.ok) throw new Error('expected authorization failure');
    expect(result.error.code).toBe('forbidden');
  });
  it.each([
    ['secrets.transport', {}, 'ok', 'every secret host rule uses TLS'],
    ['secrets.transport', withFacts({ insecureTransportRules: 2 }), 'warn', '2 secret host rule(s) send the value without TLS'],
    ['secrets.query_placement', {}, 'ok', 'no secret is placed in the URL query'],
    ['secrets.query_placement', withFacts({ queryPlacements: 1 }), 'warn', "1 secret(s) use query placement: the value lands in the provider's URL logs"],
    ['secrets.auto', {}, 'ok', 'no auto credential can run a secret call without owner approval'],
    ['secrets.auto', withFacts({ autoPolicyUsable: ['dev/github-agent', 'personal-apis/todoist'] }), 'warn', 'auto credentials can call without owner approval through: dev/github-agent, personal-apis/todoist'],
    ['secrets.grace_overdue', {}, 'ok', 'no superseded secret version outlived its grace window'],
    ['secrets.grace_overdue', withFacts({ overdueGraceVersions: 3 }), 'warn', '3 superseded secret version(s) past their grace window still hold ciphertext'],
    ['secrets.tls_env', {}, 'ok', 'the TLS environment keeps certificate verification on'],
    ['secrets.tls_env', { tlsEnvironment: { rejectUnauthorizedDisabled: false, extraCaCertsSet: true } }, 'warn', 'NODE_EXTRA_CA_CERTS is set: secret calls ignore it, other outbound calls may trust it'],
    ['secrets.tls_env', { tlsEnvironment: { rejectUnauthorizedDisabled: true, extraCaCertsSet: false } }, 'fail', 'NODE_TLS_REJECT_UNAUTHORIZED=0 is set'],
    ['secrets.tls_env', { tlsEnvironment: { rejectUnauthorizedDisabled: true, extraCaCertsSet: true } }, 'fail', 'NODE_TLS_REJECT_UNAUTHORIZED=0 is set'],
  ] satisfies ReadonlyArray<readonly [string, Partial<DoctorDeps>, string, string]>)('maps %s with %o to %s', async (id, overrides, status, message) => {
    const result = await doctor(deps(overrides), owner, { includeServerUid: false });
    expect(result.ok).toBe(true);
    if (!result.ok) throw new Error(result.error.message);
    expect(result.value.checks.find((entry) => entry.id === id)).toMatchObject({ status, message });
    expect(result.value.worst).toBe(status);
  });

  it('names a remedy for every secret warning and failure', async () => {
    const result = await doctor(
      deps({
        ...withFacts({ insecureTransportRules: 1, queryPlacements: 1, overdueGraceVersions: 1, autoPolicyUsable: ['dev/github-agent'] }),
        tlsEnvironment: { rejectUnauthorizedDisabled: true, extraCaCertsSet: true },
      }),
      owner,
      { includeServerUid: false },
    );
    if (!result.ok) throw new Error(result.error.message);
    const secretChecks = result.value.checks.filter((entry) => entry.id.startsWith('secrets.'));
    expect(secretChecks.map((entry) => entry.id)).toEqual([
      'secrets.transport',
      'secrets.query_placement',
      'secrets.auto',
      'secrets.grace_overdue',
      'secrets.tls_env',
    ]);
    expect(secretChecks.every((entry) => entry.status !== 'ok' && entry.remedy !== undefined)).toBe(true);
  });

  it('receives secret facts as counts and flags and holds no scheme literal', () => {
    const source = readFileSync(new URL('./doctor.ts', import.meta.url), 'utf8');
    expect(source).not.toMatch(/https?\b|\b(?:80|443)\b|scheme/iu);
    expect(source).not.toMatch(/placement\.kind|approvalPolicy|hosts\b/u);
  });
});

describe('doctor release switch', () => {
  it.each([
    ['unset', {}, 'ok', 'secret release is off (ZTAB_RELEASE_ENABLED=false)'],
    ['off', { releaseEnabled: false }, 'ok', 'secret release is off (ZTAB_RELEASE_ENABLED=false)'],
    ['on', { releaseEnabled: true }, 'warn', 'ZTAB_RELEASE_ENABLED=true: devices granted a releasable secret can obtain its value'],
  ] satisfies ReadonlyArray<readonly [string, Partial<DoctorDeps>, string, string]>)('reports release.enabled with the switch %s', async (_label, overrides, status, message) => {
    const result = await doctor(deps(overrides), owner, { includeServerUid: false });
    if (!result.ok) throw new Error(result.error.message);
    const release = result.value.checks.find((entry) => entry.id === 'release.enabled');
    expect(release).toMatchObject({ status, message });
    expect(release?.remedy === undefined).toBe(status === 'ok');
    expect(result.value.worst).toBe(status);
  });
});

describe('doctor release configuration checks', () => {
  const noFacts: ReleaseHealthFacts = { leaseGrants: [], leaseGrantsOverBound: [], maxLeaseSeconds: 3600, argvProfiles: [], stdoutProfiles: [], collectOverdue: 0 };
  const withReleaseFacts = (facts: Partial<ReleaseHealthFacts>): Partial<DoctorDeps> => ({ releaseHealth: () => Promise.resolve({ ...noFacts, ...facts }) });

  it.each([
    ['release.lease', 'no lease grant', {}, 'ok', 'no release grant is in lease mode'],
    [
      'release.lease',
      'two lease grants',
      { leaseGrants: ['kube-test-1/node-exec', 'kube-test-1/node-build'] },
      'warn',
      'lease grants release values without an owner act while a lease runs: kube-test-1/node-exec, kube-test-1/node-build',
    ],
    [
      'release.lease',
      'a lease grant above the bound',
      { leaseGrants: ['kube-test-1/node-exec', 'kube-test-1/node-build'], leaseGrantsOverBound: ['kube-test-1/node-build (28800 s)'] },
      'warn',
      'lease grants release values without an owner act while a lease runs: kube-test-1/node-exec, kube-test-1/node-build; above ZTAB_RELEASE_MAX_LEASE_SECONDS=3600, so an approval opens only 3600 s: kube-test-1/node-build (28800 s)',
    ],
    ['release.argv', 'no arg profile', {}, 'ok', 'no release profile puts the value into an argument'],
    ['release.argv', 'an arg profile', { argvProfiles: ['legacy-tool'] }, 'warn', 'arg profiles put the value into the process list, readable by every local user: legacy-tool'],
    ['release.stdout', 'no stdout profile', {}, 'ok', 'no release profile prints the value'],
    ['release.stdout', 'two stdout profiles', { stdoutProfiles: ['print-a', 'print-b'] }, 'warn', 'stdout profiles print the value for the device agent to read: print-a, print-b'],
    ['release.overdue', 'nothing overdue', {}, 'ok', 'no approved release is past its collect window'],
    ['release.overdue', 'three overdue releases', { collectOverdue: 3 }, 'warn', '3 approved release(s) past their collect window were not swept'],
  ] satisfies ReadonlyArray<readonly [string, string, Partial<ReleaseHealthFacts>, string, string]>)('reports %s with %s', async (id, _label, facts, status, message) => {
    const result = await doctor(deps(withReleaseFacts(facts)), owner, { includeServerUid: false });
    if (!result.ok) throw new Error(result.error.message);
    const entry = result.value.checks.find((candidate) => candidate.id === id);
    expect(entry).toMatchObject({ status, message });
    expect(entry?.remedy === undefined).toBe(status === 'ok');
    expect(result.value.worst).toBe(status);
  });

  it('runs the release checks after release.enabled in the order of PRD v4 §3.57, and reads absent facts as none', async () => {
    const result = await doctor(deps(), owner, { includeServerUid: false });
    if (!result.ok) throw new Error(result.error.message);
    const releaseChecks = result.value.checks.filter((entry) => entry.id.startsWith('release.'));
    expect(releaseChecks.map((entry) => [entry.id, entry.status])).toEqual([
      ['release.enabled', 'ok'],
      ['release.lease', 'ok'],
      ['release.argv', 'ok'],
      ['release.stdout', 'ok'],
      ['release.overdue', 'ok'],
    ]);
  });
});
