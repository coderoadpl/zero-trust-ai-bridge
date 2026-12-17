import { sql } from 'drizzle-orm';
import { describe, expect, it } from 'vitest';
import { z } from 'zod';

import { createAesGcmEncryptor } from '#adapters/crypto/encryptor.js';
import { sha256Hasher } from '#adapters/crypto/hasher.js';
import type { ReleaseRequestInput } from '#core/contract/index.js';
import { forbidden, ok, type AuditAction, type Credential, type JsonValue, type ReleaseProfile, type SecretReleaseMode } from '#core/domain/index.js';
import { approveRelease, collectRelease, getRelease, requestRelease, sweepLedgerRetention, type AuditAppendInput, type EncryptorPort, type ReleaseAuditFactory, type ReleaseProfileView } from '#core/server/index.js';

import type { DbHandle } from './client.js';

type OpenLedgerDb = (encryptor: EncryptorPort) => Promise<DbHandle>;

const encryptor = createAesGcmEncryptor(Buffer.alloc(32, 7).toString('base64'));
const t0 = '2026-11-20T08:00:00.000Z';
const t1 = '2026-11-20T09:00:00.000Z';
const poolId = '00000000-0000-4000-8000-00000000e001';
const secretId = '00000000-0000-4000-8000-00000000e002';
const revokedSecretId = '00000000-0000-4000-8000-00000000e003';
const missingSecretId = '00000000-0000-4000-8000-00000000e009';
const releaseId = '00000000-0000-4000-8000-00000000e101';
const profileId = '00000000-0000-4000-8000-00000000e102';
const value = { kind: 'token', value: 'planted-release-repo-VALUE-0123' } as const;
const deviceId = '00000000-0000-4000-8000-00000000e201';
const otherDeviceId = '00000000-0000-4000-8000-00000000e202';
const connectedId = '00000000-0000-4000-8000-00000000e203';
const revokedDeviceId = '00000000-0000-4000-8000-00000000e204';
const expiredDeviceId = '00000000-0000-4000-8000-00000000e205';
const missingId = '00000000-0000-4000-8000-00000000e2ff';
const t2 = '2026-11-20T10:00:00.000Z';
const t3 = '2026-11-20T11:00:00.000Z';

let auditCounter = 0;

const nextAuditId = (): string => {
  auditCounter += 1;
  return `00000000-0000-4000-8000-${auditCounter.toString(16).padStart(12, '0')}`;
};

const ownerEvent = (action: AuditAction, payload: JsonValue, subject: AuditAppendInput['subject'] = {}): AuditAppendInput => ({
  id: nextAuditId(),
  at: t0,
  actor: { kind: 'owner', authId: null },
  action,
  subject,
  callKind: null,
  payload,
});

const modeChange = (facts: { secretId: string; before: SecretReleaseMode; after: SecretReleaseMode }): AuditAppendInput =>
  ownerEvent('secret.release_mode_changed', { secretId: facts.secretId, before: facts.before, after: facts.after }, { secretId: facts.secretId });

const releaseModeRows = z.object({ rows: z.object({ release_mode: z.string(), config_version: z.number(), updated_at: z.unknown() }).array() });

const seed = async (db: DbHandle): Promise<void> => {
  await db.migrate();
  expect(
    await db.repositories.secrets.createPool({
      pool: { id: poolId, name: 'apis', description: '', createdAt: t0, updatedAt: t0 },
      auditEvent: ownerEvent('secret.pool_created', { poolId }),
    }),
  ).toMatchObject({ ok: true });
  for (const [id, name] of [
    [secretId, 'todoist'],
    [revokedSecretId, 'gone'],
  ] as const) {
    const created = await db.repositories.secrets.create({
      secret: {
        id,
        poolId,
        name,
        description: '',
        placement: { kind: 'header', name: 'Authorization', scheme: 'bearer' },
        hosts: [{ host: 'api.todoist.com', scheme: 'https' }],
        extraRequestHeaders: [],
        approvalPolicy: 'batch',
        rateLimit: { callsPerMinute: 60, callsPerDay: 2000 },
        graceSeconds: 0,
        createdAt: t0,
      },
      value,
      auditEvent: ownerEvent('secret.created', { secretId: id }, { secretId: id }),
    });
    expect(created).toMatchObject({ ok: true });
  }
  expect(await db.repositories.secrets.revoke({ secretId: revokedSecretId, nowIso: t0, auditEvent: () => ownerEvent('secret.revoked', {}, { secretId: revokedSecretId }) })).toMatchObject({
    ok: true,
  });
};

export const releaseRepositorySuite = (driver: string, openDb: OpenLedgerDb): void => {
  describe(`release repository on ${driver}`, () => {
    it('sets a release mode without a configVersion bump, audits each change once and reads off as absence', async () => {
      const db = await openDb(encryptor);
      try {
        await seed(db);
        expect((await db.repositories.secrets.findById(secretId))?.secret).not.toHaveProperty('releaseMode');

        const raised = await db.repositories.releases.setReleaseMode({ secretId, releaseMode: 'lease', updatedAt: t1, auditEvent: modeChange, audit });
        expect(raised).toEqual({ ok: true, value: { secretId, before: 'off', after: 'lease' } });
        const raisedState = await db.repositories.secrets.findById(secretId);
        expect(raisedState?.secret).toMatchObject({ releaseMode: 'lease', configVersion: 1, updatedAt: t1 });
        expect((await db.repositories.secrets.list()).find((state) => state.secret.id === secretId)?.secret.releaseMode).toBe('lease');

        const repeated = await db.repositories.releases.setReleaseMode({ secretId, releaseMode: 'lease', updatedAt: t1, auditEvent: modeChange, audit });
        expect(repeated).toEqual({ ok: true, value: { secretId, before: 'lease', after: 'lease' } });

        const lowered = await db.repositories.releases.setReleaseMode({ secretId, releaseMode: 'off', updatedAt: t1, auditEvent: modeChange, audit });
        expect(lowered).toEqual({ ok: true, value: { secretId, before: 'lease', after: 'off' } });
        expect((await db.repositories.secrets.findById(secretId))?.secret).not.toHaveProperty('releaseMode');
        expect(releaseModeRows.parse(await db.execute(sql`select release_mode, config_version, updated_at from secrets where id = ${secretId}`)).rows).toMatchObject([
          { release_mode: 'off', config_version: 1 },
        ]);

        const changes = (await db.repositories.auditEvents.list()).filter((event) => event.action === 'secret.release_mode_changed');
        expect(changes.map((event) => [event.subject, event.payload])).toEqual([
          [{ secretId }, { secretId, before: 'off', after: 'lease' }],
          [{ secretId }, { secretId, before: 'lease', after: 'off' }],
        ]);
        expect(JSON.stringify(changes)).not.toContain(value.value);
        await expect(db.repositories.auditEvents.verifyChain()).resolves.toMatchObject({ ok: true });
      } finally {
        await db.close();
      }
    }, 60_000);

    it('refuses an unknown or revoked secret without writing or auditing', async () => {
      const db = await openDb(encryptor);
      try {
        await seed(db);
        const before = (await db.repositories.auditEvents.list()).length;
        await expect(
          db.repositories.releases.setReleaseMode({ secretId: missingSecretId, releaseMode: 'approval', updatedAt: t1, auditEvent: modeChange, audit }),
        ).resolves.toMatchObject({ ok: false, error: { code: 'not_found' } });
        await expect(
          db.repositories.releases.setReleaseMode({ secretId: revokedSecretId, releaseMode: 'approval', updatedAt: t1, auditEvent: modeChange, audit }),
        ).resolves.toMatchObject({ ok: false, error: { code: 'conflict', details: { reason: 'secret_revoked' } } });
        expect((await db.repositories.secrets.findById(revokedSecretId))?.secret).not.toHaveProperty('releaseMode');
        expect(await db.repositories.auditEvents.list()).toHaveLength(before);
      } finally {
        await db.close();
      }
    }, 60_000);

    it('rolls the mode back when the audit append fails', async () => {
      const db = await openDb(encryptor);
      try {
        await seed(db);
        const taken = (await db.repositories.auditEvents.list())[0]?.id ?? '';
        const colliding = (facts: Parameters<typeof modeChange>[0]): AuditAppendInput => ({ ...modeChange(facts), id: taken });
        await expect(db.repositories.releases.setReleaseMode({ secretId, releaseMode: 'approval', updatedAt: t1, auditEvent: colliding, audit })).rejects.toThrow();
        expect((await db.repositories.secrets.findById(secretId))?.secret).not.toHaveProperty('releaseMode');
      } finally {
        await db.close();
      }
    }, 60_000);

    it('binds the release and profile subject fields into the audit chain', async () => {
      const db = await openDb(encryptor);
      try {
        await seed(db);
        const appended = await db.repositories.auditEvents.append(ownerEvent('release.requested', { releaseId }, { releaseId, profileId, secretId }));
        expect(appended.subject).toEqual({ releaseId, profileId, secretId });
        await expect(db.repositories.auditEvents.verifyChain()).resolves.toMatchObject({ ok: true });
        await db.execute(sql`update audit_events set subject = subject - 'releaseId' where id = ${appended.id}`);
        await expect(db.repositories.auditEvents.verifyChain()).resolves.toMatchObject({ ok: false });
        await db.execute(sql`update audit_events set subject = (subject - 'profileId') || ${JSON.stringify({ releaseId })}::jsonb where id = ${appended.id}`);
        await expect(db.repositories.auditEvents.verifyChain()).resolves.toMatchObject({ ok: false });
      } finally {
        await db.close();
      }
    }, 60_000);
  });
};

const audit: ReleaseAuditFactory = (event) => ({ id: nextAuditId(), at: t1, actor: { kind: 'owner', authId: null }, callKind: null, ...event });

const credential = (id: string, name: string, overrides: Partial<Credential> = {}): Credential => ({
  id,
  name,
  connectionId: null,
  secretHash: 'hash',
  executionMode: 'approval',
  grants: [],
  expiresAt: null,
  rateLimit: { requestsPerMinute: 600, googleCallsPerMinute: 1200, googleCallsPerDay: 20000 },
  allowHighRiskAuto: false,
  revokedAt: null,
  createdAt: t0,
  lastUsedAt: t0,
  ...overrides,
});

const todoistCommand = { executable: '/usr/bin/todoist', sha256: null, fixedArgs: [], freeArgs: 'none', maxRunSeconds: null } as const;

const profileRecord = (id: string, name: string): ReleaseProfile => ({
  id,
  name,
  description: '',
  secretId,
  target: { kind: 'env', name: 'TODOIST_TOKEN' },
  command: todoistCommand,
  argvAcknowledged: false,
  configVersion: 1,
  createdAt: t0,
  updatedAt: t0,
  deletedAt: null,
});

const seedDevices = async (db: DbHandle): Promise<void> => {
  await seed(db);
  await db.repositories.credentials.create(credential(deviceId, 'device-a'));
  await db.repositories.credentials.create(credential(otherDeviceId, 'device-b'));
  await db.repositories.credentials.create(credential(connectedId, 'connected', { connectionId: '00000000-0000-4000-8000-00000000e2aa' }));
  await db.repositories.credentials.create(credential(revokedDeviceId, 'revoked', { revokedAt: t0 }));
  await db.repositories.credentials.create(credential(expiredDeviceId, 'expired', { expiresAt: t1 }));
  expect(await db.repositories.releases.setReleaseMode({ secretId, releaseMode: 'lease', updatedAt: t0, auditEvent: modeChange, audit })).toMatchObject({ ok: true });
};

const createProfile = (db: DbHandle, id: string, name: string) => db.repositories.releases.createProfile({ secretId, build: () => ok(profileRecord(id, name)), audit });

const buildOther = (name: string) => () => ok(profileRecord(releaseId, name));

const keepConfig = (current: ReleaseProfileView) => ok({ description: 'kept', config: current.profile });

const leaseGrant = { mode: 'lease', leaseSeconds: 3600, releasesPerDay: 50 } as const;

const openLease = async (db: DbHandle, profile: string, device: string, until: string): Promise<void> => {
  await db.execute(
    sql`update release_grants set lease_until = ${until}, lease_config_version = 1, lease_opened_at = ${t0} where profile_id = ${profile} and credential_id = ${device}`,
  );
};

const insertRelease = async (db: DbHandle, id: string, profile: string, status: string): Promise<void> => {
  await db.execute(
    sql`insert into secret_releases (id, credential_id, profile_id, secret_id, profile_config_version, status, peer, binding_hash, opened_lease, created_at)
        values (${id}, ${deviceId}, ${profile}, ${secretId}, 1, ${status}, '127.0.0.1', ${'b'.repeat(64)}, false, ${t0})`,
  );
};

const actions = async (db: DbHandle, prefix: string) =>
  (await db.repositories.auditEvents.list()).filter((event) => event.action.startsWith(prefix)).map((event) => [event.action, event.payload]);

const leaseRows = z.object({ rows: z.object({ lease_until: z.unknown(), lease_config_version: z.unknown(), removed_at: z.unknown() }).array() });

export const releaseProfileRepositorySuite = (driver: string, openDb: OpenLedgerDb): void => {
  describe(`release profiles and grants on ${driver}`, () => {
    it('creates a profile once per name, even a deleted one, and refuses a missing or revoked secret', async () => {
      const db = await openDb(encryptor);
      try {
        await seedDevices(db);
        expect(await createProfile(db, profileId, 'todoist-cli')).toMatchObject({
          ok: true,
          value: { profile: { id: profileId, name: 'todoist-cli', configVersion: 1 }, secret: { id: secretId, pool: 'apis', name: 'todoist' }, grants: [] },
        });
        const again = await db.repositories.releases.createProfile({ secretId, build: buildOther('todoist-cli'), audit });
        expect(again).toMatchObject({ ok: false, error: { code: 'conflict', details: { reason: 'profile_name_taken' } } });
        expect(await db.repositories.releases.createProfile({ secretId: missingSecretId, build: buildOther('x'), audit })).toMatchObject({
          ok: false,
          error: { code: 'not_found' },
        });
        expect(await db.repositories.releases.createProfile({ secretId: revokedSecretId, build: buildOther('x'), audit })).toMatchObject({
          ok: false,
          error: { code: 'conflict', details: { reason: 'secret_revoked' } },
        });
        const refusedBuild = await db.repositories.releases.createProfile({
          secretId,
          build: (secret) => {
            expect(secret).toMatchObject({ id: secretId, pool: 'apis', name: 'todoist', releaseMode: 'lease', revokedAt: null, placement: { kind: 'header' } });
            return { ok: false, error: { code: 'validation', message: 'refused' } };
          },
          audit,
        });
        expect(refusedBuild).toMatchObject({ ok: false, error: { code: 'validation' } });
        expect((await db.repositories.releases.deleteProfile({ profileId, nowIso: t1, audit })).ok).toBe(true);
        expect(await db.repositories.releases.createProfile({ secretId, build: buildOther('todoist-cli'), audit })).toMatchObject({
          ok: false,
          error: { code: 'conflict' },
        });
        expect(await db.repositories.releases.listProfiles()).toEqual([]);
        expect((await db.repositories.releases.findProfile(profileId))?.profile.deletedAt).toBe(t1);
        expect(await db.repositories.releases.findProfile(missingId)).toBeNull();
        expect(await actions(db, 'release.profile_')).toEqual([
          ['release.profile_created', expect.objectContaining({ profileId, name: 'todoist-cli', configVersion: 1 })],
          ['release.profile_deleted', { profileId, name: 'todoist-cli', removedGrants: [] }],
        ]);
        await expect(db.repositories.auditEvents.verifyChain()).resolves.toMatchObject({ ok: true });
      } finally {
        await db.close();
      }
    }, 60_000);

    it('grants only to a connection-less, unrevoked, unexpired credential, and a lease only on a lease secret', async () => {
      const db = await openDb(encryptor);
      try {
        await seedDevices(db);
        await createProfile(db, profileId, 'todoist-cli');
        const put = (credentialId: string, grant: typeof leaseGrant | { mode: 'approval'; leaseSeconds: null; releasesPerDay: number } = leaseGrant, profile = profileId) =>
          db.repositories.releases.putGrant({ profileId: profile, credentialId, nowIso: t2, grant, audit });
        expect(await put(connectedId)).toMatchObject({ ok: false, error: { code: 'validation', details: { reason: 'credential_has_connection' } } });
        expect(await put(revokedDeviceId)).toMatchObject({ ok: false, error: { code: 'validation', details: { reason: 'credential_revoked' } } });
        expect(await put(expiredDeviceId)).toMatchObject({ ok: false, error: { code: 'validation', details: { reason: 'credential_expired' } } });
        expect(await put(missingId)).toMatchObject({ ok: false, error: { code: 'not_found' } });
        expect(await put(deviceId, leaseGrant, missingId)).toMatchObject({ ok: false, error: { code: 'not_found' } });
        expect(await db.repositories.releases.setReleaseMode({ secretId, releaseMode: 'approval', updatedAt: t1, auditEvent: modeChange, audit })).toMatchObject({ ok: true });
        expect(await put(deviceId)).toMatchObject({ ok: false, error: { code: 'validation', details: { reason: 'lease_not_admitted', releaseMode: 'approval' } } });
        const approval = await put(deviceId, { mode: 'approval', leaseSeconds: null, releasesPerDay: 5 });
        expect(approval).toMatchObject({ ok: true, value: { grant: { credentialId: deviceId, credentialName: 'device-a', mode: 'approval', releasesPerDay: 5, createdAt: t2 } } });
        expect(await actions(db, 'release.grant_')).toEqual([
          ['release.grant_added', { profileId, credentialId: deviceId, mode: 'approval', leaseSeconds: null, releasesPerDay: 5, previous: null }],
        ]);
        expect((await db.repositories.releases.credentialGrants()).map((grant) => [grant.credentialId, grant.profile, grant.mode])).toEqual([[deviceId, 'todoist-cli', 'approval']]);
        expect((await db.repositories.releases.findProfile(profileId))?.grants.map((grant) => grant.credentialName)).toEqual(['device-a']);
      } finally {
        await db.close();
      }
    }, 60_000);

    it('changes a grant in place, keeps a lease on a bucket change, ends it on a mode or length change, and re-adds a removed grant', async () => {
      const db = await openDb(encryptor);
      try {
        await seedDevices(db);
        await createProfile(db, profileId, 'todoist-cli');
        const put = (grant: { mode: 'approval' | 'lease'; leaseSeconds: number | null; releasesPerDay: number }) =>
          db.repositories.releases.putGrant({ profileId, credentialId: deviceId, nowIso: t2, grant, audit });
        expect((await put(leaseGrant)).ok).toBe(true);
        const before = (await db.repositories.auditEvents.list()).length;
        expect(await put(leaseGrant)).toMatchObject({ ok: true, value: { grant: { mode: 'lease', leaseSeconds: 3600 } } });
        expect(await db.repositories.auditEvents.list()).toHaveLength(before);

        await openLease(db, profileId, deviceId, t3);
        expect(await put({ ...leaseGrant, releasesPerDay: 9 })).toMatchObject({ ok: true, value: { grant: { releasesPerDay: 9, leaseUntil: t3, leaseConfigVersion: 1 } } });
        expect(await put({ ...leaseGrant, leaseSeconds: 600, releasesPerDay: 9 })).toMatchObject({ ok: true, value: { grant: { leaseSeconds: 600, leaseUntil: null, leaseConfigVersion: null } } });
        await openLease(db, profileId, deviceId, t3);
        expect(await put({ mode: 'approval', leaseSeconds: null, releasesPerDay: 9 })).toMatchObject({ ok: true, value: { grant: { mode: 'approval', leaseUntil: null } } });
        expect((await actions(db, 'release.lease_ended')).map(([, payload]) => payload)).toEqual([
          { profileId, credentialId: deviceId, leaseUntil: t3, cause: 'grant_changed' },
          { profileId, credentialId: deviceId, leaseUntil: t3, cause: 'grant_changed' },
        ]);
        expect((await actions(db, 'release.grant_added')).at(-1)).toEqual([
          'release.grant_added',
          { profileId, credentialId: deviceId, mode: 'approval', leaseSeconds: null, releasesPerDay: 9, previous: { mode: 'lease', leaseSeconds: 600, releasesPerDay: 9 } },
        ]);

        expect(await db.repositories.releases.removeGrant({ profileId, credentialId: deviceId, nowIso: t2, audit })).toMatchObject({ ok: true, value: { grant: { removedAt: t2 } } });
        expect(await db.repositories.releases.removeGrant({ profileId, credentialId: deviceId, nowIso: t2, audit })).toMatchObject({ ok: false, error: { code: 'not_found' } });
        expect(await db.repositories.releases.credentialGrants()).toEqual([]);
        expect(await put(leaseGrant)).toMatchObject({ ok: true, value: { grant: { mode: 'lease', removedAt: null, createdAt: t2 } } });
        expect((await actions(db, 'release.grant_added')).at(-1)?.[1]).toMatchObject({ previous: null });
      } finally {
        await db.close();
      }
    }, 60_000);

    it('ends a live lease on removal and on request, clears an expired one without an audit event, and refuses a missing grant', async () => {
      const db = await openDb(encryptor);
      try {
        await seedDevices(db);
        await createProfile(db, profileId, 'todoist-cli');
        for (const device of [deviceId, otherDeviceId]) {
          expect((await db.repositories.releases.putGrant({ profileId, credentialId: device, nowIso: t1, grant: leaseGrant, audit })).ok).toBe(true);
        }
        await openLease(db, profileId, deviceId, t3);
        await openLease(db, profileId, otherDeviceId, t1);
        expect(await db.repositories.releases.endLease({ profileId, credentialId: deviceId, nowIso: t2, audit })).toMatchObject({ ok: true, value: { grant: { leaseUntil: null } } });
        expect(await db.repositories.releases.endLease({ profileId, credentialId: otherDeviceId, nowIso: t2, audit })).toMatchObject({ ok: true, value: { grant: { leaseUntil: null } } });
        expect(await db.repositories.releases.endLease({ profileId, credentialId: deviceId, nowIso: t2, audit })).toMatchObject({ ok: true });
        await openLease(db, profileId, otherDeviceId, t3);
        expect((await db.repositories.releases.removeGrant({ profileId, credentialId: otherDeviceId, nowIso: t2, audit })).ok).toBe(true);
        expect(await actions(db, 'release.lease_ended')).toEqual([
          ['release.lease_ended', { profileId, credentialId: deviceId, leaseUntil: t3, cause: 'owner_ended' }],
          ['release.lease_ended', { profileId, credentialId: otherDeviceId, leaseUntil: t3, cause: 'grant_removed' }],
        ]);
        expect((await actions(db, 'release.grant_removed')).map(([, payload]) => payload)).toEqual([{ profileId, credentialId: otherDeviceId, cause: 'owner_removed' }]);
        expect(await db.repositories.releases.endLease({ profileId, credentialId: otherDeviceId, nowIso: t2, audit })).toMatchObject({ ok: false, error: { code: 'not_found' } });
        expect(await db.repositories.releases.endLease({ profileId: missingId, credentialId: deviceId, nowIso: t2, audit })).toMatchObject({ ok: false, error: { code: 'not_found' } });
        expect(await db.repositories.releases.removeGrant({ profileId: missingId, credentialId: deviceId, nowIso: t2, audit })).toMatchObject({ ok: false, error: { code: 'not_found' } });
      } finally {
        await db.close();
      }
    }, 60_000);

    it('bumps configVersion on a configuration change only, ends its leases and fails its approved releases', async () => {
      const db = await openDb(encryptor);
      try {
        await seedDevices(db);
        await createProfile(db, profileId, 'todoist-cli');
        expect((await db.repositories.releases.putGrant({ profileId, credentialId: deviceId, nowIso: t1, grant: leaseGrant, audit })).ok).toBe(true);
        await openLease(db, profileId, deviceId, t3);
        await insertRelease(db, releaseId, profileId, 'approved');
        await insertRelease(db, '00000000-0000-4000-8000-00000000e1a2', profileId, 'pending');
        const change = (description: string, executable: string) =>
          db.repositories.releases.changeProfile({
            profileId,
            nowIso: t2,
            change: (current) => ok({ description, config: { ...current.profile, command: { ...todoistCommand, executable } } }),
            audit,
          });

        const unchanged = await change('', '/usr/bin/todoist');
        expect(unchanged).toMatchObject({ ok: true, value: { profile: { configVersion: 1, updatedAt: t0 } } });
        expect(await actions(db, 'release.profile_changed')).toEqual([]);
        expect(await change('the todoist CLI', '/usr/bin/todoist')).toMatchObject({ ok: true, value: { profile: { configVersion: 1, description: 'the todoist CLI', updatedAt: t2 } } });
        expect(z.object({ rows: z.object({ lease_until: z.unknown() }).array() }).parse(await db.execute(sql`select lease_until from release_grants`)).rows[0]?.lease_until).not.toBeNull();
        expect(await actions(db, 'release.refused')).toEqual([]);

        expect(await change('the todoist CLI', '/opt/todoist')).toMatchObject({ ok: true, value: { profile: { configVersion: 2, command: { executable: '/opt/todoist' } } } });
        expect(await actions(db, 'release.lease_ended')).toEqual([['release.lease_ended', { profileId, credentialId: deviceId, leaseUntil: t3, cause: 'profile_changed' }]]);
        expect(await actions(db, 'release.refused')).toEqual([
          ['release.refused', { releaseId, profileId, credentialId: deviceId, refusal: { code: 'conflict', reason: 'release_profile_changed' } }],
        ]);
        expect((await db.repositories.releases.recentReleases({ profileId, limit: 5 })).map((release) => [release.id, release.status, release.refusal])).toEqual([
          ['00000000-0000-4000-8000-00000000e1a2', 'pending', null],
          [releaseId, 'refused', { code: 'conflict', reason: 'release_profile_changed' }],
        ]);
        expect((await actions(db, 'release.profile_changed')).map(([, payload]) => payload)).toMatchObject([
          { before: { configVersion: 1, description: '' }, after: { configVersion: 1, description: 'the todoist CLI' } },
          { after: { configVersion: 2 }, affectedCredentials: [deviceId] },
        ]);
        const refused = await db.repositories.releases.changeProfile({
          profileId,
          nowIso: t2,
          change: () => ({ ok: false, error: { code: 'validation', message: 'refused' } }),
          audit,
        });
        expect(refused).toMatchObject({ ok: false, error: { code: 'validation' } });
        expect(await db.repositories.releases.changeProfile({ profileId, nowIso: t2, change: keepConfig, audit })).toMatchObject({
          ok: true,
          value: { profile: { configVersion: 2, description: 'kept' } },
        });
        expect(await db.repositories.releases.changeProfile({ profileId: missingId, nowIso: t2, change: keepConfig, audit })).toMatchObject({
          ok: false,
          error: { code: 'not_found' },
        });
        const serialized = JSON.stringify(await db.repositories.auditEvents.list());
        expect(serialized).not.toContain(value.value);
        await expect(db.repositories.auditEvents.verifyChain()).resolves.toMatchObject({ ok: true });
      } finally {
        await db.close();
      }
    }, 60_000);

    it('soft-deletes a profile: removes every grant, ends its leases, fails its approved releases and refuses later changes', async () => {
      const db = await openDb(encryptor);
      try {
        await seedDevices(db);
        await createProfile(db, profileId, 'todoist-cli');
        for (const device of [deviceId, otherDeviceId]) {
          expect((await db.repositories.releases.putGrant({ profileId, credentialId: device, nowIso: t1, grant: leaseGrant, audit })).ok).toBe(true);
        }
        await openLease(db, profileId, deviceId, t3);
        await insertRelease(db, releaseId, profileId, 'approved');
        const deleted = await db.repositories.releases.deleteProfile({ profileId, nowIso: t2, audit });
        expect(deleted).toMatchObject({ ok: true, value: { view: { profile: { deletedAt: t2 }, grants: [] } } });
        expect(deleted).toMatchObject({ ok: true, value: { removed: [{ credentialId: deviceId }, { credentialId: otherDeviceId }] } });
        expect(leaseRows.parse(await db.execute(sql`select lease_until, lease_config_version, removed_at from release_grants order by credential_id`)).rows).toMatchObject([
          { lease_until: null, lease_config_version: null },
          { lease_until: null, lease_config_version: null },
        ]);
        expect(leaseRows.parse(await db.execute(sql`select lease_until, lease_config_version, removed_at from release_grants`)).rows.every((row) => row.removed_at !== null)).toBe(true);
        expect((await actions(db, 'release.')).map(([action]) => action)).toEqual([
          'release.profile_created',
          'release.grant_added',
          'release.grant_added',
          'release.lease_ended',
          'release.grant_removed',
          'release.grant_removed',
          'release.refused',
          'release.profile_deleted',
        ]);
        expect(await db.repositories.releases.credentialGrants()).toEqual([]);
        expect(await db.repositories.releases.deleteProfile({ profileId, nowIso: t2, audit })).toMatchObject({ ok: false, error: { code: 'not_found' } });
        expect(await db.repositories.releases.putGrant({ profileId, credentialId: deviceId, nowIso: t2, grant: leaseGrant, audit })).toMatchObject({
          ok: false,
          error: { code: 'not_found' },
        });
        expect(await db.repositories.releases.changeProfile({ profileId, nowIso: t2, change: keepConfig, audit })).toMatchObject({ ok: false, error: { code: 'not_found' } });
      } finally {
        await db.close();
      }
    }, 60_000);

    it('refuses a grant on a profile whose secret was revoked', async () => {
      const db = await openDb(encryptor);
      try {
        await seedDevices(db);
        await createProfile(db, profileId, 'todoist-cli');
        expect(await db.repositories.secrets.revoke({ secretId, nowIso: t1, auditEvent: () => ownerEvent('secret.revoked', {}, { secretId }) })).toMatchObject({ ok: true });
        expect(await db.repositories.releases.putGrant({ profileId, credentialId: deviceId, nowIso: t2, grant: leaseGrant, audit })).toMatchObject({
          ok: false,
          error: { code: 'conflict', details: { reason: 'secret_revoked' } },
        });
      } finally {
        await db.close();
      }
    }, 60_000);
  });
};

const t4 = '2026-11-20T12:00:00.000Z';

const lifecycleDeps = (db: DbHandle, nowIso: () => string, notified: unknown[] = []) => ({
  releases: db.repositories.releases,
  ids: { nextId: nextAuditId },
  clock: { nowIso },
  hasher: sha256Hasher,
  killSwitch: 'off' as const,
  releaseEnabled: true,
  releaseLifecycle: { pendingSeconds: 600, collectSeconds: 120, maxPending: 5 },
  releaseLimits: { maxLeaseSeconds: 28_800 },
  notifier: {
    enqueue: (event: unknown) => {
      notified.push(event);
      return Promise.resolve(null);
    },
  },
});

const releaseClaim: ReleaseRequestInput['claim'] = { freeArgs: [], hostname: 'node-exec', cwd: '/home/user', cliVersion: '0.1.0', subcommand: 'print' };

const deviceActor = { actor: { kind: 'agent', credential: credential(deviceId, 'device-a') } } as const;

const ownerActor = { actor: { kind: 'owner', authId: null } } as const;

const printProfile = (): ReleaseProfile => ({ ...profileRecord(profileId, 'todoist-print'), target: { kind: 'stdout' }, command: null });

const seedPrintGrant = async (db: DbHandle, grant: { mode: 'approval' | 'lease'; leaseSeconds: number | null; releasesPerDay: number }): Promise<void> => {
  await seedDevices(db);
  expect(await db.repositories.releases.createProfile({ secretId, build: () => ok(printProfile()), audit })).toMatchObject({ ok: true });
  expect(await db.repositories.releases.putGrant({ profileId, credentialId: deviceId, nowIso: t0, grant, audit })).toMatchObject({ ok: true });
};

const requested = async (db: DbHandle, nowIso: string): Promise<string> => {
  const result = await requestRelease(lifecycleDeps(db, () => nowIso), deviceActor, { profile: 'todoist-print', claim: releaseClaim }, '127.0.0.1');
  if (!result.ok) throw new Error(result.error.message);
  return result.value.id;
};

const approved = async (db: DbHandle, id: string, nowIso: string, openLease?: boolean): Promise<void> => {
  const shown = await getRelease(lifecycleDeps(db, () => nowIso), ownerActor, id);
  if (!shown.ok) throw new Error(shown.error.message);
  const result = await approveRelease(lifecycleDeps(db, () => nowIso), ownerActor, id, {
    expectedReleaseHash: shown.value.release.bindingHash,
    ...(openLease === undefined ? {} : { openLease }),
  });
  expect(result).toMatchObject({ ok: true });
};

const statusOf = async (db: DbHandle, id: string) => (await db.repositories.releases.findRelease(id))?.release;

export const releaseLifecycleRepositorySuite = (driver: string, openDb: OpenLedgerDb): void => {
  describe(`release lifecycle on ${driver}`, () => {
    it('requests, approves and collects the decrypted current value once, consuming the grant bucket and marking the secret used', async () => {
      const db = await openDb(encryptor);
      try {
        await seedPrintGrant(db, { mode: 'approval', leaseSeconds: null, releasesPerDay: 2 });
        const notified: unknown[] = [];
        const result = await requestRelease(lifecycleDeps(db, () => t1, notified), deviceActor, { profile: 'todoist-print', claim: releaseClaim, clientRef: 'one' }, '127.0.0.1');
        expect(result).toMatchObject({ ok: true, value: { status: 'pending', clientRef: 'one' } });
        const id = result.ok ? result.value.id : '';
        expect(notified).toEqual([{ event: 'release.awaiting_approval', releaseId: id, profileId, credentialId: deviceId }]);
        expect(await requestRelease(lifecycleDeps(db, () => t1), deviceActor, { profile: 'todoist-print', claim: releaseClaim, clientRef: 'one' }, '127.0.0.1')).toMatchObject({
          ok: true,
          value: { id },
        });
        await approved(db, id, t1);
        const collected = await collectRelease(lifecycleDeps(db, () => t1), deviceActor, id);
        expect(collected).toMatchObject({ ok: true, value: { value, secret: { version: 1 }, release: { status: 'collected', secretVersion: 1 } } });
        expect((await db.repositories.secrets.findById(secretId))?.secret.lastUsedAt).toBe(t1);
        const counters = z.object({ rows: z.object({ count: z.number(), bucket: z.string() }).array() }).parse(
          await db.execute(sql`select count, bucket from rate_limit_counters where bucket = 'release_grant_per_day'`),
        );
        expect(counters.rows).toEqual([{ count: 1, bucket: 'release_grant_per_day' }]);
        expect(await collectRelease(lifecycleDeps(db, () => t1), deviceActor, id)).toMatchObject({ ok: false, error: { details: { reason: 'already_collected' } } });
        const uncollected = await requested(db, t1);
        expect(await db.repositories.releases.report({ releaseId: uncollected, credentialId: deviceId, report: { exitCode: 0, signal: null, durationMs: 1 }, audit })).toMatchObject({
          ok: false,
          error: { code: 'conflict', details: { reason: 'release_not_collected' } },
        });
        const bare = await requested(db, t1);
        await approved(db, bare, t1);
        expect(
          await db.repositories.releases.collect({ releaseId: bare, credentialId: deviceId, clock: { nowIso: () => t1 }, verdict: () => ({ kind: 'refuse', error: forbidden('refused') }), audit: () => audit, systemAudit: () => audit }),
        ).toMatchObject({ ok: false });
        expect((await statusOf(db, bare))?.refusal).toEqual({ code: 'forbidden', reason: 'forbidden' });
        expect(
          await db.repositories.releases.report({ releaseId: id, credentialId: otherDeviceId, report: { exitCode: 0, signal: null, durationMs: 1 }, audit }),
        ).toMatchObject({ ok: false, error: { code: 'not_found' } });
        expect(await db.repositories.releases.findRelease('00000000-0000-4000-8000-0000000000ff')).toBeNull();
        expect((await db.repositories.releases.listReleases({ credentialId: deviceId, profileId, status: 'collected', limit: 10 })).map((entry) => entry.release.id)).toEqual([id]);
        expect(await db.repositories.releases.grantedProfiles(deviceId)).toMatchObject([{ profile: { name: 'todoist-print' }, secret: { pool: 'apis', name: 'todoist' }, grant: { mode: 'approval' } }]);
        expect(await db.repositories.releases.grantedProfiles(otherDeviceId)).toEqual([]);
      } finally {
        await db.close();
      }
    }, 60_000);

    it('refuses the collect when the current version was destroyed after the approval, and keeps the state when only the read fails', async () => {
      const db = await openDb(encryptor);
      try {
        await seedPrintGrant(db, { mode: 'approval', leaseSeconds: null, releasesPerDay: 5 });
        const destroyed = await requested(db, t1);
        const unread = await requested(db, t1);
        await approved(db, destroyed, t1);
        await approved(db, unread, t1);
        await db.execute(sql`update secret_versions set value_cipher = null, destroyed_at = ${t1} where secret_id = ${secretId}`);
        expect(await collectRelease(lifecycleDeps(db, () => t1), deviceActor, destroyed)).toMatchObject({
          ok: false,
          error: { code: 'forbidden', details: { reason: 'secret_no_usable_version' } },
        });
        expect(await statusOf(db, destroyed)).toMatchObject({ status: 'refused', refusal: { code: 'forbidden', reason: 'secret_no_usable_version' } });
        const forced = await db.repositories.releases.collect({
          releaseId: unread,
          credentialId: deviceId,
          clock: { nowIso: () => t1 },
          verdict: () => ({ kind: 'collect' }),
          audit: () => audit,
          systemAudit: () => audit,
        });
        expect(forced).toMatchObject({ ok: false, error: { details: { reason: 'secret_no_usable_version' } } });
        expect((await statusOf(db, unread))?.status).toBe('approved');
      } finally {
        await db.close();
      }
    }, 60_000);

    it('fails the collect without a state change when the stored value cannot be read for its version', async () => {
      const db = await openDb(encryptor);
      try {
        await seedPrintGrant(db, { mode: 'approval', leaseSeconds: null, releasesPerDay: 5 });
        const id = await requested(db, t1);
        await approved(db, id, t1);
        await db.repositories.secrets.rotate({
          secretId,
          value: { kind: 'token', value: 'planted-release-repo-ROTATED-89ab' },
          graceSeconds: 3600,
          nowIso: t1,
          auditEvent: () => ownerEvent('secret.rotated', {}, { secretId }),
        });
        await db.execute(sql`update secret_versions set value_cipher = (select value_cipher from secret_versions where secret_id = ${secretId} and version = 1) where secret_id = ${secretId} and version = 2`);
        expect(await collectRelease(lifecycleDeps(db, () => t1), deviceActor, id)).toMatchObject({ ok: false, error: { code: 'internal' } });
        expect((await statusOf(db, id))?.status).toBe('approved');
        expect(await actions(db, 'release.collected')).toEqual([]);
      } finally {
        await db.close();
      }
    }, 60_000);

    it('sweeps overdue pending and approved releases and lapsed leases with system events, and ends the leases of a credential', async () => {
      const db = await openDb(encryptor);
      try {
        await seedPrintGrant(db, { mode: 'lease', leaseSeconds: 3600, releasesPerDay: 9 });
        const pending = await requested(db, t0);
        const opener = await requested(db, t0);
        await approved(db, opener, t0);
        const leased = await requested(db, t0);
        expect((await statusOf(db, leased))?.decidedBy).toBe('lease');
        const system: ReleaseAuditFactory = (event) => ({ id: nextAuditId(), at: t2, actor: { kind: 'system' }, callKind: null, ...event });
        expect([await db.repositories.releases.countCollectOverdue(t0), await db.repositories.releases.countCollectOverdue(t2)]).toEqual([0, 2]);
        expect(await db.repositories.releases.sweepReleases({ nowIso: t2, systemAudit: system })).toEqual({ expired: 1, collectExpired: 2, leasesEnded: 1 });
        expect(await db.repositories.releases.countCollectOverdue(t2)).toBe(0);
        expect([(await statusOf(db, pending))?.status, (await statusOf(db, opener))?.status, (await statusOf(db, leased))?.status]).toEqual(['expired', 'collect_expired', 'collect_expired']);
        expect((await actions(db, 'release.lease_ended')).map(([, payload]) => payload)).toEqual([{ profileId, credentialId: deviceId, leaseUntil: t1, cause: 'expired' }]);
        expect(await db.repositories.releases.sweepReleases({ nowIso: t2, systemAudit: system })).toEqual({ expired: 0, collectExpired: 0, leasesEnded: 0 });

        await approved(db, await requested(db, t3), t3);
        expect(await db.repositories.releases.endCredentialLeases({ credentialId: deviceId, nowIso: t3, audit })).toBe(1);
        expect(await db.repositories.releases.endCredentialLeases({ credentialId: deviceId, nowIso: t3, audit })).toBe(0);
        await approved(db, await requested(db, t3), t3);
        expect(await db.repositories.releases.endCredentialLeases({ credentialId: deviceId, nowIso: t4, audit })).toBe(0);
      } finally {
        await db.close();
      }
    }, 60_000);

    it.each([
      ['the grant', (db: DbHandle) => db.repositories.releases.removeGrant({ profileId, credentialId: deviceId, nowIso: t1, audit }), (db: DbHandle) => db.repositories.releases.putGrant({ profileId, credentialId: deviceId, nowIso: t1, grant: { mode: 'approval', leaseSeconds: null, releasesPerDay: 5 }, audit }), 'release_not_granted'],
      ['the release mode', (db: DbHandle) => db.repositories.releases.setReleaseMode({ secretId, releaseMode: 'off', updatedAt: t1, auditEvent: modeChange, audit }), (db: DbHandle) => db.repositories.releases.setReleaseMode({ secretId, releaseMode: 'lease', updatedAt: t1, auditEvent: modeChange, audit }), 'release_disabled'],
    ] as const)('leaves no collectable release when %s is turned off and on again between the approval and the collect (N-7)', async (_switch, off, on, reason) => {
      const db = await openDb(encryptor);
      try {
        await seedPrintGrant(db, { mode: 'approval', leaseSeconds: null, releasesPerDay: 5 });
        const id = await requested(db, t1);
        await approved(db, id, t1);
        expect(await off(db)).toMatchObject({ ok: true });
        expect(await on(db)).toMatchObject({ ok: true });
        expect(await collectRelease(lifecycleDeps(db, () => t1), deviceActor, id)).toMatchObject({ ok: false, error: { code: 'forbidden', details: { reason } } });
        expect(await statusOf(db, id)).toMatchObject({ status: 'refused', refusal: { code: 'forbidden', reason } });
        expect((await actions(db, 'release.refused')).map(([, payload]) => payload)).toEqual([{ releaseId: id, profileId, credentialId: deviceId, refusal: { code: 'forbidden', reason } }]);
        expect(await actions(db, 'release.collected')).toEqual([]);
      } finally {
        await db.close();
      }
    }, 60_000);

    it('purges the claim and report of a settled release past retention and keeps the row, its status, its audit events and every unsettled release (N-5)', async () => {
      const db = await openDb(encryptor);
      try {
        await seedPrintGrant(db, { mode: 'approval', leaseSeconds: null, releasesPerDay: 9 });
        const report = { exitCode: 0, signal: null, durationMs: 7 };
        const collect = async (id: string, nowIso: string) => {
          await approved(db, id, nowIso);
          expect(await collectRelease(lifecycleDeps(db, () => nowIso), deviceActor, id)).toMatchObject({ ok: true });
          expect(await db.repositories.releases.report({ releaseId: id, credentialId: deviceId, report, audit })).toMatchObject({ ok: true });
        };
        const collected = await requested(db, t0);
        await collect(collected, t0);
        const expired = await requested(db, t0);
        const system: ReleaseAuditFactory = (event) => ({ id: nextAuditId(), at: t2, actor: { kind: 'system' }, callKind: null, ...event });
        expect(await db.repositories.releases.sweepReleases({ nowIso: t2, systemAudit: system })).toMatchObject({ expired: 1 });
        const pending = await requested(db, t0);
        const waiting = await requested(db, t0);
        await approved(db, waiting, t0);
        const recent = '2026-11-22T06:00:00.000Z';
        const fresh = await requested(db, recent);
        await collect(fresh, recent);
        const settled = [collected, expired];
        const kept = [pending, waiting, fresh];
        const rowsBefore = new Map(await Promise.all([...settled, ...kept].map(async (id) => [id, await statusOf(db, id)] as const)));
        const eventsBefore = await db.repositories.auditEvents.list();

        const retention = { ledgerRetentionDays: 1, maintenance: db.repositories.maintenance };
        expect(await sweepLedgerRetention(retention, '2026-11-22T12:00:00.000Z')).toMatchObject({ releasePayloads: settled.length });

        for (const id of settled) {
          expect(await statusOf(db, id)).toEqual({ ...rowsBefore.get(id), claim: null, report: null });
          const owner = await getRelease(lifecycleDeps(db, () => t4), ownerActor, id);
          expect(owner).toMatchObject({ ok: true, value: { release: { id, claim: null, report: null } } });
          const agent = await getRelease(lifecycleDeps(db, () => t4), deviceActor, id);
          expect(agent).toMatchObject({ ok: true, value: { release: { id, claim: null, report: null } } });
        }
        expect((await statusOf(db, collected))?.status).toBe('collected');
        expect((await statusOf(db, expired))?.status).toBe('expired');
        const listed = await db.repositories.releases.listReleases({ credentialId: deviceId, profileId, status: undefined, limit: 10 });
        expect(listed.filter((entry) => settled.includes(entry.release.id)).map((entry) => [entry.release.claim, entry.release.report])).toEqual([
          [null, null],
          [null, null],
        ]);
        for (const id of kept) expect(await statusOf(db, id)).toEqual(rowsBefore.get(id));
        expect(rowsBefore.get(fresh)).toMatchObject({ claim: releaseClaim, report });
        expect(await db.repositories.auditEvents.list()).toEqual(eventsBefore);
        await expect(db.repositories.auditEvents.verifyChain()).resolves.toMatchObject({ ok: true });

        expect(await db.repositories.releases.report({ releaseId: collected, credentialId: deviceId, report, audit })).toMatchObject({
          ok: false,
          error: { code: 'conflict', details: { reason: 'release_purged' } },
        });
        expect(await statusOf(db, collected)).toMatchObject({ report: null });
        expect(await sweepLedgerRetention(retention, '2026-11-22T12:00:00.000Z')).not.toHaveProperty('releasePayloads');
      } finally {
        await db.close();
      }
    }, 60_000);

    it('ends the leases of a secret on rotation only when the caller audits them, and fails releases the lowered mode no longer admits', async () => {
      const db = await openDb(encryptor);
      try {
        await seedPrintGrant(db, { mode: 'lease', leaseSeconds: 3600, releasesPerDay: 9 });
        await approved(db, await requested(db, t0), t0);
        const rotated = await db.repositories.secrets.rotate({
          secretId,
          value: { kind: 'token', value: 'planted-release-repo-ROTATED-0123' },
          graceSeconds: 0,
          nowIso: t0,
          auditEvent: () => ownerEvent('secret.rotated', {}, { secretId }),
        });
        expect(rotated).toMatchObject({ ok: true });
        expect((await statusOf(db, await requested(db, t0)))?.decidedBy).toBe('lease');
        await db.repositories.secrets.rotate({
          secretId,
          value: { kind: 'token', value: 'planted-release-repo-ROTATED-4567' },
          graceSeconds: 0,
          nowIso: t0,
          auditEvent: () => ownerEvent('secret.rotated', {}, { secretId }),
          leaseAudit: audit,
        });
        expect((await actions(db, 'release.lease_ended')).map(([, payload]) => payload)).toEqual([{ profileId, credentialId: deviceId, leaseUntil: t1, cause: 'secret_rotated' }]);
        const pending = await requested(db, t0);
        expect((await statusOf(db, pending))?.status).toBe('pending');
        await approved(db, pending, t0);
        const leased = await requested(db, t0);
        await db.repositories.releases.endLease({ profileId, credentialId: deviceId, nowIso: t0, audit });
        const ownerApproved = await requested(db, t0);
        await approved(db, ownerApproved, t0, false);
        const waiting = await requested(db, t0);
        expect(await db.repositories.releases.setReleaseMode({ secretId, releaseMode: 'approval', updatedAt: t0, auditEvent: modeChange, audit })).toMatchObject({ ok: true });
        expect([(await statusOf(db, leased))?.refusal, (await statusOf(db, ownerApproved))?.status, (await statusOf(db, waiting))?.status]).toEqual([
          { code: 'forbidden', reason: 'release_mode_not_admitted' },
          'approved',
          'pending',
        ]);
        expect(await db.repositories.releases.setReleaseMode({ secretId, releaseMode: 'off', updatedAt: t0, auditEvent: modeChange, audit })).toMatchObject({ ok: true });
        expect([(await statusOf(db, ownerApproved))?.refusal, (await statusOf(db, waiting))?.refusal]).toEqual([
          { code: 'forbidden', reason: 'release_disabled' },
          { code: 'forbidden', reason: 'release_disabled' },
        ]);
      } finally {
        await db.close();
      }
    }, 60_000);
  });
};
