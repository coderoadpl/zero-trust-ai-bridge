import { createHash } from 'node:crypto';

import { and, asc, desc, eq, gt, inArray, isNotNull, isNull, lt, lte, not, or, sql, type SQL } from 'drizzle-orm';
import type { NodePgDatabase } from 'drizzle-orm/node-postgres';
import type { PgliteDatabase } from 'drizzle-orm/pglite';
import { z } from 'zod';

import {
  canonicalize,
  conflict,
  forbidden,
  isoPlusSeconds,
  jsonValueSchema,
  err,
  notFound,
  ok,
  releaseStatusEvent,
  ReleaseGrantSchema,
  ReleaseProfileSchema,
  SecretReleaseSchema,
  validation,
  type AppError,
  type JsonValue,
  type ReleaseGrant,
  type ReleaseProfile,
  type SecretRelease,
  type StatusEvent,
} from '#core/domain/index.js';
import type {
  AuditAppendInput,
  AuditEventPlaintext,
  EncryptorPort,
  LedgerRepositories,
  ReleaseAuditFactory,
  ReleaseGrantView,
  ReleaseLeaseEndCause,
  ReleaseProfileView,
  ReleaseSecretFacts,
  ReleaseSecretState,
  ReleaseView,
  StatusEventPublisher,
} from '#core/server/index.js';

import * as schema from './schema.js';
import { decryptSecretValue } from './secret-values.js';
import { afterCommit, noStatusEvents } from './status-events.js';

type ReleaseDb = PgliteDatabase<typeof schema> | NodePgDatabase<typeof schema>;
type AppendAudit = (tx: ReleaseDb, event: AuditAppendInput) => Promise<AuditEventPlaintext>;
type ReleaseRepository = LedgerRepositories['releases'];
type ProfileRow = typeof schema.releaseProfiles.$inferSelect;
type GrantRow = typeof schema.releaseGrants.$inferSelect;
type ReleaseRow = typeof schema.secretReleases.$inferSelect;

const requiredRow = <Row>(rows: readonly Row[]): Row => z.tuple([z.custom<Row>()]).parse(rows)[0];

const iso = (value: string): string => new Date(value).toISOString();

const nullableIso = (value: string | null): string | null => (value === null ? null : iso(value));

const profileFromRow = (row: ProfileRow): ReleaseProfile =>
  ReleaseProfileSchema.parse({ ...row, createdAt: iso(row.createdAt), updatedAt: iso(row.updatedAt), deletedAt: nullableIso(row.deletedAt) });

const grantFromRow = (row: GrantRow): ReleaseGrant =>
  ReleaseGrantSchema.parse({
    ...row,
    leaseUntil: nullableIso(row.leaseUntil),
    leaseOpenedAt: nullableIso(row.leaseOpenedAt),
    createdAt: iso(row.createdAt),
    removedAt: nullableIso(row.removedAt),
  });

const releaseFromRow = (row: ReleaseRow): SecretRelease =>
  SecretReleaseSchema.parse({
    ...row,
    createdAt: iso(row.createdAt),
    decidedAt: nullableIso(row.decidedAt),
    collectableUntil: nullableIso(row.collectableUntil),
    collectedAt: nullableIso(row.collectedAt),
    expiresAt: nullableIso(row.expiresAt),
  });

const toJson = (value: unknown): JsonValue => jsonValueSchema.parse(JSON.parse(JSON.stringify(value)));

const profileNotFound = (): AppError => notFound('Release profile not found');

const grantNotFound = (): AppError => notFound('Release grant not found');

const grantSubject = (profile: Pick<ReleaseProfile, 'id' | 'secretId'>, credentialId: string) => ({ profileId: profile.id, credentialId, secretId: profile.secretId });

const configJson = (profile: Pick<ReleaseProfile, 'target' | 'command' | 'argvAcknowledged'>): string =>
  canonicalize(toJson({ target: profile.target, command: profile.command, argvAcknowledged: profile.argvAcknowledged }));

const grantJson = (grant: ReleaseGrant) => ({
  mode: grant.mode,
  leaseSeconds: grant.leaseSeconds,
  releasesPerDay: grant.releasesPerDay,
});


type ReleaseRefusal = NonNullable<SecretRelease['refusal']>;

interface ReleaseLockKeys {
  profileId: string;
  credentialId: string;
  secretId: string;
}

const releaseSubject = (release: Pick<ReleaseRow, 'id' | 'profileId' | 'credentialId' | 'secretId'>) => ({
  releaseId: release.id,
  profileId: release.profileId,
  credentialId: release.credentialId,
  secretId: release.secretId,
});

const noLease = { leaseUntil: null, leaseConfigVersion: null, leaseOpenedAt: null } as const;

const endLeaseWithin = async (
  tx: ReleaseDb,
  appendAudit: AppendAudit,
  input: { profile: Pick<ReleaseProfile, 'id' | 'secretId'>; grant: ReleaseGrant; nowIso: string; cause: ReleaseLeaseEndCause; audit: ReleaseAuditFactory },
): Promise<boolean> => {
  const { profile, grant, nowIso, cause, audit } = input;
  if (grant.leaseUntil === null) return false;
  await tx
    .update(schema.releaseGrants)
    .set(noLease)
    .where(and(eq(schema.releaseGrants.profileId, grant.profileId), eq(schema.releaseGrants.credentialId, grant.credentialId)));
  if (Date.parse(grant.leaseUntil) <= Date.parse(nowIso)) return false;
  await appendAudit(
    tx,
    audit({
      action: 'release.lease_ended',
      subject: grantSubject(profile, grant.credentialId),
      payload: { profileId: profile.id, credentialId: grant.credentialId, leaseUntil: grant.leaseUntil, cause },
    }),
  );
  return true;
};

const releaseChanged = (changed: StatusEvent[], row: ReleaseRow): ReleaseRow => {
  changed.push(releaseStatusEvent(releaseFromRow(row)));
  return row;
};

const failReleasesWithin = async (
  tx: ReleaseDb,
  appendAudit: AppendAudit,
  input: { where: SQL | undefined; refusal: ReleaseRefusal; audit: ReleaseAuditFactory; changed: StatusEvent[] },
): Promise<number> => {
  const failed = await tx.update(schema.secretReleases).set({ status: 'refused', refusal: input.refusal }).where(input.where).returning();
  for (const release of failed) {
    releaseChanged(input.changed, release);
    await appendAudit(
      tx,
      input.audit({
        action: 'release.refused',
        subject: releaseSubject(release),
        payload: { releaseId: release.id, profileId: release.profileId, credentialId: release.credentialId, refusal: input.refusal },
      }),
    );
  }
  return failed.length;
};

const leasedGrantsWhere = async (tx: ReleaseDb, where: SQL | undefined) =>
  (
    await tx
      .select({ grant: schema.releaseGrants, profileId: schema.releaseProfiles.id, secretId: schema.releaseProfiles.secretId })
      .from(schema.releaseGrants)
      .innerJoin(schema.releaseProfiles, eq(schema.releaseProfiles.id, schema.releaseGrants.profileId))
      .where(and(isNotNull(schema.releaseGrants.leaseUntil), where))
      .orderBy(asc(schema.releaseGrants.profileId), asc(schema.releaseGrants.credentialId))
      .for('update', { of: schema.releaseGrants })
  ).map((row) => ({ profile: { id: row.profileId, secretId: row.secretId }, grant: grantFromRow(row.grant) }));

const releasesInFlight = inArray(schema.secretReleases.status, ['pending', 'approved']);

export const purgeSettledReleasePayloadsWithin = async (tx: ReleaseDb, purgeBeforeIso: string): Promise<number> => {
  const purgeable = and(
    not(releasesInFlight),
    sql`greatest(${schema.secretReleases.createdAt}, ${schema.secretReleases.decidedAt}, ${schema.secretReleases.collectedAt}) < ${purgeBeforeIso}`,
    or(isNotNull(schema.secretReleases.claim), isNotNull(schema.secretReleases.report)),
  );
  const ids = (await tx.select({ id: schema.secretReleases.id }).from(schema.secretReleases).where(purgeable).orderBy(asc(schema.secretReleases.id)).for('update')).map(
    (row) => row.id,
  );
  if (ids.length === 0) return 0;
  await tx.update(schema.secretReleases).set({ claim: null, report: null }).where(inArray(schema.secretReleases.id, ids));
  return ids.length;
};

type DependentScope = { secretId: string } | { profileId: string; credentialId?: string };

export const lockReleaseDependentsWithin = async (tx: ReleaseDb, scope: DependentScope): Promise<void> => {
  const ofCredential = (column: typeof schema.releaseGrants.credentialId | typeof schema.secretReleases.credentialId) =>
    'credentialId' in scope ? eq(column, scope.credentialId) : undefined;
  await tx
    .select({ profileId: schema.releaseGrants.profileId })
    .from(schema.releaseGrants)
    .innerJoin(schema.releaseProfiles, eq(schema.releaseProfiles.id, schema.releaseGrants.profileId))
    .where(and('secretId' in scope ? eq(schema.releaseProfiles.secretId, scope.secretId) : eq(schema.releaseProfiles.id, scope.profileId), ofCredential(schema.releaseGrants.credentialId)))
    .orderBy(asc(schema.releaseGrants.profileId), asc(schema.releaseGrants.credentialId))
    .for('update', { of: schema.releaseGrants });
  await tx
    .select({ id: schema.secretReleases.id })
    .from(schema.secretReleases)
    .where(
      and(
        'secretId' in scope ? eq(schema.secretReleases.secretId, scope.secretId) : eq(schema.secretReleases.profileId, scope.profileId),
        ofCredential(schema.secretReleases.credentialId),
        releasesInFlight,
      ),
    )
    .orderBy(asc(schema.secretReleases.id))
    .for('update');
};

export const endSecretLeasesWithin = async (
  tx: ReleaseDb,
  appendAudit: AppendAudit,
  input: { secretId: string; nowIso: string; cause: ReleaseLeaseEndCause; audit: ReleaseAuditFactory },
): Promise<void> => {
  for (const leased of await leasedGrantsWhere(tx, eq(schema.releaseProfiles.secretId, input.secretId))) {
    await endLeaseWithin(tx, appendAudit, { ...leased, nowIso: input.nowIso, cause: input.cause, audit: input.audit });
  }
};

const RELEASE_BUCKET = 'release_grant_per_day';

const grantBucketKey = (profileId: string, credentialId: string): string => {
  const hex = createHash('sha256').update(`release-grant:${profileId}:${credentialId}`).digest('hex');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-4${hex.slice(13, 16)}-8${hex.slice(17, 20)}-${hex.slice(20, 32)}`;
};

const dayWindow = (nowIso: string): string => {
  const date = new Date(nowIso);
  date.setUTCHours(0, 0, 0, 0);
  return date.toISOString();
};

const grantBucketWhere = (profileId: string, credentialId: string, nowIso: string): SQL | undefined =>
  and(
    eq(schema.rateLimitCounters.credentialId, grantBucketKey(profileId, credentialId)),
    eq(schema.rateLimitCounters.bucket, RELEASE_BUCKET),
    eq(schema.rateLimitCounters.windowStart, dayWindow(nowIso)),
  );

const usedTodayWithin = async (tx: ReleaseDb, profileId: string, credentialId: string, nowIso: string): Promise<number> =>
  (await tx.select({ count: schema.rateLimitCounters.count }).from(schema.rateLimitCounters).where(grantBucketWhere(profileId, credentialId, nowIso)))[0]?.count ?? 0;

const refusalOf = (error: AppError): ReleaseRefusal => ({
  code: error.code,
  reason: z.object({ reason: z.string().min(1).max(64) }).safeParse(error.details).data?.reason ?? error.code,
});

const releaseNotFound = (): AppError => notFound('Release not found');

const notGranted = (): AppError => forbidden('Release profile is not granted to this credential', { reason: 'release_not_granted' });

const notPending = (status: SecretRelease['status']): AppError => conflict('Release is not pending', { reason: 'release_not_pending', status });

export const createReleaseRepository = (db: ReleaseDb, appendAudit: AppendAudit, encryptor: EncryptorPort, events: StatusEventPublisher = noStatusEvents): ReleaseRepository => {
  const committed = <Output>(run: (tx: ReleaseDb, changed: StatusEvent[]) => Promise<Output>): Promise<Output> =>
    afterCommit(events, (changed) => db.transaction((tx) => run(tx, changed)));

  const lockedSecretRows = async (tx: ReleaseDb, secretId: string): Promise<ReleaseSecretFacts[]> =>
    (
      await tx
        .select({
          id: schema.secrets.id,
          pool: schema.secretPools.name,
          name: schema.secrets.name,
          placement: schema.secrets.placement,
          releaseMode: schema.secrets.releaseMode,
          revokedAt: schema.secrets.revokedAt,
        })
        .from(schema.secrets)
        .innerJoin(schema.secretPools, eq(schema.secretPools.id, schema.secrets.poolId))
        .where(eq(schema.secrets.id, secretId))
        .for('update', { of: schema.secrets })
    ).map((row) => ({ ...row, revokedAt: nullableIso(row.revokedAt) }));

  const activeGrants = async (tx: ReleaseDb, profileIds: readonly string[]): Promise<readonly ReleaseGrantView[]> => {
    if (profileIds.length === 0) return [];
    const rows = await tx
      .select({ grant: schema.releaseGrants, credentialName: schema.credentials.name })
      .from(schema.releaseGrants)
      .innerJoin(schema.credentials, eq(schema.credentials.id, schema.releaseGrants.credentialId))
      .where(and(inArray(schema.releaseGrants.profileId, [...profileIds]), isNull(schema.releaseGrants.removedAt)))
      .orderBy(asc(schema.credentials.name), asc(schema.releaseGrants.credentialId));
    return rows.map((row) => ({ ...grantFromRow(row.grant), credentialName: row.credentialName }));
  };

  const views = async (tx: ReleaseDb, where: SQL | undefined): Promise<ReleaseProfileView[]> => {
    const rows = await tx
      .select({ profile: schema.releaseProfiles, pool: schema.secretPools.name, secretName: schema.secrets.name })
      .from(schema.releaseProfiles)
      .innerJoin(schema.secrets, eq(schema.secrets.id, schema.releaseProfiles.secretId))
      .innerJoin(schema.secretPools, eq(schema.secretPools.id, schema.secrets.poolId))
      .where(where)
      .orderBy(asc(schema.releaseProfiles.name));
    const grants = await activeGrants(
      tx,
      rows.map((row) => row.profile.id),
    );
    return rows.map((row) => ({
      profile: profileFromRow(row.profile),
      secret: { id: row.profile.secretId, pool: row.pool, name: row.secretName },
      grants: grants.filter((grant) => grant.profileId === row.profile.id),
    }));
  };

  const viewOf = async (tx: ReleaseDb, profileId: string): Promise<ReleaseProfileView> => requiredRow(await views(tx, eq(schema.releaseProfiles.id, profileId)));

  const lockedLiveProfile = async (tx: ReleaseDb, profileId: string): Promise<ProfileRow | null> => {
    const [row] = await tx.select().from(schema.releaseProfiles).where(eq(schema.releaseProfiles.id, profileId)).for('update');
    return row === undefined || row.deletedAt !== null ? null : row;
  };

  const lockedActiveGrant = async (tx: ReleaseDb, profileId: string, credentialId: string): Promise<GrantRow | null> => {
    const [row] = await tx
      .select()
      .from(schema.releaseGrants)
      .where(and(eq(schema.releaseGrants.profileId, profileId), eq(schema.releaseGrants.credentialId, credentialId)))
      .for('update');
    return row === undefined || row.removedAt !== null ? null : row;
  };

  const secretStateWithin = async (tx: ReleaseDb, secretId: string): Promise<ReleaseSecretState> => {
    const row = requiredRow(
      await tx
        .select({
          id: schema.secrets.id,
          pool: schema.secretPools.name,
          name: schema.secrets.name,
          placement: schema.secrets.placement,
          releaseMode: schema.secrets.releaseMode,
          revokedAt: schema.secrets.revokedAt,
          currentVersion: schema.secrets.currentVersion,
        })
        .from(schema.secrets)
        .innerJoin(schema.secretPools, eq(schema.secretPools.id, schema.secrets.poolId))
        .where(eq(schema.secrets.id, secretId)),
    );
    const usable = await tx
      .select({ version: schema.secretVersions.version })
      .from(schema.secretVersions)
      .where(
        and(
          eq(schema.secretVersions.secretId, secretId),
          eq(schema.secretVersions.version, row.currentVersion),
          isNotNull(schema.secretVersions.valueCipher),
        ),
      );
    return { ...row, revokedAt: nullableIso(row.revokedAt), currentVersionUsable: usable.length > 0 };
  };

  const activeGrantRow = async (tx: ReleaseDb, profileId: string, credentialId: string): Promise<GrantRow | null> => {
    const [row] = await tx
      .select()
      .from(schema.releaseGrants)
      .where(and(eq(schema.releaseGrants.profileId, profileId), eq(schema.releaseGrants.credentialId, credentialId), isNull(schema.releaseGrants.removedAt)));
    return row ?? null;
  };

  const releaseViewOf = async (tx: ReleaseDb, row: ReleaseRow): Promise<ReleaseView> => {
    const credential = requiredRow(await tx.select({ name: schema.credentials.name }).from(schema.credentials).where(eq(schema.credentials.id, row.credentialId)));
    const profile = profileFromRow(requiredRow(await tx.select().from(schema.releaseProfiles).where(eq(schema.releaseProfiles.id, row.profileId))));
    const grant = await activeGrantRow(tx, row.profileId, row.credentialId);
    return {
      release: releaseFromRow(row),
      credentialName: credential.name,
      profile,
      secret: await secretStateWithin(tx, row.secretId),
      grant: grant === null ? null : grantFromRow(grant),
    };
  };

  const lockedRelease = async (tx: ReleaseDb, releaseId: string): Promise<ReleaseRow | null> =>
    (await tx.select().from(schema.secretReleases).where(eq(schema.secretReleases.id, releaseId)).for('update'))[0] ?? null;

  const releaseKeys = async (tx: ReleaseDb, releaseId: string): Promise<ReleaseLockKeys | null> =>
    (
      await tx
        .select({ profileId: schema.secretReleases.profileId, credentialId: schema.secretReleases.credentialId, secretId: schema.secretReleases.secretId })
        .from(schema.secretReleases)
        .where(eq(schema.secretReleases.id, releaseId))
    )[0] ?? null;

  const lockInOrder = async (tx: ReleaseDb, keys: ReleaseLockKeys) => {
    const profile = requiredRow(await tx.select().from(schema.releaseProfiles).where(eq(schema.releaseProfiles.id, keys.profileId)).for('no key update'));
    const credential = requiredRow(
      await tx
        .select({ revokedAt: schema.credentials.revokedAt, expiresAt: schema.credentials.expiresAt })
        .from(schema.credentials)
        .where(eq(schema.credentials.id, keys.credentialId))
        .for('no key update'),
    );
    requiredRow(await tx.select({ id: schema.secrets.id }).from(schema.secrets).where(eq(schema.secrets.id, keys.secretId)).for('no key update'));
    const grant = await lockedActiveGrant(tx, keys.profileId, keys.credentialId);
    return { profile, credential: { revokedAt: nullableIso(credential.revokedAt), expiresAt: nullableIso(credential.expiresAt) }, grant };
  };

  const lockedReleaseInOrder = async (tx: ReleaseDb, releaseId: string) => {
    const keys = await releaseKeys(tx, releaseId);
    if (keys === null) return null;
    const locked = await lockInOrder(tx, keys);
    return { ...locked, keys, release: requiredRow(await tx.select().from(schema.secretReleases).where(eq(schema.secretReleases.id, releaseId)).for('update')) };
  };

  const openLeaseWithin = async (tx: ReleaseDb, view: ReleaseView, input: { seconds: number; nowIso: string; audit: ReleaseAuditFactory }): Promise<string> => {
    const { release, grant, profile } = view;
    const leaseUntil = isoPlusSeconds(input.nowIso, input.seconds);
    requiredRow(
      await tx
        .update(schema.releaseGrants)
        .set({ leaseUntil, leaseConfigVersion: profile.configVersion, leaseOpenedAt: input.nowIso })
        .where(
          and(
            eq(schema.releaseGrants.profileId, release.profileId),
            eq(schema.releaseGrants.credentialId, release.credentialId),
            isNull(schema.releaseGrants.removedAt),
            eq(schema.releaseGrants.mode, 'lease'),
            grant === null || grant.leaseSeconds === null ? sql`false` : eq(schema.releaseGrants.leaseSeconds, grant.leaseSeconds),
          ),
        )
        .returning(),
    );
    await appendAudit(
      tx,
      input.audit({
        action: 'release.lease_opened',
        subject: grantSubject(profile, release.credentialId),
        payload: { profileId: release.profileId, credentialId: release.credentialId, releaseId: release.id, leaseUntil, leaseConfigVersion: profile.configVersion },
      }),
    );
    return leaseUntil;
  };

  const settleOverdue = async (tx: ReleaseDb, row: ReleaseRow, nowIso: string, systemAudit: ReleaseAuditFactory, changed: StatusEvent[]): Promise<ReleaseRow> => {
    const pendingOverdue = row.status === 'pending' && row.expiresAt !== null && Date.parse(row.expiresAt) <= Date.parse(nowIso);
    const collectOverdue = row.status === 'approved' && row.collectableUntil !== null && Date.parse(row.collectableUntil) <= Date.parse(nowIso);
    if (!pendingOverdue && !collectOverdue) return row;
    const status = pendingOverdue ? ('expired' as const) : ('collect_expired' as const);
    const settled = releaseChanged(changed, requiredRow(await tx.update(schema.secretReleases).set({ status }).where(eq(schema.secretReleases.id, row.id)).returning()));
    await appendAudit(tx, systemAudit({ action: 'release.expired', subject: releaseSubject(row), payload: { releaseId: row.id, status } }));
    return settled;
  };

  const endLeaseOf = (tx: ReleaseDb, profile: ReleaseProfile, grant: ReleaseGrant, nowIso: string, cause: ReleaseLeaseEndCause, audit: ReleaseAuditFactory) =>
    endLeaseWithin(tx, appendAudit, { profile, grant, nowIso, cause, audit });

  const failApprovedReleases = async (tx: ReleaseDb, profile: ReleaseProfile, reason: string, audit: ReleaseAuditFactory, changed: StatusEvent[]): Promise<void> => {
    await failReleasesWithin(tx, appendAudit, {
      where: and(eq(schema.secretReleases.profileId, profile.id), eq(schema.secretReleases.status, 'approved')),
      refusal: { code: 'conflict', reason },
      audit,
      changed,
    });
  };

  const grantChange = async (tx: ReleaseDb, profileId: string, credentialId: string) => {
    const view = await viewOf(tx, profileId);
    const row = requiredRow(
      await tx
        .select({ grant: schema.releaseGrants, credentialName: schema.credentials.name })
        .from(schema.releaseGrants)
        .innerJoin(schema.credentials, eq(schema.credentials.id, schema.releaseGrants.credentialId))
        .where(and(eq(schema.releaseGrants.profileId, profileId), eq(schema.releaseGrants.credentialId, credentialId))),
    );
    return { view, grant: { ...grantFromRow(row.grant), credentialName: row.credentialName } };
  };

  return {
    setReleaseMode: async ({ secretId, releaseMode, updatedAt, auditEvent, audit }) =>
      committed(async (tx, changed) => {
        const [row] = await tx
          .select({ releaseMode: schema.secrets.releaseMode, revokedAt: schema.secrets.revokedAt })
          .from(schema.secrets)
          .where(eq(schema.secrets.id, secretId))
          .for('update');
        if (row === undefined) return err(notFound('Secret not found'));
        if (row.revokedAt !== null) return err(conflict('Secret is revoked', { reason: 'secret_revoked' }));
        const facts = { secretId, before: row.releaseMode, after: releaseMode };
        if (facts.before === facts.after) return ok(facts);
        await lockReleaseDependentsWithin(tx, { secretId });
        await tx.update(schema.secrets).set({ releaseMode, updatedAt }).where(eq(schema.secrets.id, secretId));
        await appendAudit(tx, auditEvent(facts));
        if (releaseMode === 'lease') return ok(facts);
        await endSecretLeasesWithin(tx, appendAudit, { secretId, nowIso: updatedAt, cause: 'secret_mode_lowered', audit });
        const ofSecret = eq(schema.secretReleases.secretId, secretId);
        await failReleasesWithin(
          tx,
          appendAudit,
          releaseMode === 'off'
            ? {
                where: and(ofSecret, releasesInFlight),
                refusal: { code: 'forbidden', reason: 'release_disabled' },
                audit,
                changed,
              }
            : {
                where: and(ofSecret, eq(schema.secretReleases.status, 'approved'), eq(schema.secretReleases.decidedBy, 'lease')),
                refusal: { code: 'forbidden', reason: 'release_mode_not_admitted' },
                audit,
                changed,
              },
        );
        return ok(facts);
      }),

    listProfiles: async () => views(db, isNull(schema.releaseProfiles.deletedAt)),

    findProfile: async (profileId) => (await views(db, eq(schema.releaseProfiles.id, profileId)))[0] ?? null,

    recentReleases: async ({ profileId, limit }) =>
      (
        await db
          .select()
          .from(schema.secretReleases)
          .where(eq(schema.secretReleases.profileId, profileId))
          .orderBy(desc(schema.secretReleases.createdAt), desc(schema.secretReleases.id))
          .limit(limit)
      ).map(releaseFromRow),

    credentialGrants: async () => {
      const rows = await db
        .select({ grant: schema.releaseGrants, profile: schema.releaseProfiles.name })
        .from(schema.releaseGrants)
        .innerJoin(schema.releaseProfiles, eq(schema.releaseProfiles.id, schema.releaseGrants.profileId))
        .where(and(isNull(schema.releaseGrants.removedAt), isNull(schema.releaseProfiles.deletedAt)))
        .orderBy(asc(schema.releaseProfiles.name));
      return rows.map((row) => {
        const grant = grantFromRow(row.grant);
        return {
          credentialId: grant.credentialId,
          profileId: grant.profileId,
          profile: row.profile,
          mode: grant.mode,
          releasesPerDay: grant.releasesPerDay,
          leaseUntil: grant.leaseUntil,
        };
      });
    },

    createProfile: async ({ secretId, build, audit }) =>
      db.transaction(async (tx) => {
        const [secret] = await lockedSecretRows(tx, secretId);
        if (secret === undefined) return err(notFound('Secret not found'));
        if (secret.revokedAt !== null) return err(conflict('Secret is revoked', { reason: 'secret_revoked' }));
        const built = build(secret);
        if (!built.ok) return built;
        const [row] = await tx.insert(schema.releaseProfiles).values(built.value).onConflictDoNothing({ target: schema.releaseProfiles.name }).returning();
        if (row === undefined) return err(conflict('A release profile with this name exists or existed', { reason: 'profile_name_taken' }));
        const profile = profileFromRow(row);
        await appendAudit(
          tx,
          audit({
            action: 'release.profile_created',
            subject: { profileId: profile.id, secretId: profile.secretId },
            payload: toJson({
              profileId: profile.id,
              name: profile.name,
              secretId: profile.secretId,
              target: profile.target,
              command: profile.command,
              argvAcknowledged: profile.argvAcknowledged,
              configVersion: profile.configVersion,
            }),
          }),
        );
        return ok(await viewOf(tx, row.id));
      }),

    changeProfile: async ({ profileId, nowIso, change, audit }) =>
      committed(async (tx, statusChanges) => {
        const row = await lockedLiveProfile(tx, profileId);
        if (row === null) return err(profileNotFound());
        const secret = requiredRow(await lockedSecretRows(tx, row.secretId));
        await lockReleaseDependentsWithin(tx, { profileId });
        const current = await viewOf(tx, profileId);
        const changed = change(current, secret);
        if (!changed.ok) return changed;
        const before = current.profile;
        const configChanged = configJson(before) !== configJson(changed.value.config);
        if (!configChanged && before.description === changed.value.description) return ok(current);
        const configVersion = configChanged ? before.configVersion + 1 : before.configVersion;
        await tx
          .update(schema.releaseProfiles)
          .set({
            target: changed.value.config.target,
            command: changed.value.config.command,
            argvAcknowledged: changed.value.config.argvAcknowledged,
            description: changed.value.description,
            configVersion,
            updatedAt: nowIso,
          })
          .where(eq(schema.releaseProfiles.id, profileId));
        await appendAudit(
          tx,
          audit({
            action: 'release.profile_changed',
            subject: { profileId, secretId: before.secretId },
            payload: toJson({
              profileId,
              before: { description: before.description, target: before.target, command: before.command, argvAcknowledged: before.argvAcknowledged, configVersion: before.configVersion },
              after: {
                description: changed.value.description,
                target: changed.value.config.target,
                command: changed.value.config.command,
                argvAcknowledged: changed.value.config.argvAcknowledged,
                configVersion,
              },
              affectedCredentials: current.grants.map((grant) => grant.credentialId),
            }),
          }),
        );
        if (configChanged) {
          for (const grant of current.grants) await endLeaseOf(tx, before, grant, nowIso, 'profile_changed', audit);
          await failApprovedReleases(tx, before, 'release_profile_changed', audit, statusChanges);
        }
        return ok(await viewOf(tx, profileId));
      }),

    deleteProfile: async ({ profileId, nowIso, audit }) =>
      committed(async (tx, changed) => {
        const row = await lockedLiveProfile(tx, profileId);
        if (row === null) return err(profileNotFound());
        await lockReleaseDependentsWithin(tx, { profileId });
        const current = await viewOf(tx, row.id);
        const profile = current.profile;
        for (const grant of current.grants) {
          await endLeaseOf(tx, profile, grant, nowIso, 'profile_deleted', audit);
          await tx
            .update(schema.releaseGrants)
            .set({ removedAt: nowIso })
            .where(and(eq(schema.releaseGrants.profileId, profileId), eq(schema.releaseGrants.credentialId, grant.credentialId)));
          await appendAudit(
            tx,
            audit({
              action: 'release.grant_removed',
              subject: grantSubject(profile, grant.credentialId),
              payload: { profileId, credentialId: grant.credentialId, cause: 'profile_deleted' },
            }),
          );
        }
        await failApprovedReleases(tx, profile, 'release_profile_changed', audit, changed);
        await tx.update(schema.releaseProfiles).set({ deletedAt: nowIso, updatedAt: nowIso }).where(eq(schema.releaseProfiles.id, profileId));
        await appendAudit(
          tx,
          audit({
            action: 'release.profile_deleted',
            subject: { profileId, secretId: profile.secretId },
            payload: { profileId, name: profile.name, removedGrants: current.grants.map((grant) => grant.credentialId) },
          }),
        );
        return ok({ view: await viewOf(tx, profileId), removed: current.grants });
      }),

    putGrant: async ({ profileId, credentialId, nowIso, grant, audit }) =>
      db.transaction(async (tx) => {
        const profileRow = await lockedLiveProfile(tx, profileId);
        if (profileRow === null) return err(profileNotFound());
        const profile = profileFromRow(profileRow);
        const [credential] = await tx.select().from(schema.credentials).where(eq(schema.credentials.id, credentialId)).for('update');
        if (credential === undefined) return err(notFound('Credential not found'));
        const refused = grantRefusal(credential, nowIso);
        if (refused !== null) return err(refused);
        const secret = requiredRow(await lockedSecretRows(tx, profile.secretId));
        if (secret.revokedAt !== null) return err(conflict('Secret is revoked', { reason: 'secret_revoked' }));
        if (grant.mode === 'lease' && secret.releaseMode !== 'lease') {
          return err(validation('A lease grant needs the secret in release mode lease', { reason: 'lease_not_admitted', releaseMode: secret.releaseMode }));
        }
        const existing = await lockedActiveGrant(tx, profileId, credentialId);
        const previous = existing === null ? null : grantFromRow(existing);
        if (previous !== null && canonicalize(grantJson(previous)) === canonicalize(grant)) return ok(await grantChange(tx, profileId, credentialId));
        if (previous !== null && (previous.mode !== grant.mode || previous.leaseSeconds !== grant.leaseSeconds)) {
          await endLeaseOf(tx, profile, previous, nowIso, 'grant_changed', audit);
        }
        const values = { ...grant, ...noLease, removedAt: null };
        const keepsLease = previous !== null && previous.mode === grant.mode && previous.leaseSeconds === grant.leaseSeconds;
        if (previous === null) {
          await tx
            .insert(schema.releaseGrants)
            .values({ profileId, credentialId, ...values, createdAt: nowIso })
            .onConflictDoUpdate({ target: [schema.releaseGrants.profileId, schema.releaseGrants.credentialId], set: { ...values, createdAt: nowIso } });
        } else {
          await tx
            .update(schema.releaseGrants)
            .set(keepsLease ? { releasesPerDay: grant.releasesPerDay } : values)
            .where(and(eq(schema.releaseGrants.profileId, profileId), eq(schema.releaseGrants.credentialId, credentialId)));
        }
        await appendAudit(
          tx,
          audit({
            action: 'release.grant_added',
            subject: grantSubject(profile, credentialId),
            payload: { profileId, credentialId, ...grant, previous: previous === null ? null : grantJson(previous) },
          }),
        );
        return ok(await grantChange(tx, profileId, credentialId));
      }),

    removeGrant: async ({ profileId, credentialId, nowIso, audit }) =>
      committed(async (tx, changed) => {
        const profileRow = await lockedLiveProfile(tx, profileId);
        if (profileRow === null) return err(profileNotFound());
        const existing = await lockedActiveGrant(tx, profileId, credentialId);
        if (existing === null) return err(grantNotFound());
        await lockReleaseDependentsWithin(tx, { profileId, credentialId });
        const profile = profileFromRow(profileRow);
        await endLeaseOf(tx, profile, grantFromRow(existing), nowIso, 'grant_removed', audit);
        await tx
          .update(schema.releaseGrants)
          .set({ removedAt: nowIso })
          .where(and(eq(schema.releaseGrants.profileId, profileId), eq(schema.releaseGrants.credentialId, credentialId)));
        await appendAudit(
          tx,
          audit({ action: 'release.grant_removed', subject: grantSubject(profile, credentialId), payload: { profileId, credentialId, cause: 'owner_removed' } }),
        );
        await failReleasesWithin(tx, appendAudit, {
          where: and(eq(schema.secretReleases.profileId, profileId), eq(schema.secretReleases.credentialId, credentialId), eq(schema.secretReleases.status, 'approved')),
          refusal: { code: 'forbidden', reason: 'release_not_granted' },
          audit,
          changed,
        });
        return ok(await grantChange(tx, profileId, credentialId));
      }),

    endLease: async ({ profileId, credentialId, nowIso, audit }) =>
      db.transaction(async (tx) => {
        const profileRow = await lockedLiveProfile(tx, profileId);
        if (profileRow === null) return err(profileNotFound());
        const existing = await lockedActiveGrant(tx, profileId, credentialId);
        if (existing === null) return err(grantNotFound());
        await endLeaseOf(tx, profileFromRow(profileRow), grantFromRow(existing), nowIso, 'owner_ended', audit);
        return ok(await grantChange(tx, profileId, credentialId));
      }),

    listReleases: async ({ credentialId, profileId, status, limit }) => {
      const rows = await db
        .select()
        .from(schema.secretReleases)
        .where(
          and(
            credentialId === undefined ? undefined : eq(schema.secretReleases.credentialId, credentialId),
            profileId === undefined ? undefined : eq(schema.secretReleases.profileId, profileId),
            status === undefined ? undefined : eq(schema.secretReleases.status, status),
          ),
        )
        .orderBy(desc(schema.secretReleases.createdAt), desc(schema.secretReleases.id))
        .limit(limit);
      const views: ReleaseView[] = [];
      for (const row of rows) views.push(await releaseViewOf(db, row));
      return views;
    },

    findRelease: async (releaseId) => {
      const [row] = await db.select().from(schema.secretReleases).where(eq(schema.secretReleases.id, releaseId));
      return row === undefined ? null : releaseViewOf(db, row);
    },

    grantedProfiles: async (credentialId) =>
      (
        await db
          .select({ grant: schema.releaseGrants, profile: schema.releaseProfiles, pool: schema.secretPools.name, name: schema.secrets.name })
          .from(schema.releaseGrants)
          .innerJoin(schema.releaseProfiles, eq(schema.releaseProfiles.id, schema.releaseGrants.profileId))
          .innerJoin(schema.secrets, eq(schema.secrets.id, schema.releaseProfiles.secretId))
          .innerJoin(schema.secretPools, eq(schema.secretPools.id, schema.secrets.poolId))
          .where(and(eq(schema.releaseGrants.credentialId, credentialId), isNull(schema.releaseGrants.removedAt), isNull(schema.releaseProfiles.deletedAt)))
          .orderBy(asc(schema.releaseProfiles.name))
      ).map((row) => ({ profile: profileFromRow(row.profile), secret: { pool: row.pool, name: row.name }, grant: grantFromRow(row.grant) })),

    request: async ({ credentialId, profileName, clientRef, clock, plan, audit }) =>
      committed(async (tx, changed) => {
        const [named] = await tx
          .select({ id: schema.releaseProfiles.id, secretId: schema.releaseProfiles.secretId })
          .from(schema.releaseProfiles)
          .innerJoin(
            schema.releaseGrants,
            and(eq(schema.releaseGrants.profileId, schema.releaseProfiles.id), eq(schema.releaseGrants.credentialId, credentialId), isNull(schema.releaseGrants.removedAt)),
          )
          .where(and(eq(schema.releaseProfiles.name, profileName), isNull(schema.releaseProfiles.deletedAt)));
        if (named === undefined) return err(notGranted());
        const locked = await lockInOrder(tx, { profileId: named.id, credentialId, secretId: named.secretId });
        if (locked.profile.deletedAt !== null || locked.grant === null) return err(notGranted());
        const nowIso = clock.nowIso();
        const existingRows =
          clientRef === null
            ? []
            : await tx
                .select()
                .from(schema.secretReleases)
                .where(and(eq(schema.secretReleases.credentialId, credentialId), eq(schema.secretReleases.clientRef, clientRef)));
        const [existing] = existingRows;
        const pending = await tx
          .select({ id: schema.secretReleases.id })
          .from(schema.secretReleases)
          .where(
            and(
              eq(schema.secretReleases.credentialId, credentialId),
              eq(schema.secretReleases.status, 'pending'),
              or(isNull(schema.secretReleases.expiresAt), gt(schema.secretReleases.expiresAt, nowIso)),
            ),
          );
        const planned = plan(
          {
            profile: profileFromRow(locked.profile),
            secret: await secretStateWithin(tx, named.secretId),
            grant: grantFromRow(locked.grant),
            existing: existing === undefined ? null : releaseFromRow(existing),
            pendingCount: pending.length,
            usedToday: await usedTodayWithin(tx, named.id, credentialId, nowIso),
          },
          nowIso,
        );
        if (!planned.ok) return planned;
        if (planned.value.kind === 'replay') return ok({ view: await releaseViewOf(tx, requiredRow(existingRows)), created: false });
        const release = planned.value.release;
        const row = releaseChanged(changed, requiredRow(await tx.insert(schema.secretReleases).values(release).returning()));
        await appendAudit(
          tx,
          audit(nowIso)({
            action: 'release.requested',
            subject: releaseSubject(row),
            payload: {
              releaseId: row.id,
              profileId: row.profileId,
              credentialId: row.credentialId,
              secretId: row.secretId,
              profileConfigVersion: row.profileConfigVersion,
              bindingHash: row.bindingHash,
              status: row.status,
              decidedBy: row.decidedBy,
            },
          }),
        );
        return ok({ view: await releaseViewOf(tx, row), created: true });
      }),

    approve: async ({ releaseId, clock, collectSeconds, plan, audit, systemAudit }) =>
      committed(async (tx, changed) => {
        const locked = await lockedReleaseInOrder(tx, releaseId);
        if (locked === null) return err(releaseNotFound());
        const nowIso = clock.nowIso();
        const row = await settleOverdue(tx, locked.release, nowIso, systemAudit(nowIso), changed);
        const view = await releaseViewOf(tx, row);
        const planned = plan(view, nowIso);
        if (!planned.ok) return planned;
        const openedLease = planned.value.leaseSeconds !== null;
        const collectableUntil = isoPlusSeconds(nowIso, collectSeconds);
        const approved = releaseChanged(
          changed,
          requiredRow(
            await tx
              .update(schema.secretReleases)
              .set({ status: 'approved', decidedBy: 'owner', decidedAt: nowIso, collectableUntil, openedLease })
              .where(eq(schema.secretReleases.id, row.id))
              .returning(),
          ),
        );
        await appendAudit(
          tx,
          audit(nowIso)({
            action: 'release.approved',
            subject: releaseSubject(row),
            payload: { releaseId: row.id, profileId: row.profileId, credentialId: row.credentialId, bindingHash: row.bindingHash, openedLease, collectableUntil },
          }),
        );
        if (planned.value.leaseSeconds !== null) await openLeaseWithin(tx, view, { seconds: planned.value.leaseSeconds, nowIso, audit: audit(nowIso) });
        return ok({ view: await releaseViewOf(tx, approved), nowIso });
      }),

    close: async ({ releaseId, nowIso, to, credentialId, audit, systemAudit }) =>
      committed(async (tx, changed) => {
        const locked = await lockedRelease(tx, releaseId);
        if (locked === null || (credentialId !== null && locked.credentialId !== credentialId)) return err(releaseNotFound());
        const row = await settleOverdue(tx, locked, nowIso, systemAudit, changed);
        if (row.status !== 'pending') return err(notPending(row.status));
        const closed = releaseChanged(
          changed,
          requiredRow(
            await tx
              .update(schema.secretReleases)
              .set({ status: to, decidedAt: nowIso, decidedBy: to === 'rejected' ? 'owner' : null })
              .where(eq(schema.secretReleases.id, row.id))
              .returning(),
          ),
        );
        await appendAudit(
          tx,
          audit({
            action: to === 'rejected' ? 'release.rejected' : 'release.cancelled',
            subject: releaseSubject(row),
            payload: { releaseId: row.id, profileId: row.profileId, credentialId: row.credentialId },
          }),
        );
        return ok(await releaseViewOf(tx, closed));
      }),

    collect: async ({ releaseId, credentialId, clock, verdict, audit, systemAudit }) =>
      committed(async (tx, changed) => {
        const locked = await lockedReleaseInOrder(tx, releaseId);
        if (locked === null || locked.keys.credentialId !== credentialId) return err(releaseNotFound());
        const nowIso = clock.nowIso();
        const row = await settleOverdue(tx, locked.release, nowIso, systemAudit(nowIso), changed);
        const view = await releaseViewOf(tx, row);
        const decided = verdict({ ...view, credential: locked.credential, usedToday: await usedTodayWithin(tx, row.profileId, credentialId, nowIso) }, nowIso);
        if (decided.kind === 'deny') return err(decided.error);
        if (decided.kind === 'refuse') {
          await failReleasesWithin(tx, appendAudit, { where: eq(schema.secretReleases.id, row.id), refusal: refusalOf(decided.error), audit: audit(nowIso), changed });
          return err(decided.error);
        }
        const version = view.secret.currentVersion;
        const [stored] = await tx
          .select({ valueCipher: schema.secretVersions.valueCipher })
          .from(schema.secretVersions)
          .where(and(eq(schema.secretVersions.secretId, row.secretId), eq(schema.secretVersions.version, version)));
        const cipher = stored?.valueCipher ?? null;
        if (cipher === null) return err(forbidden('Secret has no usable version', { reason: 'secret_no_usable_version' }));
        const value = decryptSecretValue(encryptor, { secretId: row.secretId, version }, cipher);
        if (!value.ok) return value;
        await tx
          .insert(schema.rateLimitCounters)
          .values({ credentialId: grantBucketKey(row.profileId, credentialId), bucket: RELEASE_BUCKET, windowStart: dayWindow(nowIso), count: 1 })
          .onConflictDoUpdate({
            target: [schema.rateLimitCounters.credentialId, schema.rateLimitCounters.bucket, schema.rateLimitCounters.windowStart],
            set: { count: sql`${schema.rateLimitCounters.count} + 1` },
          });
        const done = releaseChanged(
          changed,
          requiredRow(
            await tx
              .update(schema.secretReleases)
              .set({ status: 'collected', collectedAt: nowIso, secretVersion: version })
              .where(eq(schema.secretReleases.id, row.id))
              .returning(),
          ),
        );
        await tx
          .update(schema.secrets)
          .set({ lastUsedAt: nowIso })
          .where(and(eq(schema.secrets.id, row.secretId), or(isNull(schema.secrets.lastUsedAt), lt(schema.secrets.lastUsedAt, nowIso))));
        await appendAudit(
          tx,
          audit(nowIso)({
            action: 'release.collected',
            subject: releaseSubject(row),
            payload: { releaseId: row.id, credentialId, profileId: row.profileId, secretId: row.secretId, secretVersion: version, decidedBy: row.decidedBy },
          }),
        );
        return ok({ view: await releaseViewOf(tx, done), value: value.value, nowIso });
      }),

    report: async ({ releaseId, credentialId, report, audit }) =>
      db.transaction(async (tx) => {
        const row = await lockedRelease(tx, releaseId);
        if (row === null || row.credentialId !== credentialId) return err(releaseNotFound());
        if (row.status !== 'collected') return err(conflict('Only a collected release takes a report', { reason: 'release_not_collected', status: row.status }));
        if (row.claim === null) return err(conflict('The release is past retention and takes no report', { reason: 'release_purged' }));
        if (row.report !== null) return err(conflict('The release already holds a report', { reason: 'already_reported' }));
        const reported = requiredRow(await tx.update(schema.secretReleases).set({ report }).where(eq(schema.secretReleases.id, row.id)).returning());
        await appendAudit(
          tx,
          audit({ action: 'release.reported', subject: releaseSubject(row), payload: { releaseId: row.id, exitCode: report.exitCode, signal: report.signal, durationMs: report.durationMs } }),
        );
        return ok(await releaseViewOf(tx, reported));
      }),

    sweepReleases: async ({ nowIso, systemAudit }) =>
      committed(async (tx, changed) => {
        const lapsed = await leasedGrantsWhere(tx, lte(schema.releaseGrants.leaseUntil, nowIso));
        const pendingOverdue = and(eq(schema.secretReleases.status, 'pending'), lte(schema.secretReleases.expiresAt, nowIso));
        const collectOverdue = and(eq(schema.secretReleases.status, 'approved'), lte(schema.secretReleases.collectableUntil, nowIso));
        await tx.select({ id: schema.secretReleases.id }).from(schema.secretReleases).where(or(pendingOverdue, collectOverdue)).orderBy(asc(schema.secretReleases.id)).for('update');
        const settle = async (status: 'expired' | 'collect_expired', where: SQL | undefined): Promise<number> => {
          const settled = await tx.update(schema.secretReleases).set({ status }).where(where).returning();
          for (const row of settled) {
            releaseChanged(changed, row);
            await appendAudit(tx, systemAudit({ action: 'release.expired', subject: releaseSubject(row), payload: { releaseId: row.id, status } }));
          }
          return settled.length;
        };
        const expired = await settle('expired', pendingOverdue);
        const collectExpired = await settle('collect_expired', collectOverdue);
        for (const { profile, grant } of lapsed) {
          await tx
            .update(schema.releaseGrants)
            .set(noLease)
            .where(and(eq(schema.releaseGrants.profileId, grant.profileId), eq(schema.releaseGrants.credentialId, grant.credentialId)));
          await appendAudit(
            tx,
            systemAudit({
              action: 'release.lease_ended',
              subject: grantSubject(profile, grant.credentialId),
              payload: { profileId: profile.id, credentialId: grant.credentialId, leaseUntil: grant.leaseUntil, cause: 'expired' },
            }),
          );
        }
        return { expired, collectExpired, leasesEnded: lapsed.length };
      }),

    countCollectOverdue: async (nowIso) =>
      (
        await db
          .select({ id: schema.secretReleases.id })
          .from(schema.secretReleases)
          .where(and(eq(schema.secretReleases.status, 'approved'), lte(schema.secretReleases.collectableUntil, nowIso)))
      ).length,

    endCredentialLeases: async ({ credentialId, nowIso, audit }) =>
      db.transaction(async (tx) => {
        let ended = 0;
        for (const leased of await leasedGrantsWhere(tx, eq(schema.releaseGrants.credentialId, credentialId))) {
          if (await endLeaseWithin(tx, appendAudit, { ...leased, nowIso, cause: 'credential_revoked', audit })) ended += 1;
        }
        return ended;
      }),
  };
};

const grantRefusal = (credential: typeof schema.credentials.$inferSelect, nowIso: string): AppError | null => {
  if (credential.connectionId !== null) {
    return validation('A release grant needs a connection-less credential', { reason: 'credential_has_connection' });
  }
  if (credential.revokedAt !== null) return validation('A release grant needs an unrevoked credential', { reason: 'credential_revoked' });
  if (credential.expiresAt !== null && Date.parse(credential.expiresAt) <= Date.parse(nowIso)) {
    return validation('A release grant needs an unexpired credential', { reason: 'credential_expired' });
  }
  return null;
};
