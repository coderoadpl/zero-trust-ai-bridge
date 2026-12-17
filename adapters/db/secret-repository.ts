import { and, asc, eq, gt, isNotNull, isNull, lt, lte, or } from 'drizzle-orm';
import type { NodePgDatabase } from 'drizzle-orm/node-postgres';
import type { PgliteDatabase } from 'drizzle-orm/pglite';
import { z } from 'zod';

import {
  appError,
  canonicalize,
  conflict,
  err,
  forbidden,
  jsonValueSchema,
  notFound,
  ok,
  releaseModeField,
  secretValueLength,
  SecretPoolSchema,
  SecretSchema,
  SecretVersionSchema,
  uuidSchema,
  validateSecretValue,
  validation,
  type AppError,
  type JsonValue,
  type Result,
  type Secret,
  type SecretPool,
  type SecretValue,
} from '#core/domain/index.js';
import type {
  AuditAppendInput,
  AuditEventPlaintext,
  EncryptorPort,
  LedgerRepositories,
  ReleaseAuditFactory,
  ReleaseLeaseEndCause,
  SecretState,
  SecretVersionMetadata,
} from '#core/server/index.js';

import { endSecretLeasesWithin, lockReleaseDependentsWithin } from './release-repository.js';
import * as schema from './schema.js';
import { decryptSecretValue, encryptSecretValue } from './secret-values.js';

type SecretDb = PgliteDatabase<typeof schema> | NodePgDatabase<typeof schema>;
type AppendAudit = (tx: SecretDb, event: AuditAppendInput) => Promise<AuditEventPlaintext>;
type SecretRepository = LedgerRepositories['secrets'];
type SecretRow = typeof schema.secrets.$inferSelect;
type PoolRow = typeof schema.secretPools.$inferSelect;
type VersionRow = typeof schema.secretVersions.$inferSelect;

const mutableFields = [
  'description',
  'placement',
  'hosts',
  'extraRequestHeaders',
  'approvalPolicy',
  'rateLimit',
  'graceSeconds',
  'poolId',
] as const;

type MutableField = (typeof mutableFields)[number];

const bindingFields: ReadonlySet<MutableField> = new Set([
  'placement',
  'hosts',
  'extraRequestHeaders',
  'approvalPolicy',
  'rateLimit',
  'poolId',
]);

const iso = (value: string): string => new Date(value).toISOString();

const nullableIso = (value: string | null): string | null => (value === null ? null : iso(value));

const optionalRow = <Row>(rows: readonly Row[]): Row | null => rows[0] ?? null;

const requiredRow = <Row>(rows: readonly Row[]): Row => z.tuple([z.custom<Row>()]).parse(rows)[0];

const toJson = (value: unknown): JsonValue => {
  const plain: unknown = JSON.parse(JSON.stringify(value));
  return jsonValueSchema.parse(plain);
};

const poolFromRow = (row: PoolRow): SecretPool =>
  SecretPoolSchema.parse({ ...row, createdAt: iso(row.createdAt), updatedAt: iso(row.updatedAt) });

const secretFromRow = ({ releaseMode, ...row }: SecretRow): Secret =>
  SecretSchema.parse({
    ...row,
    ...releaseModeField(releaseMode),
    createdAt: iso(row.createdAt),
    updatedAt: iso(row.updatedAt),
    lastUsedAt: nullableIso(row.lastUsedAt),
    revokedAt: nullableIso(row.revokedAt),
  });

const versionMetadataFromRow = (row: VersionRow): SecretVersionMetadata => {
  const version = SecretVersionSchema.parse({
    ...row,
    createdAt: iso(row.createdAt),
    supersededAt: nullableIso(row.supersededAt),
    usableUntil: nullableIso(row.usableUntil),
    destroyedAt: nullableIso(row.destroyedAt),
  });
  return {
    secretId: version.secretId,
    version: version.version,
    valueLength: version.valueLength,
    createdAt: version.createdAt,
    supersededAt: version.supersededAt,
    usableUntil: version.usableUntil,
    destroyedAt: version.destroyedAt,
  };
};

const secretNotFound = (): AppError => notFound('Secret not found');

const poolNotFound = (): AppError => notFound('Secret pool not found');

const secretRevoked = (): AppError => conflict('Secret is revoked', { reason: 'secret_revoked' });

const graceExpired = (): AppError => conflict('No previous version is inside its grace window', { reason: 'grace_expired' });

const usableUntilFor = (nowIso: string, graceSeconds: number): string =>
  new Date(Date.parse(nowIso) + graceSeconds * 1000).toISOString();

const changedFields = (current: Secret, next: Secret): readonly MutableField[] =>
  mutableFields.filter((field) => canonicalize(toJson(current[field])) !== canonicalize(toJson(next[field])));

export const createSecretRepository = (db: SecretDb, encryptor: EncryptorPort, appendAudit: AppendAudit): SecretRepository => {
  const stateWithin = async (tx: SecretDb, row: SecretRow): Promise<SecretState> => {
    const versions = await tx
      .select()
      .from(schema.secretVersions)
      .where(eq(schema.secretVersions.secretId, row.id))
      .orderBy(asc(schema.secretVersions.version));
    return { secret: secretFromRow(row), versions: versions.map(versionMetadataFromRow) };
  };

  const lockedSecret = async (tx: SecretDb, secretId: string): Promise<SecretRow | null> =>
    optionalRow(await tx.select().from(schema.secrets).where(eq(schema.secrets.id, secretId)).for('update'));

  const lockedSecretAndReleases = async (tx: SecretDb, secretId: string): Promise<SecretRow | null> => {
    const row = await lockedSecret(tx, secretId);
    if (row !== null) await lockReleaseDependentsWithin(tx, { secretId });
    return row;
  };

  const lockedPool = async (tx: SecretDb, poolId: string): Promise<PoolRow | null> =>
    optionalRow(await tx.select().from(schema.secretPools).where(eq(schema.secretPools.id, poolId)).for('update'));

  const insertVersion = async (
    tx: SecretDb,
    input: { secretId: string; version: number; value: SecretValue; createdAt: string },
  ): Promise<void> => {
    await tx.insert(schema.secretVersions).values({
      secretId: input.secretId,
      version: input.version,
      valueCipher: encryptSecretValue(encryptor, { secretId: input.secretId, version: input.version }, input.value),
      valueLength: secretValueLength(input.value),
      createdAt: input.createdAt,
      supersededAt: null,
      usableUntil: null,
      destroyedAt: null,
    });
  };

  const supersedeWithin = async (
    tx: SecretDb,
    input: { secretId: string; version: number; nowIso: string; graceSeconds: number },
  ): Promise<{ usableUntil: string; destroyedVersions: readonly number[] }> => {
    const usableUntil = usableUntilFor(input.nowIso, input.graceSeconds);
    const destroy = input.graceSeconds === 0;
    await tx
      .update(schema.secretVersions)
      .set(
        destroy
          ? { supersededAt: input.nowIso, usableUntil, valueCipher: null, destroyedAt: input.nowIso }
          : { supersededAt: input.nowIso, usableUntil },
      )
      .where(and(eq(schema.secretVersions.secretId, input.secretId), eq(schema.secretVersions.version, input.version)));
    return { usableUntil, destroyedVersions: destroy ? [input.version] : [] };
  };

  const makeCurrent = async (tx: SecretDb, secretId: string, version: number, nowIso: string): Promise<SecretRow> =>
    requiredRow(
      await tx
        .update(schema.secrets)
        .set({ currentVersion: version, updatedAt: nowIso })
        .where(eq(schema.secrets.id, secretId))
        .returning(),
    );

  const stateOf = async (tx: SecretDb, row: SecretRow): Promise<Result<SecretState, AppError>> => ok(await stateWithin(tx, row));

  const endLeases = async (tx: SecretDb, secretId: string, nowIso: string, cause: ReleaseLeaseEndCause, audit: ReleaseAuditFactory | undefined): Promise<void> => {
    if (audit !== undefined) await endSecretLeasesWithin(tx, appendAudit, { secretId, nowIso, cause, audit });
  };

  const liveValuesFit = async (tx: SecretDb, row: SecretRow, next: Secret): Promise<Result<void, AppError>> => {
    const live = await tx
      .select({ version: schema.secretVersions.version, valueCipher: schema.secretVersions.valueCipher })
      .from(schema.secretVersions)
      .where(eq(schema.secretVersions.secretId, row.id))
      .orderBy(asc(schema.secretVersions.version));
    for (const { version, valueCipher } of live) {
      if (valueCipher === null) continue;
      const value = decryptSecretValue(encryptor, { secretId: row.id, version }, valueCipher);
      if (!value.ok) return value;
      const fits = validateSecretValue(next.placement, value.value);
      if (!fits.ok) return fits;
    }
    return ok(undefined);
  };

  const movedPoolAccepts = async (tx: SecretDb, current: Secret, next: Secret): Promise<Result<void, AppError>> => {
    if (next.poolId === current.poolId) return ok(undefined);
    if ((await lockedPool(tx, next.poolId)) === null) return err(poolNotFound());
    const taken = await tx
      .select({ id: schema.secrets.id })
      .from(schema.secrets)
      .where(and(eq(schema.secrets.poolId, next.poolId), eq(schema.secrets.name, current.name)));
    return taken.length > 0 ? err(conflict('A secret with this name already exists in the target pool')) : ok(undefined);
  };

  return {
    createPool: async ({ pool, auditEvent }) => {
      const parsed = SecretPoolSchema.safeParse(pool);
      if (!parsed.success) return err(validation('Secret pool is invalid'));
      return db.transaction(async (tx) => {
        const row = optionalRow(
          await tx.insert(schema.secretPools).values(parsed.data).onConflictDoNothing({ target: schema.secretPools.name }).returning(),
        );
        if (row === null) return err(conflict('A secret pool with this name already exists'));
        await appendAudit(tx, auditEvent);
        return ok(poolFromRow(row));
      });
    },
    deletePool: async ({ poolId, auditEvent }) =>
      db.transaction(async (tx) => {
        const row = await lockedPool(tx, poolId);
        if (row === null) return err(poolNotFound());
        const members = await tx.select({ id: schema.secrets.id }).from(schema.secrets).where(eq(schema.secrets.poolId, poolId)).limit(1);
        if (members.length > 0) return err(conflict('Secret pool is not empty', { reason: 'pool_not_empty' }));
        await tx.delete(schema.secretPools).where(eq(schema.secretPools.id, poolId));
        await appendAudit(tx, auditEvent);
        return ok(poolFromRow(row));
      }),
    listPools: async () => (await db.select().from(schema.secretPools).orderBy(asc(schema.secretPools.name))).map(poolFromRow),
    findPoolById: async (id) => {
      const row = optionalRow(await db.select().from(schema.secretPools).where(eq(schema.secretPools.id, id)));
      return row === null ? null : poolFromRow(row);
    },
    findPoolByName: async (name) => {
      const row = optionalRow(await db.select().from(schema.secretPools).where(eq(schema.secretPools.name, name)));
      return row === null ? null : poolFromRow(row);
    },
    list: async () => {
      const rows = await db.select().from(schema.secrets).orderBy(asc(schema.secrets.createdAt), asc(schema.secrets.id));
      const versions = await db
        .select()
        .from(schema.secretVersions)
        .orderBy(asc(schema.secretVersions.secretId), asc(schema.secretVersions.version));
      return rows.map((row) => ({
        secret: secretFromRow(row),
        versions: versions.filter((version) => version.secretId === row.id).map(versionMetadataFromRow),
      }));
    },
    findById: async (id) => {
      const row = optionalRow(await db.select().from(schema.secrets).where(eq(schema.secrets.id, id)));
      return row === null ? null : stateWithin(db, row);
    },
    findByName: async ({ poolId, name }) => {
      const row = optionalRow(
        await db.select().from(schema.secrets).where(and(eq(schema.secrets.poolId, poolId), eq(schema.secrets.name, name))),
      );
      return row === null ? null : stateWithin(db, row);
    },
    create: async ({ secret, value, auditEvent }) => {
      const parsed = SecretSchema.safeParse({
        ...secret,
        configVersion: 1,
        currentVersion: 1,
        updatedAt: secret.createdAt,
        lastUsedAt: null,
        revokedAt: null,
      });
      if (!parsed.success) return err(validation('Secret is invalid'));
      const fits = validateSecretValue(parsed.data.placement, value);
      if (!fits.ok) return fits;
      return db.transaction(async (tx) => {
        if ((await lockedPool(tx, parsed.data.poolId)) === null) return err(poolNotFound());
        const row = optionalRow(
          await tx
            .insert(schema.secrets)
            .values(parsed.data)
            .onConflictDoNothing({ target: [schema.secrets.poolId, schema.secrets.name] })
            .returning(),
        );
        if (row === null) return err(conflict('A secret with this name already exists in the pool'));
        await insertVersion(tx, { secretId: row.id, version: 1, value, createdAt: parsed.data.createdAt });
        await appendAudit(tx, auditEvent);
        return ok(await stateWithin(tx, row));
      });
    },
    updateConfig: async ({ secretId, patch, updatedAt, dryRun, auditEvent }) =>
      db.transaction(async (tx) => {
        const row = await lockedSecret(tx, secretId);
        if (row === null) return err(secretNotFound());
        if (row.revokedAt !== null) return err(secretRevoked());
        const current = secretFromRow(row);
        const parsed = SecretSchema.safeParse({ ...current, ...patch });
        if (!parsed.success) return err(validation('Secret update is invalid'));
        const next = parsed.data;
        const changes = changedFields(current, next);
        if (changes.length === 0) return ok(await stateWithin(tx, row));
        const moved = await movedPoolAccepts(tx, current, next);
        if (!moved.ok) return moved;
        if (changes.includes('placement')) {
          const fits = await liveValuesFit(tx, row, next);
          if (!fits.ok) return fits;
        }
        if (dryRun === true) return ok(await stateWithin(tx, row));
        const configVersion = changes.some((field) => bindingFields.has(field)) ? current.configVersion + 1 : current.configVersion;
        const updated = requiredRow(
          await tx
            .update(schema.secrets)
            .set({
              description: next.description,
              placement: next.placement,
              hosts: next.hosts,
              extraRequestHeaders: next.extraRequestHeaders,
              approvalPolicy: next.approvalPolicy,
              rateLimit: next.rateLimit,
              graceSeconds: next.graceSeconds,
              poolId: next.poolId,
              configVersion,
              updatedAt,
            })
            .where(eq(schema.secrets.id, secretId))
            .returning(),
        );
        await appendAudit(
          tx,
          auditEvent({
            secretId,
            configVersion,
            changes: Object.fromEntries(changes.map((field) => [field, { before: toJson(current[field]), after: toJson(next[field]) }])),
          }),
        );
        return stateOf(tx, updated);
      }),
    rotate: async ({ secretId, value, graceSeconds, nowIso, auditEvent, leaseAudit }) =>
      db.transaction(async (tx) => {
        const row = await lockedSecretAndReleases(tx, secretId);
        if (row === null) return err(secretNotFound());
        if (row.revokedAt !== null) return err(secretRevoked());
        const grace = graceSeconds ?? row.graceSeconds;
        if (!Number.isInteger(grace) || grace < 0) return err(validation('Grace must be a non-negative whole number of seconds'));
        const fits = validateSecretValue(secretFromRow(row).placement, value);
        if (!fits.ok) return fits;
        const version = row.currentVersion + 1;
        await insertVersion(tx, { secretId, version, value, createdAt: nowIso });
        const superseded = await supersedeWithin(tx, { secretId, version: row.currentVersion, nowIso, graceSeconds: grace });
        const updated = await makeCurrent(tx, secretId, version, nowIso);
        await appendAudit(tx, auditEvent({ secretId, version, supersededVersion: row.currentVersion, ...superseded }));
        await endLeases(tx, secretId, nowIso, 'secret_rotated', leaseAudit);
        return stateOf(tx, updated);
      }),
    rollback: async ({ secretId, nowIso, auditEvent, leaseAudit }) =>
      db.transaction(async (tx) => {
        const row = await lockedSecretAndReleases(tx, secretId);
        if (row === null) return err(secretNotFound());
        if (row.revokedAt !== null) return err(secretRevoked());
        const restoredVersion = row.currentVersion - 1;
        const previous = optionalRow(
          await tx
            .select()
            .from(schema.secretVersions)
            .where(
              and(
                eq(schema.secretVersions.secretId, secretId),
                eq(schema.secretVersions.version, restoredVersion),
                isNotNull(schema.secretVersions.valueCipher),
                gt(schema.secretVersions.usableUntil, nowIso),
              ),
            )
            .for('update'),
        );
        const cipher = previous?.valueCipher ?? null;
        if (cipher === null) return err(graceExpired());
        const restored = decryptSecretValue(encryptor, { secretId, version: restoredVersion }, cipher);
        if (!restored.ok) return restored;
        const fits = validateSecretValue(secretFromRow(row).placement, restored.value);
        if (!fits.ok) return fits;
        const version = row.currentVersion + 1;
        await insertVersion(tx, { secretId, version, value: restored.value, createdAt: nowIso });
        const superseded = await supersedeWithin(tx, { secretId, version: row.currentVersion, nowIso, graceSeconds: row.graceSeconds });
        const updated = await makeCurrent(tx, secretId, version, nowIso);
        await appendAudit(tx, auditEvent({ secretId, version, restoredVersion, supersededVersion: row.currentVersion, ...superseded }));
        await endLeases(tx, secretId, nowIso, 'secret_rolled_back', leaseAudit);
        return stateOf(tx, updated);
      }),
    revoke: async ({ secretId, nowIso, auditEvent, leaseAudit }) =>
      db.transaction(async (tx) => {
        const row = await lockedSecretAndReleases(tx, secretId);
        if (row === null) return err(secretNotFound());
        if (row.revokedAt !== null) return err(secretRevoked());
        const destroyed = await tx
          .update(schema.secretVersions)
          .set({ valueCipher: null, destroyedAt: nowIso })
          .where(and(eq(schema.secretVersions.secretId, secretId), isNull(schema.secretVersions.destroyedAt)))
          .returning();
        const updated = requiredRow(
          await tx
            .update(schema.secrets)
            .set({ revokedAt: nowIso, updatedAt: nowIso })
            .where(eq(schema.secrets.id, secretId))
            .returning(),
        );
        await appendAudit(
          tx,
          auditEvent({ secretId, destroyedVersions: destroyed.map((entry) => entry.version).sort((left, right) => left - right) }),
        );
        await endLeases(tx, secretId, nowIso, 'secret_revoked', leaseAudit);
        return stateOf(tx, updated);
      }),
    destroyExpiredVersions: async ({ nowIso, auditEvent }) =>
      db.transaction(async (tx) => {
        const destroyed = await tx
          .update(schema.secretVersions)
          .set({ valueCipher: null, destroyedAt: nowIso })
          .where(
            and(
              isNull(schema.secretVersions.destroyedAt),
              isNotNull(schema.secretVersions.usableUntil),
              lte(schema.secretVersions.usableUntil, nowIso),
            ),
          )
          .returning();
        const refs = destroyed.map((row) => ({ secretId: row.secretId, version: row.version })).sort((left, right) =>
          left.secretId === right.secretId ? left.version - right.version : left.secretId.localeCompare(right.secretId),
        );
        for (const ref of refs) await appendAudit(tx, auditEvent(ref));
        return refs;
      }),
    markUsed: async ({ secretId, usedAt }) => {
      await db
        .update(schema.secrets)
        .set({ lastUsedAt: usedAt })
        .where(and(eq(schema.secrets.id, secretId), or(isNull(schema.secrets.lastUsedAt), lt(schema.secrets.lastUsedAt, usedAt))));
    },
  };
};

interface SecretMaterial {
  pool: string;
  secret: Secret;
  version: number;
  value: SecretValue;
  scrubValues: readonly SecretValue[];
}

interface VersionSelection {
  approvedAt: string;
  nowIso: string;
}

export interface SecretMaterialReader {
  read: (secretId: string, selection?: VersionSelection) => Promise<Result<SecretMaterial, AppError>>;
}

interface LiveVersion {
  version: number;
  createdAt: string;
  usableUntil: string | null;
  value: SecretValue;
}

const versionUsableAt = (selection: VersionSelection) => (version: LiveVersion): boolean =>
  Date.parse(version.createdAt) <= Date.parse(selection.approvedAt) &&
  (version.usableUntil === null || Date.parse(version.usableUntil) > Date.parse(selection.nowIso));

const selectedVersion = (live: readonly LiveVersion[], selection: VersionSelection | undefined): LiveVersion | undefined =>
  selection === undefined ? undefined : live.filter(versionUsableAt(selection)).at(-1);

const missingSecret = (): AppError => appError('not_found', 'Secret not found', { reason: 'secret_not_found' });

export const createSecretMaterialReader = (db: SecretDb, encryptor: EncryptorPort): SecretMaterialReader => ({
  read: async (secretId, selection) => {
    if (!uuidSchema.safeParse(secretId).success) return err(missingSecret());
    const joined = optionalRow(
      await db
        .select({ secret: schema.secrets, poolName: schema.secretPools.name })
        .from(schema.secrets)
        .innerJoin(schema.secretPools, eq(schema.secretPools.id, schema.secrets.poolId))
        .where(eq(schema.secrets.id, secretId)),
    );
    if (joined === null) return err(missingSecret());
    const secret = secretFromRow(joined.secret);
    if (secret.revokedAt !== null) return err(forbidden('Secret is revoked', { reason: 'secret_revoked' }));
    const live = await db
      .select({
        version: schema.secretVersions.version,
        valueCipher: schema.secretVersions.valueCipher,
        createdAt: schema.secretVersions.createdAt,
        usableUntil: schema.secretVersions.usableUntil,
      })
      .from(schema.secretVersions)
      .where(eq(schema.secretVersions.secretId, secretId))
      .orderBy(asc(schema.secretVersions.version));
    const undestroyed: LiveVersion[] = [];
    for (const { version, valueCipher, createdAt, usableUntil } of live) {
      if (valueCipher === null) continue;
      const value = decryptSecretValue(encryptor, { secretId, version }, valueCipher);
      if (!value.ok) return value;
      undestroyed.push({ version, createdAt: iso(createdAt), usableUntil: nullableIso(usableUntil), value: value.value });
    }
    const current = undestroyed.find((entry) => entry.version === secret.currentVersion);
    if (current === undefined) return err(forbidden('Secret has no usable version', { reason: 'secret_no_usable_version' }));
    const chosen = selectedVersion(undestroyed, selection) ?? current;
    return ok({ pool: joined.poolName, secret, version: chosen.version, value: chosen.value, scrubValues: undestroyed.map((entry) => entry.value) });
  },
});
