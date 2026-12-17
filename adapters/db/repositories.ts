import { timingSafeEqual } from 'node:crypto';

import { and, asc, desc, eq, inArray, isNotNull, sql } from 'drizzle-orm';
import type { NodePgDatabase } from 'drizzle-orm/node-postgres';
import type { PgliteDatabase } from 'drizzle-orm/pglite';
import { z } from 'zod';

import {
  ApprovalSchema,
  AuditEventSchema,
  canonicalize,
  CredentialSchema,
  type EncryptedBlob,
  GoogleConnectionSchema,
  type JsonValue,
  OperationRecordSchema,
  OwnerSessionSchema,
  OwnerTokenSchema,
  ProjectSchema,
  appError,
  err,
  ok,
  projectStatusEvent,
  type Project,
  type StatusEvent,
} from '#core/domain/index.js';
import type {
  AuditAppendInput,
  AuditEventPlaintext,
  EncryptorPort,
  GoogleConnectionPlaintext,
  HasherPort,
  LedgerRepositories,
  OperationRecordPlaintext,
  StatusEventPublisher,
} from '#core/server/index.js';

import * as schema from './schema.js';
import { createReleaseRepository, purgeSettledReleasePayloadsWithin } from './release-repository.js';
import { createSecretRepository } from './secret-repository.js';
import { afterCommit, noStatusEvents } from './status-events.js';

type LedgerDb = PgliteDatabase<typeof schema> | NodePgDatabase<typeof schema>;
type ExecutionLockResult<Output> = { ok: true; value: Output } | { ok: false; reason: 'conflict' };
type ExecutionLocker = <Output>(projectId: string, run: () => Promise<Output>) => Promise<ExecutionLockResult<Output>>;
type KeyRotationCounts = LedgerRepositories['maintenance'] extends { countEncryptedBlobs: () => Promise<infer Counts> }
  ? Counts
  : never;

const nullableCiphertext = (encryptor: EncryptorPort, value: JsonValue | null) =>
  value === null ? null : encryptor.encryptJson(value);

const nullablePlaintext = (encryptor: EncryptorPort, value: EncryptedBlob | null) =>
  value === null ? null : encryptor.decryptJson(value);

const decryptedString = (encryptor: EncryptorPort, value: EncryptedBlob): string =>
  z.string().parse(encryptor.decryptJson(value));

const iso = (value: string): string => new Date(value).toISOString();

const nullableIso = (value: string | null): string | null => (value === null ? null : iso(value));

const requiredRow = <Row>(rows: readonly Row[]): Row => z.tuple([z.custom<Row>()]).parse(rows)[0];

const optionalRow = <Row>(rows: readonly Row[]): Row | null => rows[0] ?? null;

const genesisHash = '0000000000000000000000000000000000000000000000000000000000000000';

const auditActorHashInput = (actor: AuditEventPlaintext['actor']): JsonValue => {
  if (actor.kind === 'agent') return { kind: actor.kind, credentialId: actor.credentialId };
  if (actor.kind === 'owner' && actor.authId !== undefined) return { kind: actor.kind, authId: actor.authId };
  return { kind: actor.kind };
};

const auditSubjectHashInput = (subject: AuditEventPlaintext['subject']): JsonValue => {
  const output: Record<string, JsonValue> = {};
  if (subject.projectId !== undefined) output.projectId = subject.projectId;
  if (subject.operationRecordId !== undefined) output.operationRecordId = subject.operationRecordId;
  if (subject.credentialId !== undefined) output.credentialId = subject.credentialId;
  if (subject.connectionId !== undefined) output.connectionId = subject.connectionId;
  if (subject.secretId !== undefined) output.secretId = subject.secretId;
  if (subject.releaseId !== undefined) output.releaseId = subject.releaseId;
  if (subject.profileId !== undefined) output.profileId = subject.profileId;
  return output;
};

const auditHashInput = (
  event: Omit<AuditEventPlaintext, 'payload' | 'hash'>,
): JsonValue =>
  ({
    id: event.id,
    seq: event.seq,
    at: event.at,
    actor: auditActorHashInput(event.actor),
    action: event.action,
    subject: auditSubjectHashInput(event.subject),
    callKind: event.callKind,
    payloadHash: event.payloadHash,
    prevHash: event.prevHash,
  });

const computePayloadHash = (hasher: HasherPort, payload: JsonValue): string =>
  hasher.sha256Hex(canonicalize(payload));

const computeAuditHash = (hasher: HasherPort, event: Omit<AuditEventPlaintext, 'payload' | 'hash'>): string =>
  hasher.sha256Hex(`${event.prevHash}${canonicalize(auditHashInput(event))}`);

const emptyKeyRotationCounts = (): KeyRotationCounts => ({
  googleConnectionRefreshTokens: 0,
  googleConnectionAccessTokens: 0,
  operationInputs: 0,
  operationPreStates: 0,
  operationPreviews: 0,
  operationResultPreviews: 0,
  operationResults: 0,
  auditPayloads: 0,
  secretValues: 0,
  total: 0,
});

const addCount = (counts: KeyRotationCounts, key: Exclude<keyof KeyRotationCounts, 'total'>, present: boolean): void => {
  if (!present) return;
  counts[key] += 1;
  counts.total += 1;
};

const addKid = (kids: Set<string>, blob: EncryptedBlob | null): void => {
  if (blob !== null) kids.add(blob.kid);
};

const connectionFromRow = (
  encryptor: EncryptorPort,
  row: typeof schema.googleConnections.$inferSelect,
): GoogleConnectionPlaintext => {
  const encrypted = GoogleConnectionSchema.parse({
    ...row,
    accessTokenExpiresAt: nullableIso(row.accessTokenExpiresAt),
    refreshTokenIssuedAt: iso(row.refreshTokenIssuedAt),
    createdAt: iso(row.createdAt),
    lastRefreshedAt: iso(row.lastRefreshedAt),
    lastUsedAt: iso(row.lastUsedAt),
  });
  return {
    id: encrypted.id,
    label: encrypted.label,
    accountEmail: encrypted.accountEmail,
    providers: encrypted.providers,
    grantedScopes: encrypted.grantedScopes,
    refreshToken: decryptedString(encryptor, encrypted.refreshTokenCipher),
    accessToken:
      encrypted.accessTokenCipher === null ? null : decryptedString(encryptor, encrypted.accessTokenCipher),
    accessTokenExpiresAt: encrypted.accessTokenExpiresAt,
    status: encrypted.status,
    refreshTokenIssuedAt: encrypted.refreshTokenIssuedAt,
    createdAt: encrypted.createdAt,
    lastRefreshedAt: encrypted.lastRefreshedAt,
    lastUsedAt: encrypted.lastUsedAt,
  };
};

const credentialFromRow = (row: typeof schema.credentials.$inferSelect) =>
  CredentialSchema.parse({
    ...row,
    expiresAt: nullableIso(row.expiresAt),
    revokedAt: nullableIso(row.revokedAt),
    createdAt: iso(row.createdAt),
    lastUsedAt: iso(row.lastUsedAt),
  });

const projectFromRow = (row: typeof schema.projects.$inferSelect) =>
  ProjectSchema.parse({
    ...row,
    createdAt: nullableIso(row.createdAt),
    submittedAt: nullableIso(row.submittedAt),
    decidedAt: nullableIso(row.decidedAt),
    startedAt: nullableIso(row.startedAt),
    finishedAt: nullableIso(row.finishedAt),
    expiresAt: nullableIso(row.expiresAt),
    previewedAt: nullableIso(row.previewedAt),
  });

const operationRecordFromRow = (
  encryptor: EncryptorPort,
  row: typeof schema.operationRecords.$inferSelect,
): OperationRecordPlaintext => {
  const encrypted = OperationRecordSchema.parse({
    ...row,
    preStatePurgedAt: nullableIso(row.preStatePurgedAt),
    previewedAt: nullableIso(row.previewedAt),
    proposedAt: nullableIso(row.proposedAt),
    decidedAt: nullableIso(row.decidedAt),
    startedAt: nullableIso(row.startedAt),
    finishedAt: nullableIso(row.finishedAt),
  });
  return {
    id: encrypted.id,
    projectId: encrypted.projectId,
    sequence: encrypted.sequence,
    operationId: encrypted.operationId,
    kind: encrypted.kind,
    clientRef: encrypted.clientRef,
    input: nullablePlaintext(encryptor, encrypted.input),
    inputHash: encrypted.inputHash,
    status: encrypted.status,
    preState: nullablePlaintext(encryptor, encrypted.preState),
    preStateHash: encrypted.preStateHash,
    preStatePurgedAt: encrypted.preStatePurgedAt,
    preview: nullablePlaintext(encryptor, encrypted.preview),
    previewedAt: encrypted.previewedAt,
    resultPreview: nullablePlaintext(encryptor, encrypted.resultPreview),
    result: nullablePlaintext(encryptor, encrypted.result),
    error: encrypted.error,
    attempts: encrypted.attempts,
    undoesOperationId: encrypted.undoesOperationId,
    undoneByOperationId: encrypted.undoneByOperationId,
    boundRegistryVersion: encrypted.boundRegistryVersion,
    proposedAt: encrypted.proposedAt,
    decidedAt: encrypted.decidedAt,
    startedAt: encrypted.startedAt,
    finishedAt: encrypted.finishedAt,
  };
};

const approvalFromRow = (row: typeof schema.approvals.$inferSelect) =>
  ApprovalSchema.parse({
    ...row,
    expiresAt: iso(row.expiresAt),
    consumedAt: nullableIso(row.consumedAt),
    decidedAt: iso(row.decidedAt),
  });

const auditEventFromRow = (
  encryptor: EncryptorPort,
  row: typeof schema.auditEvents.$inferSelect,
): AuditEventPlaintext => {
  const encrypted = AuditEventSchema.parse({ ...row, at: iso(row.at) });
  return {
    id: encrypted.id,
    seq: encrypted.seq,
    at: encrypted.at,
    actor: encrypted.actor,
    action: encrypted.action,
    subject: encrypted.subject,
    callKind: encrypted.callKind,
    payload: encrypted.payload === null ? null : encryptor.decryptJson(encrypted.payload),
    payloadHash: encrypted.payloadHash,
    prevHash: encrypted.prevHash,
    hash: encrypted.hash,
  };
};

const ownerTokenFromRow = (row: typeof schema.ownerTokens.$inferSelect) =>
  OwnerTokenSchema.parse({
    ...row,
    createdAt: iso(row.createdAt),
    lastUsedAt: nullableIso(row.lastUsedAt),
    revokedAt: nullableIso(row.revokedAt),
  });

const ownerSessionFromRow = (row: typeof schema.ownerSessions.$inferSelect) =>
  OwnerSessionSchema.parse({
    ...row,
    createdAt: iso(row.createdAt),
    lastSeenAt: iso(row.lastSeenAt),
    idleExpiresAt: iso(row.idleExpiresAt),
    absoluteExpiresAt: iso(row.absoluteExpiresAt),
    revokedAt: nullableIso(row.revokedAt),
  });

const constantTimeEqual = (left: string, right: string): boolean => {
  const leftBuffer = Buffer.from(left, 'utf8');
  const rightBuffer = Buffer.from(right, 'utf8');
  return leftBuffer.length === rightBuffer.length && timingSafeEqual(leftBuffer, rightBuffer);
};

export const createLedgerRepositories = (
  db: LedgerDb,
  encryptor: EncryptorPort,
  hasher: HasherPort,
  executionLocker: ExecutionLocker,
  events: StatusEventPublisher = noStatusEvents,
): LedgerRepositories => {
  const projectChanged = (changed: StatusEvent[], row: typeof schema.projects.$inferSelect): Project => {
    const project = projectFromRow(row);
    changed.push(projectStatusEvent(project));
    return project;
  };
  const insertOperationRecord = async (
    tx: LedgerDb,
    record: OperationRecordPlaintext,
  ): Promise<OperationRecordPlaintext> => {
    const rows = await tx
      .insert(schema.operationRecords)
      .values({
        id: record.id,
        projectId: record.projectId,
        sequence: record.sequence,
        operationId: record.operationId,
        kind: record.kind,
        clientRef: record.clientRef,
        input: nullableCiphertext(encryptor, record.input),
        inputHash: record.inputHash,
        status: record.status,
        preState: nullableCiphertext(encryptor, record.preState),
        preStateHash: record.preStateHash,
        preStatePurgedAt: record.preStatePurgedAt,
        preview: nullableCiphertext(encryptor, record.preview),
        previewedAt: record.previewedAt,
        resultPreview: nullableCiphertext(encryptor, record.resultPreview),
        result: nullableCiphertext(encryptor, record.result),
        error: record.error,
        attempts: record.attempts,
        undoesOperationId: record.undoesOperationId,
        undoneByOperationId: record.undoneByOperationId,
        boundRegistryVersion: record.boundRegistryVersion,
        proposedAt: record.proposedAt,
        decidedAt: record.decidedAt,
        startedAt: record.startedAt,
        finishedAt: record.finishedAt,
      })
      .returning();
    return operationRecordFromRow(encryptor, requiredRow(rows));
  };

  const appendAuditWithin = async (tx: LedgerDb, event: AuditAppendInput): Promise<AuditEventPlaintext> => {
    await tx.execute(sql`select pg_advisory_xact_lock(hashtextextended('ztab.audit', 0))`);
    const rows = await tx.select().from(schema.auditEvents).orderBy(desc(schema.auditEvents.seq)).limit(1);
    const previous = optionalRow(rows);
    const payloadHash = computePayloadHash(hasher, event.payload);
    const appendEvent: Omit<AuditEventPlaintext, 'payload' | 'hash'> & Pick<AuditAppendInput, 'payload'> = {
      ...event,
      seq: previous === null ? 1 : previous.seq + 1,
      payloadHash,
      prevHash: previous === null ? genesisHash : previous.hash,
    };
    const hash = computeAuditHash(hasher, appendEvent);
    const inserted = await tx
      .insert(schema.auditEvents)
      .values({
        id: appendEvent.id,
        seq: appendEvent.seq,
        at: appendEvent.at,
        actor: appendEvent.actor,
        action: appendEvent.action,
        subject: appendEvent.subject,
        callKind: appendEvent.callKind,
        payload: appendEvent.payload === null ? null : encryptor.encryptJson(appendEvent.payload),
        payloadHash: appendEvent.payloadHash,
        prevHash: appendEvent.prevHash,
        hash,
      })
      .returning();
    return auditEventFromRow(encryptor, requiredRow(inserted));
  };

  const countEncryptedBlobsWithin = async (tx: LedgerDb): Promise<KeyRotationCounts> => {
    const counts = emptyKeyRotationCounts();
    const connections = await tx.select().from(schema.googleConnections);
    for (const row of connections) {
      addCount(counts, 'googleConnectionRefreshTokens', true);
      addCount(counts, 'googleConnectionAccessTokens', row.accessTokenCipher !== null);
    }
    const operations = await tx.select().from(schema.operationRecords);
    for (const row of operations) {
      addCount(counts, 'operationInputs', row.input !== null);
      addCount(counts, 'operationPreStates', row.preState !== null);
      addCount(counts, 'operationPreviews', row.preview !== null);
      addCount(counts, 'operationResultPreviews', row.resultPreview !== null);
      addCount(counts, 'operationResults', row.result !== null);
    }
    const audit = await tx.select().from(schema.auditEvents);
    for (const row of audit) {
      addCount(counts, 'auditPayloads', row.payload !== null);
    }
    const secretVersions = await tx.select().from(schema.secretVersions);
    for (const row of secretVersions) {
      addCount(counts, 'secretValues', row.valueCipher !== null);
    }
    return counts;
  };

  const encryptedBlobKeyIdsWithin = async (tx: LedgerDb): Promise<readonly string[]> => {
    const kids = new Set<string>();
    const connections = await tx.select().from(schema.googleConnections);
    for (const row of connections) {
      addKid(kids, row.refreshTokenCipher);
      addKid(kids, row.accessTokenCipher);
    }
    const operations = await tx.select().from(schema.operationRecords);
    for (const row of operations) {
      addKid(kids, row.input);
      addKid(kids, row.preState);
      addKid(kids, row.preview);
      addKid(kids, row.resultPreview);
      addKid(kids, row.result);
    }
    const audit = await tx.select().from(schema.auditEvents);
    for (const row of audit) {
      addKid(kids, row.payload);
    }
    const secretVersions = await tx.select().from(schema.secretVersions);
    for (const row of secretVersions) {
      addKid(kids, row.valueCipher);
    }
    return [...kids].sort();
  };

  const rotateBlob = (target: EncryptorPort, value: EncryptedBlob): EncryptedBlob =>
    target.encryptJson(encryptor.decryptJson(value));

  const rotateNullableBlob = (target: EncryptorPort, value: EncryptedBlob | null): EncryptedBlob | null =>
    value === null ? null : rotateBlob(target, value);

  const rotateEncryptedBlobsWithin = async (tx: LedgerDb, target: EncryptorPort): Promise<KeyRotationCounts> => {
    const counts = emptyKeyRotationCounts();
    const connections = await tx.select().from(schema.googleConnections);
    for (const row of connections) {
      await tx
        .update(schema.googleConnections)
        .set({
          refreshTokenCipher: rotateBlob(target, row.refreshTokenCipher),
          accessTokenCipher: rotateNullableBlob(target, row.accessTokenCipher),
        })
        .where(eq(schema.googleConnections.id, row.id));
      addCount(counts, 'googleConnectionRefreshTokens', true);
      addCount(counts, 'googleConnectionAccessTokens', row.accessTokenCipher !== null);
    }
    const operations = await tx.select().from(schema.operationRecords);
    for (const row of operations) {
      await tx
        .update(schema.operationRecords)
        .set({
          input: rotateNullableBlob(target, row.input),
          preState: rotateNullableBlob(target, row.preState),
          preview: rotateNullableBlob(target, row.preview),
          resultPreview: rotateNullableBlob(target, row.resultPreview),
          result: rotateNullableBlob(target, row.result),
        })
        .where(eq(schema.operationRecords.id, row.id));
      addCount(counts, 'operationInputs', row.input !== null);
      addCount(counts, 'operationPreStates', row.preState !== null);
      addCount(counts, 'operationPreviews', row.preview !== null);
      addCount(counts, 'operationResultPreviews', row.resultPreview !== null);
      addCount(counts, 'operationResults', row.result !== null);
    }
    const audit = await tx.select().from(schema.auditEvents);
    for (const row of audit) {
      await tx
        .update(schema.auditEvents)
        .set({ payload: rotateNullableBlob(target, row.payload) })
        .where(eq(schema.auditEvents.id, row.id));
      addCount(counts, 'auditPayloads', row.payload !== null);
    }
    const secretVersions = await tx
      .select()
      .from(schema.secretVersions)
      .where(isNotNull(schema.secretVersions.valueCipher))
      .for('update');
    for (const row of secretVersions) {
      await tx
        .update(schema.secretVersions)
        .set({ valueCipher: rotateNullableBlob(target, row.valueCipher) })
        .where(
          and(
            eq(schema.secretVersions.secretId, row.secretId),
            eq(schema.secretVersions.version, row.version),
            isNotNull(schema.secretVersions.valueCipher),
          ),
        );
      addCount(counts, 'secretValues', true);
    }
    return counts;
  };

  return {
  googleConnections: {
    create: async (connection) => {
      const rows = await db
        .insert(schema.googleConnections)
        .values({
          id: connection.id,
          label: connection.label,
          accountEmail: connection.accountEmail,
          providers: connection.providers,
          grantedScopes: connection.grantedScopes,
          refreshTokenCipher: encryptor.encryptJson(connection.refreshToken),
          accessTokenCipher: nullableCiphertext(encryptor, connection.accessToken),
          accessTokenExpiresAt: connection.accessTokenExpiresAt,
          status: connection.status,
          refreshTokenIssuedAt: connection.refreshTokenIssuedAt ?? connection.createdAt,
          createdAt: connection.createdAt,
          lastRefreshedAt: connection.lastRefreshedAt,
          lastUsedAt: connection.lastUsedAt,
        })
        .returning();
      return connectionFromRow(encryptor, requiredRow(rows));
    },
    findById: async (id) => {
      const rows = await db.select().from(schema.googleConnections).where(eq(schema.googleConnections.id, id));
      const row = optionalRow(rows);
      return row === null ? null : connectionFromRow(encryptor, row);
    },
    list: async () => {
      const rows = await db.select().from(schema.googleConnections).orderBy(asc(schema.googleConnections.createdAt));
      return rows.map((row) => connectionFromRow(encryptor, row));
    },
    findByLabel: async (label) => {
      const rows = await db.select().from(schema.googleConnections).where(eq(schema.googleConnections.label, label));
      const row = optionalRow(rows);
      return row === null ? null : connectionFromRow(encryptor, row);
    },
    replaceGrant: async (input) => {
      const rows = await db
        .update(schema.googleConnections)
        .set({
          accountEmail: input.accountEmail,
          grantedScopes: [...input.grantedScopes],
          refreshTokenCipher: encryptor.encryptJson(input.refreshToken),
          accessTokenCipher: encryptor.encryptJson(input.accessToken),
          accessTokenExpiresAt: input.accessTokenExpiresAt,
          status: 'active',
          refreshTokenIssuedAt: input.reconnectedAt,
          lastRefreshedAt: input.reconnectedAt,
        })
        .where(eq(schema.googleConnections.id, input.id))
        .returning();
      const row = optionalRow(rows);
      return row === null ? null : connectionFromRow(encryptor, row);
    },
    storeAccessToken: async (input) => {
      const rows = await db
        .update(schema.googleConnections)
        .set({
          accessTokenCipher: encryptor.encryptJson(input.accessToken),
          accessTokenExpiresAt: input.accessTokenExpiresAt,
          lastRefreshedAt: input.refreshedAt,
        })
        .where(eq(schema.googleConnections.id, input.id))
        .returning();
      const row = optionalRow(rows);
      return row === null ? null : connectionFromRow(encryptor, row);
    },
    markNeedsReconnect: async (id, nowIso) => {
      const rows = await db
        .update(schema.googleConnections)
        .set({ status: 'needs_reconnect', accessTokenCipher: null, accessTokenExpiresAt: null, lastRefreshedAt: nowIso })
        .where(eq(schema.googleConnections.id, id))
        .returning();
      const row = optionalRow(rows);
      return row === null ? null : connectionFromRow(encryptor, row);
    },
    revoke: async (id, revokedAt) => {
      const rows = await db
        .update(schema.googleConnections)
        .set({
          refreshTokenCipher: encryptor.encryptJson(''),
          accessTokenCipher: null,
          accessTokenExpiresAt: null,
          status: 'revoked',
          lastRefreshedAt: revokedAt,
        })
        .where(eq(schema.googleConnections.id, id))
        .returning();
      const row = optionalRow(rows);
      return row === null ? null : connectionFromRow(encryptor, row);
    },
  },
  credentials: {
    create: async (credential) => {
      const rows = await db.insert(schema.credentials).values(credential).returning();
      return credentialFromRow(requiredRow(rows));
    },
    findById: async (id) => {
      const rows = await db.select().from(schema.credentials).where(eq(schema.credentials.id, id));
      const row = optionalRow(rows);
      return row === null ? null : credentialFromRow(row);
    },
    list: async () => {
      const rows = await db.select().from(schema.credentials).orderBy(asc(schema.credentials.createdAt));
      return rows.map(credentialFromRow);
    },
    revoke: async (id, revokedAt) => {
      const existing = await db.select().from(schema.credentials).where(eq(schema.credentials.id, id));
      const row = optionalRow(existing);
      if (row === null) return null;
      if (row.revokedAt !== null) return credentialFromRow(row);
      const rows = await db
        .update(schema.credentials)
        .set({ revokedAt })
        .where(eq(schema.credentials.id, id))
        .returning();
      return credentialFromRow(requiredRow(rows));
    },
  },
  projects: {
    create: async (project) =>
      afterCommit(events, async (changed) => projectChanged(changed, requiredRow(await db.insert(schema.projects).values(project).returning()))),
    findById: async (id) => {
      const rows = await db.select().from(schema.projects).where(eq(schema.projects.id, id));
      const row = optionalRow(rows);
      return row === null ? null : projectFromRow(row);
    },
    list: async () => {
      const rows = await db.select().from(schema.projects).orderBy(asc(schema.projects.createdAt));
      return rows.map(projectFromRow);
    },
    listByCredentialId: async (credentialId) => {
      const rows = await db
        .select()
        .from(schema.projects)
        .where(eq(schema.projects.credentialId, credentialId))
        .orderBy(asc(schema.projects.createdAt));
      return rows.map(projectFromRow);
    },
    withExecutionLock: executionLocker,
    freezeAndSubmit: async (input) =>
      afterCommit(events, async (changed) => db.transaction(async (tx) => {
        await tx.execute(sql`select pg_advisory_xact_lock(hashtextextended(${input.projectId}, 0))`);
        const existing = await tx.select().from(schema.projects).where(eq(schema.projects.id, input.projectId));
        const row = optionalRow(existing);
        if (row === null) return { ok: false, reason: 'not_found' };
        if (row.status !== 'draft') return { ok: false, reason: 'conflict' };

        for (const sequence of input.sequences) {
          const updatedOperation = await tx
            .update(schema.operationRecords)
            .set({ sequence: sequence.sequence, status: sequence.status })
            .where(and(eq(schema.operationRecords.id, sequence.operationRecordId), eq(schema.operationRecords.status, sequence.fromStatus)))
            .returning();
          if (updatedOperation.length === 0) return { ok: false, reason: 'conflict' };
        }

        const updated = await tx
          .update(schema.projects)
          .set({
            status: input.projectStatus,
            submittedAt: input.submittedAt,
            startedAt: input.startedAt,
            expiresAt: input.expiresAt,
            projectHash: input.projectHash,
            boundExecutionMode: input.boundExecutionMode,
            boundAllowHighRiskAuto: input.boundAllowHighRiskAuto,
          })
          .where(eq(schema.projects.id, input.projectId))
          .returning();
        return { ok: true, project: projectChanged(changed, requiredRow(updated)) };
      })),
    approveItems: async (input) =>
      afterCommit(events, async (changed) => db.transaction(async (tx) => {
        await tx.execute(sql`select pg_advisory_xact_lock(hashtextextended(${input.projectId}, 0))`);
        const existing = await tx.select().from(schema.projects).where(eq(schema.projects.id, input.projectId));
        const row = optionalRow(existing);
        if (row === null) return { ok: false, reason: 'not_found' };
        if (row.status !== 'submitted') return { ok: false, reason: 'conflict' };

        if (input.approvals.length > 0) {
          const approvedTransitions = input.approvedTransitions;
          for (const transition of approvedTransitions) {
            const updatedOperation = await tx
              .update(schema.operationRecords)
              .set({ status: transition.toStatus, decidedAt: input.decidedAt })
              .where(
                and(
                  eq(schema.operationRecords.id, transition.operationRecordId),
                  eq(schema.operationRecords.projectId, input.projectId),
                  eq(schema.operationRecords.status, transition.fromStatus),
                ),
              )
              .returning();
            if (updatedOperation.length === 0) return { ok: false, reason: 'conflict' };
          }
          await tx.insert(schema.approvals).values([...input.approvals]);
        }
        const rejectedTransitions = input.rejectedTransitions;
        for (const transition of rejectedTransitions) {
          const updatedOperation = await tx
            .update(schema.operationRecords)
            .set({ status: transition.toStatus, decidedAt: input.decidedAt, finishedAt: input.decidedAt })
            .where(
              and(
                eq(schema.operationRecords.id, transition.operationRecordId),
                eq(schema.operationRecords.projectId, input.projectId),
                eq(schema.operationRecords.status, transition.fromStatus),
              ),
            )
            .returning();
          if (updatedOperation.length === 0) return { ok: false, reason: 'conflict' };
        }

        const updated = await tx
          .update(schema.projects)
          .set({ status: input.projectStatus, decidedAt: input.decidedAt, startedAt: input.startedAt })
          .where(eq(schema.projects.id, input.projectId))
          .returning();
        return { ok: true, project: projectChanged(changed, requiredRow(updated)) };
      })),
    updateExecutionStatus: async (input) => {
      const terminalStatuses = new Set([
        'executed',
        'partially_failed',
        'failed',
        'undone',
        'partially_undone',
        'cancelled',
        'expired',
      ]);
      const set: Partial<typeof schema.projects.$inferInsert> = { status: input.status };
      if (input.status === 'executing') set.startedAt = input.nowIso;
      if (terminalStatuses.has(input.status)) set.finishedAt = input.nowIso;
      return afterCommit(events, async (changed) =>
        db.transaction(async (tx) => {
          const before = optionalRow(await tx.select({ status: schema.projects.status }).from(schema.projects).where(eq(schema.projects.id, input.projectId)).for('update'));
          const row = optionalRow(await tx.update(schema.projects).set(set).where(eq(schema.projects.id, input.projectId)).returning());
          if (row === null) return null;
          return before?.status === row.status ? projectFromRow(row) : projectChanged(changed, row);
        }),
      );
    },
    updateProjectHash: async (input) => {
      const rows = await db
        .update(schema.projects)
        .set({ projectHash: input.projectHash, previewedAt: input.previewedAt })
        .where(eq(schema.projects.id, input.projectId))
        .returning();
      const row = optionalRow(rows);
      return row === null ? null : projectFromRow(row);
    },
    reject: async (projectId, nowIso) =>
      afterCommit(events, async (changed) => db.transaction(async (tx) => {
        const existing = await tx.select().from(schema.projects).where(eq(schema.projects.id, projectId));
        const row = optionalRow(existing);
        if (row === null) return { ok: false, reason: 'not_found' };
        if (row.status === 'rejected') return { ok: true, project: projectFromRow(row) };
        if (row.status !== 'submitted') return { ok: false, reason: 'conflict' };
        await tx
          .update(schema.operationRecords)
          .set({ status: 'rejected', decidedAt: nowIso, finishedAt: nowIso })
          .where(
            and(
              eq(schema.operationRecords.projectId, projectId),
              eq(schema.operationRecords.status, 'proposed'),
            ),
          );
        const updated = await tx
          .update(schema.projects)
          .set({ status: 'rejected', decidedAt: nowIso, finishedAt: nowIso })
          .where(eq(schema.projects.id, projectId))
          .returning();
        return { ok: true, project: projectChanged(changed, requiredRow(updated)) };
      })),
    cancel: async (projectId, nowIso) =>
      afterCommit(events, async (changed) => db.transaction(async (tx) => {
        const existing = await tx.select().from(schema.projects).where(eq(schema.projects.id, projectId));
        const row = optionalRow(existing);
        if (row === null) return { ok: false, reason: 'not_found' };
        if (!['draft', 'submitted', 'approved', 'partially_approved', 'executing'].includes(row.status)) {
          return { ok: false, reason: 'conflict' };
        }
        await tx
          .update(schema.operationRecords)
          .set({ status: 'cancelled', decidedAt: nowIso, finishedAt: nowIso })
          .where(
            and(
              eq(schema.operationRecords.projectId, projectId),
              inArray(schema.operationRecords.status, ['proposed', 'approved']),
            ),
          );
        if (row.status === 'executing') return { ok: true, project: projectFromRow(row) };
        const updated = await tx
          .update(schema.projects)
          .set({ status: 'cancelled', decidedAt: nowIso, finishedAt: nowIso })
          .where(eq(schema.projects.id, projectId))
          .returning();
        return { ok: true, project: projectChanged(changed, requiredRow(updated)) };
      })),
    sweepExpired: async (nowIso) =>
      afterCommit(events, async (changed) => db.transaction(async (tx) => {
        const expiredProjects = await tx
          .update(schema.projects)
          .set({ status: 'expired', finishedAt: nowIso })
          .where(
            and(
              sql`${schema.projects.expiresAt} is not null`,
              sql`${schema.projects.expiresAt} < ${nowIso}`,
              inArray(schema.projects.status, ['submitted', 'approved', 'partially_approved']),
            ),
          )
          .returning();
        for (const project of expiredProjects) projectChanged(changed, project);
        const projectIds = expiredProjects.map((project) => project.id);
        if (projectIds.length === 0) return { projects: 0, operations: 0 };
        const expiredOperations = await tx
          .update(schema.operationRecords)
          .set({ status: 'expired', decidedAt: nowIso, finishedAt: nowIso })
          .where(
            and(
              inArray(schema.operationRecords.projectId, projectIds),
              inArray(schema.operationRecords.kind, ['write', 'undo']),
              inArray(schema.operationRecords.status, ['proposed', 'approved']),
            ),
          )
          .returning();
        return { projects: expiredProjects.length, operations: expiredOperations.length };
      })),
  },
  operationRecords: {
    create: async (record) => {
      const rows = await db
        .insert(schema.operationRecords)
        .values({
          id: record.id,
          projectId: record.projectId,
          sequence: record.sequence,
          operationId: record.operationId,
          kind: record.kind,
          clientRef: record.clientRef,
          input: nullableCiphertext(encryptor, record.input),
          inputHash: record.inputHash,
          status: record.status,
          preState: nullableCiphertext(encryptor, record.preState),
          preStateHash: record.preStateHash,
          preStatePurgedAt: record.preStatePurgedAt,
          preview: nullableCiphertext(encryptor, record.preview),
          previewedAt: record.previewedAt,
          resultPreview: nullableCiphertext(encryptor, record.resultPreview),
          result: nullableCiphertext(encryptor, record.result),
          error: record.error,
          attempts: record.attempts,
          undoesOperationId: record.undoesOperationId,
          undoneByOperationId: record.undoneByOperationId,
          boundRegistryVersion: record.boundRegistryVersion,
          proposedAt: record.proposedAt,
          decidedAt: record.decidedAt,
          startedAt: record.startedAt,
          finishedAt: record.finishedAt,
        })
        .returning();
      return operationRecordFromRow(encryptor, requiredRow(rows));
    },
    createProposed: async (record) =>
      db.transaction(async (tx) => {
        if (record.projectId !== null && record.clientRef !== null) {
          const existing = await tx
            .select()
            .from(schema.operationRecords)
            .where(
              and(
                eq(schema.operationRecords.projectId, record.projectId),
                eq(schema.operationRecords.clientRef, record.clientRef),
              ),
            );
          const row = optionalRow(existing);
          if (row !== null) return { record: operationRecordFromRow(encryptor, row), created: false };
        }
        const rows = await tx
          .insert(schema.operationRecords)
          .values({
            id: record.id,
            projectId: record.projectId,
            sequence: record.sequence,
            operationId: record.operationId,
            kind: record.kind,
            clientRef: record.clientRef,
            input: nullableCiphertext(encryptor, record.input),
            inputHash: record.inputHash,
            status: record.status,
            preState: nullableCiphertext(encryptor, record.preState),
            preStateHash: record.preStateHash,
            preStatePurgedAt: record.preStatePurgedAt,
            preview: nullableCiphertext(encryptor, record.preview),
            previewedAt: record.previewedAt,
            resultPreview: nullableCiphertext(encryptor, record.resultPreview),
            result: nullableCiphertext(encryptor, record.result),
            error: record.error,
            attempts: record.attempts,
            undoesOperationId: record.undoesOperationId,
            undoneByOperationId: record.undoneByOperationId,
            boundRegistryVersion: record.boundRegistryVersion,
            proposedAt: record.proposedAt,
            decidedAt: record.decidedAt,
            startedAt: record.startedAt,
            finishedAt: record.finishedAt,
          })
          .returning();
        return { record: operationRecordFromRow(encryptor, requiredRow(rows)), created: true };
      }),
    findById: async (id) => {
      const rows = await db.select().from(schema.operationRecords).where(eq(schema.operationRecords.id, id));
      const row = optionalRow(rows);
      return row === null ? null : operationRecordFromRow(encryptor, row);
    },
    findByProjectIdAndClientRef: async (projectId, clientRef) => {
      const rows = await db
        .select()
        .from(schema.operationRecords)
        .where(and(eq(schema.operationRecords.projectId, projectId), eq(schema.operationRecords.clientRef, clientRef)));
      const row = optionalRow(rows);
      return row === null ? null : operationRecordFromRow(encryptor, row);
    },
    listByProjectId: async (projectId) => {
      const rows = await db
        .select()
        .from(schema.operationRecords)
        .where(eq(schema.operationRecords.projectId, projectId))
        .orderBy(asc(schema.operationRecords.sequence));
      return rows.map((row) => operationRecordFromRow(encryptor, row));
    },
    listExecuting: async () => {
      const rows = await db
        .select()
        .from(schema.operationRecords)
        .where(eq(schema.operationRecords.status, 'executing'));
      return rows.map((row) => operationRecordFromRow(encryptor, row));
    },
    listPending: async (operationIds) => {
      const rows = await db
        .select()
        .from(schema.operationRecords)
        .where(
          and(
            inArray(schema.operationRecords.status, ['proposed', 'approved']),
            inArray(schema.operationRecords.operationId, [...operationIds]),
          ),
        )
        .orderBy(asc(schema.operationRecords.id));
      return rows.map((row) => operationRecordFromRow(encryptor, row));
    },
    storePreview: async (input) => {
      const rows = await db
        .update(schema.operationRecords)
        .set({
          preview: encryptor.encryptJson(input.preview),
          previewedAt: input.previewedAt,
          preStateHash: input.preStateHash,
        })
        .where(eq(schema.operationRecords.id, input.operationRecordId))
        .returning();
      const row = optionalRow(rows);
      return row === null ? null : operationRecordFromRow(encryptor, row);
    },
    storeResultPreview: async (input) => {
      const rows = await db
        .update(schema.operationRecords)
        .set({ resultPreview: encryptor.encryptJson(input.resultPreview) })
        .where(eq(schema.operationRecords.id, input.operationRecordId))
        .returning();
      const row = optionalRow(rows);
      return row === null ? null : operationRecordFromRow(encryptor, row);
    },
    startExecution: async (input) =>
      db.transaction(async (tx) => {
        await tx.execute(sql`select pg_advisory_xact_lock(hashtextextended(${input.recordId}, 0))`);
        const approvalRow =
          input.approvalId === null
            ? null
            : optionalRow(await tx.select().from(schema.approvals).where(eq(schema.approvals.id, input.approvalId)));
        if (input.approvalId !== null && approvalRow === null) return { ok: false, reason: 'not_found' };
        if (approvalRow !== null && approvalRow.operationRecordId !== input.recordId) {
          return { ok: false, reason: 'approval_mismatch' };
        }
        const recordRows = await tx.select().from(schema.operationRecords).where(eq(schema.operationRecords.id, input.recordId));
        const recordRow = optionalRow(recordRows);
        if (recordRow === null) return { ok: false, reason: 'not_found' };
        if (recordRow.attempts >= input.maxAttempts) return { ok: false, reason: 'attempts_exhausted' };
        if (recordRow.status !== input.fromStatus) return { ok: false, reason: 'conflict' };

        const approval =
          approvalRow === null
            ? null
            : approvalRow.consumedAt === null
            ? approvalFromRow(
                requiredRow(
                  await tx
                    .update(schema.approvals)
                    .set({ consumedAt: input.startedAt })
                    .where(eq(schema.approvals.id, approvalRow.id))
                    .returning(),
                ),
              )
            : approvalFromRow(approvalRow);
        const updated = await tx
          .update(schema.operationRecords)
          .set({
            status: input.toStatus,
            preState: nullableCiphertext(encryptor, input.preState),
            preStateHash: input.preStateHash,
            attempts: recordRow.attempts + 1,
            startedAt: input.startedAt,
            error: null,
          })
          .where(and(eq(schema.operationRecords.id, input.recordId), eq(schema.operationRecords.status, input.fromStatus)))
          .returning();
        if (updated.length === 0) return { ok: false, reason: 'conflict' };
        return { ok: true, record: operationRecordFromRow(encryptor, requiredRow(updated)), approval };
      }),
    finishExecution: async (input) =>
      db.transaction(async (tx) => {
        const rows = await tx
          .update(schema.operationRecords)
          .set(
            input.outcome.ok
              ? {
                  status: input.successStatus,
                  result: encryptor.encryptJson(input.outcome.result),
                  error: null,
                  finishedAt: input.finishedAt,
                }
              : {
                  status: input.failureStatus,
                  result: null,
                  error: input.outcome.error,
                  finishedAt: input.finishedAt,
                },
          )
          .where(and(eq(schema.operationRecords.id, input.recordId), eq(schema.operationRecords.status, input.fromStatus)))
          .returning();
        const row = optionalRow(rows);
        if (row === null) return null;
        await appendAuditWithin(tx, input.audit);
        return operationRecordFromRow(encryptor, row);
      }),
    failBeforeExecution: async (input) => {
      const rows = await db
        .update(schema.operationRecords)
        .set({ status: input.toStatus, error: input.error, finishedAt: input.finishedAt })
        .where(and(eq(schema.operationRecords.id, input.recordId), eq(schema.operationRecords.status, input.fromStatus)))
        .returning();
      const row = optionalRow(rows);
      return row === null ? null : operationRecordFromRow(encryptor, row);
    },
    interruptExecuting: async (input) =>
      db.transaction(async (tx) => {
        const rows = await tx
          .update(schema.operationRecords)
          .set({ status: input.toStatus, error: input.error, finishedAt: input.nowIso })
          .where(eq(schema.operationRecords.status, input.fromStatus))
          .returning();
        const recovered = rows.map((row) => operationRecordFromRow(encryptor, row));
        const undoingOriginalIds = recovered
          .filter((record) => record.kind === 'undo' && record.undoesOperationId !== null)
          .flatMap((record) => (record.undoesOperationId === null ? [] : [record.undoesOperationId]));
        if (undoingOriginalIds.length > 0) {
          await tx
            .update(schema.operationRecords)
            .set({ undoneByOperationId: null })
            .where(
              and(
                inArray(schema.operationRecords.id, undoingOriginalIds),
                eq(schema.operationRecords.status, 'undoing'),
              ),
            );
        }
        return recovered;
      }),
    startUndo: async (input) =>
      db.transaction(async (tx) => {
        const originalRows = await tx
          .select()
          .from(schema.operationRecords)
          .where(eq(schema.operationRecords.id, input.originalId));
        const original = optionalRow(originalRows);
        if (original === null) return { ok: false, reason: 'not_found' };
        if (original.status !== input.originalFromStatus) {
          return { ok: false, reason: 'conflict' };
        }
        const updatedOriginal = await tx
          .update(schema.operationRecords)
          .set({ status: input.originalToStatus, startedAt: input.startedAt, error: null })
          .where(and(eq(schema.operationRecords.id, input.originalId), eq(schema.operationRecords.status, input.originalFromStatus)))
          .returning();
        if (updatedOriginal.length === 0) return { ok: false, reason: 'conflict' };
        const undo = await insertOperationRecord(tx, input.undoRecord);
        for (const audit of input.audits) {
          await appendAuditWithin(tx, audit);
        }
        return {
          ok: true,
          original: operationRecordFromRow(encryptor, requiredRow(updatedOriginal)),
          undoRecord: undo,
        };
      }),
    finishUndo: async (input) =>
      db.transaction(async (tx) => {
        const undoRows = await tx
          .select()
          .from(schema.operationRecords)
          .where(eq(schema.operationRecords.id, input.undoRecordId));
        const undoRow = optionalRow(undoRows);
        if (undoRow === null) return { ok: false, reason: 'not_found' };
        const originalRows = await tx
          .select()
          .from(schema.operationRecords)
          .where(eq(schema.operationRecords.id, input.originalId));
        const originalRow = optionalRow(originalRows);
        if (originalRow === null) return { ok: false, reason: 'not_found' };
        if (originalRow.status !== input.originalFromStatus || undoRow.status !== input.undoFromStatus) {
          return { ok: false, reason: 'conflict' };
        }
        const updatedUndo = await tx
          .update(schema.operationRecords)
          .set(
            input.outcome.ok
              ? {
                  status: input.successUndoStatus,
                  result: encryptor.encryptJson(input.outcome.result),
                  error: null,
                  finishedAt: input.finishedAt,
                }
              : {
                  status: input.failureUndoStatus,
                  result: null,
                  error: input.outcome.error,
                  finishedAt: input.finishedAt,
                },
          )
          .where(and(eq(schema.operationRecords.id, input.undoRecordId), eq(schema.operationRecords.status, input.undoFromStatus)))
          .returning();
        const updatedOriginal = await tx
          .update(schema.operationRecords)
          .set(
            input.outcome.ok
              ? {
                  status: input.successOriginalStatus,
                  undoneByOperationId: input.undoRecordId,
                  error: null,
                  finishedAt: input.finishedAt,
                }
              : {
                  status: input.failureOriginalStatus,
                  error: {
                    code: 'undo_failed',
                    message: 'Undo failed',
                    details: input.outcome.error,
                  },
                  finishedAt: input.finishedAt,
                },
          )
          .where(and(eq(schema.operationRecords.id, input.originalId), eq(schema.operationRecords.status, input.originalFromStatus)))
          .returning();
        if (updatedUndo.length === 0 || updatedOriginal.length === 0) return { ok: false, reason: 'conflict' };
        await appendAuditWithin(tx, input.audit);
        return {
          ok: true,
          original: operationRecordFromRow(encryptor, requiredRow(updatedOriginal)),
          undoRecord: operationRecordFromRow(encryptor, requiredRow(updatedUndo)),
        };
      }),
  },
  approvals: {
    create: async (approval) => {
      const rows = await db.insert(schema.approvals).values(approval).returning();
      return approvalFromRow(requiredRow(rows));
    },
    findById: async (id) => {
      const rows = await db.select().from(schema.approvals).where(eq(schema.approvals.id, id));
      const row = optionalRow(rows);
      return row === null ? null : approvalFromRow(row);
    },
    findByOperationRecordId: async (operationRecordId) => {
      const rows = await db
        .select()
        .from(schema.approvals)
        .where(eq(schema.approvals.operationRecordId, operationRecordId));
      const row = optionalRow(rows);
      return row === null ? null : approvalFromRow(row);
    },
  },
  auditEvents: {
    append: async (event) =>
      db.transaction(async (tx) => appendAuditWithin(tx, event)),
    findById: async (id) => {
      const rows = await db.select().from(schema.auditEvents).where(eq(schema.auditEvents.id, id));
      const row = optionalRow(rows);
      return row === null ? null : auditEventFromRow(encryptor, row);
    },
    findBySeq: async (seq) => {
      const rows = await db.select().from(schema.auditEvents).where(eq(schema.auditEvents.seq, seq));
      const row = optionalRow(rows);
      return row === null ? null : auditEventFromRow(encryptor, row);
    },
    list: async () => {
      const rows = await db.select().from(schema.auditEvents).orderBy(asc(schema.auditEvents.seq));
      return rows.map((row) => auditEventFromRow(encryptor, row));
    },
    verifyChain: async () => {
      const rows = await db.select().from(schema.auditEvents).orderBy(asc(schema.auditEvents.seq));
      let previousHash = genesisHash;
      let head = { seq: 0, hash: genesisHash };
      for (const row of rows) {
        const encrypted = AuditEventSchema.parse({ ...row, at: iso(row.at) });
        if (encrypted.prevHash !== previousHash) {
          return err(appError('internal', 'Audit chain broken', { seq: encrypted.seq, reason: 'prev_hash_mismatch' }));
        }
        const expectedHash = computeAuditHash(hasher, encrypted);
        if (encrypted.hash !== expectedHash) {
          return err(appError('internal', 'Audit chain broken', { seq: encrypted.seq, reason: 'hash_mismatch' }));
        }
        if (encrypted.payload !== null) {
          try {
            const payload = encryptor.decryptJson(encrypted.payload);
            const expectedPayloadHash = computePayloadHash(hasher, payload);
            if (encrypted.payloadHash !== expectedPayloadHash) {
              return err(appError('internal', 'Audit chain broken', { seq: encrypted.seq, reason: 'payload_hash_mismatch' }));
            }
          } catch {
            return err(appError('internal', 'Audit chain broken', { seq: encrypted.seq, reason: 'payload_decrypt_failed' }));
          }
        }
        previousHash = encrypted.hash;
        head = { seq: encrypted.seq, hash: encrypted.hash };
      }
      return ok(head);
    },
  },
  ownerAuth: {
    hasActiveToken: async () => {
      const rows = await db
        .select()
        .from(schema.ownerTokens)
        .where(sql`${schema.ownerTokens.revokedAt} is null`)
        .limit(1);
      return rows.length > 0;
    },
    findActiveTokenById: async (id) => {
      const rows = await db
        .select()
        .from(schema.ownerTokens)
        .where(and(eq(schema.ownerTokens.id, id), sql`${schema.ownerTokens.revokedAt} is null`))
        .limit(1);
      const row = optionalRow(rows);
      return row === null ? null : ownerTokenFromRow(row);
    },
    findSessionByHash: async (sessionHash) => {
      const rows = await db
        .select()
        .from(schema.ownerSessions)
        .where(eq(schema.ownerSessions.sessionHash, sessionHash))
        .limit(1);
      const row = optionalRow(rows);
      return row === null ? null : ownerSessionFromRow(row);
    },
    listActiveSessions: async () => {
      const rows = await db
        .select()
        .from(schema.ownerSessions)
        .where(sql`${schema.ownerSessions.revokedAt} is null`)
        .orderBy(desc(schema.ownerSessions.lastSeenAt), desc(schema.ownerSessions.createdAt));
      return rows.map(ownerSessionFromRow);
    },
    createSession: async (input) =>
      db.transaction(async (tx) => {
        await tx.execute(sql`select pg_advisory_xact_lock(hashtextextended('ztab.owner_auth', 0))`);
        const sessionRows = await tx.insert(schema.ownerSessions).values(input.session).returning();
        const activeRows = await tx
          .select()
          .from(schema.ownerSessions)
          .where(sql`${schema.ownerSessions.revokedAt} is null`)
          .orderBy(desc(schema.ownerSessions.createdAt));
        for (const row of activeRows.slice(input.activeSessionLimit)) {
          await tx
            .update(schema.ownerSessions)
            .set({ revokedAt: input.session.createdAt })
            .where(eq(schema.ownerSessions.id, row.id));
        }
        await appendAuditWithin(tx, input.auditEvent);
        return ownerSessionFromRow(requiredRow(sessionRows));
      }),
    touchSession: async (input) => {
      const rows = await db
        .update(schema.ownerSessions)
        .set({ lastSeenAt: input.lastSeenAt, idleExpiresAt: input.idleExpiresAt })
        .where(eq(schema.ownerSessions.id, input.id))
        .returning();
      const row = optionalRow(rows);
      return row === null ? null : ownerSessionFromRow(row);
    },
    revokeSession: async (input) =>
      db.transaction(async (tx) => {
        const rows = await tx
          .update(schema.ownerSessions)
          .set({ revokedAt: input.revokedAt })
          .where(and(eq(schema.ownerSessions.id, input.id), sql`${schema.ownerSessions.revokedAt} is null`))
          .returning();
        const row = optionalRow(rows);
        if (row !== null) await appendAuditWithin(tx, input.auditEvent);
        return row === null ? null : ownerSessionFromRow(row);
      }),
    revokeAllSessions: async (input) =>
      db.transaction(async (tx) => {
        await tx.execute(sql`select pg_advisory_xact_lock(hashtextextended('ztab.owner_auth', 0))`);
        const rows = await tx
          .update(schema.ownerSessions)
          .set({ revokedAt: input.revokedAt })
          .where(sql`${schema.ownerSessions.revokedAt} is null`)
          .returning();
        await appendAuditWithin(tx, input.auditEvent);
        return rows.length;
      }),
    replaceSetupCode: async (input) => {
      await db
        .insert(schema.ownerSetupCode)
        .values({ id: 1, codeHash: input.codeHash, createdAt: input.createdAt, consumedAt: null })
        .onConflictDoUpdate({
          target: schema.ownerSetupCode.id,
          set: { codeHash: input.codeHash, createdAt: input.createdAt, consumedAt: null },
        });
    },
    initialise: async (input) =>
      db.transaction(async (tx) => {
        await tx.execute(sql`select pg_advisory_xact_lock(hashtextextended('ztab.owner_auth', 0))`);
        const activeTokens = await tx
          .select()
          .from(schema.ownerTokens)
          .where(sql`${schema.ownerTokens.revokedAt} is null`)
          .limit(1);
        if (activeTokens.length > 0) return { ok: false, reason: 'already_initialised' };

        const setupRows = await tx
          .select()
          .from(schema.ownerSetupCode)
          .where(and(eq(schema.ownerSetupCode.id, 1), sql`${schema.ownerSetupCode.consumedAt} is null`))
          .limit(1);
        const setup = optionalRow(setupRows);
        if (setup === null || !constantTimeEqual(setup.codeHash, input.codeHash)) {
          return { ok: false, reason: 'invalid_setup_code' };
        }

        const tokenRows = await tx.insert(schema.ownerTokens).values(input.token).returning();
        await tx
          .update(schema.ownerSetupCode)
          .set({ consumedAt: input.consumedAt })
          .where(eq(schema.ownerSetupCode.id, 1));
        await appendAuditWithin(tx, input.auditEvent);
        return { ok: true, token: ownerTokenFromRow(requiredRow(tokenRows)) };
      }),
    rotate: async (input) =>
      db.transaction(async (tx) => {
        await tx.execute(sql`select pg_advisory_xact_lock(hashtextextended('ztab.owner_auth', 0))`);
        const activeTokens = await tx
          .select()
          .from(schema.ownerTokens)
          .where(sql`${schema.ownerTokens.revokedAt} is null`);
        if (activeTokens.length === 0) return { ok: false, reason: 'not_initialised' };
        await tx
          .update(schema.ownerTokens)
          .set({ revokedAt: input.revokedAt })
          .where(sql`${schema.ownerTokens.revokedAt} is null`);
        await tx
          .update(schema.ownerSessions)
          .set({ revokedAt: input.revokedAt })
          .where(sql`${schema.ownerSessions.revokedAt} is null`);
        const tokenRows = await tx.insert(schema.ownerTokens).values(input.token).returning();
        await appendAuditWithin(tx, {
          ...input.auditEvent,
          payload: { oldTokenIds: activeTokens.map((token) => token.id), newTokenId: input.token.id },
        });
        return { ok: true, token: ownerTokenFromRow(requiredRow(tokenRows)) };
      }),
    reset: async (input) =>
      db.transaction(async (tx) => {
        await tx.execute(sql`select pg_advisory_xact_lock(hashtextextended('ztab.owner_auth', 0))`);
        await tx
          .update(schema.ownerTokens)
          .set({ revokedAt: input.revokedAt })
          .where(sql`${schema.ownerTokens.revokedAt} is null`);
        await tx
          .update(schema.ownerSessions)
          .set({ revokedAt: input.revokedAt })
          .where(sql`${schema.ownerSessions.revokedAt} is null`);
        await appendAuditWithin(tx, input.auditEvent);
      }),
  },
  secrets: createSecretRepository(db, encryptor, appendAuditWithin),
  releases: createReleaseRepository(db, appendAuditWithin, encryptor, events),
  maintenance: {
    countEncryptedBlobs: async () => countEncryptedBlobsWithin(db),
    encryptedBlobKeyIds: async () => encryptedBlobKeyIdsWithin(db),
    rotateEncryptedBlobs: async (target) => db.transaction(async (tx) => rotateEncryptedBlobsWithin(tx, target)),
    sweepRetention: async (input) =>
      db.transaction(async (tx) => {
        const releasePayloads = await purgeSettledReleasePayloadsWithin(tx, input.purgeBeforeIso);
        const rows = await tx
          .select()
          .from(schema.operationRecords)
          .where(
            and(
              sql`${schema.operationRecords.finishedAt} is not null`,
              sql`${schema.operationRecords.finishedAt} < ${input.purgeBeforeIso}`,
              sql`(${schema.operationRecords.input} is not null or ${schema.operationRecords.preState} is not null or ${schema.operationRecords.preview} is not null or ${schema.operationRecords.resultPreview} is not null or ${schema.operationRecords.result} is not null)`,
            ),
          );
        const auditRows = await tx
          .select()
          .from(schema.auditEvents)
          .where(
            and(
              sql`${schema.auditEvents.at} < ${input.purgeBeforeIso}`,
              sql`${schema.auditEvents.callKind} is not null`,
              sql`${schema.auditEvents.payload} is not null`,
            ),
          );
        const counts = rows.reduce(
          (total, row) => ({
            records: total.records + 1,
            inputs: total.inputs + (row.input === null ? 0 : 1),
            preStates: total.preStates + (row.preState === null ? 0 : 1),
            previews: total.previews + (row.preview === null ? 0 : 1),
            resultPreviews: total.resultPreviews + (row.resultPreview === null ? 0 : 1),
            results: total.results + (row.result === null ? 0 : 1),
          }),
          { records: 0, inputs: 0, preStates: 0, previews: 0, resultPreviews: 0, results: 0 },
        );
        if (rows.length > 0) {
          await tx
            .update(schema.operationRecords)
            .set({ input: null, preState: null, preview: null, resultPreview: null, result: null, preStatePurgedAt: input.purgedAt })
            .where(inArray(schema.operationRecords.id, rows.map((row) => row.id)));
        }
        if (auditRows.length > 0) {
          await tx
            .update(schema.auditEvents)
            .set({ payload: null })
            .where(inArray(schema.auditEvents.id, auditRows.map((row) => row.id)));
        }
        return { ...counts, auditPayloads: auditRows.length, ...(releasePayloads > 0 ? { releasePayloads } : {}) };
      }),
  },
  };
};
