import { and, asc, eq, gt, isNotNull, sql, type SQL } from 'drizzle-orm';
import type { NodePgDatabase } from 'drizzle-orm/node-postgres';
import type { AnyPgColumn } from 'drizzle-orm/pg-core';
import type { PgliteDatabase } from 'drizzle-orm/pglite';
import { z } from 'zod';

import type { EncryptedBlob } from '#core/domain/index.js';
import type { EncryptionContext, EncryptionPurpose, KeyRotationCounts } from '#core/server/index.js';

import { keysetBatches } from './keyset.js';
import * as schema from './schema.js';

type EncryptedColumnsDb = PgliteDatabase<typeof schema> | NodePgDatabase<typeof schema>;
type CountKey = Exclude<keyof KeyRotationCounts, 'total'>;
type OperationColumn = 'input' | 'preState' | 'preview' | 'resultPreview' | 'result';
interface SecretVersionKey {
  secretId: string;
  version: number;
}

const operationPurposes: Record<OperationColumn, EncryptionPurpose> = {
  input: 'operation_record.input',
  preState: 'operation_record.pre_state',
  preview: 'operation_record.preview',
  resultPreview: 'operation_record.result_preview',
  result: 'operation_record.result',
};

export const refreshTokenContext = (connectionId: string): EncryptionContext => ({
  purpose: 'google_connection.refresh_token',
  recordId: connectionId,
});

export const accessTokenContext = (connectionId: string): EncryptionContext => ({
  purpose: 'google_connection.access_token',
  recordId: connectionId,
});

export const operationContext = (column: OperationColumn, operationRecordId: string): EncryptionContext => ({
  purpose: operationPurposes[column],
  recordId: operationRecordId,
});

export const auditPayloadContext = (auditEventId: string): EncryptionContext => ({
  purpose: 'audit_event.payload',
  recordId: auditEventId,
});

export const secretValueContext = (secretId: string, version: number): EncryptionContext => ({
  purpose: 'secret_version.value',
  recordId: secretId,
  version,
});

export const emptyKeyRotationCounts = (): KeyRotationCounts => ({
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

interface EncryptedBlobRewrite {
  selects: (blob: EncryptedBlob) => boolean;
  rewrite?: (blob: EncryptedBlob, context: EncryptionContext) => EncryptedBlob;
}

export const rewriteEncryptedBlobsWithin = async (
  tx: EncryptedColumnsDb,
  plan: EncryptedBlobRewrite,
): Promise<KeyRotationCounts> => {
  const counts = emptyKeyRotationCounts();
  const next = (blob: EncryptedBlob | null, context: EncryptionContext, key: CountKey): EncryptedBlob | undefined => {
    if (blob === null || !plan.selects(blob)) return undefined;
    counts[key] += 1;
    counts.total += 1;
    return plan.rewrite === undefined ? undefined : plan.rewrite(blob, context);
  };
  const connections = await tx.select().from(schema.googleConnections);
  for (const row of connections) {
    const refreshTokenCipher = next(row.refreshTokenCipher, refreshTokenContext(row.id), 'googleConnectionRefreshTokens');
    const accessTokenCipher = next(row.accessTokenCipher, accessTokenContext(row.id), 'googleConnectionAccessTokens');
    const set = {
      ...(refreshTokenCipher === undefined ? {} : { refreshTokenCipher }),
      ...(accessTokenCipher === undefined ? {} : { accessTokenCipher }),
    };
    if (Object.keys(set).length > 0) {
      await tx.update(schema.googleConnections).set(set).where(eq(schema.googleConnections.id, row.id));
    }
  }
  const operationBatches = keysetBatches(
    (after: string | undefined, limit) =>
      tx
        .select({
          id: schema.operationRecords.id,
          input: schema.operationRecords.input,
          preState: schema.operationRecords.preState,
          preview: schema.operationRecords.preview,
          resultPreview: schema.operationRecords.resultPreview,
          result: schema.operationRecords.result,
        })
        .from(schema.operationRecords)
        .where(after === undefined ? undefined : gt(schema.operationRecords.id, after))
        .orderBy(asc(schema.operationRecords.id))
        .limit(limit),
    (row) => row.id,
  );
  for await (const operations of operationBatches) {
    for (const row of operations) {
      const input = next(row.input, operationContext('input', row.id), 'operationInputs');
      const preState = next(row.preState, operationContext('preState', row.id), 'operationPreStates');
      const preview = next(row.preview, operationContext('preview', row.id), 'operationPreviews');
      const resultPreview = next(row.resultPreview, operationContext('resultPreview', row.id), 'operationResultPreviews');
      const result = next(row.result, operationContext('result', row.id), 'operationResults');
      const set = {
        ...(input === undefined ? {} : { input }),
        ...(preState === undefined ? {} : { preState }),
        ...(preview === undefined ? {} : { preview }),
        ...(resultPreview === undefined ? {} : { resultPreview }),
        ...(result === undefined ? {} : { result }),
      };
      if (Object.keys(set).length > 0) {
        await tx.update(schema.operationRecords).set(set).where(eq(schema.operationRecords.id, row.id));
      }
    }
  }
  const auditBatches = keysetBatches(
    (after: number | undefined, limit) =>
      tx
        .select({ id: schema.auditEvents.id, seq: schema.auditEvents.seq, payload: schema.auditEvents.payload })
        .from(schema.auditEvents)
        .where(after === undefined ? undefined : gt(schema.auditEvents.seq, after))
        .orderBy(asc(schema.auditEvents.seq))
        .limit(limit),
    (row) => row.seq,
  );
  for await (const audit of auditBatches) {
    for (const row of audit) {
      const payload = next(row.payload, auditPayloadContext(row.id), 'auditPayloads');
      if (payload !== undefined) {
        await tx.update(schema.auditEvents).set({ payload }).where(eq(schema.auditEvents.id, row.id));
      }
    }
  }
  const secretVersionBatches = keysetBatches(
    (after: SecretVersionKey | undefined, limit) => {
      const page = tx
        .select()
        .from(schema.secretVersions)
        .where(
          and(
            isNotNull(schema.secretVersions.valueCipher),
            after === undefined
              ? undefined
              : sql`(${schema.secretVersions.secretId}, ${schema.secretVersions.version}) > (${after.secretId}::uuid, ${after.version}::integer)`,
          ),
        )
        .orderBy(asc(schema.secretVersions.secretId), asc(schema.secretVersions.version))
        .limit(limit);
      return plan.rewrite === undefined ? page : page.for('update');
    },
    (row): SecretVersionKey => ({ secretId: row.secretId, version: row.version }),
  );
  for await (const secretVersions of secretVersionBatches) {
    for (const row of secretVersions) {
      const valueCipher = next(row.valueCipher, secretValueContext(row.secretId, row.version), 'secretValues');
      if (valueCipher !== undefined) {
        await tx
          .update(schema.secretVersions)
          .set({ valueCipher })
          .where(
            and(
              eq(schema.secretVersions.secretId, row.secretId),
              eq(schema.secretVersions.version, row.version),
              isNotNull(schema.secretVersions.valueCipher),
            ),
          );
      }
    }
  }
  return counts;
};

const encryptedColumns: readonly AnyPgColumn[] = [
  schema.googleConnections.refreshTokenCipher,
  schema.googleConnections.accessTokenCipher,
  schema.operationRecords.input,
  schema.operationRecords.preState,
  schema.operationRecords.preview,
  schema.operationRecords.resultPreview,
  schema.operationRecords.result,
  schema.auditEvents.payload,
  schema.secretVersions.valueCipher,
];

const blobFieldOf = (column: AnyPgColumn, field: 'v' | 'kid'): SQL =>
  sql`select ${column}->>${field} as value from ${column.table}`;

const legacyCount = z.object({ rows: z.tuple([z.object({ legacy: z.coerce.number().int() })]) });
const keyIdRows = z.object({ rows: z.array(z.object({ kid: z.string().min(1) })) });

export const countLegacyEncryptedBlobs = async (db: EncryptedColumnsDb): Promise<number> => {
  const fieldValues = sql.join(encryptedColumns.map((column) => blobFieldOf(column, 'v')), sql` union all `);
  const result = await db.execute(sql`select count(*)::int as legacy from (${fieldValues}) as blobs where value = '1'`);
  return legacyCount.parse(result).rows[0].legacy;
};

export const encryptedBlobKeyIds = async (db: EncryptedColumnsDb): Promise<readonly string[]> => {
  const fieldValues = sql.join(encryptedColumns.map((column) => blobFieldOf(column, 'kid')), sql` union `);
  const result = await db.execute(sql`select value as kid from (${fieldValues}) as blobs where value is not null`);
  return keyIdRows.parse(result).rows.map((row) => row.kid).sort();
};

export const upgradeLegacyEncryptedBlobs = (
  db: EncryptedColumnsDb,
  upgrade: (blob: EncryptedBlob, context: EncryptionContext) => EncryptedBlob,
): Promise<KeyRotationCounts> =>
  db.transaction(async (tx) => rewriteEncryptedBlobsWithin(tx, { selects: (blob) => blob.v === 1, rewrite: upgrade }));
