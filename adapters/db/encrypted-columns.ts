import { and, eq, isNotNull } from 'drizzle-orm';
import type { NodePgDatabase } from 'drizzle-orm/node-postgres';
import type { PgliteDatabase } from 'drizzle-orm/pglite';

import type { EncryptedBlob } from '#core/domain/index.js';
import type { EncryptionContext, EncryptionPurpose, KeyRotationCounts } from '#core/server/index.js';

import * as schema from './schema.js';

type EncryptedColumnsDb = PgliteDatabase<typeof schema> | NodePgDatabase<typeof schema>;
type CountKey = Exclude<keyof KeyRotationCounts, 'total'>;
type OperationColumn = 'input' | 'preState' | 'preview' | 'resultPreview' | 'result';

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

export interface EncryptedBlobRewrite {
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
  const operations = await tx.select().from(schema.operationRecords);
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
  const audit = await tx.select().from(schema.auditEvents);
  for (const row of audit) {
    const payload = next(row.payload, auditPayloadContext(row.id), 'auditPayloads');
    if (payload !== undefined) {
      await tx.update(schema.auditEvents).set({ payload }).where(eq(schema.auditEvents.id, row.id));
    }
  }
  const liveSecretVersions = tx.select().from(schema.secretVersions).where(isNotNull(schema.secretVersions.valueCipher));
  const secretVersions = plan.rewrite === undefined ? await liveSecretVersions : await liveSecretVersions.for('update');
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
  return counts;
};

export const countLegacyEncryptedBlobs = async (db: EncryptedColumnsDb): Promise<number> =>
  (await rewriteEncryptedBlobsWithin(db, { selects: (blob) => blob.v === 1 })).total;

export const upgradeLegacyEncryptedBlobs = (
  db: EncryptedColumnsDb,
  upgrade: (blob: EncryptedBlob, context: EncryptionContext) => EncryptedBlob,
): Promise<KeyRotationCounts> =>
  db.transaction(async (tx) => rewriteEncryptedBlobsWithin(tx, { selects: (blob) => blob.v === 1, rewrite: upgrade }));
