import { createCipheriv, randomBytes, randomUUID } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { PGlite, type Results, type Transaction } from '@electric-sql/pglite';
import { sql } from 'drizzle-orm';
import { drizzle } from 'drizzle-orm/pglite';
import { migrate } from 'drizzle-orm/pglite/migrator';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { createAesGcmEncryptor } from '#adapters/crypto/encryptor.js';
import { sha256Hasher } from '#adapters/crypto/hasher.js';
import type { EncryptedBlob, JsonValue } from '#core/domain/index.js';
import type { AuditAppendInput, OperationRecordPlaintext } from '#core/server/index.js';

import { migrationsFolder } from './client.js';
import { countLegacyEncryptedBlobs, encryptedBlobKeyIds, upgradeLegacyEncryptedBlobs } from './encrypted-columns.js';
import { LEDGER_SCAN_BATCH_ROWS } from './keyset.js';
import { createLedgerRepositories } from './repositories.js';
import * as schema from './schema.js';

const masterKey = Buffer.alloc(32).toString('base64');
const encryptor = createAesGcmEncryptor(masterKey, 'scan-test');
const longAgo = '2026-01-01T00:00:00.000Z';
const ledgerRows = LEDGER_SCAN_BATCH_ROWS * 3 + 5;
const secretRows = LEDGER_SCAN_BATCH_ROWS + 3;
const jsonbTypeId = 3802;
const tempDirs: string[] = [];

afterEach(async () => {
  vi.restoreAllMocks();
  await Promise.all(tempDirs.splice(0).map((dir) => rm(dir, { recursive: true, force: true })));
});

interface ObservedQuery {
  text: string;
  result: Results;
}

const observeQueries = (client: PGlite): ObservedQuery[] => {
  const observed: ObservedQuery[] = [];
  const record = async (text: string, pending: Promise<Results>): Promise<Results> => {
    const result = await pending;
    observed.push({ text, result });
    return result;
  };
  const observeTransaction = (tx: Transaction): Transaction => {
    const query = tx.query.bind(tx);
    vi.spyOn(tx, 'query').mockImplementation((text, params, options) => record(text, query(text, params, options)));
    return tx;
  };
  const query = client.query.bind(client);
  const transaction = client.transaction.bind(client);
  vi.spyOn(client, 'query').mockImplementation((text, params, options) => record(text, query(text, params, options)));
  vi.spyOn(client, 'transaction').mockImplementation((callback) => transaction((tx) => callback(observeTransaction(tx))));
  return observed;
};

const legacyBlob = (plaintext: JsonValue): EncryptedBlob => {
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', Buffer.from(masterKey, 'base64'), iv);
  const ct = Buffer.concat([cipher.update(JSON.stringify(plaintext), 'utf8'), cipher.final()]);
  return { v: 1, kid: 'scan-test', iv: iv.toString('base64'), ct: ct.toString('base64'), tag: cipher.getAuthTag().toString('base64') };
};

const finishedRead = (): OperationRecordPlaintext => {
  const id = randomUUID();
  return {
    id,
    projectId: null,
    sequence: null,
    operationId: 'http.request',
    kind: 'read',
    clientRef: null,
    input: { id },
    inputHash: `hash:${id}`,
    status: 'executed',
    preState: null,
    preStateHash: null,
    preStatePurgedAt: null,
    preview: null,
    previewedAt: null,
    resultPreview: { body: 'x'.repeat(256) },
    result: { body: 'y'.repeat(256) },
    error: null,
    attempts: 1,
    undoesOperationId: null,
    undoneByOperationId: null,
    boundRegistryVersion: '1',
    proposedAt: longAgo,
    decidedAt: longAgo,
    startedAt: longAgo,
    finishedAt: longAgo,
  };
};

const openLedger = async () => {
  const dataDir = await mkdtemp(join(tmpdir(), 'ztab-ledger-scans-'));
  tempDirs.push(dataDir);
  const client = new PGlite(dataDir);
  const db = drizzle(client, { schema });
  await migrate(db, { migrationsFolder });
  const repositories = createLedgerRepositories(db, encryptor, sha256Hasher, async (_projectId, run) => ({ ok: true, value: await run() }));
  return { client, db, repositories };
};

const ledgerPayloadReads = (observed: readonly ObservedQuery[]) =>
  observed.filter(
    ({ text, result }) =>
      /^\s*select/iu.test(text) &&
      /"(operation_records|audit_events|secret_versions)"/u.test(text) &&
      result.fields.some((field) => field.dataTypeID === jsonbTypeId),
  );

const ownerEvent = (action: AuditAppendInput['action'], secretId?: string): AuditAppendInput => ({
  id: randomUUID(),
  at: longAgo,
  actor: { kind: 'owner', authId: null },
  action,
  subject: secretId === undefined ? {} : { secretId },
  callKind: null,
  payload: {},
});

const seedSecrets = async (repositories: ReturnType<typeof createLedgerRepositories>): Promise<void> => {
  const poolId = randomUUID();
  await expect(
    repositories.secrets.createPool({
      pool: { id: poolId, name: 'scans', description: 'scan pool', createdAt: longAgo, updatedAt: longAgo },
      auditEvent: ownerEvent('secret.pool_created'),
    }),
  ).resolves.toMatchObject({ ok: true });
  for (let row = 0; row < secretRows; row += 1) {
    const id = randomUUID();
    await expect(
      repositories.secrets.create({
        secret: {
          id,
          poolId,
          name: `scan-${String(row)}`,
          description: 'scan secret',
          placement: { kind: 'header', name: 'Authorization', scheme: 'bearer' },
          hosts: [{ host: 'api.example.com', scheme: 'https' }],
          extraRequestHeaders: [],
          approvalPolicy: 'batch',
          rateLimit: { callsPerMinute: 60, callsPerDay: 2000 },
          graceSeconds: 0,
          createdAt: longAgo,
        },
        value: { kind: 'token', value: `scan-secret-value-${String(row)}` },
        auditEvent: ownerEvent('secret.created', id),
      }),
    ).resolves.toMatchObject({ ok: true });
  }
};

describe('ledger scans over large ledger and secret tables', () => {
  it('read payload rows in bounded keyset batches during the boot checks, key rotation, legacy upgrade, retention and audit listing', async () => {
    const { client, db, repositories } = await openLedger();
    try {
      for (let row = 0; row < ledgerRows; row += 1) {
        const record = finishedRead();
        await repositories.operationRecords.create(record);
        await db.execute(sql`update operation_records set input = ${JSON.stringify(legacyBlob(record.input))}::jsonb where id = ${record.id}`);
        await repositories.auditEvents.append({
          id: randomUUID(),
          at: longAgo,
          actor: { kind: 'system' },
          action: 'http.call',
          subject: { operationRecordId: record.id },
          callKind: 'execute',
          payload: { body: 'z'.repeat(256) },
        });
      }
      await seedSecrets(repositories);
      const auditRows = ledgerRows + secretRows + 1;
      const observed = observeQueries(client);

      await expect(countLegacyEncryptedBlobs(db)).resolves.toBe(ledgerRows);
      await expect(encryptedBlobKeyIds(db)).resolves.toEqual(['scan-test']);
      await expect(upgradeLegacyEncryptedBlobs(db, (blob, context) => encryptor.upgradeLegacyBlob(blob, context))).resolves.toMatchObject({
        operationInputs: ledgerRows,
      });
      await expect(countLegacyEncryptedBlobs(db)).resolves.toBe(0);
      await expect(repositories.auditEvents.verifyChain()).resolves.toMatchObject({ ok: true, value: { seq: auditRows } });
      await expect(repositories.auditEvents.list({ afterSeq: 3, limit: 4 })).resolves.toMatchObject([{ seq: 4 }, { seq: 5 }, { seq: 6 }, { seq: 7 }]);
      const dryRunCounts = await repositories.maintenance.countEncryptedBlobs();
      expect(dryRunCounts).toMatchObject({ operationInputs: ledgerRows, operationResults: ledgerRows, auditPayloads: auditRows, secretValues: secretRows });
      const nextKey = randomBytes(32).toString('base64');
      await expect(repositories.maintenance.rotateEncryptedBlobs(createAesGcmEncryptor(nextKey, 'scan-next'))).resolves.toEqual(dryRunCounts);
      await expect(repositories.maintenance.encryptedBlobKeyIds?.()).resolves.toEqual(['scan-next']);
      await expect(
        repositories.maintenance.sweepRetention({ purgeBeforeIso: '2026-06-01T00:00:00.000Z', purgedAt: '2026-06-01T00:00:00.000Z' }),
      ).resolves.toMatchObject({ records: ledgerRows, inputs: ledgerRows, results: ledgerRows, resultPreviews: ledgerRows, auditPayloads: ledgerRows });

      const payloadReads = ledgerPayloadReads(observed);
      expect(payloadReads.length).toBeGreaterThan(ledgerRows / LEDGER_SCAN_BATCH_ROWS);
      expect(Math.max(...payloadReads.map(({ result }) => result.rows.length))).toBeLessThanOrEqual(LEDGER_SCAN_BATCH_ROWS);
    } finally {
      await client.close();
    }
  }, 120_000);
});
