import { createCipheriv, randomBytes } from 'node:crypto';

import { sql } from 'drizzle-orm';
import { describe, expect, it } from 'vitest';
import { z } from 'zod';

import { createAesGcmEncryptor, createRotatingAesGcmEncryptor, keyIdForMasterKey } from '#adapters/crypto/encryptor.js';
import { sha256Hasher } from '#adapters/crypto/hasher.js';
import {
  canonicalize,
  EncryptedBlobSchema,
  type Approval,
  type EncryptedBlob,
  type AuditAction,
  type Credential,
  type JsonValue,
  type Project,
  type SecretPool,
  type SecretValue,
} from '#core/domain/index.js';
import type {
  AuditAppendInput,
  EncryptorPort,
  GoogleConnectionPlaintext,
  LedgerRepositories,
  OperationRecordPlaintext,
} from '#core/server/index.js';

import type { DbHandle } from './client.js';
import { auditPayloadContext, secretValueContext } from './encrypted-columns.js';

export type OpenLedgerDb = (encryptor: EncryptorPort) => Promise<DbHandle>;

const masterKey = Buffer.alloc(32).toString('base64');
const encryptor = createAesGcmEncryptor(masterKey, 'repository-test');
const now = '2026-09-22T12:00:00.000Z';

const legacyBlob = (plaintext: JsonValue): EncryptedBlob => {
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', Buffer.from(masterKey, 'base64'), iv);
  const ct = Buffer.concat([cipher.update(JSON.stringify(plaintext), 'utf8'), cipher.final()]);
  return { v: 1, kid: 'repository-test', iv: iv.toString('base64'), ct: ct.toString('base64'), tag: cipher.getAuthTag().toString('base64') };
};

const rawTextResultSchema = z.object({
  rows: z.tuple([z.object({ value: z.string() })]),
});

const auditInput = (id: string, action: AuditAppendInput['action']): AuditAppendInput => ({
  id,
  at: now,
  actor: { kind: 'system' },
  action,
  subject: {},
  callKind: null,
  payload: { note: action },
});

const seededLedger = async (db: DbHandle) => {
  const connection: GoogleConnectionPlaintext = {
    id: '00000000-0000-4000-8000-0000000a0001',
    label: 'personal',
    accountEmail: 'owner@example.com',
    providers: ['gmail'],
    grantedScopes: ['gmail.modify'],
    refreshToken: 'refresh',
    accessToken: null,
    accessTokenExpiresAt: null,
    status: 'active',
    createdAt: now,
    refreshTokenIssuedAt: now,
    lastRefreshedAt: now,
    lastUsedAt: now,
  };
  const credential: Credential = {
    id: '00000000-0000-4000-8000-0000000a0002',
    name: 'agent',
    connectionId: connection.id,
    secretHash: 'scrypt$hash',
    executionMode: 'approval',
    grants: [{ operationId: 'gmail.messages.modify', constraints: {} }],
    expiresAt: null,
    rateLimit: { requestsPerMinute: 600, googleCallsPerMinute: 1200, googleCallsPerDay: 20_000 },
    allowHighRiskAuto: false,
    revokedAt: null,
    createdAt: now,
    lastUsedAt: now,
  };
  const project: Project = {
    id: '00000000-0000-4000-8000-0000000a0003',
    name: 'batch',
    credentialId: credential.id,
    connectionId: connection.id,
    status: 'submitted',
    note: null,
    createdAt: now,
    submittedAt: now,
    decidedAt: null,
    startedAt: null,
    finishedAt: null,
    expiresAt: null,
    projectHash: 'project-hash',
    previewedAt: null,
    boundExecutionMode: 'approval',
    boundAllowHighRiskAuto: false,
  };
  await db.repositories.googleConnections.create(connection);
  await db.repositories.credentials.create(credential);
  await db.repositories.projects.create(project);
  return { connection, credential, project };
};

const ledgerRecord = (
  projectId: string,
  id: string,
  overrides: Partial<OperationRecordPlaintext> = {},
): OperationRecordPlaintext => ({
  id,
  projectId,
  sequence: 1,
  operationId: 'gmail.messages.modify',
  kind: 'write',
  clientRef: null,
  input: { id },
  inputHash: `hash:${id}`,
  status: 'executing',
  preState: { labelIds: ['INBOX'] },
  preStateHash: `pre:${id}`,
  preStatePurgedAt: null,
  preview: null,
  previewedAt: null,
  resultPreview: null,
  result: null,
  error: null,
  attempts: 1,
  undoesOperationId: null,
  undoneByOperationId: null,
  boundRegistryVersion: '1',
  proposedAt: now,
  decidedAt: now,
  startedAt: now,
  finishedAt: null,
  ...overrides,
});

export const repositorySuite = (driver: string, openDb: OpenLedgerDb): void => {
  describe(`ledger repositories on ${driver}`, () => {
    it('re-grants, refreshes and retires a connection without touching its id', async () => {
      const db = await openDb(encryptor);
      try {
        await db.migrate();
        const connection: GoogleConnectionPlaintext = {
          id: '00000000-0000-4000-8000-0000000b0001',
          label: 'personal',
          accountEmail: 'owner@example.com',
          providers: ['gmail'],
          grantedScopes: ['gmail.modify'],
          refreshToken: 'first-refresh',
          accessToken: null,
          accessTokenExpiresAt: null,
          status: 'needs_reconnect',
          createdAt: now,
          refreshTokenIssuedAt: now,
          lastRefreshedAt: now,
          lastUsedAt: now,
        };
        await db.repositories.googleConnections.create(connection);

        await expect(db.repositories.googleConnections.findByLabel('personal')).resolves.toEqual(connection);
        await expect(db.repositories.googleConnections.findByLabel('absent')).resolves.toBeNull();

        const reconnectedAt = '2026-09-22T09:00:00.000Z';
        await expect(
          db.repositories.googleConnections.replaceGrant({
            id: connection.id,
            accountEmail: 'owner@example.com',
            grantedScopes: ['gmail.modify', 'gmail.send'],
            refreshToken: 'second-refresh',
            accessToken: 'second-access',
            accessTokenExpiresAt: reconnectedAt,
            reconnectedAt,
          }),
        ).resolves.toMatchObject({
          id: connection.id,
          status: 'active',
          grantedScopes: ['gmail.modify', 'gmail.send'],
          refreshToken: 'second-refresh',
          accessToken: 'second-access',
          lastRefreshedAt: reconnectedAt,
        });

        const refreshedAt = '2026-09-22T10:00:00.000Z';
        await expect(
          db.repositories.googleConnections.storeAccessToken({
            id: connection.id,
            accessToken: 'third-access',
            accessTokenExpiresAt: refreshedAt,
            refreshedAt,
          }),
        ).resolves.toMatchObject({ accessToken: 'third-access', refreshToken: 'second-refresh', status: 'active' });

        const rawTokens = rawTextResultSchema.parse(
          await db.execute(sql`select access_token_cipher::text as value from google_connections where id = ${connection.id}`),
        );
        expect(rawTokens.rows[0].value).not.toContain('third-access');
        expect(rawTokens.rows[0].value).toContain('"ct"');

        await expect(db.repositories.googleConnections.list()).resolves.toMatchObject([
          { id: connection.id, accessToken: 'third-access' },
        ]);

        await expect(db.repositories.googleConnections.markNeedsReconnect(connection.id, refreshedAt)).resolves.toMatchObject(
          { status: 'needs_reconnect', accessToken: null, accessTokenExpiresAt: null },
        );
        await expect(db.repositories.googleConnections.revoke(connection.id, refreshedAt)).resolves.toMatchObject({
          status: 'revoked',
          refreshToken: '',
          accessToken: null,
          accessTokenExpiresAt: null,
        });

        const missing = '00000000-0000-4000-8000-0000000b0009';
        await expect(
          db.repositories.googleConnections.replaceGrant({
            id: missing,
            accountEmail: 'owner@example.com',
            grantedScopes: ['gmail.modify'],
            refreshToken: 'ignored',
            accessToken: 'ignored',
            accessTokenExpiresAt: null,
            reconnectedAt,
          }),
        ).resolves.toBeNull();
        await expect(
          db.repositories.googleConnections.storeAccessToken({
            id: missing,
            accessToken: 'ignored',
            accessTokenExpiresAt: null,
            refreshedAt,
          }),
        ).resolves.toBeNull();
        await expect(db.repositories.googleConnections.markNeedsReconnect(missing, refreshedAt)).resolves.toBeNull();
        await expect(db.repositories.googleConnections.revoke(missing, refreshedAt)).resolves.toBeNull();
      } finally {
        await db.close();
      }
    }, 30_000);

    it('initialises the owner token atomically from a setup-code hash', async () => {
      const db = await openDb(encryptor);
      try {
        await db.migrate();
        await db.repositories.ownerAuth.replaceSetupCode({ codeHash: 'setup-hash', createdAt: now });
        await expect(db.repositories.ownerAuth.hasActiveToken()).resolves.toBe(false);
        await expect(
          db.repositories.ownerAuth.initialise({
            codeHash: 'wrong-hash',
            token: {
              id: '00000000-0000-4000-8000-0000000c0001',
              tokenHash: 'token-hash',
              createdAt: now,
              lastUsedAt: null,
              revokedAt: null,
            },
            consumedAt: now,
            auditEvent: auditInput('00000000-0000-4000-8000-0000000c0002', 'owner.initialised'),
          }),
        ).resolves.toEqual({ ok: false, reason: 'invalid_setup_code' });

        await expect(
          db.repositories.ownerAuth.initialise({
            codeHash: 'setup-hash',
            token: {
              id: '00000000-0000-4000-8000-0000000c0003',
              tokenHash: 'token-hash',
              createdAt: now,
              lastUsedAt: null,
              revokedAt: null,
            },
            consumedAt: now,
            auditEvent: auditInput('00000000-0000-4000-8000-0000000c0004', 'owner.initialised'),
          }),
        ).resolves.toMatchObject({ ok: true, token: { tokenHash: 'token-hash', revokedAt: null } });
        await expect(db.repositories.ownerAuth.hasActiveToken()).resolves.toBe(true);
        await db.execute(sql`
          insert into owner_sessions (id, session_hash, owner_token_id, created_at, last_seen_at, idle_expires_at, absolute_expires_at, peer)
          values (
            ${'00000000-0000-4000-8000-0000000c0008'},
            ${'session-hash'},
            ${'00000000-0000-4000-8000-0000000c0003'},
            ${now},
            ${now},
            ${now},
            ${now},
            ${'127.0.0.1'}
          )
        `);
        await expect(
          db.repositories.ownerAuth.initialise({
            codeHash: 'setup-hash',
            token: {
              id: '00000000-0000-4000-8000-0000000c0005',
              tokenHash: 'second-token-hash',
              createdAt: now,
              lastUsedAt: null,
              revokedAt: null,
            },
            consumedAt: now,
            auditEvent: auditInput('00000000-0000-4000-8000-0000000c0006', 'owner.initialised'),
          }),
        ).resolves.toEqual({ ok: false, reason: 'already_initialised' });
        await expect(
          db.repositories.ownerAuth.reset({
            revokedAt: now,
            auditEvent: auditInput('00000000-0000-4000-8000-0000000c0007', 'owner.reset'),
          }),
        ).resolves.toBeUndefined();
        await expect(db.repositories.ownerAuth.hasActiveToken()).resolves.toBe(false);
        const activeSessions = rawTextResultSchema.parse(await db.execute(sql`select count(*)::text as value from owner_sessions where revoked_at is null`));
        expect(activeSessions.rows[0].value).toBe('0');
        await expect(db.repositories.auditEvents.list()).resolves.toMatchObject([
          { action: 'owner.initialised' },
          { action: 'owner.reset' },
        ]);
      } finally {
        await db.close();
      }
    }, 30_000);

    // why: PGlite serializes transactions; the overlapping Postgres test in repositories.postgres.test.ts discriminates a missing ztab.owner_auth lock
    it('lets exactly one of two concurrent owner initialisations win', async () => {
      const db = await openDb(encryptor);
      try {
        await db.migrate();
        await db.repositories.ownerAuth.replaceSetupCode({ codeHash: 'setup-hash', createdAt: now });
        const initialise = (suffix: string) =>
          db.repositories.ownerAuth.initialise({
            codeHash: 'setup-hash',
            token: {
              id: `00000000-0000-4000-8000-0000000e000${suffix}`,
              tokenHash: `token-hash-${suffix}`,
              createdAt: now,
              lastUsedAt: null,
              revokedAt: null,
            },
            consumedAt: now,
            auditEvent: auditInput(`00000000-0000-4000-8000-0000000e001${suffix}`, 'owner.initialised'),
          });

        const results = await Promise.all([initialise('1'), initialise('2')]);

        expect(results.filter((result) => result.ok)).toHaveLength(1);
        expect(results.filter((result) => !result.ok)).toEqual([{ ok: false, reason: 'already_initialised' }]);
        await expect(db.repositories.auditEvents.list()).resolves.toMatchObject([{ action: 'owner.initialised' }]);
      } finally {
        await db.close();
      }
    }, 30_000);

    it('grants exactly one owner failed-auth overflow claim per window under concurrency', async () => {
      const db = await openDb(encryptor);
      try {
        await db.migrate();
        const input = { peerKey: '127.0.0.1', limit: 2, nowIso: now };
        await db.rateLimits.consumeFailedOwnerAuthentication?.(input);
        await db.rateLimits.consumeFailedOwnerAuthentication?.(input);

        const claims = await Promise.all(Array.from({ length: 8 }, () => db.rateLimits.claimFailedOwnerAuthenticationOverflow?.(input) ?? Promise.resolve(false)));

        expect(claims.filter((claimed) => claimed)).toHaveLength(1);
        await expect(db.rateLimits.peekFailedOwnerAuthentication?.(input)).resolves.toMatchObject({ ok: false });
      } finally {
        await db.close();
      }
    }, 30_000);

    it('stores hashed owner sessions and caps active sessions at ten', async () => {
      const db = await openDb(encryptor);
      try {
        await db.migrate();
        await db.repositories.ownerAuth.replaceSetupCode({ codeHash: 'setup-hash', createdAt: now });
        const ownerToken = {
          id: '00000000-0000-4000-8000-0000000d0001',
          tokenHash: 'token-hash',
          createdAt: now,
          lastUsedAt: null,
          revokedAt: null,
        };
        await db.repositories.ownerAuth.initialise({
          codeHash: 'setup-hash',
          token: ownerToken,
          consumedAt: now,
          auditEvent: auditInput('00000000-0000-4000-8000-0000000d0002', 'owner.initialised'),
        });

        for (let index = 0; index < 11; index += 1) {
          const suffix = String(index + 3).padStart(4, '0');
          await db.repositories.ownerAuth.createSession({
            session: {
              id: `00000000-0000-4000-8000-0000000d${suffix}`,
              sessionHash: `session-hash-${String(index)}`,
              ownerTokenId: ownerToken.id,
              createdAt: new Date(Date.parse(now) + index).toISOString(),
              lastSeenAt: now,
              idleExpiresAt: '2026-09-22T12:30:00.000Z',
              absoluteExpiresAt: '2026-09-23T00:00:00.000Z',
              revokedAt: null,
              peer: '127.0.0.1',
            },
            auditEvent: auditInput(`00000000-0000-4000-8000-0000000e${suffix}`, 'owner.session_created'),
            activeSessionLimit: 10,
          });
        }

        await expect(db.repositories.ownerAuth.findSessionByHash('session-hash-10')).resolves.toMatchObject({
          sessionHash: 'session-hash-10',
          revokedAt: null,
        });
        const active = rawTextResultSchema.parse(await db.execute(sql`select count(*)::text as value from owner_sessions where revoked_at is null`));
        const oldest = rawTextResultSchema.parse(
          await db.execute(sql`select revoked_at::text as value from owner_sessions where session_hash = ${'session-hash-0'}`),
        );
        expect(active.rows[0].value).toBe('10');
        expect(oldest.rows[0].value).not.toBeNull();
      } finally {
        await db.close();
      }
    }, 30_000);

    it('rotates the owner token and revokes sessions atomically', async () => {
      const db = await openDb(encryptor);
      try {
        await db.migrate();
        await db.repositories.ownerAuth.replaceSetupCode({ codeHash: 'setup-hash', createdAt: now });
        const oldToken = {
          id: '00000000-0000-4000-8000-0000000f0001',
          tokenHash: 'old-token-hash',
          createdAt: now,
          lastUsedAt: null,
          revokedAt: null,
        };
        await db.repositories.ownerAuth.initialise({
          codeHash: 'setup-hash',
          token: oldToken,
          consumedAt: now,
          auditEvent: auditInput('00000000-0000-4000-8000-0000000f0002', 'owner.initialised'),
        });
        await db.repositories.ownerAuth.createSession({
          session: {
            id: '00000000-0000-4000-8000-0000000f0003',
            sessionHash: 'session-hash',
            ownerTokenId: oldToken.id,
            createdAt: now,
            lastSeenAt: now,
            idleExpiresAt: '2026-09-22T12:30:00.000Z',
            absoluteExpiresAt: '2026-09-23T00:00:00.000Z',
            revokedAt: null,
            peer: '127.0.0.1',
          },
          auditEvent: auditInput('00000000-0000-4000-8000-0000000f0004', 'owner.session_created'),
          activeSessionLimit: 10,
        });

        await expect(
          db.repositories.ownerAuth.rotate({
            token: {
              id: '00000000-0000-4000-8000-0000000f0005',
              tokenHash: 'new-token-hash',
              createdAt: now,
              lastUsedAt: null,
              revokedAt: null,
            },
            revokedAt: now,
            auditEvent: auditInput('00000000-0000-4000-8000-0000000f0006', 'owner.token_rotated'),
          }),
        ).resolves.toMatchObject({ ok: true, token: { tokenHash: 'new-token-hash', revokedAt: null } });

        await expect(db.repositories.ownerAuth.findActiveTokenById(oldToken.id)).resolves.toBeNull();
        await expect(db.repositories.ownerAuth.findActiveTokenById('00000000-0000-4000-8000-0000000f0005')).resolves.toMatchObject({
          tokenHash: 'new-token-hash',
        });
        await expect(db.repositories.ownerAuth.listActiveSessions()).resolves.toEqual([]);
        await expect(db.repositories.auditEvents.list()).resolves.toMatchObject([
          { action: 'owner.initialised' },
          { action: 'owner.session_created' },
          { action: 'owner.token_rotated', payload: { oldTokenIds: [oldToken.id], newTokenId: '00000000-0000-4000-8000-0000000f0005' } },
        ]);
      } finally {
        await db.close();
      }
    }, 30_000);

    it('revokes all owner sessions and audits the action', async () => {
      const db = await openDb(encryptor);
      try {
        await db.migrate();
        await db.repositories.ownerAuth.replaceSetupCode({ codeHash: 'setup-hash', createdAt: now });
        const ownerToken = {
          id: '00000000-0000-4000-8000-0000000a1001',
          tokenHash: 'token-hash',
          createdAt: now,
          lastUsedAt: null,
          revokedAt: null,
        };
        await db.repositories.ownerAuth.initialise({
          codeHash: 'setup-hash',
          token: ownerToken,
          consumedAt: now,
          auditEvent: auditInput('00000000-0000-4000-8000-0000000a1002', 'owner.initialised'),
        });
        for (const session of ['00000000-0000-4000-8000-0000000a1003', '00000000-0000-4000-8000-0000000a1004']) {
          await db.repositories.ownerAuth.createSession({
            session: {
              id: session,
              sessionHash: `hash-${session}`,
              ownerTokenId: ownerToken.id,
              createdAt: now,
              lastSeenAt: now,
              idleExpiresAt: '2026-09-22T12:30:00.000Z',
              absoluteExpiresAt: '2026-09-23T00:00:00.000Z',
              revokedAt: null,
              peer: '127.0.0.1',
            },
            auditEvent: auditInput(session.replace('100', '200'), 'owner.session_created'),
            activeSessionLimit: 10,
          });
        }

        await expect(
          db.repositories.ownerAuth.revokeAllSessions({
            revokedAt: now,
            auditEvent: auditInput('00000000-0000-4000-8000-0000000a1005', 'owner.session_revoked'),
          }),
        ).resolves.toBe(2);
        await expect(db.repositories.ownerAuth.listActiveSessions()).resolves.toEqual([]);
        await expect(db.repositories.auditEvents.list()).resolves.toMatchObject([
          { action: 'owner.initialised' },
          { action: 'owner.session_created' },
          { action: 'owner.session_created' },
          { action: 'owner.session_revoked' },
        ]);
      } finally {
        await db.close();
      }
    }, 30_000);

    it('round-trips every aggregate and keeps encrypted payload columns opaque', async () => {
      const db = await openDb(encryptor);
      try {
        await db.migrate();

        const connection: GoogleConnectionPlaintext = {
          id: '00000000-0000-4000-8000-000000000001',
          label: 'personal',
          accountEmail: 'owner@example.com',
          providers: ['gmail'],
          grantedScopes: ['gmail.modify'],
          refreshToken: 'refresh-token-secret',
          accessToken: 'access-token-secret',
          accessTokenExpiresAt: now,
          status: 'active',
          createdAt: now,
          refreshTokenIssuedAt: now,
          lastRefreshedAt: now,
          lastUsedAt: now,
        };
        await expect(db.repositories.googleConnections.create(connection)).resolves.toEqual(connection);
        await expect(db.repositories.googleConnections.findById(connection.id)).resolves.toEqual(connection);

        const connectionWithoutAccess: GoogleConnectionPlaintext = {
          ...connection,
          id: '00000000-0000-4000-8000-000000000007',
          refreshToken: 'second-refresh-token',
          accessToken: null,
          accessTokenExpiresAt: null,
        };
        await expect(db.repositories.googleConnections.create(connectionWithoutAccess)).resolves.toEqual(
          connectionWithoutAccess,
        );
        await expect(db.repositories.googleConnections.findById(connectionWithoutAccess.id)).resolves.toEqual(
          connectionWithoutAccess,
        );

        const credential: Credential = {
          id: '00000000-0000-4000-8000-000000000002',
          name: 'agent',
          connectionId: connection.id,
          secretHash: 'scrypt-hash',
          executionMode: 'approval',
          grants: [{ operationId: 'gmail.messages.modify', constraints: {} }],
          expiresAt: null,
          rateLimit: {
            requestsPerMinute: 600,
            googleCallsPerMinute: 1200,
            googleCallsPerDay: 20000,
          },
          allowHighRiskAuto: false,
          revokedAt: null,
          createdAt: now,
          lastUsedAt: now,
        };
        await expect(db.repositories.credentials.create(credential)).resolves.toEqual(credential);
        await expect(db.repositories.credentials.findById(credential.id)).resolves.toEqual(credential);
        expect(Object.keys(db.repositories.credentials).sort()).toEqual(['create', 'findById', 'list', 'revoke']);
        await expect(db.repositories.credentials.list()).resolves.toEqual([credential]);

        const project: Project = {
          id: '00000000-0000-4000-8000-000000000003',
          name: 'archive newsletters',
          credentialId: credential.id,
          connectionId: connection.id,
          status: 'draft',
          note: 'agent note',
          createdAt: now,
          submittedAt: null,
          decidedAt: null,
          startedAt: null,
          finishedAt: null,
          expiresAt: null,
          projectHash: null,
          previewedAt: null,
          boundExecutionMode: null,
          boundAllowHighRiskAuto: null,
        };
        await expect(db.repositories.projects.create(project)).resolves.toEqual(project);
        await expect(db.repositories.projects.findById(project.id)).resolves.toEqual(project);

        const operation: OperationRecordPlaintext = {
          id: '00000000-0000-4000-8000-000000000004',
          projectId: project.id,
          sequence: 1,
          operationId: 'gmail.messages.modify',
          kind: 'write',
          clientRef: 'item-1',
          input: { id: 'archive-me', removeLabelIds: ['INBOX', 'UNREAD'] },
          inputHash: 'input-hash',
          status: 'proposed',
          preState: { labelIds: ['INBOX', 'UNREAD'], historyId: '100' },
          preStateHash: 'pre-state-hash',
          preStatePurgedAt: null,
          preview: { kind: 'text', label: 'Subject', value: 'Newsletter' },
          previewedAt: now,
          resultPreview: null,
          result: { id: 'archive-me', labelIds: [] },
          error: null,
          attempts: 0,
          undoesOperationId: null,
          undoneByOperationId: null,
          boundRegistryVersion: null,
          proposedAt: now,
          decidedAt: null,
          startedAt: null,
          finishedAt: null,
        };
        await expect(db.repositories.operationRecords.create(operation)).resolves.toEqual(operation);
        await expect(db.repositories.operationRecords.findById(operation.id)).resolves.toEqual(operation);
        await expect(db.repositories.operationRecords.listByProjectId(project.id)).resolves.toEqual([operation]);
        await expect(
          db.repositories.operationRecords.storeResultPreview({
            operationRecordId: operation.id,
            resultPreview: { block: { kind: 'text', label: 'Body', value: 'Filed' }, untrusted: [] },
          }),
        ).resolves.toEqual({
          ...operation,
          resultPreview: { block: { kind: 'text', label: 'Body', value: 'Filed' }, untrusted: [] },
        });
        await expect(db.repositories.operationRecords.findById(operation.id)).resolves.toMatchObject({
          preview: operation.preview,
          previewedAt: now,
        });
        expect(Object.keys(db.repositories.operationRecords).sort()).toEqual([
          'create',
          'createProposed',
          'failBeforeExecution',
          'findById',
          'findByProjectIdAndClientRef',
          'finishExecution',
          'finishUndo',
          'interruptExecuting',
          'listByProjectId',
          'listExecuting',
          'listPending',
          'startExecution',
          'startUndo',
          'storePreview',
          'storeResultPreview',
        ]);
        expect(Object.keys(db.repositories.operationRecords).join(' ')).not.toMatch(/update|input|operationId/u);
        await expect(db.repositories.projects.list()).resolves.toEqual([project]);
        await expect(db.repositories.projects.listByCredentialId(credential.id)).resolves.toEqual([project]);

        const proposedOperation: OperationRecordPlaintext = {
          ...operation,
          id: '00000000-0000-4000-8000-000000000009',
          sequence: null,
          clientRef: 'item-2',
          input: { id: 'archive-me-too' },
          inputHash: 'input-hash-2',
          preState: null,
          preStateHash: null,
          preview: null,
          result: null,
        };
        await expect(db.repositories.operationRecords.createProposed(proposedOperation)).resolves.toEqual({
          record: proposedOperation,
          created: true,
        });
        await expect(db.repositories.operationRecords.createProposed(proposedOperation)).resolves.toEqual({
          record: proposedOperation,
          created: false,
        });
        await expect(db.repositories.operationRecords.findByProjectIdAndClientRef(project.id, 'item-2')).resolves.toEqual(
          proposedOperation,
        );
        await expect(db.repositories.operationRecords.listPending(['gmail.messages.modify'])).resolves.toMatchObject([
          { id: operation.id, status: 'proposed', input: operation.input },
          { id: proposedOperation.id, status: 'proposed', input: proposedOperation.input },
        ]);
        await expect(db.repositories.operationRecords.listPending(['http.request'])).resolves.toEqual([]);
        await expect(db.repositories.projects.freezeAndSubmit({
          projectId: project.id,
          sequences: [{ operationRecordId: proposedOperation.id, sequence: 2, fromStatus: 'proposed', status: 'approved' }],
          submittedAt: now,
          expiresAt: now,
          projectHash: 'project-hash',
          projectStatus: 'submitted',
          startedAt: null,
          boundExecutionMode: 'approval',
          boundAllowHighRiskAuto: false,
        })).resolves.toMatchObject({
          ok: true,
          project: {
            id: project.id,
            status: 'submitted',
            projectHash: 'project-hash',
            boundExecutionMode: 'approval',
            boundAllowHighRiskAuto: false,
          },
        });
        await expect(db.repositories.projects.freezeAndSubmit({
          projectId: project.id,
          sequences: [],
          submittedAt: now,
          expiresAt: now,
          projectHash: 'project-hash',
          projectStatus: 'submitted',
          startedAt: null,
          boundExecutionMode: 'approval',
          boundAllowHighRiskAuto: false,
        })).resolves.toEqual({ ok: false, reason: 'conflict' });
        await expect(db.repositories.projects.freezeAndSubmit({
          projectId: '00000000-0000-4000-8000-000000000199',
          sequences: [],
          submittedAt: now,
          expiresAt: now,
          projectHash: 'project-hash',
          projectStatus: 'submitted',
          startedAt: null,
          boundExecutionMode: 'approval',
          boundAllowHighRiskAuto: false,
        })).resolves.toEqual({ ok: false, reason: 'not_found' });
        await expect(db.repositories.projects.cancel(project.id, now)).resolves.toMatchObject({
          ok: true,
          project: { id: project.id, status: 'cancelled' },
        });
        await expect(db.repositories.projects.cancel('00000000-0000-4000-8000-000000000198', now)).resolves.toEqual({
          ok: false,
          reason: 'not_found',
        });

        const readOperation: OperationRecordPlaintext = {
          ...operation,
          id: '00000000-0000-4000-8000-000000000008',
          projectId: null,
          sequence: null,
          operationId: 'gmail.labels.list',
          kind: 'read',
          clientRef: null,
          input: {},
          inputHash: 'read-input-hash',
          preState: null,
          preStateHash: null,
          preview: null,
          previewedAt: null,
          resultPreview: null,
          result: null,
        };
        await expect(db.repositories.operationRecords.create(readOperation)).resolves.toEqual(readOperation);
        await expect(db.repositories.operationRecords.findById(readOperation.id)).resolves.toEqual(readOperation);

        const approval: Approval = {
          id: '00000000-0000-4000-8000-000000000005',
          projectId: project.id,
          operationRecordId: operation.id,
          decision: 'approve',
          boundCredentialId: credential.id,
          boundOperationId: operation.operationId,
          boundInputHash: operation.inputHash,
          boundResourceIds: ['archive-me'],
          boundConstraintsHash: 'constraints-hash',
          boundRegistryVersion: 'v1',
          boundPreStateHash: operation.preStateHash,
          allowStale: false,
          nonce: 'nonce',
          expiresAt: now,
          consumedAt: null,
          decidedAt: now,
        };
        await expect(db.repositories.approvals.create(approval)).resolves.toEqual(approval);
        await expect(db.repositories.approvals.findById(approval.id)).resolves.toEqual(approval);
        await expect(db.repositories.approvals.findByOperationRecordId(operation.id)).resolves.toEqual(approval);

        const auditEvent: AuditAppendInput = {
          id: '00000000-0000-4000-8000-000000000006',
          at: now,
          actor: { kind: 'agent', credentialId: credential.id },
          action: 'google.call',
          subject: { projectId: project.id, operationRecordId: operation.id },
          callKind: 'execute',
          payload: { request: { id: 'archive-me' }, response: { ok: true } },
        };
        const storedAuditEvent = await db.repositories.auditEvents.append(auditEvent);
        expect(storedAuditEvent).toMatchObject(auditEvent);
        expect(storedAuditEvent.seq).toBe(1);
        expect(storedAuditEvent.payloadHash).toBe(sha256Hasher.sha256Hex(canonicalize(auditEvent.payload)));
        expect(storedAuditEvent.prevHash).toBe('0000000000000000000000000000000000000000000000000000000000000000');
        expect(storedAuditEvent.hash).toHaveLength(64);
        await expect(db.repositories.auditEvents.findById(auditEvent.id)).resolves.toEqual(storedAuditEvent);
        await expect(db.repositories.auditEvents.verifyChain()).resolves.toEqual({
          ok: true,
          value: { seq: storedAuditEvent.seq, hash: storedAuditEvent.hash },
        });

        await expect(db.repositories.googleConnections.findById('00000000-0000-4000-8000-000000000101')).resolves.toBe(
          null,
        );
        await expect(db.repositories.credentials.findById('00000000-0000-4000-8000-000000000102')).resolves.toBe(null);
        await expect(db.repositories.projects.findById('00000000-0000-4000-8000-000000000103')).resolves.toBe(null);
        await expect(db.repositories.operationRecords.findById('00000000-0000-4000-8000-000000000104')).resolves.toBe(
          null,
        );
        await expect(db.repositories.approvals.findById('00000000-0000-4000-8000-000000000105')).resolves.toBe(null);
        await expect(db.repositories.auditEvents.findById('00000000-0000-4000-8000-000000000106')).resolves.toBe(null);

        const rawOperation = rawTextResultSchema.parse(
          await db.execute(sql`select input::text as value from operation_records where id = ${operation.id}`),
        );
        expect(rawOperation.rows[0].value).not.toContain('archive-me');
        expect(rawOperation.rows[0].value).toContain('repository-test');

        const rawAudit = rawTextResultSchema.parse(
          await db.execute(sql`select payload::text as value from audit_events where id = ${auditEvent.id}`),
        );
        expect(rawAudit.rows[0].value).not.toContain('archive-me');
        expect(rawAudit.rows[0].value).toContain('repository-test');
      } finally {
        await db.close();
      }
    }, 30_000);

    // why: PGlite serializes transactions, so only the Postgres lane (pnpm run test:postgres) discriminates a missing advisory lock here
    it('serializes concurrent audit appends into a single verifiable chain', async () => {
      const db = await openDb(encryptor);
      try {
        await db.migrate();
        const count = 25;
        await Promise.all(
          Array.from({ length: count }, (_, index) =>
            db.repositories.auditEvents.append({
              id: `00000000-0000-4000-8000-${String(10_000 + index).padStart(12, '0')}`,
              at: now,
              actor: { kind: 'system' },
              action: 'project.created',
              subject: { projectId: '00000000-0000-4000-8000-000000000301' },
              callKind: null,
              payload: { index },
            }),
          ),
        );

        const verified = await db.repositories.auditEvents.verifyChain();
        expect(verified).toMatchObject({ ok: true });
        if (!verified.ok) throw new Error(verified.error.message);
        expect(verified.value.seq).toBe(count);
      } finally {
        await db.close();
      }
    }, 30_000);

    it('reports the first row whose decrypted payload no longer matches payloadHash', async () => {
      const db = await openDb(encryptor);
      try {
        await db.migrate();
        const first = await db.repositories.auditEvents.append({
          id: '00000000-0000-4000-8000-000000000201',
          at: now,
          actor: { kind: 'system' },
          action: 'project.created',
          subject: { projectId: '00000000-0000-4000-8000-000000000301' },
          callKind: null,
          payload: { projectId: '00000000-0000-4000-8000-000000000301', name: 'first' },
        });
        await db.repositories.auditEvents.append({
          id: '00000000-0000-4000-8000-000000000202',
          at: now,
          actor: { kind: 'system' },
          action: 'project.submitted',
          subject: { projectId: '00000000-0000-4000-8000-000000000301' },
          callKind: null,
          payload: { projectId: '00000000-0000-4000-8000-000000000301' },
        });
        const changedPayload = createAesGcmEncryptor(masterKey, 'repository-test').encryptJson({ changed: true }, auditPayloadContext(first.id));
        await db.execute(
          sql`update audit_events set payload = ${JSON.stringify(changedPayload)}::jsonb where id = ${first.id}`,
        );

        await expect(db.repositories.auditEvents.verifyChain()).resolves.toEqual({
          ok: false,
          error: {
            code: 'internal',
            message: 'Audit chain broken',
            details: { seq: 1, reason: 'payload_hash_mismatch' },
          },
        });
      } finally {
        await db.close();
      }
    }, 30_000);

    it('leaves an executing project with started items to the executor when its TTL elapses', async () => {
      const db = await openDb(encryptor);
      try {
        await db.migrate();
        const project: Project = {
          id: '00000000-0000-4000-8000-000000000241',
          name: 'executing',
          credentialId: '00000000-0000-4000-8000-000000000242',
          connectionId: '00000000-0000-4000-8000-000000000243',
          status: 'executing',
          note: null,
          createdAt: now,
          submittedAt: now,
          decidedAt: now,
          startedAt: now,
          finishedAt: null,
          expiresAt: now,
          projectHash: 'project-hash',
          previewedAt: now,
          boundExecutionMode: null,
          boundAllowHighRiskAuto: null,
        };
        const executed: OperationRecordPlaintext = {
          id: '00000000-0000-4000-8000-000000000244',
          projectId: project.id,
          sequence: 1,
          operationId: 'gmail.messages.modify',
          kind: 'write',
          clientRef: null,
          input: { id: 'message-1' },
          inputHash: 'input-hash',
          status: 'executed',
          preState: null,
          preStateHash: null,
          preStatePurgedAt: null,
          preview: null,
          previewedAt: null,
          resultPreview: null,
          result: null,
          error: null,
          attempts: 1,
          undoesOperationId: null,
          undoneByOperationId: null,
          boundRegistryVersion: null,
          proposedAt: now,
          decidedAt: now,
          startedAt: now,
          finishedAt: now,
        };
        await db.repositories.projects.create(project);
        await db.repositories.operationRecords.create(executed);
        await db.repositories.operationRecords.create({
          ...executed,
          id: '00000000-0000-4000-8000-000000000245',
          sequence: 2,
          status: 'approved',
          finishedAt: null,
        });

        await expect(db.repositories.projects.sweepExpired('2026-09-22T12:00:01.000Z')).resolves.toEqual({
          projects: 0,
          operations: 0,
        });
        await expect(db.repositories.projects.findById(project.id)).resolves.toMatchObject({ status: 'executing', finishedAt: null });
        const records = await db.repositories.operationRecords.listByProjectId(project.id);
        expect(records.map((record) => record.status).sort()).toEqual(['approved', 'executed']);
      } finally {
        await db.close();
      }
    }, 30_000);

    it('materialises expired project TTL state without expiring reads or terminal operations', async () => {
      const db = await openDb(encryptor);
      try {
        await db.migrate();
        const project: Project = {
          id: '00000000-0000-4000-8000-000000000231',
          name: 'expired',
          credentialId: '00000000-0000-4000-8000-000000000232',
          connectionId: '00000000-0000-4000-8000-000000000233',
          status: 'submitted',
          note: null,
          createdAt: now,
          submittedAt: now,
          decidedAt: null,
          startedAt: null,
          finishedAt: null,
          expiresAt: now,
          projectHash: 'project-hash',
          previewedAt: null,
          boundExecutionMode: null,
          boundAllowHighRiskAuto: null,
        };
        const operation: OperationRecordPlaintext = {
          id: '00000000-0000-4000-8000-000000000234',
          projectId: project.id,
          sequence: 1,
          operationId: 'gmail.messages.modify',
          kind: 'write',
          clientRef: null,
          input: { id: 'message-1' },
          inputHash: 'input-hash',
          status: 'proposed',
          preState: null,
          preStateHash: null,
          preStatePurgedAt: null,
          preview: null,
          previewedAt: null,
          resultPreview: null,
          result: null,
          error: null,
          attempts: 0,
          undoesOperationId: null,
          undoneByOperationId: null,
          boundRegistryVersion: null,
          proposedAt: now,
          decidedAt: null,
          startedAt: null,
          finishedAt: null,
        };
        await db.repositories.projects.create(project);
        await db.repositories.operationRecords.create(operation);
        await db.repositories.operationRecords.create({
          ...operation,
          id: '00000000-0000-4000-8000-000000000235',
          sequence: null,
          operationId: 'gmail.labels.list',
          kind: 'read',
          status: 'approved',
        });
        await db.repositories.operationRecords.create({
          ...operation,
          id: '00000000-0000-4000-8000-000000000236',
          sequence: 2,
          status: 'executed',
        });

        await expect(db.repositories.projects.sweepExpired(project.expiresAt ?? now)).resolves.toEqual({
          projects: 0,
          operations: 0,
        });
        await expect(db.repositories.projects.sweepExpired('2026-09-22T12:00:01.000Z')).resolves.toEqual({
          projects: 1,
          operations: 1,
        });
        await expect(db.repositories.projects.findById(project.id)).resolves.toMatchObject({
          status: 'expired',
          finishedAt: '2026-09-22T12:00:01.000Z',
        });
        const records = await db.repositories.operationRecords.listByProjectId(project.id);
        expect(records.find((record) => record.id === operation.id)).toMatchObject({ status: 'expired' });
        expect(records.find((record) => record.id === '00000000-0000-4000-8000-000000000235')).toMatchObject({
          status: 'approved',
        });
        expect(records.find((record) => record.id === '00000000-0000-4000-8000-000000000236')).toMatchObject({
          status: 'executed',
        });
      } finally {
        await db.close();
      }
    }, 30_000);

    it('consumes an approval for one record atomically and allows unexpired same-record retry', async () => {
      const db = await openDb(encryptor);
      try {
        await db.migrate();
        const project: Project = {
          id: '00000000-0000-4000-8000-000000000531',
          name: 'approval',
          credentialId: '00000000-0000-4000-8000-000000000532',
          connectionId: '00000000-0000-4000-8000-000000000533',
          status: 'approved',
          note: null,
          createdAt: now,
          submittedAt: now,
          decidedAt: now,
          startedAt: null,
          finishedAt: null,
          expiresAt: '2026-09-23T12:00:00.000Z',
          projectHash: 'project-hash',
          previewedAt: null,
          boundExecutionMode: null,
          boundAllowHighRiskAuto: null,
        };
        const first: OperationRecordPlaintext = {
          id: '00000000-0000-4000-8000-000000000534',
          projectId: project.id,
          sequence: 1,
          operationId: 'gmail.messages.modify',
          kind: 'write',
          clientRef: null,
          input: { id: 'message-1' },
          inputHash: 'input-hash-1',
          status: 'approved',
          preState: null,
          preStateHash: null,
          preStatePurgedAt: null,
          preview: { block: { kind: 'count', label: 'Fixture', value: 1 }, untrusted: [] },
          previewedAt: now,
          resultPreview: null,
          result: null,
          error: null,
          attempts: 0,
          undoesOperationId: null,
          undoneByOperationId: null,
          boundRegistryVersion: null,
          proposedAt: now,
          decidedAt: now,
          startedAt: null,
          finishedAt: null,
        };
        const second: OperationRecordPlaintext = {
          ...first,
          id: '00000000-0000-4000-8000-000000000535',
          sequence: 2,
          inputHash: 'input-hash-2',
        };
        const approval: Approval = {
          id: '00000000-0000-4000-8000-000000000536',
          projectId: project.id,
          operationRecordId: first.id,
          decision: 'approve',
          boundCredentialId: project.credentialId,
          boundOperationId: first.operationId,
          boundInputHash: first.inputHash,
          boundResourceIds: ['message-1'],
          boundConstraintsHash: 'constraints-hash',
          boundRegistryVersion: '1',
          boundPreStateHash: 'pre-state-hash',
          allowStale: false,
          nonce: 'nonce',
          expiresAt: '2026-09-22T13:00:00.000Z',
          consumedAt: null,
          decidedAt: now,
        };
        await db.repositories.projects.create(project);
        await db.repositories.operationRecords.create(first);
        await db.repositories.operationRecords.create(second);
        await db.repositories.approvals.create(approval);

        const [started, stolen] = await Promise.all([
          db.repositories.operationRecords.startExecution({
            recordId: first.id,
            approvalId: approval.id,
            preState: { labelIds: ['INBOX'] },
            preStateHash: 'pre-state-hash',
            startedAt: '2026-09-22T12:05:00.000Z',
            maxAttempts: 3,
            fromStatus: 'approved',
            toStatus: 'executing',
          }),
          db.repositories.operationRecords.startExecution({
            recordId: second.id,
            approvalId: approval.id,
            preState: { labelIds: ['UNREAD'] },
            preStateHash: 'other-state-hash',
            startedAt: '2026-09-22T12:05:00.000Z',
            maxAttempts: 3,
            fromStatus: 'approved',
            toStatus: 'executing',
          }),
        ]);

        expect(started).toMatchObject({
          ok: true,
          record: { id: first.id, status: 'executing', attempts: 1, preStateHash: 'pre-state-hash' },
          approval: { id: approval.id, consumedAt: '2026-09-22T12:05:00.000Z' },
        });
        expect(stolen).toEqual({ ok: false, reason: 'approval_mismatch' });
        await expect(db.repositories.operationRecords.findById(second.id)).resolves.toMatchObject({
          status: 'approved',
          attempts: 0,
          preStateHash: null,
        });

        await db.execute(
          sql`update operation_records set status = ${'failed'}, error = ${JSON.stringify({ code: 'provider_error', message: 'temporary' })}::jsonb where id = ${first.id}`,
        );
        await expect(db.repositories.operationRecords.startExecution({
          recordId: first.id,
          approvalId: approval.id,
          preState: { labelIds: ['INBOX'] },
            preStateHash: 'pre-state-hash',
            startedAt: '2026-09-22T12:10:00.000Z',
            maxAttempts: 3,
            fromStatus: 'failed',
            toStatus: 'executing',
          })).resolves.toMatchObject({
          ok: true,
          record: { id: first.id, status: 'executing', attempts: 2, error: null },
          approval: { id: approval.id, consumedAt: '2026-09-22T12:05:00.000Z' },
        });
      } finally {
        await db.close();
      }
    }, 30_000);

    it('reports guarded operation transition conflicts without rewriting rows', async () => {
      const db = await openDb(encryptor);
      try {
        await db.migrate();
        const connection: GoogleConnectionPlaintext = {
          id: '00000000-0000-4000-8000-000000001101',
          label: 'personal',
          accountEmail: 'owner@example.com',
          providers: ['gmail'],
          grantedScopes: ['gmail.modify'],
          refreshToken: 'refresh-token-secret',
          accessToken: 'access-token-secret',
          accessTokenExpiresAt: now,
          status: 'active',
          createdAt: now,
          refreshTokenIssuedAt: now,
          lastRefreshedAt: now,
          lastUsedAt: now,
        };
        const credential: Credential = {
          id: '00000000-0000-4000-8000-000000001102',
          name: 'agent',
          connectionId: connection.id,
          secretHash: 'scrypt-hash',
          executionMode: 'approval',
          grants: [{ operationId: 'gmail.messages.modify', constraints: {} }],
          expiresAt: null,
          rateLimit: {
            requestsPerMinute: 600,
            googleCallsPerMinute: 1200,
            googleCallsPerDay: 20000,
          },
          allowHighRiskAuto: false,
          revokedAt: null,
          createdAt: now,
          lastUsedAt: now,
        };
        const project: Project = {
          id: '00000000-0000-4000-8000-000000001103',
          name: 'guarded transitions',
          credentialId: credential.id,
          connectionId: connection.id,
          status: 'draft',
          note: null,
          createdAt: now,
          submittedAt: null,
          decidedAt: null,
          startedAt: null,
          finishedAt: null,
          expiresAt: null,
          projectHash: null,
          previewedAt: null,
          boundExecutionMode: null,
          boundAllowHighRiskAuto: null,
        };
        const operation: OperationRecordPlaintext = {
          id: '00000000-0000-4000-8000-000000001104',
          projectId: project.id,
          sequence: null,
          operationId: 'gmail.messages.modify',
          kind: 'write',
          clientRef: null,
          input: { id: 'message-1' },
          inputHash: 'input-hash-1',
          status: 'approved',
          preState: null,
          preStateHash: null,
          preStatePurgedAt: null,
          preview: null,
          previewedAt: null,
          resultPreview: null,
          result: null,
          error: null,
          attempts: 0,
          undoesOperationId: null,
          undoneByOperationId: null,
          boundRegistryVersion: null,
          proposedAt: now,
          decidedAt: null,
          startedAt: null,
          finishedAt: null,
        };
        await db.repositories.googleConnections.create(connection);
        await db.repositories.credentials.create(credential);
        await db.repositories.projects.create(project);
        await db.repositories.operationRecords.create(operation);

        await expect(
          db.repositories.projects.withExecutionLock(project.id, () =>
            db.repositories.projects.withExecutionLock(project.id, () => Promise.resolve('nested')),
          ),
        ).resolves.toEqual({ ok: true, value: { ok: false, reason: 'conflict' } });
        await expect(db.repositories.projects.approveItems({
          projectId: '00000000-0000-4000-8000-000000001197',
          approvals: [],
          approvedTransitions: [],
          rejectedTransitions: [],
          rejectItemIds: [],
          decidedAt: now,
          projectStatus: 'approved',
          startedAt: now,
        })).resolves.toEqual({ ok: false, reason: 'not_found' });
        await expect(db.repositories.projects.approveItems({
          projectId: project.id,
          approvals: [],
          approvedTransitions: [],
          rejectedTransitions: [],
          rejectItemIds: [],
          decidedAt: now,
          projectStatus: 'approved',
          startedAt: now,
        })).resolves.toEqual({ ok: false, reason: 'conflict' });
        await expect(db.repositories.projects.cancel('00000000-0000-4000-8000-000000001196', now)).resolves.toEqual({
          ok: false,
          reason: 'not_found',
        });
        await expect(db.repositories.projects.sweepExpired(now)).resolves.toEqual({ projects: 0, operations: 0 });
        await expect(db.repositories.operationRecords.findByProjectIdAndClientRef(project.id, 'missing')).resolves.toBe(null);
        await expect(db.repositories.operationRecords.startExecution({
          recordId: '00000000-0000-4000-8000-000000001195',
          approvalId: null,
          preState: null,
          preStateHash: null,
          startedAt: now,
          maxAttempts: 3,
          fromStatus: 'approved',
          toStatus: 'executing',
        })).resolves.toEqual({ ok: false, reason: 'not_found' });
        await expect(db.repositories.operationRecords.startExecution({
          recordId: operation.id,
          approvalId: null,
          preState: null,
          preStateHash: null,
          startedAt: now,
          maxAttempts: 3,
          fromStatus: 'failed',
          toStatus: 'executing',
        })).resolves.toEqual({ ok: false, reason: 'conflict' });
        await expect(db.repositories.operationRecords.failBeforeExecution({
          recordId: '00000000-0000-4000-8000-000000001194',
          error: { code: 'provider_error', message: 'Provider failed' },
          finishedAt: now,
          fromStatus: 'approved',
          toStatus: 'failed',
        })).resolves.toBe(null);

        await expect(db.repositories.projects.freezeAndSubmit({
          projectId: project.id,
          sequences: [{ operationRecordId: operation.id, sequence: 1, fromStatus: 'proposed', status: 'approved' }],
          submittedAt: now,
          expiresAt: '2026-09-23T12:00:00.000Z',
          projectHash: 'project-hash',
          projectStatus: 'submitted',
          startedAt: null,
          boundExecutionMode: 'approval',
          boundAllowHighRiskAuto: false,
        })).resolves.toEqual({ ok: false, reason: 'conflict' });
        await expect(db.repositories.projects.findById(project.id)).resolves.toMatchObject({ status: 'draft' });

        const submittedProject = { ...project, id: '00000000-0000-4000-8000-000000001105', status: 'submitted' as const };
        const failedOperation = {
          ...operation,
          id: '00000000-0000-4000-8000-000000001106',
          projectId: submittedProject.id,
          status: 'failed' as const,
          inputHash: 'input-hash-2',
        };
        const approval: Approval = {
          id: '00000000-0000-4000-8000-000000001107',
          projectId: submittedProject.id,
          operationRecordId: failedOperation.id,
          decision: 'approve',
          boundCredentialId: credential.id,
          boundOperationId: failedOperation.operationId,
          boundInputHash: failedOperation.inputHash,
          boundResourceIds: ['message-1'],
          boundConstraintsHash: 'constraints-hash',
          boundRegistryVersion: '1',
          boundPreStateHash: null,
          allowStale: false,
          nonce: 'nonce',
          expiresAt: '2026-09-22T13:00:00.000Z',
          consumedAt: null,
          decidedAt: now,
        };
        await db.repositories.projects.create(submittedProject);
        await db.repositories.operationRecords.create(failedOperation);
        await expect(db.repositories.projects.approveItems({
          projectId: submittedProject.id,
          approvals: [approval],
          approvedTransitions: [{ operationRecordId: failedOperation.id, fromStatus: 'proposed', toStatus: 'approved' }],
          rejectedTransitions: [],
          rejectItemIds: [],
          decidedAt: now,
          projectStatus: 'approved',
          startedAt: now,
        })).resolves.toEqual({ ok: false, reason: 'conflict' });
        await expect(db.repositories.approvals.findById(approval.id)).resolves.toBe(null);

        const approvedProject = { ...project, id: '00000000-0000-4000-8000-000000001112', status: 'submitted' as const };
        const proposedForRejection = {
          ...operation,
          id: '00000000-0000-4000-8000-000000001113',
          projectId: approvedProject.id,
          status: 'proposed' as const,
          inputHash: 'input-hash-6',
        };
        await db.repositories.projects.create(approvedProject);
        await db.repositories.operationRecords.create(proposedForRejection);
        await expect(db.repositories.projects.approveItems({
          projectId: approvedProject.id,
          approvals: [],
          approvedTransitions: [],
          rejectedTransitions: [{ operationRecordId: proposedForRejection.id, fromStatus: 'proposed', toStatus: 'rejected' }],
          rejectItemIds: [proposedForRejection.id],
          decidedAt: now,
          projectStatus: 'rejected',
          startedAt: now,
        })).resolves.toMatchObject({ ok: true, project: { status: 'rejected' } });

        const rejectedProject = { ...project, id: '00000000-0000-4000-8000-000000001108', status: 'submitted' as const };
        const rejectedOperation = {
          ...operation,
          id: '00000000-0000-4000-8000-000000001109',
          projectId: rejectedProject.id,
          inputHash: 'input-hash-3',
        };
        await db.repositories.projects.create(rejectedProject);
        await db.repositories.operationRecords.create(rejectedOperation);
        await expect(db.repositories.projects.approveItems({
          projectId: rejectedProject.id,
          approvals: [],
          approvedTransitions: [],
          rejectedTransitions: [{ operationRecordId: rejectedOperation.id, fromStatus: 'proposed', toStatus: 'rejected' }],
          rejectItemIds: [rejectedOperation.id],
          decidedAt: now,
          projectStatus: 'rejected',
          startedAt: now,
        })).resolves.toEqual({ ok: false, reason: 'conflict' });

        await expect(db.repositories.operationRecords.startExecution({
          recordId: operation.id,
          approvalId: '00000000-0000-4000-8000-000000001199',
          preState: null,
          preStateHash: null,
          startedAt: now,
          maxAttempts: 3,
          fromStatus: 'approved',
          toStatus: 'executing',
        })).resolves.toEqual({ ok: false, reason: 'not_found' });

        const exhaustedOperation = {
          ...operation,
          id: '00000000-0000-4000-8000-000000001110',
          inputHash: 'input-hash-4',
          attempts: 3,
        };
        await db.repositories.operationRecords.create(exhaustedOperation);
        await expect(db.repositories.operationRecords.startExecution({
          recordId: exhaustedOperation.id,
          approvalId: null,
          preState: null,
          preStateHash: null,
          startedAt: now,
          maxAttempts: 3,
          fromStatus: 'approved',
          toStatus: 'executing',
        })).resolves.toEqual({ ok: false, reason: 'attempts_exhausted' });

        const executingOperation = {
          ...operation,
          id: '00000000-0000-4000-8000-000000001111',
          inputHash: 'input-hash-5',
          status: 'executing' as const,
        };
        await db.repositories.operationRecords.create(executingOperation);
        await expect(db.repositories.operationRecords.finishExecution({
          recordId: executingOperation.id,
          outcome: { ok: false, error: { code: 'provider_error', message: 'Provider failed' } },
          finishedAt: now,
          fromStatus: 'executing',
          successStatus: 'executed',
          failureStatus: 'failed',
          audit: auditInput('00000000-0000-4000-8000-000000009001', 'operation.executed'),
        })).resolves.toMatchObject({ id: executingOperation.id, status: 'failed', error: { code: 'provider_error' } });
        await expect(db.repositories.operationRecords.storePreview({
          operationRecordId: '00000000-0000-4000-8000-000000001198',
          preview: { ok: true },
          previewedAt: now,
          preStateHash: null,
        })).resolves.toBe(null);
        await expect(db.repositories.operationRecords.storeResultPreview({
          operationRecordId: '00000000-0000-4000-8000-000000001198',
          resultPreview: { ok: true },
        })).resolves.toBe(null);
        await expect(db.repositories.operationRecords.startUndo({
          originalId: '00000000-0000-4000-8000-000000001193',
          undoRecord: { ...operation, id: '00000000-0000-4000-8000-000000001114', inputHash: 'input-hash-7' },
          startedAt: now,
          originalFromStatus: 'executed',
          originalToStatus: 'undoing',
          audits: [auditInput('00000000-0000-4000-8000-000000009002', 'undo.requested')],
        })).resolves.toEqual({ ok: false, reason: 'not_found' });
        await expect(db.repositories.operationRecords.startUndo({
          originalId: operation.id,
          undoRecord: { ...operation, id: '00000000-0000-4000-8000-000000001115', inputHash: 'input-hash-8' },
          startedAt: now,
          originalFromStatus: 'executed',
          originalToStatus: 'undoing',
          audits: [auditInput('00000000-0000-4000-8000-000000009003', 'undo.requested')],
        })).resolves.toEqual({ ok: false, reason: 'conflict' });
        await expect(db.repositories.operationRecords.finishUndo({
          originalId: operation.id,
          undoRecordId: '00000000-0000-4000-8000-000000001192',
          outcome: { ok: true, result: {} },
          finishedAt: now,
          originalFromStatus: 'undoing',
          successOriginalStatus: 'undone',
          failureOriginalStatus: 'undo_failed',
          undoFromStatus: 'executing',
          successUndoStatus: 'executed',
          failureUndoStatus: 'failed',
          audit: auditInput('00000000-0000-4000-8000-000000009004', 'operation.undone'),
        })).resolves.toEqual({ ok: false, reason: 'not_found' });
        await expect(db.repositories.approvals.findByOperationRecordId('00000000-0000-4000-8000-000000001191')).resolves.toBe(null);
      } finally {
        await db.close();
      }
    }, 30_000);

    it('reports the first row with a broken previous hash link', async () => {
      const db = await openDb(encryptor);
      try {
        await db.migrate();
        const event = await db.repositories.auditEvents.append({
          id: '00000000-0000-4000-8000-000000000203',
          at: now,
          actor: { kind: 'system' },
          action: 'project.created',
          subject: { projectId: '00000000-0000-4000-8000-000000000303' },
          callKind: null,
          payload: { projectId: '00000000-0000-4000-8000-000000000303' },
        });
        await db.execute(sql`update audit_events set prev_hash = ${'broken'} where id = ${event.id}`);

        await expect(db.repositories.auditEvents.verifyChain()).resolves.toEqual({
          ok: false,
          error: {
            code: 'internal',
            message: 'Audit chain broken',
            details: { seq: 1, reason: 'prev_hash_mismatch' },
          },
        });
      } finally {
        await db.close();
      }
    }, 30_000);

    it('reports the first row with a broken row hash', async () => {
      const db = await openDb(encryptor);
      try {
        await db.migrate();
        const event = await db.repositories.auditEvents.append({
          id: '00000000-0000-4000-8000-000000000204',
          at: now,
          actor: { kind: 'system' },
          action: 'project.created',
          subject: { projectId: '00000000-0000-4000-8000-000000000304' },
          callKind: null,
          payload: { projectId: '00000000-0000-4000-8000-000000000304' },
        });
        await db.execute(sql`update audit_events set hash = ${'broken'} where id = ${event.id}`);

        await expect(db.repositories.auditEvents.verifyChain()).resolves.toEqual({
          ok: false,
          error: {
            code: 'internal',
            message: 'Audit chain broken',
            details: { seq: 1, reason: 'hash_mismatch' },
          },
        });
      } finally {
        await db.close();
      }
    }, 30_000);

    it('reports the first row with undecryptable payload ciphertext', async () => {
      const db = await openDb(encryptor);
      try {
        await db.migrate();
        const event = await db.repositories.auditEvents.append({
          id: '00000000-0000-4000-8000-000000000205',
          at: now,
          actor: { kind: 'system' },
          action: 'project.created',
          subject: { projectId: '00000000-0000-4000-8000-000000000305' },
          callKind: null,
          payload: { projectId: '00000000-0000-4000-8000-000000000305' },
        });
        const storedPayload = encryptor.encryptJson({ projectId: '00000000-0000-4000-8000-000000000305' }, auditPayloadContext(event.id));
        const brokenPayload = { ...storedPayload, tag: Buffer.alloc(16).toString('base64') };
        await db.execute(
          sql`update audit_events set payload = ${JSON.stringify(brokenPayload)}::jsonb where id = ${event.id}`,
        );

        await expect(db.repositories.auditEvents.verifyChain()).resolves.toEqual({
          ok: false,
          error: {
            code: 'internal',
            message: 'Audit chain broken',
            details: { seq: 1, reason: 'payload_decrypt_failed' },
          },
        });
      } finally {
        await db.close();
      }
    }, 30_000);

    it('still verifies after every payload is re-encrypted under a new key id', async () => {
      const rotating = createRotatingAesGcmEncryptor(masterKey, 'repository-test');
      const db = await openDb(rotating);
      try {
        await db.migrate();
        await db.repositories.auditEvents.append({
          id: '00000000-0000-4000-8000-000000000211',
          at: now,
          actor: { kind: 'owner', authId: null },
          action: 'connection.created',
          subject: { connectionId: '00000000-0000-4000-8000-000000000311' },
          callKind: null,
          payload: { accountEmail: 'owner@example.com' },
        });
        await db.repositories.auditEvents.append({
          id: '00000000-0000-4000-8000-000000000212',
          at: now,
          actor: { kind: 'owner', authId: null },
          action: 'credential.revoked',
          subject: { credentialId: '00000000-0000-4000-8000-000000000312' },
          callKind: null,
          payload: { credentialId: '00000000-0000-4000-8000-000000000312' },
        });
        const before = await db.repositories.auditEvents.verifyChain();
        expect(before.ok).toBe(true);
        rotating.acceptMasterKey(masterKey, 'rotated');
        for (const id of [
          '00000000-0000-4000-8000-000000000211',
          '00000000-0000-4000-8000-000000000212',
        ]) {
          const event = await db.repositories.auditEvents.findById(id);
          expect(event).not.toBeNull();
          if (event !== null) {
            const payload = rotating.encryptJson(event.payload, auditPayloadContext(id));
            await db.execute(sql`update audit_events set payload = ${JSON.stringify(payload)}::jsonb where id = ${id}`);
          }
        }

        await expect(db.repositories.auditEvents.verifyChain()).resolves.toEqual(before);
        const rawAudit = rawTextResultSchema.parse(
          await db.execute(sql`select payload::text as value from audit_events where id = ${'00000000-0000-4000-8000-000000000211'}`),
        );
        expect(rawAudit.rows[0].value).toContain('rotated');
      } finally {
        await db.close();
      }
    }, 30_000);

    it('rotates every encrypted ledger blob while preserving plaintext and audit verification', async () => {
      const rotating = createRotatingAesGcmEncryptor(masterKey, 'old');
      const db = await openDb(rotating);
      try {
        await db.migrate();
        const seeded = await seededLedger(db);
        await db.repositories.googleConnections.storeAccessToken({
          id: seeded.connection.id,
          accessToken: 'access',
          accessTokenExpiresAt: null,
          refreshedAt: now,
        });
        const record = ledgerRecord(seeded.project.id, '00000000-0000-4000-8000-0000000a0011', {
          preview: { block: { kind: 'text', label: 'Preview', value: 'value' }, untrusted: [] },
          resultPreview: { block: { kind: 'text', label: 'Result', value: 'value' }, untrusted: [] },
          result: { message: 'done' },
        });
        await db.repositories.operationRecords.create(record);
        await db.repositories.auditEvents.append(auditInput('00000000-0000-4000-8000-0000000a0012', 'operation.executed'));
        const before = await db.repositories.auditEvents.verifyChain();
        expect(before.ok).toBe(true);
        await expect(db.repositories.maintenance.countEncryptedBlobs()).resolves.toEqual({
          googleConnectionRefreshTokens: 1,
          googleConnectionAccessTokens: 1,
          operationInputs: 1,
          operationPreStates: 1,
          operationPreviews: 1,
          operationResultPreviews: 1,
          operationResults: 1,
          auditPayloads: 1,
          secretValues: 0,
          total: 8,
        });

        const nextKey = Buffer.alloc(32, 7).toString('base64');
        const kid = keyIdForMasterKey(nextKey);
        const rotated = await db.repositories.maintenance.rotateEncryptedBlobs(createAesGcmEncryptor(nextKey, kid));
        rotating.acceptMasterKey(nextKey, kid);

        expect(rotated.total).toBe(8);
        await expect(db.repositories.auditEvents.verifyChain()).resolves.toEqual(before);
        await expect(db.repositories.operationRecords.findById(record.id)).resolves.toMatchObject({
          input: record.input,
          preState: record.preState,
          preview: record.preview,
          resultPreview: record.resultPreview,
          result: record.result,
        });
        await expect(db.repositories.googleConnections.findById(seeded.connection.id)).resolves.toMatchObject({
          refreshToken: seeded.connection.refreshToken,
          accessToken: 'access',
        });
        const rawOperation = rawTextResultSchema.parse(
          await db.execute(sql`select input::text as value from operation_records where id = ${record.id}`),
        );
        expect(rawOperation.rows[0].value).toContain(kid);
      } finally {
        await db.close();
      }
    }, 30_000);

    it('refuses legacy ciphertext until the gated upgrade binds every blob to its row', async () => {
      const db = await openDb(encryptor);
      try {
        await db.migrate();
        const seeded = await seededLedger(db);
        const record = ledgerRecord(seeded.project.id, '00000000-0000-4000-8000-0000000a0015');
        const other = ledgerRecord(seeded.project.id, '00000000-0000-4000-8000-0000000a0016', { sequence: 2 });
        await db.repositories.operationRecords.create(record);
        await db.repositories.operationRecords.create(other);
        const event = await db.repositories.auditEvents.append(auditInput('00000000-0000-4000-8000-0000000a0017', 'operation.executed'));
        const before = await db.repositories.auditEvents.verifyChain();
        expect(before.ok).toBe(true);
        await expect(db.legacyCiphertext.count()).resolves.toBe(0);

        await db.execute(sql`update operation_records set input = ${JSON.stringify(legacyBlob(record.input))}::jsonb where id = ${record.id}`);
        await db.execute(sql`update audit_events set payload = ${JSON.stringify(legacyBlob(event.payload))}::jsonb where id = ${event.id}`);
        await db.execute(
          sql`update google_connections set refresh_token_cipher = ${JSON.stringify(legacyBlob(seeded.connection.refreshToken))}::jsonb where id = ${seeded.connection.id}`,
        );

        await expect(db.legacyCiphertext.count()).resolves.toBe(3);
        await expect(db.repositories.operationRecords.findById(record.id)).rejects.toThrow('--upgrade-legacy-ciphertext');

        await expect(db.legacyCiphertext.upgrade()).resolves.toMatchObject({
          googleConnectionRefreshTokens: 1,
          operationInputs: 1,
          auditPayloads: 1,
          total: 3,
        });
        await expect(db.legacyCiphertext.count()).resolves.toBe(0);
        await expect(db.legacyCiphertext.upgrade()).resolves.toMatchObject({ total: 0 });
        await expect(db.repositories.operationRecords.findById(record.id)).resolves.toMatchObject({ input: record.input });
        await expect(db.repositories.googleConnections.findById(seeded.connection.id)).resolves.toMatchObject({
          refreshToken: seeded.connection.refreshToken,
        });
        await expect(db.repositories.auditEvents.verifyChain()).resolves.toEqual(before);

        await db.execute(
          sql`update operation_records set input = (select input from operation_records where id = ${record.id}) where id = ${other.id}`,
        );
        await expect(db.repositories.operationRecords.findById(other.id)).rejects.toThrow();
      } finally {
        await db.close();
      }
    }, 30_000);

    it('sweeps retained operation payloads without breaking the audit chain', async () => {
      const db = await openDb(encryptor);
      try {
        await db.migrate();
        const seeded = await seededLedger(db);
        const old = ledgerRecord(seeded.project.id, '00000000-0000-4000-8000-0000000a0021', {
          status: 'executed',
          preview: { block: { kind: 'text', label: 'Subject', value: 'old' }, untrusted: [] },
          resultPreview: { block: { kind: 'text', label: 'Result', value: 'old' }, untrusted: [] },
          result: { ok: true },
          finishedAt: '2026-09-10T08:00:00.000Z',
        });
        const fresh = ledgerRecord(seeded.project.id, '00000000-0000-4000-8000-0000000a0022', {
          sequence: 2,
          status: 'executed',
          result: { ok: true },
          finishedAt: '2026-09-22T08:00:00.000Z',
        });
        await db.repositories.operationRecords.create(old);
        await db.repositories.operationRecords.create(fresh);
        const googleCall = await db.repositories.auditEvents.append({
          ...auditInput('00000000-0000-4000-8000-0000000a0023', 'google.call'),
          at: '2026-09-10T08:00:00.000Z',
          callKind: 'execute',
          payload: { request: { subject: 'secret' }, response: { body: 'secret' } },
        });
        const durableEvent = await db.repositories.auditEvents.append(
          auditInput('00000000-0000-4000-8000-0000000a0024', 'approval.granted'),
        );
        const before = await db.repositories.auditEvents.verifyChain();
        expect(before.ok).toBe(true);

        await expect(
          db.repositories.maintenance.sweepRetention({
            purgeBeforeIso: '2026-09-20T00:00:00.000Z',
            purgedAt: now,
          }),
        ).resolves.toEqual({
          records: 1,
          inputs: 1,
          preStates: 1,
          previews: 1,
          resultPreviews: 1,
          results: 1,
          auditPayloads: 1,
        });

        await expect(db.repositories.operationRecords.findById(old.id)).resolves.toMatchObject({
          input: null,
          inputHash: old.inputHash,
          preState: null,
          preStateHash: old.preStateHash,
          preStatePurgedAt: now,
          preview: null,
          resultPreview: null,
          result: null,
        });
        await expect(db.repositories.operationRecords.findById(fresh.id)).resolves.toMatchObject({
          input: fresh.input,
          preState: fresh.preState,
          result: fresh.result,
          preStatePurgedAt: null,
        });
        await expect(db.repositories.auditEvents.findById(googleCall.id)).resolves.toMatchObject({ payload: null });
        await expect(db.repositories.auditEvents.findById(durableEvent.id)).resolves.toMatchObject({
          payload: { note: 'approval.granted' },
        });
        await expect(db.repositories.auditEvents.verifyChain()).resolves.toEqual(before);
      } finally {
        await db.close();
      }
    }, 30_000);

    it('round-trips full audit payloads without truncation or redaction', async () => {
      const db = await openDb(encryptor);
      try {
        await db.migrate();
        const fullBody = 'x'.repeat(100 * 1024);
        const event = await db.repositories.auditEvents.append({
          id: '00000000-0000-4000-8000-000000000221',
          at: now,
          actor: { kind: 'agent', credentialId: '00000000-0000-4000-8000-000000000321' },
          action: 'read.served',
          subject: { credentialId: '00000000-0000-4000-8000-000000000321' },
          callKind: null,
          payload: { fullBody },
        });

        await expect(db.repositories.auditEvents.findById(event.id)).resolves.toMatchObject({
          payload: { fullBody },
        });
        await expect(db.repositories.auditEvents.verifyChain()).resolves.toEqual({
          ok: true,
          value: { seq: 1, hash: event.hash },
        });
      } finally {
        await db.close();
      }
    }, 30_000);

    it('does not expose mutating audit repository methods', async () => {
      const db = await openDb(encryptor);
      try {
        expect(Object.keys(db.repositories.auditEvents).sort()).toEqual([
          'append',
          'findById',
          'findBySeq',
          'list',
          'verifyChain',
        ]);
      } finally {
        await db.close();
      }
    }, 30_000);

    it('persists execution, interruption and undo transitions atomically', async () => {
      const db = await openDb(encryptor);
      try {
        await db.migrate();
        const connection: GoogleConnectionPlaintext = {
          id: '00000000-0000-4000-8000-000000001001',
          label: 'personal',
          accountEmail: 'owner@example.com',
          providers: ['gmail'],
          grantedScopes: ['gmail.modify'],
          refreshToken: 'refresh-token-secret',
          accessToken: null,
          accessTokenExpiresAt: null,
          status: 'active',
          createdAt: now,
          refreshTokenIssuedAt: now,
          lastRefreshedAt: now,
          lastUsedAt: now,
        };
        const credential: Credential = {
          id: '00000000-0000-4000-8000-000000001002',
          name: 'agent',
          connectionId: connection.id,
          secretHash: 'scrypt-hash',
          executionMode: 'auto',
          grants: [{ operationId: 'gmail.messages.modify', constraints: {} }],
          expiresAt: null,
          rateLimit: {
            requestsPerMinute: 600,
            googleCallsPerMinute: 1200,
            googleCallsPerDay: 20000,
          },
          allowHighRiskAuto: false,
          revokedAt: null,
          createdAt: now,
          lastUsedAt: now,
        };
        const project: Project = {
          id: '00000000-0000-4000-8000-000000001003',
          name: 'archive newsletters',
          credentialId: credential.id,
          connectionId: connection.id,
          status: 'executing',
          note: null,
          createdAt: now,
          submittedAt: now,
          decidedAt: null,
          startedAt: now,
          finishedAt: null,
          expiresAt: null,
          projectHash: 'project-hash',
          previewedAt: null,
          boundExecutionMode: null,
          boundAllowHighRiskAuto: null,
        };
        const baseOperation: OperationRecordPlaintext = {
          id: '00000000-0000-4000-8000-000000001004',
          projectId: project.id,
          sequence: 1,
          operationId: 'gmail.messages.modify',
          kind: 'write',
          clientRef: null,
          input: { id: 'message-1' },
          inputHash: 'input-hash',
          status: 'approved',
          preState: null,
          preStateHash: null,
          preStatePurgedAt: null,
          preview: null,
          previewedAt: null,
          resultPreview: null,
          result: null,
          error: null,
          attempts: 0,
          undoesOperationId: null,
          undoneByOperationId: null,
          boundRegistryVersion: null,
          proposedAt: now,
          decidedAt: now,
          startedAt: null,
          finishedAt: null,
        };
        await db.repositories.googleConnections.create(connection);
        await db.repositories.credentials.create(credential);
        await db.repositories.projects.create(project);
        await db.repositories.operationRecords.create(baseOperation);

        await expect(db.repositories.operationRecords.listExecuting()).resolves.toEqual([]);
        await expect(db.repositories.operationRecords.startExecution({
          recordId: baseOperation.id,
          approvalId: null,
          preState: { labels: ['INBOX'] },
          preStateHash: 'pre-hash',
          startedAt: now,
          maxAttempts: 3,
          fromStatus: 'approved',
          toStatus: 'executing',
        })).resolves.toMatchObject({
          ok: true,
          record: { status: 'executing', attempts: 1, preState: { labels: ['INBOX'] } },
          approval: null,
        });
        await expect(db.repositories.operationRecords.listExecuting()).resolves.toMatchObject([{ id: baseOperation.id }]);
        await expect(db.repositories.operationRecords.finishExecution({
          recordId: baseOperation.id,
          outcome: { ok: true, result: { id: 'message-1', labelIds: [] } },
          finishedAt: now,
          fromStatus: 'executing',
          successStatus: 'executed',
          failureStatus: 'failed',
          audit: auditInput('00000000-0000-4000-8000-000000009005', 'operation.executed'),
        })).resolves.toMatchObject({
          id: baseOperation.id,
          status: 'executed',
          result: { id: 'message-1', labelIds: [] },
        });
        await expect(db.repositories.operationRecords.finishExecution({
          recordId: baseOperation.id,
          outcome: { ok: true, result: {} },
          finishedAt: now,
          fromStatus: 'executing',
          successStatus: 'executed',
          failureStatus: 'failed',
          audit: auditInput('00000000-0000-4000-8000-000000009006', 'operation.executed'),
        })).resolves.toBe(null);

        const failedBefore = { ...baseOperation, id: '00000000-0000-4000-8000-000000001005', status: 'approved' as const };
        await db.repositories.operationRecords.create(failedBefore);
        await expect(db.repositories.operationRecords.failBeforeExecution({
          recordId: failedBefore.id,
          error: { code: 'stale_target', message: 'stale' },
          finishedAt: now,
          fromStatus: 'approved',
          toStatus: 'failed',
        })).resolves.toMatchObject({ id: failedBefore.id, status: 'failed', error: { code: 'stale_target' } });

        const interrupted = {
          ...baseOperation,
          id: '00000000-0000-4000-8000-000000001006',
          status: 'executing' as const,
          attempts: 1,
          preState: { labels: ['UNREAD'] },
          preStateHash: 'interrupted-pre-hash',
        };
        await db.repositories.operationRecords.create(interrupted);
        await expect(db.repositories.operationRecords.interruptExecuting({
          nowIso: now,
          error: { code: 'interrupted', message: 'Execution was interrupted' },
          fromStatus: 'executing',
          toStatus: 'failed',
        })).resolves.toMatchObject([{ id: interrupted.id, status: 'failed', error: { code: 'interrupted' } }]);

        const originalForUndo = await db.repositories.operationRecords.findById(baseOperation.id);
        if (originalForUndo === null) throw new Error('expected executed operation');
        const undoRecord: OperationRecordPlaintext = {
          ...baseOperation,
          id: '00000000-0000-4000-8000-000000001007',
          sequence: null,
          kind: 'undo',
          status: 'executing',
          input: { operationRecordId: originalForUndo.id },
          inputHash: 'undo-input-hash',
          preState: { labels: [] },
          preStateHash: 'undo-pre-hash',
          result: null,
          attempts: 1,
          undoesOperationId: originalForUndo.id,
          proposedAt: now,
          startedAt: now,
          finishedAt: null,
        };
        await expect(db.repositories.operationRecords.startUndo({
          originalId: originalForUndo.id,
          undoRecord,
          startedAt: now,
          originalFromStatus: 'executed',
          originalToStatus: 'undoing',
          audits: [auditInput('00000000-0000-4000-8000-000000009007', 'undo.requested')],
        })).resolves.toMatchObject({
          ok: true,
          original: { id: originalForUndo.id, status: 'undoing' },
          undoRecord: { id: undoRecord.id, status: 'executing' },
        });
        await expect(db.repositories.operationRecords.finishUndo({
          originalId: originalForUndo.id,
          undoRecordId: undoRecord.id,
          outcome: { ok: true, result: { restored: true } },
          finishedAt: now,
          originalFromStatus: 'undoing',
          successOriginalStatus: 'undone',
          failureOriginalStatus: 'undo_failed',
          undoFromStatus: 'executing',
          successUndoStatus: 'executed',
          failureUndoStatus: 'failed',
          audit: auditInput('00000000-0000-4000-8000-000000009008', 'operation.undone'),
        })).resolves.toMatchObject({
          ok: true,
          original: { status: 'undone', undoneByOperationId: undoRecord.id },
          undoRecord: { status: 'executed', result: { restored: true } },
        });
        await expect(db.repositories.operationRecords.startUndo({
          originalId: originalForUndo.id,
          undoRecord: { ...undoRecord, id: '00000000-0000-4000-8000-000000001010', inputHash: 'conflict-undo-input-hash' },
          startedAt: now,
          originalFromStatus: 'executed',
          originalToStatus: 'undoing',
          audits: [auditInput('00000000-0000-4000-8000-000000009009', 'undo.requested')],
        })).resolves.toEqual({ ok: false, reason: 'conflict' });
        await expect(db.repositories.operationRecords.finishUndo({
          originalId: originalForUndo.id,
          undoRecordId: undoRecord.id,
          outcome: { ok: true, result: { restored: true } },
          finishedAt: now,
          originalFromStatus: 'undoing',
          successOriginalStatus: 'undone',
          failureOriginalStatus: 'undo_failed',
          undoFromStatus: 'executing',
          successUndoStatus: 'executed',
          failureUndoStatus: 'failed',
          audit: auditInput('00000000-0000-4000-8000-000000009010', 'operation.undone'),
        })).resolves.toEqual({ ok: false, reason: 'conflict' });

        const failedUndoOriginal = {
          ...baseOperation,
          id: '00000000-0000-4000-8000-000000001008',
          status: 'executed' as const,
          result: { id: 'message-2' },
        };
        const failedUndoRecord: OperationRecordPlaintext = {
          ...undoRecord,
          id: '00000000-0000-4000-8000-000000001009',
          inputHash: 'failed-undo-input-hash',
          undoesOperationId: failedUndoOriginal.id,
        };
        await db.repositories.operationRecords.create(failedUndoOriginal);
        await db.repositories.operationRecords.startUndo({
          originalId: failedUndoOriginal.id,
          undoRecord: failedUndoRecord,
          startedAt: now,
          originalFromStatus: 'executed',
          originalToStatus: 'undoing',
          audits: [auditInput('00000000-0000-4000-8000-000000009011', 'undo.requested')],
        });
        await expect(db.repositories.operationRecords.finishUndo({
          originalId: failedUndoOriginal.id,
          undoRecordId: failedUndoRecord.id,
          outcome: { ok: false, error: { code: 'provider_error', message: 'Provider failed' } },
          finishedAt: now,
          originalFromStatus: 'undoing',
          successOriginalStatus: 'undone',
          failureOriginalStatus: 'undo_failed',
          undoFromStatus: 'executing',
          successUndoStatus: 'executed',
          failureUndoStatus: 'failed',
          audit: auditInput('00000000-0000-4000-8000-000000009012', 'operation.undone'),
        })).resolves.toMatchObject({
          ok: true,
          original: { status: 'undo_failed', error: { code: 'undo_failed' } },
          undoRecord: { status: 'failed', error: { code: 'provider_error' } },
        });
      } finally {
        await db.close();
      }
    }, 30_000);
    it('appends exactly one audit event inside finishExecution', async () => {
      const db = await openDb(encryptor);
      try {
        await db.migrate();
        const seeded = await seededLedger(db);
        const record = ledgerRecord(seeded.project.id, '00000000-0000-4000-8000-0000000a0010');
        await db.repositories.operationRecords.create(record);

        await db.repositories.operationRecords.finishExecution({
          recordId: record.id,
          outcome: { ok: true, result: { id: record.id } },
          finishedAt: now,
          fromStatus: 'executing',
          successStatus: 'executed',
          failureStatus: 'failed',
          audit: auditInput('00000000-0000-4000-8000-0000000a0011', 'operation.executed'),
        });

        const events = await db.repositories.auditEvents.list();
        expect(events.filter((event) => event.action === 'operation.executed')).toHaveLength(1);
      } finally {
        await db.close();
      }
    }, 30_000);

    it('rolls the record update back when its audit append fails', async () => {
      const db = await openDb(encryptor);
      try {
        await db.migrate();
        const seeded = await seededLedger(db);
        const record = ledgerRecord(seeded.project.id, '00000000-0000-4000-8000-0000000a0020');
        await db.repositories.operationRecords.create(record);
        const duplicate = auditInput('00000000-0000-4000-8000-0000000a0021', 'operation.executed');
        await db.repositories.auditEvents.append(duplicate);

        await expect(
          db.repositories.operationRecords.finishExecution({
            recordId: record.id,
            outcome: { ok: true, result: { id: record.id } },
            finishedAt: now,
            fromStatus: 'executing',
            successStatus: 'executed',
            failureStatus: 'failed',
            audit: duplicate,
          }),
        ).rejects.toThrow();

        await expect(db.repositories.operationRecords.findById(record.id)).resolves.toMatchObject({
          status: 'executing',
          finishedAt: null,
        });
        await expect(db.repositories.auditEvents.list()).resolves.toHaveLength(1);
      } finally {
        await db.close();
      }
    }, 30_000);

    it('leaves no undo.requested event when startUndo conflicts', async () => {
      const db = await openDb(encryptor);
      try {
        await db.migrate();
        const seeded = await seededLedger(db);
        const original = ledgerRecord(seeded.project.id, '00000000-0000-4000-8000-0000000a0030', { status: 'proposed' });
        await db.repositories.operationRecords.create(original);
        const undo = ledgerRecord(seeded.project.id, '00000000-0000-4000-8000-0000000a0031', {
          kind: 'undo',
          sequence: null,
          undoesOperationId: original.id,
          boundRegistryVersion: null,
        });

        await expect(
          db.repositories.operationRecords.startUndo({
            originalId: original.id,
            undoRecord: undo,
            startedAt: now,
            originalFromStatus: 'executed',
            originalToStatus: 'undoing',
            audits: [auditInput('00000000-0000-4000-8000-0000000a0032', 'undo.requested')],
          }),
        ).resolves.toEqual({ ok: false, reason: 'conflict' });

        const events = await db.repositories.auditEvents.list();
        expect(events.filter((event) => event.action === 'undo.requested')).toHaveLength(0);
        await expect(db.repositories.operationRecords.findById(undo.id)).resolves.toBe(null);
      } finally {
        await db.close();
      }
    }, 30_000);

    it('rolls startUndo back when one of its audit events collides', async () => {
      const db = await openDb(encryptor);
      try {
        await db.migrate();
        const seeded = await seededLedger(db);
        const original = ledgerRecord(seeded.project.id, '00000000-0000-4000-8000-0000000a0040', { status: 'executed' });
        await db.repositories.operationRecords.create(original);
        const duplicate = auditInput('00000000-0000-4000-8000-0000000a0041', 'undo.requested');
        await db.repositories.auditEvents.append(duplicate);

        await expect(
          db.repositories.operationRecords.startUndo({
            originalId: original.id,
            undoRecord: ledgerRecord(seeded.project.id, '00000000-0000-4000-8000-0000000a0042', {
              kind: 'undo',
              sequence: null,
              undoesOperationId: original.id,
              boundRegistryVersion: null,
            }),
            startedAt: now,
            originalFromStatus: 'executed',
            originalToStatus: 'undoing',
            audits: [auditInput('00000000-0000-4000-8000-0000000a0043', 'undo.requested'), duplicate],
          }),
        ).rejects.toThrow();

        await expect(db.repositories.operationRecords.findById(original.id)).resolves.toMatchObject({
          status: 'executed',
        });
        await expect(db.repositories.operationRecords.findById('00000000-0000-4000-8000-0000000a0042')).resolves.toBe(
          null,
        );
        await expect(db.repositories.auditEvents.list()).resolves.toHaveLength(1);
      } finally {
        await db.close();
      }
    }, 30_000);

    it('runs one execution at a time per project and releases the lock afterwards', async () => {
      const db = await openDb(encryptor);
      try {
        await db.migrate();
        const projectId = '00000000-0000-4000-8000-0000000a0050';
        let release = (): void => {};
        const held = new Promise<void>((resolve) => {
          release = resolve;
        });

        const first = db.repositories.projects.withExecutionLock(projectId, async () => {
          await held;
          return 'first';
        });
        const second = await db.repositories.projects.withExecutionLock(projectId, () => Promise.resolve('second'));
        expect(second).toEqual({ ok: false, reason: 'conflict' });

        release();
        await expect(first).resolves.toEqual({ ok: true, value: 'first' });
        await expect(
          db.repositories.projects.withExecutionLock(projectId, () => Promise.resolve('third')),
        ).resolves.toEqual({ ok: true, value: 'third' });
      } finally {
        await db.close();
      }
    }, 30_000);

    it('keeps the chain verifiable after a payload is purged', async () => {
      const db = await openDb(encryptor);
      try {
        await db.migrate();
        const first = await db.repositories.auditEvents.append(
          auditInput('00000000-0000-4000-8000-0000000a0060', 'project.created'),
        );
        await db.repositories.auditEvents.append(
          auditInput('00000000-0000-4000-8000-0000000a0061', 'project.submitted'),
        );
        await db.execute(sql`update audit_events set payload = null where id = ${first.id}`);

        const verified = await db.repositories.auditEvents.verifyChain();
        if (!verified.ok) throw new Error(verified.error.message);
        expect(verified.value.seq).toBe(2);
        expect(typeof verified.value.hash).toBe('string');
        await expect(db.repositories.auditEvents.findBySeq(1)).resolves.toMatchObject({ payload: null });
      } finally {
        await db.close();
      }
    }, 30_000);

    it.each([
      { column: 'at', value: `'2030-01-01T00:00:00.000Z'`, callKind: null },
      { column: 'actor', value: `'{"kind":"owner"}'::jsonb`, callKind: null },
      { column: 'action', value: `'operation.failed'`, callKind: null },
      { column: 'subject', value: `'{"projectId":"00000000-0000-4000-8000-0000000a0099"}'::jsonb`, callKind: null },
      { column: 'call_kind', value: `'capture'`, callKind: 'execute' },
      { column: 'payload_hash', value: `'tampered'`, callKind: null },
    ] as const)('detects a rewritten $column column through the row hash', async ({ column, value, callKind }) => {
      const db = await openDb(encryptor);
      try {
        await db.migrate();
        const seed = auditInput('00000000-0000-4000-8000-0000000a0070', callKind === null ? 'project.created' : 'google.call');
        await db.repositories.auditEvents.append(callKind === null ? seed : { ...seed, callKind });
        await db.repositories.auditEvents.append(
          auditInput('00000000-0000-4000-8000-0000000a0071', 'project.submitted'),
        );
        await db.execute(sql`update audit_events set ${sql.raw(column)} = ${sql.raw(value)} where seq = 1`);

        await expect(db.repositories.auditEvents.verifyChain()).resolves.toMatchObject({
          ok: false,
          error: { details: { seq: 1, reason: 'hash_mismatch' } },
        });
      } finally {
        await db.close();
      }
    }, 30_000);

    it('detects a payload swapped under an unchanged row hash', async () => {
      const db = await openDb(encryptor);
      try {
        await db.migrate();
        const event = await db.repositories.auditEvents.append(
          auditInput('00000000-0000-4000-8000-0000000a0080', 'project.created'),
        );
        const swapped = encryptor.encryptJson({ note: 'someone else' }, auditPayloadContext(event.id));
        await db.execute(
          sql`update audit_events set payload = ${JSON.stringify(swapped)}::jsonb where id = ${event.id}`,
        );

        await expect(db.repositories.auditEvents.verifyChain()).resolves.toMatchObject({
          ok: false,
          error: { details: { seq: 1, reason: 'payload_hash_mismatch' } },
        });
      } finally {
        await db.close();
      }
    }, 30_000);

    it('filters, bounds and strips audit listings in SQL', async () => {
      const db = await openDb(encryptor);
      try {
        await db.migrate();
        const secretId = '00000000-0000-4000-8000-0000000a00c0';
        const call = (id: string, at: string, subject: AuditAppendInput['subject']): AuditAppendInput => ({
          id,
          at,
          actor: { kind: 'system' },
          action: 'http.call',
          subject,
          callKind: 'execute',
          payload: { body: id },
        });
        await db.repositories.auditEvents.append({ ...auditInput('00000000-0000-4000-8000-0000000a00c1', 'backup.created'), at: '2026-09-01T08:00:00.000Z' });
        await db.repositories.auditEvents.append(call('00000000-0000-4000-8000-0000000a00c2', '2026-09-02T08:00:00.000Z', { secretId }));
        await db.repositories.auditEvents.append({ ...auditInput('00000000-0000-4000-8000-0000000a00c3', 'backup.created'), at: '2026-09-03T08:00:00.000Z' });
        await db.repositories.auditEvents.append(call('00000000-0000-4000-8000-0000000a00c4', '2026-09-04T08:00:00.000Z', {}));
        await db.repositories.auditEvents.append({ ...auditInput('00000000-0000-4000-8000-0000000a00c5', 'approval.granted'), subject: { secretId } });
        await db.repositories.auditEvents.append(call('00000000-0000-4000-8000-0000000a00c6', '2026-09-06T08:00:00.000Z', { secretId }));
        await db.repositories.auditEvents.append({ ...auditInput('00000000-0000-4000-8000-0000000a00c7', 'backup.created'), at: '2026-09-07T08:00:00.000Z' });
        const seqs = (events: readonly { seq: number }[]) => events.map((event) => event.seq);

        expect(seqs(await db.repositories.auditEvents.list({ since: '2026-09-04T00:00:00.000Z' }))).toEqual([4, 5, 6, 7]);
        expect(seqs(await db.repositories.auditEvents.list({ callsForSecretId: secretId }))).toEqual([2, 6]);
        expect(seqs(await db.repositories.auditEvents.list({ callsForSecretId: secretId, afterSeq: 2 }))).toEqual([6]);
        expect(seqs(await db.repositories.auditEvents.list({ action: 'backup.created', throughSeq: 6 }))).toEqual([1, 3]);
        expect(seqs(await db.repositories.auditEvents.list({ action: 'backup.created', throughSeq: 6, newestFirst: true, limit: 1 }))).toEqual([3]);
        expect(seqs(await db.repositories.auditEvents.list({ afterSeq: 1, limit: 2 }))).toEqual([2, 3]);
        const stripped = await db.repositories.auditEvents.list({ callsForSecretId: secretId, omitPayloads: true });
        expect(stripped.map((event) => event.payload)).toEqual([null, null]);
        const full = await db.repositories.auditEvents.list({ callsForSecretId: secretId });
        expect(full.map((event) => event.payload)).toEqual([{ body: '00000000-0000-4000-8000-0000000a00c2' }, { body: '00000000-0000-4000-8000-0000000a00c6' }]);
        expect(stripped.map((event) => event.hash)).toEqual(full.map((event) => event.hash));
      } finally {
        await db.close();
      }
    }, 30_000);

    it('pins the audit row hash to its covered cleartext columns', async () => {
      const db = await openDb(encryptor);
      try {
        await db.migrate();
        const appended = await db.repositories.auditEvents.append({
          id: '00000000-0000-4000-8000-0000000a00b0',
          at: now,
          actor: { kind: 'agent', credentialId: '00000000-0000-4000-8000-0000000a0002' },
          action: 'google.call',
          subject: { projectId: '00000000-0000-4000-8000-0000000a0003' },
          callKind: 'execute',
          payload: { note: 'pinned' },
        });

        expect({ payloadHash: appended.payloadHash, prevHash: appended.prevHash, hash: appended.hash })
          .toMatchInlineSnapshot(`
            {
              "hash": "3ac74043192a7501372f2725c580d7e46d33423f446977a3084ed5f04f671b18",
              "payloadHash": "f86a7ef8b05b2e1ea84fe52449e10e58134e639dc76c4021219a182ae6fddf31",
              "prevHash": "0000000000000000000000000000000000000000000000000000000000000000",
            }
          `);
      } finally {
        await db.close();
      }
    }, 30_000);

    it('rejects a submitted project and every proposed item inside one transaction', async () => {
      const db = await openDb(encryptor);
      try {
        await db.migrate();
        const seeded = await seededLedger(db);
        const proposed = ledgerRecord(seeded.project.id, '00000000-0000-4000-8000-0000000a0090', { status: 'proposed' });
        const executed = ledgerRecord(seeded.project.id, '00000000-0000-4000-8000-0000000a0091', { status: 'executed' });
        await db.repositories.operationRecords.create(proposed);
        await db.repositories.operationRecords.create(executed);

        await expect(db.repositories.projects.reject(seeded.project.id, now)).resolves.toMatchObject({
          ok: true,
          project: { status: 'rejected' },
        });
        await expect(db.repositories.operationRecords.findById(proposed.id)).resolves.toMatchObject({
          status: 'rejected',
          decidedAt: now,
        });
        await expect(db.repositories.operationRecords.findById(executed.id)).resolves.toMatchObject({
          status: 'executed',
        });

        await expect(db.repositories.projects.reject(seeded.project.id, now)).resolves.toMatchObject({
          ok: true,
          project: { status: 'rejected' },
        });
        await expect(db.repositories.projects.reject('00000000-0000-4000-8000-0000000a00ff', now)).resolves.toEqual({
          ok: false,
          reason: 'not_found',
        });
      } finally {
        await db.close();
      }
    }, 30_000);

    it('refuses to reject a project that already left the submitted state', async () => {
      const db = await openDb(encryptor);
      try {
        await db.migrate();
        const seeded = await seededLedger(db);
        await db.repositories.projects.updateExecutionStatus({
          projectId: seeded.project.id,
          status: 'executing',
          nowIso: now,
        });

        await expect(db.repositories.projects.reject(seeded.project.id, now)).resolves.toEqual({
          ok: false,
          reason: 'conflict',
        });
      } finally {
        await db.close();
      }
    }, 30_000);

    it('recovers an interrupted undo on both records and clears the undo back-reference', async () => {
      const db = await openDb(encryptor);
      try {
        await db.migrate();
        const seeded = await seededLedger(db);
        const original = ledgerRecord(seeded.project.id, '00000000-0000-4000-8000-0000000a00a0', {
          status: 'undoing',
          undoneByOperationId: '00000000-0000-4000-8000-0000000a00a1',
        });
        const compensation = ledgerRecord(seeded.project.id, '00000000-0000-4000-8000-0000000a00a1', {
          kind: 'undo',
          sequence: null,
          status: 'executing',
          undoesOperationId: original.id,
        });
        await db.repositories.operationRecords.create(original);
        await db.repositories.operationRecords.create(compensation);

        const interruptedError = { code: 'internal', message: 'Interrupted' } as const;
        await expect(
          db.repositories.operationRecords.interruptExecuting({
            nowIso: now,
            error: interruptedError,
            fromStatus: 'executing',
            toStatus: 'failed',
          }),
        ).resolves.toHaveLength(1);
        await expect(
          db.repositories.operationRecords.interruptExecuting({
            nowIso: now,
            error: interruptedError,
            fromStatus: 'undoing',
            toStatus: 'undo_failed',
          }),
        ).resolves.toHaveLength(1);

        await expect(db.repositories.operationRecords.findById(compensation.id)).resolves.toMatchObject({
          status: 'failed',
        });
        await expect(db.repositories.operationRecords.findById(original.id)).resolves.toMatchObject({
          status: 'undo_failed',
          undoneByOperationId: null,
        });
      } finally {
        await db.close();
      }
    }, 30_000);

    it('keeps a notification outbox with dedupe, leased claims, attempt-guarded outcomes and the latest attempt', async () => {
      const db = await openDb(encryptor);
      try {
        await db.migrate();
        const outbox = db.notificationOutbox;
        const projectId = '00000000-0000-4000-8000-0000000c0001';
        const connectionId = '00000000-0000-4000-8000-0000000c0002';
        const awaiting = {
          event: 'project.awaiting_approval',
          projectId,
          connectionId,
          counts: { items: 2, awaitingApproval: 2, failed: 0 },
          status: 'submitted',
        } as const;
        const first = '00000000-0000-4000-8000-0000000c0101';
        const duplicate = '00000000-0000-4000-8000-0000000c0102';
        const second = '00000000-0000-4000-8000-0000000c0103';
        const at = (seconds: number): string => new Date(Date.parse(now) + seconds * 1000).toISOString();

        await expect(outbox.latestAttemptDelivered()).resolves.toBeNull();
        await expect(outbox.insert({ id: first, event: awaiting, dedupeKey: `awaiting:${projectId}`, createdAt: now })).resolves.toBe(true);
        await expect(outbox.insert({ id: duplicate, event: awaiting, dedupeKey: `awaiting:${projectId}`, createdAt: now })).resolves.toBe(false);
        await expect(
          outbox.insert({ id: second, event: { event: 'connection.needs_reconnect', connectionId }, dedupeKey: null, createdAt: at(1) }),
        ).resolves.toBe(true);
        await expect(outbox.insert({ id: duplicate, event: { event: 'test' }, dedupeKey: null, createdAt: at(1) })).resolves.toBe(true);

        await expect(outbox.claimDue({ nowIso: now, leaseUntilIso: at(60), limit: 10 })).resolves.toEqual([
          { id: first, event: awaiting, createdAt: now, attempt: 1 },
        ]);
        await expect(outbox.claimDue({ nowIso: at(2), leaseUntilIso: at(62), limit: 1 })).resolves.toHaveLength(1);
        const remaining = await outbox.claimDue({ nowIso: at(2), leaseUntilIso: at(62), limit: 10 });
        expect(remaining).toHaveLength(1);
        await expect(outbox.claimDue({ nowIso: at(30), leaseUntilIso: at(90), limit: 10 })).resolves.toEqual([]);

        await outbox.recordAttempt({ id: first, attempt: 1, httpStatus: 500, nowIso: at(3), outcome: { kind: 'retry', nextAttemptAt: at(33) } });
        await expect(outbox.latestAttemptDelivered()).resolves.toBe(false);
        await expect(outbox.claimDue({ nowIso: at(32), leaseUntilIso: at(92), limit: 10 })).resolves.toEqual([]);
        await expect(outbox.claimDue({ nowIso: at(33), leaseUntilIso: at(93), limit: 10 })).resolves.toEqual([
          { id: first, event: awaiting, createdAt: now, attempt: 2 },
        ]);
        await outbox.recordAttempt({ id: first, attempt: 1, httpStatus: 200, nowIso: at(34), outcome: { kind: 'delivered' } });
        await expect(outbox.latestAttemptDelivered()).resolves.toBe(false);
        await outbox.recordAttempt({ id: first, attempt: 2, httpStatus: 204, nowIso: at(35), outcome: { kind: 'delivered' } });
        await expect(outbox.latestAttemptDelivered()).resolves.toBe(true);
        await outbox.recordAttempt({ id: first, attempt: 2, httpStatus: 500, nowIso: at(36), outcome: { kind: 'failed' } });
        await expect(outbox.latestAttemptDelivered()).resolves.toBe(true);

        const lastClaimed = remaining[0];
        if (lastClaimed === undefined) throw new Error('expected a claimed delivery');
        await outbox.recordAttempt({ id: lastClaimed.id, attempt: 1, httpStatus: null, nowIso: at(37), outcome: { kind: 'failed' } });
        await expect(outbox.latestAttemptDelivered()).resolves.toBe(false);
        await expect(outbox.claimDue({ nowIso: at(10_000), leaseUntilIso: at(10_060), limit: 10 })).resolves.toHaveLength(1);
      } finally {
        await db.close();
      }
    }, 30_000);
  });
};

type SecretCreateInput = Parameters<LedgerRepositories['secrets']['create']>[0]['secret'];

const secretMasterKey = Buffer.alloc(32, 3).toString('base64');
const secretEncryptor = createAesGcmEncryptor(secretMasterKey, 'secret-test');
const t0 = '2026-11-13T08:00:00.000Z';
const t1 = '2026-11-13T09:00:00.000Z';
const t2 = '2026-11-13T09:30:00.000Z';
const t3 = '2026-11-13T10:00:01.000Z';

const poolIds = {
  apis: '00000000-0000-4000-8000-00000000f001',
  dev: '00000000-0000-4000-8000-00000000f002',
  empty: '00000000-0000-4000-8000-00000000f003',
} as const;
const secretIds = {
  todoist: '00000000-0000-4000-8000-00000000e001',
  github: '00000000-0000-4000-8000-00000000e002',
} as const;

const chargeCredentialId = '00000000-0000-4000-8000-00000000c001';
const roomyChargeCredential = { requestsPerMinute: 600, googleCallsPerMinute: 600, googleCallsPerDay: 20_000 };
const chargeRowsSchema = z.object({ rows: z.object({ bucket: z.string(), count: z.number() }).array() });

const valueOne: SecretValue = { kind: 'token', value: 'planted-value-one-0001;x' };
const valueTwo: SecretValue = { kind: 'token', value: 'planted-value-two-0002' };
const valueThree: SecretValue = { kind: 'token', value: 'planted-value-three-0003' };
const plantedValues = ['planted-value-one-0001', 'planted-value-two-0002', 'planted-value-three-0003'];

const rowsSchema = z.object({ rows: z.array(z.record(z.string(), z.unknown())) });
const textRowsSchema = z.object({ rows: z.array(z.object({ value: z.string() })) });
const reasonSchema = z.object({ reason: z.string() });

let auditCounter = 0;
const nextAuditId = (): string => {
  auditCounter += 1;
  return `00000000-0000-4000-8000-${auditCounter.toString(16).padStart(12, '0')}`;
};

const ownerEvent = (action: AuditAction, payload: JsonValue, secretId?: string, id = nextAuditId()): AuditAppendInput => ({
  id,
  at: t0,
  actor: { kind: 'owner', authId: null },
  action,
  subject: secretId === undefined ? {} : { secretId },
  callKind: null,
  payload,
});

const pool = (id: string, name: string): SecretPool => ({ id, name, description: `${name} pool`, createdAt: t0, updatedAt: t0 });

const secretRecord = (id: string, poolId: string, name: string, overrides: Partial<SecretCreateInput> = {}): SecretCreateInput => ({
  id,
  poolId,
  name,
  description: 'owner note',
  placement: { kind: 'header', name: 'Authorization', scheme: 'bearer' },
  hosts: [{ host: 'api.todoist.com', scheme: 'https' }],
  extraRequestHeaders: [],
  approvalPolicy: 'batch',
  rateLimit: { callsPerMinute: 60, callsPerDay: 2000 },
  graceSeconds: 0,
  createdAt: t0,
  ...overrides,
});

const reasonOf = (details: unknown): string => reasonSchema.parse(details).reason;

const seedPools = async (db: DbHandle): Promise<void> => {
  for (const [name, id] of Object.entries(poolIds)) {
    const created = await db.repositories.secrets.createPool({
      pool: pool(id, name),
      auditEvent: ownerEvent('secret.pool_created', { poolId: id, name }),
    });
    expect(created.ok).toBe(true);
  }
};

const createSecret = async (db: DbHandle, id: string, name: string, value = valueOne, overrides: Partial<SecretCreateInput> = {}) => {
  const created = await db.repositories.secrets.create({
    secret: secretRecord(id, poolIds.apis, name, overrides),
    value,
    auditEvent: ownerEvent('secret.created', { secretId: id, name }, id),
  });
  expect(created.ok).toBe(true);
};

const rawRows = async (db: DbHandle, query: ReturnType<typeof sql>) => rowsSchema.parse(await db.execute(query)).rows;

const rawVersionCipher = async (db: DbHandle, secretId: string, version: number) => {
  const rows = await rawRows(
    db,
    sql`select value_cipher from secret_versions where secret_id = ${secretId} and version = ${version}`,
  );
  return EncryptedBlobSchema.nullable().parse(rows[0]?.value_cipher ?? null);
};

const rawDump = async (db: DbHandle): Promise<string> => {
  const tables = ['secret_pools', 'secrets', 'secret_versions', 'audit_events'];
  const dumps = await Promise.all(
    tables.map(async (table) =>
      textRowsSchema
        .parse(await db.execute(sql.raw(`select coalesce(json_agg(t)::text, '') as value from ${table} t`)))
        .rows.map((row) => row.value)
        .join(''),
    ),
  );
  return dumps.join('\n');
};

const auditActions = async (db: DbHandle): Promise<readonly string[]> =>
  (await db.repositories.auditEvents.list()).map((event) => event.action);

export const secretRepositorySuite = (driver: string, openDb: OpenLedgerDb): void => {
  describe(`secret repository on ${driver}`, () => {
    it('stores pools and secrets with bound, encrypted versions and audits every write', async () => {
      const db = await openDb(secretEncryptor);
      try {
        await db.migrate();
        await seedPools(db);
        const duplicatePool = await db.repositories.secrets.createPool({
          pool: pool('00000000-0000-4000-8000-00000000f009', 'apis'),
          auditEvent: ownerEvent('secret.pool_created', {}),
        });
        expect(duplicatePool).toMatchObject({ ok: false, error: { code: 'conflict' } });
        await expect(
          db.repositories.secrets.createPool({ pool: pool(poolIds.apis, 'Bad Name'), auditEvent: ownerEvent('secret.pool_created', {}) }),
        ).resolves.toMatchObject({ ok: false, error: { code: 'validation' } });

        const created = await db.repositories.secrets.create({
          secret: secretRecord(secretIds.todoist, poolIds.apis, 'todoist'),
          value: valueOne,
          auditEvent: ownerEvent('secret.created', { name: 'todoist' }, secretIds.todoist),
        });
        expect(created).toEqual({
          ok: true,
          value: {
            secret: {
              ...secretRecord(secretIds.todoist, poolIds.apis, 'todoist'),
              configVersion: 1,
              currentVersion: 1,
              updatedAt: t0,
              lastUsedAt: null,
              revokedAt: null,
            },
            versions: [
              {
                secretId: secretIds.todoist,
                version: 1,
                valueLength: 24,
                createdAt: t0,
                supersededAt: null,
                usableUntil: null,
                destroyedAt: null,
              },
            ],
          },
        });

        const cipher = await rawVersionCipher(db, secretIds.todoist, 1);
        expect(cipher).not.toBeNull();
        if (cipher !== null) {
          expect(secretEncryptor.decryptJson(cipher, secretValueContext(secretIds.todoist, 1))).toEqual({ v: 1, secretId: secretIds.todoist, version: 1, ...valueOne });
        }
        const dump = await rawDump(db);
        for (const planted of plantedValues) expect(dump).not.toContain(planted);

        await expect(db.repositories.secrets.findById(secretIds.todoist)).resolves.toEqual(created.ok ? created.value : null);
        await expect(db.repositories.secrets.findByName({ poolId: poolIds.apis, name: 'todoist' })).resolves.toMatchObject({
          secret: { id: secretIds.todoist },
        });
        await expect(db.repositories.secrets.findByName({ poolId: poolIds.dev, name: 'todoist' })).resolves.toBeNull();
        await expect(db.repositories.secrets.findById(secretIds.github)).resolves.toBeNull();
        await expect(db.repositories.secrets.list()).resolves.toMatchObject([{ secret: { id: secretIds.todoist }, versions: [{ version: 1 }] }]);
        await expect(db.repositories.secrets.listPools()).resolves.toMatchObject([{ name: 'apis' }, { name: 'dev' }, { name: 'empty' }]);
        await expect(db.repositories.secrets.findPoolByName('dev')).resolves.toMatchObject({ id: poolIds.dev });
        await expect(db.repositories.secrets.findPoolById(poolIds.empty)).resolves.toMatchObject({ name: 'empty' });
        await expect(db.repositories.secrets.findPoolByName('missing')).resolves.toBeNull();
        await expect(db.repositories.secrets.findPoolById(secretIds.github)).resolves.toBeNull();

        await expect(
          db.repositories.secrets.create({
            secret: secretRecord(secretIds.github, secretIds.github, 'github'),
            value: valueTwo,
            auditEvent: ownerEvent('secret.created', {}),
          }),
        ).resolves.toMatchObject({ ok: false, error: { code: 'not_found' } });
        await expect(
          db.repositories.secrets.create({
            secret: secretRecord(secretIds.github, poolIds.apis, 'GitHub'),
            value: valueTwo,
            auditEvent: ownerEvent('secret.created', {}),
          }),
        ).resolves.toMatchObject({ ok: false, error: { code: 'validation' } });
        const tooShort = await db.repositories.secrets.create({
          secret: secretRecord(secretIds.github, poolIds.apis, 'github'),
          value: { kind: 'token', value: 'short' },
          auditEvent: ownerEvent('secret.created', {}),
        });
        expect(tooShort.ok ? null : reasonOf(tooShort.error.details)).toBe('secret_too_short');
        await expect(db.repositories.secrets.findById(secretIds.github)).resolves.toBeNull();

        expect(await auditActions(db)).toEqual(['secret.pool_created', 'secret.pool_created', 'secret.pool_created', 'secret.created']);
        await expect(db.repositories.auditEvents.verifyChain()).resolves.toMatchObject({ ok: true });
      } finally {
        await db.close();
      }
    }, 60_000);

    it('keeps revoked names taken and deletes only empty pools', async () => {
      const db = await openDb(secretEncryptor);
      try {
        await db.migrate();
        await seedPools(db);
        await createSecret(db, secretIds.todoist, 'todoist');
        const duplicate = () =>
          db.repositories.secrets.create({
            secret: secretRecord(secretIds.github, poolIds.apis, 'todoist'),
            value: valueTwo,
            auditEvent: ownerEvent('secret.created', {}),
          });
        await expect(duplicate()).resolves.toMatchObject({ ok: false, error: { code: 'conflict' } });
        const revoked = await db.repositories.secrets.revoke({
          secretId: secretIds.todoist,
          nowIso: t1,
          auditEvent: (facts) => ownerEvent('secret.revoked', { ...facts }, facts.secretId),
        });
        expect(revoked.ok).toBe(true);
        await expect(duplicate()).resolves.toMatchObject({ ok: false, error: { code: 'conflict' } });

        const notEmpty = await db.repositories.secrets.deletePool({ poolId: poolIds.apis, auditEvent: ownerEvent('secret.pool_deleted', {}) });
        expect(notEmpty.ok ? null : reasonOf(notEmpty.error.details)).toBe('pool_not_empty');
        await expect(
          db.repositories.secrets.deletePool({ poolId: secretIds.github, auditEvent: ownerEvent('secret.pool_deleted', {}) }),
        ).resolves.toMatchObject({ ok: false, error: { code: 'not_found' } });
        await expect(
          db.repositories.secrets.deletePool({ poolId: poolIds.empty, auditEvent: ownerEvent('secret.pool_deleted', { poolId: poolIds.empty }) }),
        ).resolves.toMatchObject({ ok: true, value: { id: poolIds.empty, name: 'empty' } });
        await expect(db.repositories.secrets.findPoolById(poolIds.empty)).resolves.toBeNull();
        expect((await auditActions(db)).slice(-2)).toEqual(['secret.revoked', 'secret.pool_deleted']);
      } finally {
        await db.close();
      }
    }, 60_000);

    it('rotates with and without grace and rolls back only inside the window', async () => {
      const db = await openDb(secretEncryptor);
      try {
        await db.migrate();
        await seedPools(db);
        await createSecret(db, secretIds.todoist, 'todoist');
        const facts: unknown[] = [];
        const record = (action: AuditAction) => (input: { secretId: string }) => {
          facts.push(input);
          return ownerEvent(action, { ...input }, input.secretId);
        };

        const immediate = await db.repositories.secrets.rotate({
          secretId: secretIds.todoist,
          value: valueTwo,
          nowIso: t0,
          auditEvent: record('secret.rotated'),
        });
        expect(immediate).toMatchObject({
          ok: true,
          value: {
            secret: { currentVersion: 2, configVersion: 1, updatedAt: t0 },
            versions: [
              { version: 1, supersededAt: t0, usableUntil: t0, destroyedAt: t0 },
              { version: 2, supersededAt: null, usableUntil: null, destroyedAt: null, valueLength: 22 },
            ],
          },
        });
        await expect(rawVersionCipher(db, secretIds.todoist, 1)).resolves.toBeNull();
        const noWindow = await db.repositories.secrets.rollback({ secretId: secretIds.todoist, nowIso: t0, auditEvent: record('secret.rolled_back') });
        expect(noWindow.ok ? null : reasonOf(noWindow.error.details)).toBe('grace_expired');

        const graced = await db.repositories.secrets.rotate({
          secretId: secretIds.todoist,
          value: valueThree,
          graceSeconds: 3600,
          nowIso: t1,
          auditEvent: record('secret.rotated'),
        });
        expect(graced).toMatchObject({
          ok: true,
          value: { secret: { currentVersion: 3 }, versions: [{ version: 1 }, { version: 2, supersededAt: t1, usableUntil: '2026-11-13T10:00:00.000Z', destroyedAt: null }, { version: 3 }] },
        });
        await expect(rawVersionCipher(db, secretIds.todoist, 2)).resolves.not.toBeNull();

        const rolledBack = await db.repositories.secrets.rollback({ secretId: secretIds.todoist, nowIso: t2, auditEvent: record('secret.rolled_back') });
        expect(rolledBack).toMatchObject({
          ok: true,
          value: {
            secret: { currentVersion: 4 },
            versions: [
              { version: 1 },
              { version: 2, destroyedAt: null },
              { version: 3, supersededAt: t2, usableUntil: t2, destroyedAt: t2 },
              { version: 4, valueLength: 22, createdAt: t2, supersededAt: null },
            ],
          },
        });
        const restored = await rawVersionCipher(db, secretIds.todoist, 4);
        expect(restored === null ? null : secretEncryptor.decryptJson(restored, secretValueContext(secretIds.todoist, 4))).toEqual({ v: 1, secretId: secretIds.todoist, version: 4, ...valueTwo });
        await expect(rawVersionCipher(db, secretIds.todoist, 3)).resolves.toBeNull();
        const fromRolledBack = await db.repositories.secrets.rollback({ secretId: secretIds.todoist, nowIso: t2, auditEvent: record('secret.rolled_back') });
        expect(fromRolledBack.ok ? null : reasonOf(fromRolledBack.error.details)).toBe('grace_expired');

        const secondWindow = await db.repositories.secrets.rotate({
          secretId: secretIds.todoist,
          value: valueThree,
          graceSeconds: 60,
          nowIso: t2,
          auditEvent: record('secret.rotated'),
        });
        expect(secondWindow.ok).toBe(true);
        const expired = await db.repositories.secrets.rollback({ secretId: secretIds.todoist, nowIso: t3, auditEvent: record('secret.rolled_back') });
        expect(expired.ok ? null : reasonOf(expired.error.details)).toBe('grace_expired');
        await expect(
          db.repositories.secrets.rotate({ secretId: secretIds.todoist, value: valueTwo, graceSeconds: -1, nowIso: t3, auditEvent: record('secret.rotated') }),
        ).resolves.toMatchObject({ ok: false, error: { code: 'validation' } });
        const invalidValue = await db.repositories.secrets.rotate({
          secretId: secretIds.todoist,
          value: { kind: 'basic', username: 'robot', password: 'planted-value-two-0002' },
          nowIso: t3,
          auditEvent: record('secret.rotated'),
        });
        expect(invalidValue.ok ? null : reasonOf(invalidValue.error.details)).toBe('value_not_encodable');
        await expect(
          db.repositories.secrets.rotate({ secretId: secretIds.github, value: valueTwo, nowIso: t3, auditEvent: record('secret.rotated') }),
        ).resolves.toMatchObject({ ok: false, error: { code: 'not_found' } });
        await expect(
          db.repositories.secrets.rollback({ secretId: secretIds.github, nowIso: t3, auditEvent: record('secret.rolled_back') }),
        ).resolves.toMatchObject({ ok: false, error: { code: 'not_found' } });

        expect(facts).toEqual([
          { secretId: secretIds.todoist, version: 2, supersededVersion: 1, usableUntil: t0, destroyedVersions: [1] },
          { secretId: secretIds.todoist, version: 3, supersededVersion: 2, usableUntil: '2026-11-13T10:00:00.000Z', destroyedVersions: [] },
          { secretId: secretIds.todoist, version: 4, restoredVersion: 2, supersededVersion: 3, usableUntil: t2, destroyedVersions: [3] },
          { secretId: secretIds.todoist, version: 5, supersededVersion: 4, usableUntil: '2026-11-13T09:31:00.000Z', destroyedVersions: [] },
        ]);
        expect((await auditActions(db)).filter((action) => action.startsWith('secret.r'))).toEqual([
          'secret.rotated',
          'secret.rotated',
          'secret.rolled_back',
          'secret.rotated',
        ]);
        const dump = await rawDump(db);
        for (const planted of plantedValues) expect(dump).not.toContain(planted);
      } finally {
        await db.close();
      }
    }, 60_000);

    it('bumps configVersion only for binding changes and audits before and after', async () => {
      const db = await openDb(secretEncryptor);
      try {
        await db.migrate();
        await seedPools(db);
        await createSecret(db, secretIds.todoist, 'todoist');
        await createSecret(db, secretIds.github, 'github', valueTwo);
        const changes: unknown[] = [];
        const update = (patch: Parameters<LedgerRepositories['secrets']['updateConfig']>[0]['patch'], secretId: string = secretIds.todoist) =>
          db.repositories.secrets.updateConfig({
            secretId,
            patch,
            updatedAt: t1,
            auditEvent: (facts) => {
              changes.push(facts);
              return ownerEvent('secret.config_changed', { ...facts }, facts.secretId);
            },
          });

        await expect(update({ description: 'renamed', graceSeconds: 600 })).resolves.toMatchObject({
          ok: true,
          value: { secret: { description: 'renamed', graceSeconds: 600, configVersion: 1, updatedAt: t1 } },
        });
        await expect(update({ description: 'renamed' })).resolves.toMatchObject({ ok: true, value: { secret: { configVersion: 1 } } });
        const hosts = [{ host: 'api.todoist.com', scheme: 'https' as const }, { host: 'todoist.com', port: 8443, scheme: 'https' as const }];
        await expect(update({ hosts, approvalPolicy: 'auto' })).resolves.toMatchObject({ ok: true, value: { secret: { configVersion: 2, hosts } } });
        await expect(update({ rateLimit: { callsPerMinute: 1, callsPerDay: 10 }, extraRequestHeaders: ['X-GitHub-Api-Version'] })).resolves.toMatchObject({
          ok: true,
          value: { secret: { configVersion: 3 } },
        });
        await expect(update({ placement: { kind: 'query', name: 'token' } })).resolves.toMatchObject({ ok: true, value: { secret: { configVersion: 4 } } });
        await expect(update({ poolId: poolIds.dev })).resolves.toMatchObject({ ok: true, value: { secret: { configVersion: 5, poolId: poolIds.dev } } });
        expect(changes).toEqual([
          { secretId: secretIds.todoist, configVersion: 1, changes: { description: { before: 'owner note', after: 'renamed' }, graceSeconds: { before: 0, after: 600 } } },
          {
            secretId: secretIds.todoist,
            configVersion: 2,
            changes: {
              hosts: { before: [{ host: 'api.todoist.com', scheme: 'https' }], after: hosts },
              approvalPolicy: { before: 'batch', after: 'auto' },
            },
          },
          {
            secretId: secretIds.todoist,
            configVersion: 3,
            changes: {
              extraRequestHeaders: { before: [], after: ['X-GitHub-Api-Version'] },
              rateLimit: { before: { callsPerMinute: 60, callsPerDay: 2000 }, after: { callsPerMinute: 1, callsPerDay: 10 } },
            },
          },
          {
            secretId: secretIds.todoist,
            configVersion: 4,
            changes: { placement: { before: { kind: 'header', name: 'Authorization', scheme: 'bearer' }, after: { kind: 'query', name: 'token' } } },
          },
          { secretId: secretIds.todoist, configVersion: 5, changes: { poolId: { before: poolIds.apis, after: poolIds.dev } } },
        ]);

        await expect(update({ poolId: secretIds.github })).resolves.toMatchObject({ ok: false, error: { code: 'not_found' } });
        await createSecret(db, '00000000-0000-4000-8000-00000000e003', 'todoist', valueThree);
        await expect(update({ poolId: poolIds.apis })).resolves.toMatchObject({ ok: false, error: { code: 'conflict' } });
        const cookie = await update({ placement: { kind: 'cookie', name: 'session' } });
        expect(cookie.ok ? null : reasonOf(cookie.error.details)).toBe('value_not_encodable');
        const basic = await update({ placement: { kind: 'basic' } }, secretIds.github);
        expect(basic.ok ? null : reasonOf(basic.error.details)).toBe('value_not_encodable');
        await expect(update({ hosts: [] })).resolves.toMatchObject({ ok: false, error: { code: 'validation' } });
        await expect(update({ description: 'x' }, '00000000-0000-4000-8000-00000000e009')).resolves.toMatchObject({
          ok: false,
          error: { code: 'not_found' },
        });
        await db.execute(sql`update secret_versions set value_cipher = null where secret_id = ${secretIds.github}`);
        await expect(update({ placement: { kind: 'cookie', name: 'session' } }, secretIds.github)).resolves.toMatchObject({ ok: true });
        await db.repositories.secrets.revoke({
          secretId: secretIds.github,
          nowIso: t1,
          auditEvent: (facts) => ownerEvent('secret.revoked', { ...facts }, facts.secretId),
        });
        const revoked = await update({ description: 'x' }, secretIds.github);
        expect(revoked.ok ? null : reasonOf(revoked.error.details)).toBe('secret_revoked');
        expect(changes).toHaveLength(6);
      } finally {
        await db.close();
      }
    }, 60_000);

    it('runs every update check in a dry run and stops before the write and the audit event', async () => {
      const db = await openDb(secretEncryptor);
      try {
        await db.migrate();
        await seedPools(db);
        await createSecret(db, secretIds.todoist, 'todoist', valueOne);
        await createSecret(db, secretIds.github, 'todoist', valueTwo, { poolId: poolIds.dev });
        const before = await db.repositories.secrets.findById(secretIds.todoist);
        const audited = await auditActions(db);
        const dryRun = (patch: Parameters<typeof db.repositories.secrets.updateConfig>[0]['patch']) =>
          db.repositories.secrets.updateConfig({
            secretId: secretIds.todoist,
            patch,
            updatedAt: t1,
            dryRun: true,
            auditEvent: () => {
              throw new Error('a dry run appends no audit event');
            },
          });

        const moved = await dryRun({ poolId: poolIds.dev });
        const cookie = await dryRun({ placement: { kind: 'cookie', name: 'session' } });
        const invalid = await dryRun({ rateLimit: { callsPerMinute: 0, callsPerDay: 1 } });
        const accepted = await dryRun({ approvalPolicy: 'auto', poolId: poolIds.empty });

        expect(moved).toMatchObject({ ok: false, error: { code: 'conflict' } });
        expect(cookie.ok ? null : reasonOf(cookie.error.details)).toBe('value_not_encodable');
        expect(invalid).toMatchObject({ ok: false, error: { code: 'validation' } });
        expect(accepted).toEqual({ ok: true, value: before });
        await expect(db.repositories.secrets.findById(secretIds.todoist)).resolves.toEqual(before);
        await expect(auditActions(db)).resolves.toEqual(audited);
      } finally {
        await db.close();
      }
    }, 60_000);

    it('checks every live version against a new placement and the restored value against the current one', async () => {
      const db = await openDb(secretEncryptor);
      try {
        await db.migrate();
        await seedPools(db);
        await createSecret(db, secretIds.github, 'github', valueThree);
        const rotate = (value: SecretValue, graceSeconds: number) =>
          db.repositories.secrets.rotate({
            secretId: secretIds.github,
            value,
            graceSeconds,
            nowIso: t0,
            auditEvent: (facts) => ownerEvent('secret.rotated', { ...facts }, facts.secretId),
          });
        await expect(rotate(valueOne, 0)).resolves.toMatchObject({ ok: true });
        await expect(rotate(valueTwo, 3600)).resolves.toMatchObject({ ok: true, value: { secret: { currentVersion: 3 } } });
        await expect(rawVersionCipher(db, secretIds.github, 1)).resolves.toBeNull();
        const cookie = { kind: 'cookie' as const, name: 'session' };

        const moved = await db.repositories.secrets.updateConfig({
          secretId: secretIds.github,
          patch: { placement: cookie },
          updatedAt: t1,
          auditEvent: (facts) => ownerEvent('secret.config_changed', { ...facts }, facts.secretId),
        });
        expect(moved.ok ? null : reasonOf(moved.error.details)).toBe('value_not_encodable');

        await db.execute(sql`update secrets set placement = ${JSON.stringify(cookie)}::jsonb where id = ${secretIds.github}`);
        const auditsBefore = await auditActions(db);
        const rolledBack = await db.repositories.secrets.rollback({
          secretId: secretIds.github,
          nowIso: t0,
          auditEvent: (facts) => ownerEvent('secret.rolled_back', { ...facts }, facts.secretId),
        });
        expect(rolledBack.ok ? null : reasonOf(rolledBack.error.details)).toBe('value_not_encodable');
        await expect(db.repositories.secrets.findById(secretIds.github)).resolves.toMatchObject({
          secret: { currentVersion: 3 },
          versions: [{ version: 1 }, { version: 2, destroyedAt: null }, { version: 3, supersededAt: null }],
        });
        await expect(auditActions(db)).resolves.toEqual(auditsBefore);
      } finally {
        await db.close();
      }
    }, 60_000);

    it('consumes the per-secret minute and day buckets keyed by the secret id, apart from every credential bucket', async () => {
      const db = await openDb(secretEncryptor);
      const secretId = '00000000-0000-4000-8000-0000000000e1';
      const limit = { callsPerMinute: 1, callsPerDay: 2 };
      try {
        await db.migrate();
        const consume = (nowIso: string) =>
          db.rateLimits.consumeSecretCall?.({ credentialId: chargeCredentialId, credentialLimit: roomyChargeCredential, secretId, secretLimit: limit, nowIso });
        await expect(consume('2026-09-22T08:00:10.000Z')).resolves.toEqual({ ok: true, value: undefined });
        await expect(consume('2026-09-22T08:00:20.000Z')).resolves.toMatchObject({
          ok: false,
          error: { code: 'rate_limited', details: { bucket: 'secret_calls_per_minute', limit: 1 } },
        });
        await expect(consume('2026-09-22T08:01:00.000Z')).resolves.toEqual({ ok: true, value: undefined });
        await expect(consume('2026-09-22T08:02:00.000Z')).resolves.toMatchObject({
          ok: false,
          error: { code: 'rate_limited', details: { bucket: 'secret_calls_per_day', limit: 2 } },
        });
        await expect(db.rateLimits.secretBucketUsage?.(secretId, '2026-09-22T08:02:00.000Z')).resolves.toEqual({ callsPerMinute: 0, callsPerDay: 2 });
        await expect(
          db.rateLimits.checkOutboundCall(secretId, { requestsPerMinute: 600, googleCallsPerMinute: 1, googleCallsPerDay: 1 }, '2026-09-22T08:02:00.000Z'),
        ).resolves.toEqual({ ok: true, value: undefined });
      } finally {
        await db.close();
      }
    }, 60_000);

    it('spends no unit of any bucket when one bucket of the charge refuses', async () => {
      const db = await openDb(secretEncryptor);
      const secretId = '00000000-0000-4000-8000-0000000000e2';
      const roomySecretId = '00000000-0000-4000-8000-0000000000e3';
      const nowIso = '2026-09-22T08:00:00.000Z';
      const counts = async (): Promise<Record<string, number>> =>
        Object.fromEntries(
          chargeRowsSchema
            .parse(await db.execute(sql`select bucket || ':' || credential_id as bucket, count from rate_limit_counters order by bucket`))
            .rows.map((row) => [row.bucket, row.count]),
        );
      try {
        await db.migrate();
        const charge = (id: string, secretLimit: { callsPerMinute: number; callsPerDay: number }, credentialLimit = roomyChargeCredential) =>
          db.rateLimits.consumeSecretCall?.({ credentialId: chargeCredentialId, credentialLimit, secretId: id, secretLimit, nowIso });

        await expect(charge(secretId, { callsPerMinute: 1, callsPerDay: 100 })).resolves.toEqual({ ok: true, value: undefined });
        for (let attempt = 0; attempt < 5; attempt += 1) {
          await expect(charge(secretId, { callsPerMinute: 1, callsPerDay: 100 })).resolves.toMatchObject({
            ok: false,
            error: { details: { bucket: 'secret_calls_per_minute' } },
          });
        }
        await expect(charge(roomySecretId, { callsPerMinute: 60, callsPerDay: 100 }, { requestsPerMinute: 600, googleCallsPerMinute: 2, googleCallsPerDay: 100 })).resolves.toEqual({
          ok: true,
          value: undefined,
        });
        await expect(charge(secretId, { callsPerMinute: 60, callsPerDay: 1 })).resolves.toMatchObject({ ok: false, error: { details: { bucket: 'secret_calls_per_day' } } });
        await expect(charge(roomySecretId, { callsPerMinute: 60, callsPerDay: 100 }, { requestsPerMinute: 600, googleCallsPerMinute: 2, googleCallsPerDay: 100 })).resolves.toMatchObject({
          ok: false,
          error: { details: { bucket: 'google_calls_per_minute' } },
        });
        await expect(
          db.rateLimits.checkOutboundCall(chargeCredentialId, { requestsPerMinute: 600, googleCallsPerMinute: 60, googleCallsPerDay: 2 }, nowIso),
        ).resolves.toMatchObject({ ok: false, error: { details: { bucket: 'google_calls_per_day' } } });

        expect(await counts()).toEqual({
          [`google_calls_per_day:${chargeCredentialId}`]: 2,
          [`google_calls_per_minute:${chargeCredentialId}`]: 2,
          [`secret_calls_per_day:${roomySecretId}`]: 1,
          [`secret_calls_per_day:${secretId}`]: 1,
          [`secret_calls_per_minute:${roomySecretId}`]: 1,
          [`secret_calls_per_minute:${secretId}`]: 1,
        });
      } finally {
        await db.close();
      }
    }, 60_000);

    it('records the last use without an audit event and never moves it back', async () => {
      const db = await openDb(secretEncryptor);
      try {
        await db.migrate();
        await seedPools(db);
        await createSecret(db, secretIds.todoist, 'todoist');
        const lastUsedAt = async () => (await db.repositories.secrets.findById(secretIds.todoist))?.secret.lastUsedAt;
        const audited = (await auditActions(db)).length;

        await db.repositories.secrets.markUsed({ secretId: secretIds.todoist, usedAt: t2 });
        expect(await lastUsedAt()).toBe(t2);
        await db.repositories.secrets.markUsed({ secretId: secretIds.todoist, usedAt: t1 });
        expect(await lastUsedAt()).toBe(t2);
        await db.repositories.secrets.markUsed({ secretId: secretIds.todoist, usedAt: t3 });
        expect(await lastUsedAt()).toBe(t3);
        expect(await auditActions(db)).toHaveLength(audited);
      } finally {
        await db.close();
      }
    }, 60_000);

    it('revokes by destroying every version at once', async () => {
      const db = await openDb(secretEncryptor);
      try {
        await db.migrate();
        await seedPools(db);
        await createSecret(db, secretIds.todoist, 'todoist', valueOne, { graceSeconds: 3600 });
        await db.repositories.secrets.rotate({
          secretId: secretIds.todoist,
          value: valueTwo,
          nowIso: t0,
          auditEvent: (facts) => ownerEvent('secret.rotated', { ...facts }, facts.secretId),
        });
        const destroyed: unknown[] = [];
        const revoke = () =>
          db.repositories.secrets.revoke({
            secretId: secretIds.todoist,
            nowIso: t1,
            auditEvent: (facts) => {
              destroyed.push(facts);
              return ownerEvent('secret.revoked', { ...facts }, facts.secretId);
            },
          });

        await expect(revoke()).resolves.toMatchObject({
          ok: true,
          value: {
            secret: { revokedAt: t1, updatedAt: t1, currentVersion: 2 },
            versions: [{ version: 1, destroyedAt: t1 }, { version: 2, destroyedAt: t1 }],
          },
        });
        expect(destroyed).toEqual([{ secretId: secretIds.todoist, destroyedVersions: [1, 2] }]);
        const ciphers = await rawRows(db, sql`select value_cipher from secret_versions where secret_id = ${secretIds.todoist}`);
        expect(ciphers).toEqual([{ value_cipher: null }, { value_cipher: null }]);
        const again = await revoke();
        expect(again.ok ? null : reasonOf(again.error.details)).toBe('secret_revoked');
        const rotate = await db.repositories.secrets.rotate({
          secretId: secretIds.todoist,
          value: valueThree,
          nowIso: t2,
          auditEvent: (facts) => ownerEvent('secret.rotated', { ...facts }, facts.secretId),
        });
        expect(rotate.ok ? null : reasonOf(rotate.error.details)).toBe('secret_revoked');
        const rollback = await db.repositories.secrets.rollback({
          secretId: secretIds.todoist,
          nowIso: t1,
          auditEvent: (facts) => ownerEvent('secret.rolled_back', { ...facts }, facts.secretId),
        });
        expect(rollback.ok ? null : reasonOf(rollback.error.details)).toBe('secret_revoked');
        await expect(
          db.repositories.secrets.revoke({
            secretId: secretIds.github,
            nowIso: t1,
            auditEvent: (facts) => ownerEvent('secret.revoked', { ...facts }, facts.secretId),
          }),
        ).resolves.toMatchObject({ ok: false, error: { code: 'not_found' } });
        expect(destroyed).toHaveLength(1);
      } finally {
        await db.close();
      }
    }, 60_000);

    it('destroys versions past usableUntil with one system audit event each', async () => {
      const db = await openDb(secretEncryptor);
      try {
        await db.migrate();
        await seedPools(db);
        for (const [name, id] of Object.entries(secretIds)) {
          await createSecret(db, id, name, valueOne, { graceSeconds: 3600 });
          await db.repositories.secrets.rotate({
            secretId: id,
            value: valueTwo,
            nowIso: t0,
            auditEvent: (facts) => ownerEvent('secret.rotated', { ...facts }, facts.secretId),
          });
          await db.repositories.secrets.rotate({
            secretId: id,
            value: valueThree,
            graceSeconds: 7200,
            nowIso: t0,
            auditEvent: (facts) => ownerEvent('secret.rotated', { ...facts }, facts.secretId),
          });
        }
        const sweep = (nowIso: string) =>
          db.repositories.secrets.destroyExpiredVersions({
            nowIso,
            auditEvent: (ref) => ({ ...ownerEvent('secret.version_destroyed', { ...ref }, ref.secretId), at: nowIso, actor: { kind: 'system' } }),
          });

        const expected = [secretIds.todoist, secretIds.github]
          .sort((left, right) => left.localeCompare(right))
          .flatMap((secretId) => [1, 2].map((version) => ({ secretId, version })));
        await expect(sweep('2026-11-13T08:59:59.999Z')).resolves.toEqual([]);
        await expect(rawVersionCipher(db, secretIds.todoist, 1)).resolves.not.toBeNull();
        await expect(sweep(t3)).resolves.toEqual(expected);
        await expect(sweep(t3)).resolves.toEqual([]);
        await expect(rawVersionCipher(db, secretIds.todoist, 1)).resolves.toBeNull();
        await expect(rawVersionCipher(db, secretIds.todoist, 3)).resolves.not.toBeNull();
        await expect(db.repositories.secrets.findById(secretIds.todoist)).resolves.toMatchObject({
          versions: [{ version: 1, destroyedAt: t3 }, { version: 2, destroyedAt: t3 }, { version: 3, destroyedAt: null }],
        });
        const destroyedEvents = (await db.repositories.auditEvents.list()).filter((event) => event.action === 'secret.version_destroyed');
        expect(destroyedEvents.map((event) => ({ actor: event.actor, subject: event.subject, payload: event.payload }))).toEqual(
          expected.map((ref) => ({ actor: { kind: 'system' }, subject: { secretId: ref.secretId }, payload: ref })),
        );
        await expect(db.repositories.auditEvents.verifyChain()).resolves.toMatchObject({ ok: true });
      } finally {
        await db.close();
      }
    }, 60_000);

    it('refuses a version whose cipher was swapped with another row', async () => {
      const db = await openDb(secretEncryptor);
      try {
        await db.migrate();
        await seedPools(db);
        for (const [name, id] of Object.entries(secretIds)) {
          await createSecret(db, id, name, valueOne, { graceSeconds: 3600 });
          await db.repositories.secrets.rotate({
            secretId: id,
            value: valueTwo,
            nowIso: t0,
            auditEvent: (facts) => ownerEvent('secret.rotated', { ...facts }, facts.secretId),
          });
        }
        await db.execute(sql`
          update secret_versions set value_cipher = case secret_id
            when ${secretIds.todoist}::uuid then (select value_cipher from secret_versions where secret_id = ${secretIds.github} and version = 1)
            else (select value_cipher from secret_versions where secret_id = ${secretIds.todoist} and version = 1) end
          where version = 1`);
        const before = await db.repositories.secrets.findById(secretIds.todoist);
        const auditCount = (await db.repositories.auditEvents.list()).length;

        await expect(
          db.repositories.secrets.rollback({
            secretId: secretIds.todoist,
            nowIso: t0,
            auditEvent: (facts) => ownerEvent('secret.rolled_back', { ...facts }, facts.secretId),
          }),
        ).resolves.toEqual({ ok: false, error: { code: 'internal', message: 'Secret value could not be read' } });
        await expect(db.repositories.secrets.findById(secretIds.todoist)).resolves.toEqual(before);

        await db.execute(sql`
          update secret_versions set value_cipher = (select value_cipher from secret_versions where secret_id = ${secretIds.github} and version = 1)
          where secret_id = ${secretIds.github} and version = 2`);
        await expect(
          db.repositories.secrets.updateConfig({
            secretId: secretIds.github,
            patch: { placement: { kind: 'query', name: 'key' } },
            updatedAt: t1,
            auditEvent: (facts) => ownerEvent('secret.config_changed', { ...facts }, facts.secretId),
          }),
        ).resolves.toEqual({ ok: false, error: { code: 'internal', message: 'Secret value could not be read' } });
        await expect(db.repositories.secrets.findById(secretIds.github)).resolves.toMatchObject({ secret: { configVersion: 1 } });
        expect(await db.repositories.auditEvents.list()).toHaveLength(auditCount);
      } finally {
        await db.close();
      }
    }, 60_000);

    it('rolls every secret write back when its audit append fails', async () => {
      const db = await openDb(secretEncryptor);
      try {
        await db.migrate();
        await seedPools(db);
        await createSecret(db, secretIds.todoist, 'todoist', valueOne, { graceSeconds: 60 });
        const taken = (await db.repositories.auditEvents.list())[0]?.id ?? '';
        const collide = (): AuditAppendInput => ownerEvent('secret.created', {}, undefined, taken);
        const snapshot = async () => [await db.repositories.secrets.list(), await db.repositories.secrets.listPools()];
        const before = await snapshot();

        await expect(db.repositories.secrets.createPool({ pool: pool('00000000-0000-4000-8000-00000000f004', 'more'), auditEvent: collide() })).rejects.toThrow();
        await expect(db.repositories.secrets.deletePool({ poolId: poolIds.empty, auditEvent: collide() })).rejects.toThrow();
        await expect(
          db.repositories.secrets.create({ secret: secretRecord(secretIds.github, poolIds.apis, 'github'), value: valueTwo, auditEvent: collide() }),
        ).rejects.toThrow();
        await expect(db.repositories.secrets.updateConfig({ secretId: secretIds.todoist, patch: { approvalPolicy: 'auto' }, updatedAt: t1, auditEvent: collide })).rejects.toThrow();
        await expect(db.repositories.secrets.rotate({ secretId: secretIds.todoist, value: valueTwo, nowIso: t0, auditEvent: collide })).rejects.toThrow();
        await expect(db.repositories.secrets.revoke({ secretId: secretIds.todoist, nowIso: t1, auditEvent: collide })).rejects.toThrow();
        expect(await snapshot()).toEqual(before);

        await db.repositories.secrets.rotate({
          secretId: secretIds.todoist,
          value: valueTwo,
          nowIso: t0,
          auditEvent: (facts) => ownerEvent('secret.rotated', { ...facts }, facts.secretId),
        });
        const rotated = await snapshot();
        await expect(db.repositories.secrets.rollback({ secretId: secretIds.todoist, nowIso: t0, auditEvent: collide })).rejects.toThrow();
        await expect(db.repositories.secrets.destroyExpiredVersions({ nowIso: t1, auditEvent: collide })).rejects.toThrow();
        expect(await snapshot()).toEqual(rotated);
        await expect(rawVersionCipher(db, secretIds.todoist, 1)).resolves.not.toBeNull();
      } finally {
        await db.close();
      }
    }, 60_000);

    it('rotates secret values to a new master key and reports them in the key-id set', async () => {
      const rotating = createRotatingAesGcmEncryptor(secretMasterKey, 'secret-old');
      const db = await openDb(rotating);
      try {
        await db.migrate();
        await seedPools(db);
        await createSecret(db, secretIds.todoist, 'todoist', valueOne, { graceSeconds: 3600 });
        await db.repositories.secrets.rotate({
          secretId: secretIds.todoist,
          value: valueTwo,
          nowIso: t0,
          auditEvent: (facts) => ownerEvent('secret.rotated', { ...facts }, facts.secretId),
        });
        await createSecret(db, secretIds.github, 'github', valueThree);
        await db.repositories.secrets.rotate({
          secretId: secretIds.github,
          value: valueTwo,
          nowIso: t0,
          auditEvent: (facts) => ownerEvent('secret.rotated', { ...facts }, facts.secretId),
        });
        await db.execute(sql`update audit_events set payload = null`);
        await expect(db.repositories.maintenance.encryptedBlobKeyIds?.()).resolves.toEqual(['secret-old']);
        await expect(db.repositories.maintenance.countEncryptedBlobs()).resolves.toMatchObject({ secretValues: 3, auditPayloads: 0, total: 3 });

        const nextKey = Buffer.alloc(32, 9).toString('base64');
        const kid = keyIdForMasterKey(nextKey);
        const counts = await db.repositories.maintenance.rotateEncryptedBlobs(createAesGcmEncryptor(nextKey, kid));
        expect(counts).toMatchObject({ secretValues: 3, total: 3 });
        rotating.acceptMasterKey(nextKey, kid);
        await expect(db.repositories.maintenance.encryptedBlobKeyIds?.()).resolves.toEqual([kid]);

        const newKeyOnly = createAesGcmEncryptor(nextKey, kid);
        const current = await rawVersionCipher(db, secretIds.todoist, 2);
        const previous = await rawVersionCipher(db, secretIds.todoist, 1);
        expect(current === null ? null : newKeyOnly.decryptJson(current, secretValueContext(secretIds.todoist, 2))).toEqual({ v: 1, secretId: secretIds.todoist, version: 2, ...valueTwo });
        expect(previous === null ? null : newKeyOnly.decryptJson(previous, secretValueContext(secretIds.todoist, 1))).toEqual({ v: 1, secretId: secretIds.todoist, version: 1, ...valueOne });
        await expect(rawVersionCipher(db, secretIds.github, 1)).resolves.toBeNull();
        await expect(
          db.repositories.secrets.rollback({
            secretId: secretIds.todoist,
            nowIso: t0,
            auditEvent: (facts) => ownerEvent('secret.rolled_back', { ...facts }, facts.secretId),
          }),
        ).resolves.toMatchObject({ ok: true, value: { secret: { currentVersion: 3 } } });
        const restored = await rawVersionCipher(db, secretIds.todoist, 3);
        expect(restored === null ? null : newKeyOnly.decryptJson(restored, secretValueContext(secretIds.todoist, 3))).toEqual({ v: 1, secretId: secretIds.todoist, version: 3, ...valueOne });
      } finally {
        await db.close();
      }
    }, 60_000);

    it('leaves secret_versions untouched by the ledger retention sweep while purging http.call payloads', async () => {
      const db = await openDb(secretEncryptor);
      try {
        await db.migrate();
        await seedPools(db);
        await createSecret(db, secretIds.todoist, 'todoist', valueOne, { graceSeconds: 3600 });
        await db.repositories.secrets.rotate({
          secretId: secretIds.todoist,
          value: valueTwo,
          nowIso: t0,
          auditEvent: (facts) => ownerEvent('secret.rotated', { ...facts }, facts.secretId),
        });
        const call = await db.repositories.auditEvents.append({
          ...ownerEvent('http.call', { secretId: secretIds.todoist, secretVersion: 2, requestSent: true }, secretIds.todoist),
          actor: { kind: 'system' },
          callKind: 'execute',
        });
        const versionsBefore = textRowsSchema.parse(
          await db.execute(sql`select json_agg(v order by version)::text as value from secret_versions v`),
        ).rows;
        const chain = await db.repositories.auditEvents.verifyChain();

        await expect(
          db.repositories.maintenance.sweepRetention({ purgeBeforeIso: '2027-01-01T00:00:00.000Z', purgedAt: t3 }),
        ).resolves.toMatchObject({ auditPayloads: 1 });

        const versionsAfter = textRowsSchema.parse(
          await db.execute(sql`select json_agg(v order by version)::text as value from secret_versions v`),
        ).rows;
        expect(versionsAfter).toEqual(versionsBefore);
        await expect(rawVersionCipher(db, secretIds.todoist, 1)).resolves.not.toBeNull();
        await expect(db.repositories.auditEvents.findById(call.id)).resolves.toMatchObject({
          action: 'http.call',
          subject: { secretId: secretIds.todoist },
          payload: null,
        });
        await expect(db.repositories.auditEvents.verifyChain()).resolves.toEqual(chain);
        await db.execute(sql`update audit_events set subject = ${JSON.stringify({ secretId: secretIds.github })}::jsonb where id = ${call.id}`);
        await expect(db.repositories.auditEvents.verifyChain()).resolves.toMatchObject({ ok: false });
      } finally {
        await db.close();
      }
    }, 60_000);

    it('reads the egress material: the current value for injection and every undestroyed value for scrubbing', async () => {
      const db = await openDb(secretEncryptor);
      try {
        await db.migrate();
        await seedPools(db);
        await createSecret(db, secretIds.todoist, 'todoist');
        await createSecret(db, secretIds.github, 'github', valueTwo);
        const rotate = (value: SecretValue, graceSeconds: number, nowIso: string) =>
          db.repositories.secrets.rotate({
            secretId: secretIds.todoist,
            value,
            graceSeconds,
            nowIso,
            auditEvent: (facts) => ownerEvent('secret.rotated', { ...facts }, facts.secretId),
          });

        await expect(db.secretMaterial.read(secretIds.todoist)).resolves.toMatchObject({
          ok: true,
          value: { pool: 'apis', secret: { id: secretIds.todoist, name: 'todoist', currentVersion: 1 }, version: 1, value: valueOne, scrubValues: [valueOne] },
        });
        expect((await rotate(valueTwo, 3600, t1)).ok).toBe(true);
        expect((await rotate(valueThree, 0, t2)).ok).toBe(true);
        await expect(db.secretMaterial.read(secretIds.todoist)).resolves.toMatchObject({
          ok: true,
          value: { version: 3, value: valueThree, scrubValues: [valueOne, valueThree] },
        });

        await expect(db.secretMaterial.read('00000000-0000-4000-8000-00000000e0ff')).resolves.toMatchObject({
          ok: false,
          error: { code: 'not_found', details: { reason: 'secret_not_found' } },
        });
        await expect(db.secretMaterial.read('not-a-uuid')).resolves.toMatchObject({ ok: false, error: { code: 'not_found' } });

        await db.execute(sql`
          update secret_versions set value_cipher = (select value_cipher from secret_versions where secret_id = ${secretIds.github} and version = 1)
          where secret_id = ${secretIds.todoist} and version = 3
        `);
        await expect(db.secretMaterial.read(secretIds.todoist)).resolves.toMatchObject({ ok: false, error: { code: 'internal' } });

        await db.execute(sql`update secret_versions set value_cipher = null where secret_id = ${secretIds.github}`);
        await expect(db.secretMaterial.read(secretIds.github)).resolves.toMatchObject({
          ok: false,
          error: { code: 'forbidden', details: { reason: 'secret_no_usable_version' } },
        });

        const revoked = await db.repositories.secrets.revoke({
          secretId: secretIds.todoist,
          nowIso: t3,
          auditEvent: (facts) => ownerEvent('secret.revoked', { ...facts }, facts.secretId),
        });
        expect(revoked.ok).toBe(true);
        await expect(db.secretMaterial.read(secretIds.todoist)).resolves.toMatchObject({
          ok: false,
          error: { code: 'forbidden', details: { reason: 'secret_revoked' } },
        });
      } finally {
        await db.close();
      }
    }, 60_000);
  });
};
