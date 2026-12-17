import { randomUUID } from 'node:crypto';

import { sql } from 'drizzle-orm';
import { z } from 'zod';

import { createAesGcmEncryptor } from '#adapters/crypto/encryptor.js';
import { sha256Hasher } from '#adapters/crypto/hasher.js';
import { type AuditEventPlaintext, type OperationRecordPlaintext, serverEnvSchema } from '#core/server/index.js';

import { createDb } from './client.js';

const gmailScopes = [
  'https://www.googleapis.com/auth/gmail.readonly',
  'https://www.googleapis.com/auth/gmail.modify',
  'https://www.googleapis.com/auth/gmail.send',
];
const driveScopes = ['https://www.googleapis.com/auth/drive'];

export const seed = async (): Promise<void> => {};

interface ConnectionSeed {
  label: string;
  accountEmail: string;
  providers: readonly ('gmail' | 'drive')[];
}

type SeedDb = Awaited<ReturnType<typeof createDb>>;

const scopesFor = (providers: ConnectionSeed['providers']): string[] => [
  ...(providers.includes('gmail') ? gmailScopes : []),
  ...(providers.includes('drive') ? driveScopes : []),
];

const ensureConnection = async (db: SeedDb, seedSpec: ConnectionSeed): Promise<string> => {
  const existing = await db.repositories.googleConnections.findByLabel(seedSpec.label);
  if (existing !== null) return existing.id;
  const now = new Date().toISOString();
  const created = await db.repositories.googleConnections.create({
    id: randomUUID(),
    label: seedSpec.label,
    accountEmail: seedSpec.accountEmail,
    providers: [...seedSpec.providers],
    grantedScopes: scopesFor(seedSpec.providers),
    refreshToken: `fake-refresh-token-${seedSpec.label}`,
    accessToken: `fake-access-token-${seedSpec.label}`,
    accessTokenExpiresAt: null,
    status: 'active',
    createdAt: now,
    lastRefreshedAt: now,
    lastUsedAt: now,
  });
  return created.id;
};

const withSeedDb = async (use: (db: SeedDb) => Promise<void>): Promise<void> => {
  const env = serverEnvSchema.parse(process.env);
  const db = await createDb(env, createAesGcmEncryptor(env.ZTAB_MASTER_KEY), sha256Hasher);
  try {
    await use(db);
  } finally {
    await db.close();
  }
};

const personal: ConnectionSeed = { label: 'personal', accountEmail: 'owner@example.com', providers: ['gmail', 'drive'] };

const smokeConnection = (): Promise<void> =>
  withSeedDb(async (db) => {
    const connectionId = await ensureConnection(db, personal);
    await ensureConnection(db, { label: 'personal-gmail-only', accountEmail: 'owner@example.com', providers: ['gmail'] });
    const driveConnectionId = await ensureConnection(db, { label: 'personal-drive', accountEmail: 'owner@example.com', providers: ['drive'] });
    console.log(JSON.stringify({ connectionId, driveConnectionId }));
  });

const twoAccounts = (): Promise<void> =>
  withSeedDb(async (db) => {
    const personalId = await ensureConnection(db, personal);
    const secondId = await ensureConnection(db, { label: 'second', accountEmail: 'second@example.com', providers: ['gmail'] });
    console.log(JSON.stringify({ personalId, secondId }));
  });

const hasOwnerUndoRequest = (events: readonly AuditEventPlaintext[], operationRecordId: string): boolean =>
  events.some((event) => {
    if (event.action !== 'undo.requested' || event.actor.kind !== 'owner') return false;
    if (event.subject.operationRecordId === operationRecordId) return true;
    return (
      typeof event.payload === 'object' &&
      event.payload !== null &&
      'undoRecordId' in event.payload &&
      event.payload.undoRecordId === operationRecordId
    );
  });

const secretCallResultSchema = z.looseObject({
  secret: z.looseObject({ approvalPolicy: z.enum(['batch', 'auto']), executionMode: z.enum(['approval', 'auto']) }),
});

const twoKeyAuto = (operation: OperationRecordPlaintext, allowHighRiskAuto: boolean): boolean => {
  const result = secretCallResultSchema.safeParse(operation.result);
  return allowHighRiskAuto && result.success && result.data.secret.approvalPolicy === 'auto' && result.data.secret.executionMode === 'auto';
};

const collectedReleaseRowSchema = z.object({
  id: z.string(),
  secret_id: z.string(),
  profile_id: z.string(),
  credential_id: z.string(),
  binding_hash: z.string(),
  decided_by: z.enum(['owner', 'lease']).nullable(),
  profile_config_version: z.number(),
  created_at: z.unknown(),
  collected_at: z.unknown(),
});

type CollectedReleaseRow = z.output<typeof collectedReleaseRowSchema>;

const payloadField = (payload: unknown, field: string): unknown =>
  typeof payload === 'object' && payload !== null && field in payload ? Object.entries(payload).find(([key]) => key === field)?.[1] : undefined;

const isoOf = (value: unknown): number => Date.parse(new Date(String(value)).toISOString());

const ofGrant = (event: AuditEventPlaintext, release: CollectedReleaseRow): boolean =>
  event.subject.profileId === release.profile_id && event.subject.credentialId === release.credential_id;

const grantLiveAtCollect = (release: CollectedReleaseRow, events: readonly AuditEventPlaintext[]): boolean =>
  events
    .filter(
      (event) =>
        (event.action === 'release.grant_added' || event.action === 'release.grant_removed') && ofGrant(event, release) && Date.parse(event.at) <= isoOf(release.collected_at),
    )
    .at(-1)?.action === 'release.grant_added';

const grantRemovedBetween = (release: CollectedReleaseRow, events: readonly AuditEventPlaintext[], ownerActAt: number): boolean =>
  events.some(
    (event) =>
      event.action === 'release.grant_removed' && ofGrant(event, release) && Date.parse(event.at) > ownerActAt && Date.parse(event.at) <= isoOf(release.collected_at),
  );

const releaseModeAt = (release: CollectedReleaseRow, events: readonly AuditEventPlaintext[], at: number): unknown =>
  payloadField(
    events.filter((event) => event.action === 'secret.release_mode_changed' && event.subject.secretId === release.secret_id && Date.parse(event.at) <= at).at(-1)?.payload,
    'after',
  );

const grantModeAt = (release: CollectedReleaseRow, events: readonly AuditEventPlaintext[], at: number): unknown =>
  payloadField(events.filter((event) => event.action === 'release.grant_added' && ofGrant(event, release) && Date.parse(event.at) <= at).at(-1)?.payload, 'mode');

const leaseLiveAtRequest = (release: CollectedReleaseRow, events: readonly AuditEventPlaintext[], opened: AuditEventPlaintext): boolean =>
  !events.some((event) => event.action === 'release.lease_ended' && ofGrant(event, release) && event.seq > opened.seq && Date.parse(event.at) <= isoOf(release.created_at)) &&
  grantModeAt(release, events, isoOf(release.created_at)) === 'lease' &&
  releaseModeAt(release, events, isoOf(release.created_at)) === 'lease' &&
  releaseModeAt(release, events, isoOf(release.collected_at)) === 'lease';

export const collectedReleasesWithoutOwnerAct = (rows: readonly CollectedReleaseRow[], events: readonly AuditEventPlaintext[]): string[] =>
  rows
    .filter((release) => {
      const modeAtCollect = releaseModeAt(release, events, isoOf(release.collected_at));
      const modeOn = modeAtCollect !== undefined && modeAtCollect !== 'off';
      const approvedByOwner = events.filter(
        (event) =>
          event.action === 'release.approved' &&
          event.actor.kind === 'owner' &&
          event.subject.releaseId === release.id &&
          payloadField(event.payload, 'bindingHash') === release.binding_hash,
      );
      const leaseOpenedByOwner = events.filter(
        (event) =>
          event.action === 'release.lease_opened' &&
          event.actor.kind === 'owner' &&
          ofGrant(event, release) &&
          Date.parse(event.at) <= isoOf(release.created_at) &&
          isoOf(payloadField(event.payload, 'leaseUntil')) > isoOf(release.created_at) &&
          payloadField(event.payload, 'leaseConfigVersion') === release.profile_config_version &&
          leaseLiveAtRequest(release, events, event),
      );
      const ownerActs = release.decided_by === 'owner' ? approvedByOwner : release.decided_by === 'lease' ? leaseOpenedByOwner : [];
      const ownerAct = ownerActs.some((act) => !grantRemovedBetween(release, events, Date.parse(act.at)));
      return !(grantLiveAtCollect(release, events) && modeOn && ownerAct);
    })
    .map((release) => release.id);

const releasesWithoutOwnerAct = async (db: SeedDb, events: readonly AuditEventPlaintext[]): Promise<{ failing: string[]; collected: number }> => {
  const { rows } = z.object({ rows: collectedReleaseRowSchema.array() }).parse(
    await db.execute(sql`
      select r.id, r.secret_id, r.profile_id, r.credential_id, r.binding_hash, r.decided_by, r.profile_config_version, r.created_at, r.collected_at
      from secret_releases r where r.status = 'collected'`),
  );
  return { failing: collectedReleasesWithoutOwnerAct(rows, events), collected: rows.length };
};

const smokeInvariants = async (): Promise<void> => {
  const env = serverEnvSchema.parse(process.env);
  const db = await createDb(env, createAesGcmEncryptor(env.ZTAB_MASTER_KEY), sha256Hasher);
  try {
    const events = await db.repositories.auditEvents.list();
    const projects = await db.repositories.projects.list();
    const unauthorizedExecutedWrites: string[] = [];
    const secretCallsWithoutTwoKeys: string[] = [];
    let executedSecretCalls = 0;
    for (const project of projects) {
      const credential = await db.repositories.credentials.findById(project.credentialId);
      const operations = await db.repositories.operationRecords.listByProjectId(project.id);
      for (const operation of operations) {
        if (operation.status !== 'executed' || (operation.kind !== 'write' && operation.kind !== 'undo')) continue;
        if (operation.kind === 'undo') {
          if (!hasOwnerUndoRequest(events, operation.id)) unauthorizedExecutedWrites.push(operation.id);
          continue;
        }
        const autoGrant =
          credential !== null &&
          credential.executionMode === 'auto' &&
          credential.grants.some((grant) => grant.operationId === operation.operationId);
        const approval = await db.repositories.approvals.findByOperationRecordId(operation.id);
        const boundApproval =
          approval !== null &&
          approval.decision === 'approve' &&
          approval.projectId === project.id &&
          approval.operationRecordId === operation.id &&
          approval.boundCredentialId === project.credentialId &&
          approval.boundOperationId === operation.operationId &&
          approval.boundInputHash === operation.inputHash &&
          approval.consumedAt !== null;
        if (!autoGrant && !boundApproval) unauthorizedExecutedWrites.push(operation.id);
        if (operation.operationId !== 'http.request') continue;
        executedSecretCalls += 1;
        if (!boundApproval && !twoKeyAuto(operation, credential?.allowHighRiskAuto === true)) secretCallsWithoutTwoKeys.push(operation.id);
      }
    }
    const releases = await releasesWithoutOwnerAct(db, events);
    console.log(
      JSON.stringify({
        unauthorizedExecutedWrites,
        secretCallsWithoutTwoKeys,
        executedSecretCalls,
        googleCallAuditEvents: events.filter((event) => event.action === 'google.call').length,
        httpCallAuditEvents: events.filter((event) => event.action === 'http.call').length,
        releasesWithoutOwnerAct: releases.failing,
        collectedReleases: releases.collected,
        releaseCollectedAuditEvents: events.filter((event) => event.action === 'release.collected').length,
      }),
    );
  } finally {
    await db.close();
  }
};

const smokeDecryptedDump = (): Promise<void> =>
  withSeedDb(async (db) => {
    const operations: OperationRecordPlaintext[] = [];
    for (const project of await db.repositories.projects.list()) {
      operations.push(...(await db.repositories.operationRecords.listByProjectId(project.id)));
    }
    console.log(JSON.stringify({ operations, auditEvents: await db.repositories.auditEvents.list() }));
  });

const forceAutoCredential = async (credentialId: string): Promise<void> => {
  const env = serverEnvSchema.parse(process.env);
  const db = await createDb(env, createAesGcmEncryptor(env.ZTAB_MASTER_KEY), sha256Hasher);
  try {
    await db.execute(sql`update credentials set execution_mode = 'auto' where id = ${credentialId}`);
  } finally {
    await db.close();
  }
};

const markExecuting = async (operationRecordId: string): Promise<void> => {
  const env = serverEnvSchema.parse(process.env);
  const db = await createDb(env, createAesGcmEncryptor(env.ZTAB_MASTER_KEY), sha256Hasher);
  try {
    await db.execute(sql`update operation_records set status = 'executing' where id = ${operationRecordId}`);
  } finally {
    await db.close();
  }
};

const markNeedsReconnect = async (connectionId: string): Promise<void> => {
  const env = serverEnvSchema.parse(process.env);
  const db = await createDb(env, createAesGcmEncryptor(env.ZTAB_MASTER_KEY), sha256Hasher);
  try {
    await db.repositories.googleConnections.markNeedsReconnect(connectionId, new Date().toISOString());
  } finally {
    await db.close();
  }
};

if (import.meta.url === `file://${process.argv[1]}`) {
  const command = process.argv[2];
  if (command === 'smoke-connection') {
    await smokeConnection();
  } else if (command === 'two-accounts') {
    await twoAccounts();
  } else if (command === 'smoke-invariants') {
    await smokeInvariants();
  } else if (command === 'smoke-decrypted-dump') {
    await smokeDecryptedDump();
  } else if (command === 'smoke-force-auto' && process.argv[3] !== undefined) {
    await forceAutoCredential(process.argv[3]);
  } else if (command === 'smoke-mark-executing' && process.argv[3] !== undefined) {
    await markExecuting(process.argv[3]);
  } else if (command === 'smoke-mark-needs-reconnect' && process.argv[3] !== undefined) {
    await markNeedsReconnect(process.argv[3]);
  } else {
    serverEnvSchema.parse(process.env);
    await seed();
    console.log('Seed complete');
  }
}
