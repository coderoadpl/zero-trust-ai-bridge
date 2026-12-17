import {
  bigserial,
  boolean,
  index,
  integer,
  jsonb,
  pgEnum,
  primaryKey,
  pgTable,
  text,
  timestamp,
  uniqueIndex,
  uuid,
  varchar,
} from 'drizzle-orm/pg-core';
import { sql } from 'drizzle-orm';

import { STORED_NOTIFICATION_EVENTS, type NotificationEvent } from '#core/contract/index.js';
import type {
  ApprovalDecision,
  AuditAction,
  AuditActor,
  AuditSubject,
  CredentialRateLimit,
  EncryptedBlob,
  ExecutionMode,
  GoogleCallKind,
  GoogleConnectionStatus,
  Grant,
  OperationError,
  OperationKind,
  OperationStatus,
  ProjectStatus,
  ReleaseClaim,
  ReleaseCommand,
  ReleaseGrant,
  ReleaseStatus,
  ReleaseTarget,
  Secret,
  SecretHostRule,
  SecretPlacement,
  SecretRelease,
  SecretReleaseMode,
} from '#core/domain/index.js';

export const googleConnectionStatusEnum = pgEnum('google_connection_status', ['active', 'needs_reconnect', 'revoked']);
export const executionModeEnum = pgEnum('execution_mode', ['auto', 'approval']);
export const projectStatusEnum = pgEnum('project_status', [
  'draft',
  'submitted',
  'approved',
  'partially_approved',
  'rejected',
  'executing',
  'executed',
  'partially_failed',
  'failed',
  'undone',
  'partially_undone',
  'cancelled',
  'expired',
]);
export const operationStatusEnum = pgEnum('operation_status', [
  'proposed',
  'approved',
  'rejected',
  'executing',
  'executed',
  'failed',
  'undoing',
  'undone',
  'undo_failed',
  'cancelled',
  'expired',
]);
export const operationKindEnum = pgEnum('operation_kind', ['read', 'write', 'undo']);
export const approvalDecisionEnum = pgEnum('approval_decision', ['approve', 'reject']);
export const auditActionEnum = pgEnum('audit_action', [
  'credential.issued',
  'credential.revoked',
  'connection.created',
  'connection.reconnected',
  'connection.revoked',
  'project.created',
  'project.submitted',
  'project.rejected',
  'project.cancelled',
  'operation.proposed',
  'approval.granted',
  'approval.rejected',
  'operation.executing',
  'operation.executed',
  'operation.failed',
  'operation.interrupted',
  'undo.requested',
  'operation.undone',
  'google.call',
  'read.served',
  'keys.rotated',
  'owner.initialised',
  'owner.token_rotated',
  'owner.session_created',
  'owner.session_revoked',
  'owner.reset',
  'owner.auth_failed',
  'backup.created',
  'notification.delivered',
  'notification.failed',
  'secret.pool_created',
  'secret.pool_deleted',
  'secret.created',
  'secret.config_changed',
  'secret.rotated',
  'secret.rolled_back',
  'secret.revoked',
  'secret.version_destroyed',
  'http.call',
  'secret.release_mode_changed',
  'release.profile_created',
  'release.profile_changed',
  'release.profile_deleted',
  'release.grant_added',
  'release.grant_removed',
  'release.lease_opened',
  'release.lease_ended',
  'release.requested',
  'release.approved',
  'release.rejected',
  'release.cancelled',
  'release.expired',
  'release.refused',
  'release.collected',
  'release.reported',
  'websocket.opened',
  'websocket.closed',
]);
export const googleCallKindEnum = pgEnum('google_call_kind', [
  'execute',
  'capture',
  'preview',
  'undo',
  'refresh',
  'probe',
  'resolve',
  'revoke',
]);

const isoTimestamp = (name: string) => timestamp(name, { withTimezone: true, mode: 'string' });

export const googleConnections = pgTable('google_connections', {
  id: uuid('id').primaryKey(),
  label: varchar('label', { length: 64 }).notNull(),
  accountEmail: text('account_email').notNull(),
  providers: jsonb('providers').$type<readonly string[]>().notNull(),
  grantedScopes: jsonb('granted_scopes').$type<readonly string[]>().notNull(),
  refreshTokenCipher: jsonb('refresh_token_cipher').$type<EncryptedBlob>().notNull(),
  accessTokenCipher: jsonb('access_token_cipher').$type<EncryptedBlob>(),
  accessTokenExpiresAt: isoTimestamp('access_token_expires_at'),
  status: googleConnectionStatusEnum('status').$type<GoogleConnectionStatus>().notNull(),
  refreshTokenIssuedAt: isoTimestamp('refresh_token_issued_at').notNull(),
  createdAt: isoTimestamp('created_at').notNull(),
  lastRefreshedAt: isoTimestamp('last_refreshed_at').notNull(),
  lastUsedAt: isoTimestamp('last_used_at').notNull(),
});

export const credentials = pgTable('credentials', {
  id: uuid('id').primaryKey(),
  name: varchar('name', { length: 64 }).notNull(),
  connectionId: uuid('connection_id'),
  secretHash: text('secret_hash').notNull(),
  executionMode: executionModeEnum('execution_mode').$type<ExecutionMode>().notNull(),
  grants: jsonb('grants').$type<readonly Grant[]>().notNull(),
  expiresAt: isoTimestamp('expires_at'),
  rateLimit: jsonb('rate_limit').$type<CredentialRateLimit>().notNull(),
  allowHighRiskAuto: boolean('allow_high_risk_auto').notNull(),
  revokedAt: isoTimestamp('revoked_at'),
  createdAt: isoTimestamp('created_at').notNull(),
  lastUsedAt: isoTimestamp('last_used_at').notNull(),
});

export const ownerTokens = pgTable(
  'owner_tokens',
  {
    id: uuid('id').primaryKey(),
    tokenHash: text('token_hash').notNull(),
    createdAt: isoTimestamp('created_at').notNull(),
    lastUsedAt: isoTimestamp('last_used_at'),
    revokedAt: isoTimestamp('revoked_at'),
  },
  () => [uniqueIndex('owner_tokens_one_active_idx').on(sql`(1)`).where(sql`revoked_at is null`)],
);

export const ownerSessions = pgTable(
  'owner_sessions',
  {
    id: uuid('id').primaryKey(),
    sessionHash: text('session_hash').notNull(),
    ownerTokenId: uuid('owner_token_id').notNull(),
    createdAt: isoTimestamp('created_at').notNull(),
    lastSeenAt: isoTimestamp('last_seen_at').notNull(),
    idleExpiresAt: isoTimestamp('idle_expires_at').notNull(),
    absoluteExpiresAt: isoTimestamp('absolute_expires_at').notNull(),
    revokedAt: isoTimestamp('revoked_at'),
    peer: text('peer').notNull(),
  },
  (table) => [uniqueIndex('owner_sessions_session_hash_idx').on(table.sessionHash)],
);

export const ownerSetupCode = pgTable('owner_setup_code', {
  id: integer('id').primaryKey(),
  codeHash: text('code_hash').notNull(),
  createdAt: isoTimestamp('created_at').notNull(),
  consumedAt: isoTimestamp('consumed_at'),
});

export const projects = pgTable(
  'projects',
  {
    id: uuid('id').primaryKey(),
    name: varchar('name', { length: 120 }).notNull(),
    credentialId: uuid('credential_id').notNull(),
    connectionId: uuid('connection_id'),
    status: projectStatusEnum('status').$type<ProjectStatus>().notNull(),
    note: text('note'),
    createdAt: isoTimestamp('created_at'),
    submittedAt: isoTimestamp('submitted_at'),
    decidedAt: isoTimestamp('decided_at'),
    startedAt: isoTimestamp('started_at'),
    finishedAt: isoTimestamp('finished_at'),
    expiresAt: isoTimestamp('expires_at'),
    projectHash: text('project_hash'),
    previewedAt: isoTimestamp('previewed_at'),
    boundExecutionMode: executionModeEnum('bound_execution_mode').$type<ExecutionMode>(),
    boundAllowHighRiskAuto: boolean('bound_allow_high_risk_auto'),
  },
  (table) => [index('projects_status_idx').on(table.status)],
);

export const operationRecords = pgTable(
  'operation_records',
  {
    id: uuid('id').primaryKey(),
    projectId: uuid('project_id'),
    sequence: integer('sequence'),
    operationId: text('operation_id').notNull(),
    kind: operationKindEnum('kind').$type<OperationKind>().notNull(),
    clientRef: varchar('client_ref', { length: 64 }),
    input: jsonb('input').$type<EncryptedBlob>(),
    inputHash: text('input_hash').notNull(),
    status: operationStatusEnum('status').$type<OperationStatus>().notNull(),
    preState: jsonb('pre_state').$type<EncryptedBlob>(),
    preStateHash: text('pre_state_hash'),
    preStatePurgedAt: isoTimestamp('pre_state_purged_at'),
    preview: jsonb('preview').$type<EncryptedBlob>(),
    previewedAt: isoTimestamp('previewed_at'),
    resultPreview: jsonb('result_preview').$type<EncryptedBlob>(),
    result: jsonb('result').$type<EncryptedBlob>(),
    error: jsonb('error').$type<OperationError>(),
    attempts: integer('attempts').notNull(),
    undoesOperationId: uuid('undoes_operation_id'),
    undoneByOperationId: uuid('undone_by_operation_id'),
    boundRegistryVersion: text('bound_registry_version'),
    proposedAt: isoTimestamp('proposed_at'),
    decidedAt: isoTimestamp('decided_at'),
    startedAt: isoTimestamp('started_at'),
    finishedAt: isoTimestamp('finished_at'),
  },
  (table) => [
    index('operation_records_project_id_sequence_idx').on(table.projectId, table.sequence),
    uniqueIndex('operation_records_project_id_client_ref_idx').on(table.projectId, table.clientRef),
  ],
);

export const approvals = pgTable('approvals', {
  id: uuid('id').primaryKey(),
  projectId: uuid('project_id').notNull(),
  operationRecordId: uuid('operation_record_id').notNull(),
  decision: approvalDecisionEnum('decision').$type<ApprovalDecision>().notNull(),
  boundCredentialId: uuid('bound_credential_id').notNull(),
  boundOperationId: text('bound_operation_id').notNull(),
  boundInputHash: text('bound_input_hash').notNull(),
  boundResourceIds: jsonb('bound_resource_ids').$type<readonly string[]>().notNull(),
  boundConstraintsHash: text('bound_constraints_hash').notNull(),
  boundRegistryVersion: text('bound_registry_version').notNull(),
  boundPreStateHash: text('bound_pre_state_hash'),
  allowStale: boolean('allow_stale').notNull(),
  nonce: text('nonce').notNull(),
  expiresAt: isoTimestamp('expires_at').notNull(),
  consumedAt: isoTimestamp('consumed_at'),
  decidedAt: isoTimestamp('decided_at').notNull(),
});

export const auditEvents = pgTable(
  'audit_events',
  {
    id: uuid('id').primaryKey(),
    seq: bigserial('seq', { mode: 'number' }).notNull(),
    at: isoTimestamp('at').notNull(),
    actor: jsonb('actor').$type<AuditActor>().notNull(),
    action: auditActionEnum('action').$type<AuditAction>().notNull(),
    subject: jsonb('subject').$type<AuditSubject>().notNull(),
    callKind: googleCallKindEnum('call_kind').$type<GoogleCallKind>(),
    payload: jsonb('payload').$type<EncryptedBlob>(),
    payloadHash: text('payload_hash').notNull(),
    prevHash: text('prev_hash').notNull(),
    hash: text('hash').notNull(),
  },
  (table) => [uniqueIndex('audit_events_seq_idx').on(table.seq)],
);

export const rateLimitCounters = pgTable(
  'rate_limit_counters',
  {
    credentialId: uuid('credential_id').notNull(),
    bucket: text('bucket').notNull(),
    windowStart: isoTimestamp('window_start').notNull(),
    count: integer('count').notNull(),
  },
  (table) => [primaryKey({ columns: [table.credentialId, table.bucket, table.windowStart] })],
);

export const secretApprovalPolicyEnum = pgEnum('secret_approval_policy', ['batch', 'auto']);
export const secretReleaseModeEnum = pgEnum('secret_release_mode', ['off', 'approval', 'lease']);

export const secretPools = pgTable(
  'secret_pools',
  {
    id: uuid('id').primaryKey(),
    name: varchar('name', { length: 63 }).notNull(),
    description: text('description').notNull(),
    createdAt: isoTimestamp('created_at').notNull(),
    updatedAt: isoTimestamp('updated_at').notNull(),
  },
  (table) => [uniqueIndex('secret_pools_name_idx').on(table.name)],
);

export const secrets = pgTable(
  'secrets',
  {
    id: uuid('id').primaryKey(),
    poolId: uuid('pool_id')
      .notNull()
      .references(() => secretPools.id),
    name: varchar('name', { length: 63 }).notNull(),
    description: text('description').notNull(),
    placement: jsonb('placement').$type<SecretPlacement>().notNull(),
    hosts: jsonb('hosts').$type<readonly SecretHostRule[]>().notNull(),
    extraRequestHeaders: jsonb('extra_request_headers').$type<readonly string[]>().notNull(),
    approvalPolicy: secretApprovalPolicyEnum('approval_policy').$type<Secret['approvalPolicy']>().notNull(),
    rateLimit: jsonb('rate_limit').$type<Secret['rateLimit']>().notNull(),
    graceSeconds: integer('grace_seconds').notNull(),
    configVersion: integer('config_version').notNull(),
    currentVersion: integer('current_version').notNull(),
    releaseMode: secretReleaseModeEnum('release_mode').$type<SecretReleaseMode>().notNull().default('off'),
    createdAt: isoTimestamp('created_at').notNull(),
    updatedAt: isoTimestamp('updated_at').notNull(),
    lastUsedAt: isoTimestamp('last_used_at'),
    revokedAt: isoTimestamp('revoked_at'),
  },
  (table) => [uniqueIndex('secrets_pool_id_name_idx').on(table.poolId, table.name)],
);

export const secretVersions = pgTable(
  'secret_versions',
  {
    secretId: uuid('secret_id')
      .notNull()
      .references(() => secrets.id),
    version: integer('version').notNull(),
    valueCipher: jsonb('value_cipher').$type<EncryptedBlob>(),
    valueLength: integer('value_length').notNull(),
    createdAt: isoTimestamp('created_at').notNull(),
    supersededAt: isoTimestamp('superseded_at'),
    usableUntil: isoTimestamp('usable_until'),
    destroyedAt: isoTimestamp('destroyed_at'),
  },
  (table) => [primaryKey({ columns: [table.secretId, table.version] })],
);

export const releaseGrantModeEnum = pgEnum('release_grant_mode', ['approval', 'lease']);
export const releaseStatusEnum = pgEnum('release_status', [
  'pending',
  'approved',
  'collected',
  'rejected',
  'cancelled',
  'expired',
  'refused',
  'collect_expired',
]);
export const releaseDecidedByEnum = pgEnum('release_decided_by', ['owner', 'lease']);

export const releaseProfiles = pgTable(
  'release_profiles',
  {
    id: uuid('id').primaryKey(),
    name: varchar('name', { length: 63 }).notNull(),
    description: text('description').notNull(),
    secretId: uuid('secret_id')
      .notNull()
      .references(() => secrets.id),
    target: jsonb('target').$type<ReleaseTarget>().notNull(),
    command: jsonb('command').$type<ReleaseCommand>(),
    argvAcknowledged: boolean('argv_acknowledged').notNull(),
    configVersion: integer('config_version').notNull(),
    createdAt: isoTimestamp('created_at').notNull(),
    updatedAt: isoTimestamp('updated_at').notNull(),
    deletedAt: isoTimestamp('deleted_at'),
  },
  (table) => [uniqueIndex('release_profiles_name_idx').on(table.name), index('release_profiles_secret_id_idx').on(table.secretId)],
);

export const releaseGrants = pgTable(
  'release_grants',
  {
    profileId: uuid('profile_id')
      .notNull()
      .references(() => releaseProfiles.id),
    credentialId: uuid('credential_id')
      .notNull()
      .references(() => credentials.id),
    mode: releaseGrantModeEnum('mode').$type<ReleaseGrant['mode']>().notNull(),
    leaseSeconds: integer('lease_seconds'),
    releasesPerDay: integer('releases_per_day').notNull(),
    leaseUntil: isoTimestamp('lease_until'),
    leaseConfigVersion: integer('lease_config_version'),
    leaseOpenedAt: isoTimestamp('lease_opened_at'),
    createdAt: isoTimestamp('created_at').notNull(),
    removedAt: isoTimestamp('removed_at'),
  },
  (table) => [primaryKey({ columns: [table.profileId, table.credentialId] }), index('release_grants_credential_id_idx').on(table.credentialId)],
);

export const secretReleases = pgTable(
  'secret_releases',
  {
    id: uuid('id').primaryKey(),
    credentialId: uuid('credential_id')
      .notNull()
      .references(() => credentials.id),
    profileId: uuid('profile_id')
      .notNull()
      .references(() => releaseProfiles.id),
    secretId: uuid('secret_id')
      .notNull()
      .references(() => secrets.id),
    profileConfigVersion: integer('profile_config_version').notNull(),
    status: releaseStatusEnum('status').$type<ReleaseStatus>().notNull(),
    clientRef: varchar('client_ref', { length: 64 }),
    claim: jsonb('claim').$type<ReleaseClaim>(),
    peer: text('peer').notNull(),
    bindingHash: text('binding_hash').notNull(),
    decidedBy: releaseDecidedByEnum('decided_by').$type<NonNullable<SecretRelease['decidedBy']>>(),
    openedLease: boolean('opened_lease').notNull(),
    createdAt: isoTimestamp('created_at').notNull(),
    decidedAt: isoTimestamp('decided_at'),
    collectableUntil: isoTimestamp('collectable_until'),
    collectedAt: isoTimestamp('collected_at'),
    expiresAt: isoTimestamp('expires_at'),
    secretVersion: integer('secret_version'),
    refusal: jsonb('refusal').$type<NonNullable<SecretRelease['refusal']>>(),
    report: jsonb('report').$type<NonNullable<SecretRelease['report']>>(),
  },
  (table) => [
    uniqueIndex('secret_releases_credential_id_client_ref_idx').on(table.credentialId, table.clientRef),
    index('secret_releases_status_idx').on(table.status),
    index('secret_releases_profile_id_idx').on(table.profileId),
  ],
);

export const notificationEventEnum = pgEnum('notification_event', STORED_NOTIFICATION_EVENTS);
export const notificationDeliveryStatusEnum = pgEnum('notification_delivery_status', ['pending', 'delivered', 'failed']);

export const notificationDeliveries = pgTable(
  'notification_deliveries',
  {
    id: uuid('id').primaryKey(),
    event: notificationEventEnum('event').notNull(),
    dedupeKey: text('dedupe_key'),
    payload: jsonb('payload').$type<NotificationEvent>().notNull(),
    status: notificationDeliveryStatusEnum('status').notNull(),
    attempts: integer('attempts').notNull(),
    createdAt: isoTimestamp('created_at').notNull(),
    nextAttemptAt: isoTimestamp('next_attempt_at'),
    lastAttemptAt: isoTimestamp('last_attempt_at'),
    lastHttpStatus: integer('last_http_status'),
    finishedAt: isoTimestamp('finished_at'),
  },
  (table) => [
    uniqueIndex('notification_deliveries_dedupe_key_idx').on(table.dedupeKey),
    index('notification_deliveries_due_idx').on(table.status, table.nextAttemptAt),
  ],
);
