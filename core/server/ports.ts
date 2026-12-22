import type { BackupCreateOutput, BackupListOutput, BrokerCallInput, BrokerHealth, NotificationEvent, OperationsCatalogOutput } from '#core/contract/index.js';
import type {
  Actor,
  Approval,
  AuditAction,
  AuditEvent,
  Credential,
  CredentialRateLimit,
  EncryptedBlob,
  ConnectionOperationMeta,
  GoogleConnection,
  ContainmentObligation,
  JsonObject,
  JsonValue,
  OperationMeta,
  OperationPreview,
  OperationRecord,
  OwnerSession,
  OwnerToken,
  Project,
  ReleaseGrant,
  ReleaseProfile,
  ReleaseProfileConfig,
  ReleaseStatus,
  Secret,
  SecretPlacement,
  SecretPool,
  SecretRelease,
  SecretReleaseMode,
  SecretsOperationMeta,
  SecretValue,
  SecretVersion,
  StatusEvent,
} from '#core/domain/index.js';
import type { AppError, ErrorCode, Result } from '#core/domain/index.js';

import type { EgressCallResult, EgressPort, NameValuePairs } from './egress.ts';

export type { EgressCall, EgressPort, PreparedRequest } from './egress.ts';

export interface BrokerPort {
  call: (input: BrokerCallInput) => Promise<Result<JsonValue, AppError>>;
  health: () => Promise<Result<BrokerHealth, AppError>>;
}

export interface HealthPort {
  pingDatabase: () => Promise<boolean>;
}

export interface HasherPort {
  sha256Hex: (input: string) => string;
}

export interface SecretHasherPort {
  generateSecret: () => string;
  hashSecret: (secret: string) => string;
  verifySecret: (secret: string, secretHash: string) => boolean | Promise<boolean>;
}

export type EncryptionPurpose =
  | 'google_connection.refresh_token'
  | 'google_connection.access_token'
  | 'operation_record.input'
  | 'operation_record.pre_state'
  | 'operation_record.preview'
  | 'operation_record.result_preview'
  | 'operation_record.result'
  | 'audit_event.payload'
  | 'secret_version.value';

export interface EncryptionContext {
  purpose: EncryptionPurpose;
  recordId: string;
  version?: number;
}

export interface EncryptorPort {
  encryptJson: (plaintext: JsonValue, context: EncryptionContext) => EncryptedBlob;
  decryptJson: (ciphertext: EncryptedBlob, context: EncryptionContext) => JsonValue;
  upgradeLegacyBlob: (ciphertext: EncryptedBlob, context: EncryptionContext) => EncryptedBlob;
}

export interface KeyRotationCounts {
  googleConnectionRefreshTokens: number;
  googleConnectionAccessTokens: number;
  operationInputs: number;
  operationPreStates: number;
  operationPreviews: number;
  operationResultPreviews: number;
  operationResults: number;
  auditPayloads: number;
  secretValues: number;
  total: number;
}

interface LedgerRetentionSweepResult {
  records: number;
  inputs: number;
  preStates: number;
  previews?: number;
  resultPreviews?: number;
  results: number;
  auditPayloads?: number;
  releasePayloads?: number;
}

interface KeyRotationResult {
  dryRun: boolean;
  kid: string;
  counts: KeyRotationCounts;
}

export interface KeyRotationPort {
  rotate: (input: { actor: Extract<Actor, { kind: 'owner' }>; newMasterKeyBase64: string; dryRun: boolean }) => Promise<Result<KeyRotationResult, AppError>>;
}

export interface RestoreDrillPort {
  readVerifiedBackup: (directory: string) => Promise<Result<BackupCreateOutput, AppError>>;
  matchesControl: (sha256: string) => Promise<boolean>;
  masterKeyKid: () => string;
}

export interface BackupPort {
  create: (input: { actor: Extract<Actor, { kind: 'owner' | 'system' }>; nowIso: string }) => Promise<Result<BackupCreateOutput, AppError>>;
  list: () => Promise<Result<BackupListOutput, AppError>>;
}

export interface IdGenerator {
  nextId: () => string;
}

export interface Clock {
  nowIso: () => string;
}

export interface ProviderClientSupplier {
  withProviderClient: <Output>(
    provider: string,
    useClient: (client: unknown) => Promise<Result<Output, AppError>>,
  ) => Promise<Result<Output, AppError>>;
}

export interface TokenSupplierPort {
  withProviderClient: <Output>(
    provider: string,
    connectionId: string,
    useClient: (client: unknown) => Promise<Result<Output, AppError>>,
  ) => Promise<Result<Output, AppError>>;
}

export interface ConnectionAuthorization {
  authUrl: string;
  state: string;
  codeVerifier: string;
  redirectPort: number;
}

export interface ConnectionGrant {
  accountEmail: string;
  grantedScopes: readonly string[];
  refreshToken: string;
  accessToken: string;
  accessTokenExpiresAt: string | null;
}

export interface ConnectionAccessToken {
  accessToken: string;
  accessTokenExpiresAt: string | null;
}

export interface GoogleAuthPort {
  createAuthorization: (input: { scopes: readonly string[] }) => Result<ConnectionAuthorization, AppError>;
  exchangeCode: (input: {
    code: string;
    codeVerifier: string;
    redirectPort: number;
  }) => Promise<Result<ConnectionGrant, AppError>>;
  refreshAccessToken: (input: { refreshToken: string }) => Promise<Result<ConnectionAccessToken, AppError>>;
  revokeRefreshToken: (input: { refreshToken: string }) => Promise<Result<void, AppError>>;
}

// why: §3.3 forbids the provider name inside core/server/usecases, which owns the connect flow
export type ConnectionAuthPort = GoogleAuthPort;

export interface PendingConnection {
  id: string;
  label: string;
  providers: readonly string[];
  connectionId: string | null;
  state: string;
  codeVerifier: string;
  redirectPort: number;
  expiresAt: string;
}

export interface PendingConnectionStorePort {
  put: (pending: PendingConnection, nowIso: string) => Promise<void>;
  take: (pendingId: string, nowIso: string) => Promise<PendingConnection | null>;
}

export type GoogleCallKind = 'execute' | 'capture' | 'preview' | 'undo' | 'refresh' | 'probe' | 'resolve' | 'revoke';

export interface AuditSink {
  providerCall: (event: {
    callKind: GoogleCallKind;
    request: JsonValue;
    response: JsonValue;
  }) => Promise<Result<void, AppError>>;
}

export type ProbeOutcome = 'granted' | 'scope_missing' | 'inconclusive';

export interface ProviderProbeResult {
  outcome: ProbeOutcome;
  status: number | null;
  errorCode: ErrorCode | null;
}

export interface ProviderProbePort {
  probe: (ctx: ProviderCtx, operationId: string) => Promise<Result<ProviderProbeResult, AppError>>;
}

export interface ProviderQuota {
  consumeOutboundCall: () => Promise<Result<void, AppError>>;
}

export interface SecretsQuota extends ProviderQuota {
  consumeSecretCall: (secret: Pick<Secret, 'id' | 'rateLimit'>) => Promise<Result<void, AppError>>;
}

export interface ProviderCtx {
  connection: ProviderConnection;
  tokenSupplier: ProviderClientSupplier;
  audit: AuditSink;
  quota: ProviderQuota;
}

export type ContainmentChain =
  | { kind: 'resolved'; ids: readonly string[]; names?: readonly string[] | undefined; sharedHop: string | null }
  | { kind: 'refused'; reason: 'shared_drive' | 'ambiguous' | 'depth_exceeded' };

export interface ContainmentMemo {
  get: (input: { connectionId: string; relation: string; id: string; nowIso: string }) => ContainmentChain | null;
  set: (input: { connectionId: string; relation: string; id: string; nowIso: string; chain: ContainmentChain }) => void;
}

export interface ContainmentResolverPort {
  chain: (
    ctx: ProviderCtx,
    relation: string,
    id: string,
    memo: ContainmentMemo,
    nowIso: string,
    seededLeaf?: JsonValue,
  ) => Promise<Result<ContainmentChain, AppError>>;
  seedFromPre?: (relation: string, pre: JsonValue, obligation: ContainmentObligation) => JsonValue | null;
  canonicalRoot?: (
    ctx: ProviderCtx,
    relation: string,
    id: string,
  ) => Promise<Result<{ canonicalId: string; container: boolean; shared: boolean }, AppError>>;
}

export interface SecretMetadataPort {
  findPoolByName: (name: string) => Promise<SecretPool | null>;
  findByName: (input: { poolId: string; name: string }) => Promise<SecretState | null>;
  findById: (id: string) => Promise<SecretState | null>;
}

interface SecretProbeRequest {
  method: 'GET' | 'HEAD';
  host?: string | undefined;
  path: string;
  query?: NameValuePairs | undefined;
}

export interface SecretProbePort {
  probe: (input: { pool: string; secret: Secret; request: SecretProbeRequest }) => Promise<Result<EgressCallResult, AppError>>;
}

export interface SecretsProviderCtx {
  secrets: SecretMetadataPort;
  egress: EgressPort;
  audit: AuditSink;
  quota: SecretsQuota;
  executionMode: Credential['executionMode'] | null;
}

export type OperationCtx = ProviderCtx | SecretsProviderCtx;

export interface OperationHandlers<Ctx = ProviderCtx> {
  resourceSelector: (input: JsonObject) => readonly string[];
  execute: (ctx: Ctx, input: JsonObject, pre: JsonValue | null) => Promise<Result<JsonValue, AppError>>;
  captureState?: (ctx: Ctx, input: JsonObject) => Promise<Result<JsonValue, AppError>>;
  undo?: (ctx: Ctx, pre: JsonValue, result: JsonValue) => Promise<Result<JsonValue, AppError>>;
  preview: (ctx: Ctx, input: JsonObject) => Promise<Result<OperationPreview, AppError>>;
  previewResult?: (ctx: Ctx, result: JsonValue) => Promise<Result<OperationPreview, AppError>>;
  autoAllowed?: (ctx: Ctx, input: JsonObject) => Promise<Result<boolean, AppError>>;
}

export interface ConnectionOperationDescriptor {
  meta: ConnectionOperationMeta;
  handlers: OperationHandlers;
}

export interface SecretsOperationDescriptor {
  meta: SecretsOperationMeta;
  handlers: OperationHandlers<SecretsProviderCtx>;
}

export type OperationDescriptor = ConnectionOperationDescriptor | SecretsOperationDescriptor;

export interface OperationRegistryPort {
  get: (id: string) => OperationDescriptor | null;
  list: () => readonly OperationDescriptor[];
  listMeta: () => readonly OperationMeta[];
  listOperations: () => OperationsCatalogOutput;
}

export interface RateLimitPort {
  consumeInboundRequest: (
    credentialId: string,
    limit: Pick<CredentialRateLimit, 'requestsPerMinute'>,
    nowIso: string,
  ) => Promise<Result<void, AppError>>;
  peekInboundBucket: (
    credentialId: string,
    limit: Pick<CredentialRateLimit, 'requestsPerMinute'>,
    nowIso: string,
  ) => Promise<Result<void, AppError>>;
  checkOutboundCall: (
    credentialId: string,
    limit: CredentialRateLimit,
    nowIso: string,
  ) => Promise<Result<void, AppError>>;
  peekFailedAuthentication?: (input: { peerKey: string; credentialId: string | null; includePeer?: boolean; limit: number; nowIso: string }) => Promise<Result<void, AppError>>;
  consumeFailedAuthentication?: (input: { peerKey: string; credentialId: string | null; includePeer?: boolean; limit: number; nowIso: string }) => Promise<Result<void, AppError>>;
  peekFailedOwnerAuthentication?: (input: { peerKey: string; limit: number; nowIso: string }) => Promise<Result<void, AppError>>;
  consumeFailedOwnerAuthentication?: (input: { peerKey: string; limit: number; nowIso: string }) => Promise<Result<void, AppError>>;
  claimFailedOwnerAuthenticationOverflow?: (input: { peerKey: string; limit: number; nowIso: string }) => Promise<boolean>;
  secretBucketUsage?: (secretId: string, nowIso: string) => Promise<{ callsPerMinute: number; callsPerDay: number }>;
  consumeSecretCall?: (input: {
    credentialId: string;
    credentialLimit: CredentialRateLimit;
    secretId: string;
    secretLimit: Secret['rateLimit'];
    nowIso: string;
  }) => Promise<Result<void, AppError>>;
}

export type GlobalRateLimitBucket = 'global_requests_per_minute' | 'global_owner_requests_per_minute';

export interface GlobalRateLimitPort {
  consume: (input: { bucket: GlobalRateLimitBucket; limit: number; nowIso: string }) => Promise<Result<void, AppError>>;
}

export type GoogleConnectionPlaintext = Omit<
  GoogleConnection,
  'refreshTokenCipher' | 'accessTokenCipher' | 'refreshTokenIssuedAt'
> & {
  refreshToken: string;
  accessToken: string | null;
  refreshTokenIssuedAt?: string;
};

type ProviderConnection = Omit<GoogleConnectionPlaintext, 'refreshToken' | 'accessToken'>;

export type OperationRecordPlaintext = Omit<
  OperationRecord,
  'input' | 'preState' | 'preview' | 'resultPreview' | 'result'
> & {
  input: JsonValue;
  preState: JsonValue | null;
  preview: JsonValue | null;
  resultPreview: JsonValue | null;
  result: JsonValue | null;
};

export type AuditEventPlaintext = Omit<AuditEvent, 'payload'> & {
  payload: JsonValue | null;
};

export type AuditAppendInput = Omit<AuditEventPlaintext, 'seq' | 'payloadHash' | 'prevHash' | 'hash'>;

export interface AuditVerifyHead {
  seq: number;
  hash: string;
}

interface ConnectionGrantUpdate {
  id: string;
  accountEmail: string;
  grantedScopes: readonly string[];
  refreshToken: string;
  accessToken: string;
  accessTokenExpiresAt: string | null;
  reconnectedAt: string;
}

interface ConnectionAccessTokenUpdate {
  id: string;
  accessToken: string;
  accessTokenExpiresAt: string | null;
  refreshedAt: string;
}

interface GoogleConnectionRepository {
  create: (connection: GoogleConnectionPlaintext) => Promise<GoogleConnectionPlaintext>;
  findById: (id: string) => Promise<GoogleConnectionPlaintext | null>;
  list: () => Promise<readonly GoogleConnectionPlaintext[]>;
  findByLabel: (label: string) => Promise<GoogleConnectionPlaintext | null>;
  replaceGrant: (input: ConnectionGrantUpdate) => Promise<GoogleConnectionPlaintext | null>;
  storeAccessToken: (input: ConnectionAccessTokenUpdate) => Promise<GoogleConnectionPlaintext | null>;
  markNeedsReconnect: (id: string, nowIso: string) => Promise<GoogleConnectionPlaintext | null>;
  revoke: (id: string, revokedAt: string) => Promise<GoogleConnectionPlaintext | null>;
}

interface CredentialRepository {
  create: (credential: Credential) => Promise<Credential>;
  findById: (id: string) => Promise<Credential | null>;
  list: () => Promise<readonly Credential[]>;
  revoke: (id: string, revokedAt: string) => Promise<Credential | null>;
}

interface ProjectRepository {
  create: (project: Project) => Promise<Project>;
  findById: (id: string) => Promise<Project | null>;
  list: () => Promise<readonly Project[]>;
  listByCredentialId: (credentialId: string) => Promise<readonly Project[]>;
  withExecutionLock: <Output>(
    projectId: string,
    run: () => Promise<Output>,
  ) => Promise<{ ok: true; value: Output } | { ok: false; reason: 'conflict' }>;
  freezeAndSubmit: (input: ProjectFreezeInput) => Promise<ProjectFreezeResult>;
  approveItems: (input: ProjectApproveItemsInput) => Promise<ProjectApproveItemsResult>;
  updateExecutionStatus: (input: ProjectExecutionStatusInput) => Promise<Project | null>;
  reject: (projectId: string, nowIso: string) => Promise<ProjectDecisionResult>;
  cancel: (projectId: string, nowIso: string) => Promise<ProjectDecisionResult>;
  updateProjectHash?: (input: { projectId: string; projectHash: string; previewedAt: string }) => Promise<Project | null>;
  sweepExpired: (nowIso: string) => Promise<ProjectSweepResult>;
}

interface OperationRecordRepository {
  create: (record: OperationRecordPlaintext) => Promise<OperationRecordPlaintext>;
  createProposed: (record: OperationRecordPlaintext) => Promise<{ record: OperationRecordPlaintext; created: boolean }>;
  findById: (id: string) => Promise<OperationRecordPlaintext | null>;
  findByProjectIdAndClientRef: (projectId: string, clientRef: string) => Promise<OperationRecordPlaintext | null>;
  listByProjectId: (projectId: string) => Promise<readonly OperationRecordPlaintext[]>;
  listExecuting: () => Promise<readonly OperationRecordPlaintext[]>;
  listPending: (operationIds: readonly string[]) => Promise<readonly OperationRecordPlaintext[]>;
  storePreview: (input: OperationRecordPreviewInput) => Promise<OperationRecordPlaintext | null>;
  storeResultPreview: (input: OperationRecordResultPreviewInput) => Promise<OperationRecordPlaintext | null>;
  startExecution: (input: OperationRecordStartExecutionInput) => Promise<OperationRecordStartExecutionResult>;
  finishExecution: (input: OperationRecordFinishExecutionInput) => Promise<OperationRecordPlaintext | null>;
  failBeforeExecution: (input: OperationRecordFailBeforeExecutionInput) => Promise<OperationRecordPlaintext | null>;
  interruptExecuting: (input: OperationRecordInterruptInput) => Promise<readonly OperationRecordPlaintext[]>;
  startUndo: (input: OperationRecordStartUndoInput) => Promise<OperationRecordStartUndoResult>;
  finishUndo: (input: OperationRecordFinishUndoInput) => Promise<OperationRecordFinishUndoResult>;
}

interface ApprovalRepository {
  create: (approval: Approval) => Promise<Approval>;
  findById: (id: string) => Promise<Approval | null>;
  findByOperationRecordId: (operationRecordId: string) => Promise<Approval | null>;
}

interface AuditEventListQuery {
  afterSeq?: number;
  since?: string;
  callsForSecretId?: string;
  action?: AuditAction;
  throughSeq?: number;
  limit?: number;
  newestFirst?: boolean;
  omitPayloads?: boolean;
}

interface AuditEventRepository {
  append: (event: AuditAppendInput) => Promise<AuditEventPlaintext>;
  findById: (id: string) => Promise<AuditEventPlaintext | null>;
  findBySeq: (seq: number) => Promise<AuditEventPlaintext | null>;
  list: (query?: AuditEventListQuery) => Promise<readonly AuditEventPlaintext[]>;
  verifyChain: () => Promise<Result<AuditVerifyHead, AppError>>;
}

export type SecretVersionMetadata = Omit<SecretVersion, 'valueCipher'>;

export interface SecretState {
  secret: Secret;
  versions: readonly SecretVersionMetadata[];
}

type SecretCreateRecord = Omit<Secret, 'configVersion' | 'currentVersion' | 'releaseMode' | 'updatedAt' | 'lastUsedAt' | 'revokedAt'>;

type SecretConfigPatch = Partial<
  Pick<Secret, 'description' | 'placement' | 'hosts' | 'extraRequestHeaders' | 'approvalPolicy' | 'rateLimit' | 'graceSeconds' | 'poolId'>
>;

interface SecretVersionRef {
  secretId: string;
  version: number;
}

interface SecretConfigChangeFacts {
  secretId: string;
  configVersion: number;
  changes: Readonly<Record<string, { before: JsonValue; after: JsonValue }>>;
}

interface SecretSupersedeFacts {
  secretId: string;
  version: number;
  supersededVersion: number;
  usableUntil: string;
  destroyedVersions: readonly number[];
}

interface SecretRollbackFacts extends SecretSupersedeFacts {
  restoredVersion: number;
}

interface SecretRevocationFacts {
  secretId: string;
  destroyedVersions: readonly number[];
}

type SecretAuditFactory<Facts> = (facts: Facts) => AuditAppendInput;

interface SecretRepository {
  createPool: (input: { pool: SecretPool; auditEvent: AuditAppendInput }) => Promise<Result<SecretPool, AppError>>;
  deletePool: (input: { poolId: string; auditEvent: AuditAppendInput }) => Promise<Result<SecretPool, AppError>>;
  listPools: () => Promise<readonly SecretPool[]>;
  findPoolById: (id: string) => Promise<SecretPool | null>;
  findPoolByName: (name: string) => Promise<SecretPool | null>;
  list: () => Promise<readonly SecretState[]>;
  findById: (id: string) => Promise<SecretState | null>;
  findByName: (input: { poolId: string; name: string }) => Promise<SecretState | null>;
  create: (input: { secret: SecretCreateRecord; value: SecretValue; auditEvent: AuditAppendInput }) => Promise<Result<SecretState, AppError>>;
  updateConfig: (input: {
    secretId: string;
    patch: SecretConfigPatch;
    updatedAt: string;
    dryRun?: boolean;
    auditEvent: SecretAuditFactory<SecretConfigChangeFacts>;
  }) => Promise<Result<SecretState, AppError>>;
  rotate: (input: {
    secretId: string;
    value: SecretValue;
    graceSeconds?: number;
    nowIso: string;
    auditEvent: SecretAuditFactory<SecretSupersedeFacts>;
    leaseAudit?: ReleaseAuditFactory | undefined;
  }) => Promise<Result<SecretState, AppError>>;
  rollback: (input: {
    secretId: string;
    nowIso: string;
    auditEvent: SecretAuditFactory<SecretRollbackFacts>;
    leaseAudit?: ReleaseAuditFactory | undefined;
  }) => Promise<Result<SecretState, AppError>>;
  revoke: (input: {
    secretId: string;
    nowIso: string;
    auditEvent: SecretAuditFactory<SecretRevocationFacts>;
    leaseAudit?: ReleaseAuditFactory | undefined;
  }) => Promise<Result<SecretState, AppError>>;
  destroyExpiredVersions: (input: { nowIso: string; auditEvent: SecretAuditFactory<SecretVersionRef> }) => Promise<readonly SecretVersionRef[]>;
  markUsed: (input: { secretId: string; usedAt: string }) => Promise<void>;
}

export type SecretUsePort = Pick<SecretRepository, 'markUsed'>;

interface ReleaseModeChangeFacts {
  secretId: string;
  before: SecretReleaseMode;
  after: SecretReleaseMode;
}

export type ReleaseAuditFactory = (event: Pick<AuditAppendInput, 'action' | 'subject' | 'payload'>) => AuditAppendInput;

export interface ReleaseSecretFacts {
  id: string;
  pool: string;
  name: string;
  placement: SecretPlacement;
  releaseMode: SecretReleaseMode;
  revokedAt: string | null;
}

export interface ReleaseGrantView extends ReleaseGrant {
  credentialName: string;
}

export interface ReleaseProfileView {
  profile: ReleaseProfile;
  secret: Pick<ReleaseSecretFacts, 'id' | 'pool' | 'name'>;
  grants: readonly ReleaseGrantView[];
}

interface ReleaseProfileChange {
  description: string;
  config: ReleaseProfileConfig;
}

export interface ReleaseGrantChange {
  view: ReleaseProfileView;
  grant: ReleaseGrantView;
}

interface CredentialReleaseGrant {
  credentialId: string;
  profileId: string;
  profile: string;
  mode: ReleaseGrant['mode'];
  releasesPerDay: number;
  leaseUntil: string | null;
}

export interface ReleaseSecretState extends ReleaseSecretFacts {
  currentVersion: number;
  currentVersionUsable: boolean;
}

export interface ReleaseView {
  release: SecretRelease;
  credentialName: string;
  profile: ReleaseProfile;
  secret: ReleaseSecretState;
  grant: ReleaseGrant | null;
}

export interface ReleaseRequestFacts {
  profile: ReleaseProfile;
  secret: ReleaseSecretState;
  grant: ReleaseGrant;
  existing: SecretRelease | null;
  pendingCount: number;
  usedToday: number;
}

export type ReleaseRequestPlan = { kind: 'replay'; release: SecretRelease } | { kind: 'create'; release: SecretRelease };

export interface ReleaseCollectFacts extends ReleaseView {
  credential: { revokedAt: string | null; expiresAt: string | null };
  usedToday: number;
}

export type ReleaseCollectVerdict = { kind: 'collect' } | { kind: 'refuse'; error: AppError } | { kind: 'deny'; error: AppError };

interface ReleaseGrantedProfile {
  profile: ReleaseProfile;
  secret: Pick<ReleaseSecretFacts, 'pool' | 'name'>;
  grant: ReleaseGrant;
}

interface ReleaseAudits {
  audit: ReleaseAuditFactory;
  systemAudit: ReleaseAuditFactory;
}

type ReleaseAuditAt = (at: string) => ReleaseAuditFactory;

interface ReleaseDecisionAudits {
  clock: Clock;
  audit: ReleaseAuditAt;
  systemAudit: ReleaseAuditAt;
}

export type ReleaseLeaseEndCause =
  | 'profile_changed'
  | 'profile_deleted'
  | 'grant_changed'
  | 'grant_removed'
  | 'owner_ended'
  | 'expired'
  | 'secret_mode_lowered'
  | 'secret_rotated'
  | 'secret_rolled_back'
  | 'secret_revoked'
  | 'credential_revoked';

interface ReleaseRepository {
  setReleaseMode: (input: {
    secretId: string;
    releaseMode: SecretReleaseMode;
    updatedAt: string;
    auditEvent: SecretAuditFactory<ReleaseModeChangeFacts>;
    audit: ReleaseAuditFactory;
  }) => Promise<Result<ReleaseModeChangeFacts, AppError>>;
  listReleases: (filter: { credentialId?: string | undefined; profileId?: string | undefined; status?: ReleaseStatus | undefined; limit: number }) => Promise<readonly ReleaseView[]>;
  findRelease: (releaseId: string) => Promise<ReleaseView | null>;
  grantedProfiles: (credentialId: string) => Promise<readonly ReleaseGrantedProfile[]>;
  request: (input: {
    credentialId: string;
    profileName: string;
    clientRef: string | null;
    clock: Clock;
    plan: (facts: ReleaseRequestFacts, nowIso: string) => Result<ReleaseRequestPlan, AppError>;
    audit: ReleaseAuditAt;
  }) => Promise<Result<{ view: ReleaseView; created: boolean }, AppError>>;
  approve: (
    input: {
      releaseId: string;
      collectSeconds: number;
      plan: (view: ReleaseView, nowIso: string) => Result<{ leaseSeconds: number | null }, AppError>;
    } & ReleaseDecisionAudits,
  ) => Promise<Result<{ view: ReleaseView; nowIso: string }, AppError>>;
  close: (
    input: { releaseId: string; nowIso: string; to: 'rejected' | 'cancelled'; credentialId: string | null } & ReleaseAudits,
  ) => Promise<Result<ReleaseView, AppError>>;
  collect: (
    input: { releaseId: string; credentialId: string; verdict: (facts: ReleaseCollectFacts, nowIso: string) => ReleaseCollectVerdict } & ReleaseDecisionAudits,
  ) => Promise<Result<{ view: ReleaseView; value: SecretValue; nowIso: string }, AppError>>;
  report: (input: {
    releaseId: string;
    credentialId: string;
    report: NonNullable<SecretRelease['report']>;
    audit: ReleaseAuditFactory;
  }) => Promise<Result<ReleaseView, AppError>>;
  sweepReleases: (input: { nowIso: string; systemAudit: ReleaseAuditFactory }) => Promise<{ expired: number; collectExpired: number; leasesEnded: number }>;
  countCollectOverdue: (nowIso: string) => Promise<number>;
  endCredentialLeases: (input: { credentialId: string; nowIso: string; audit: ReleaseAuditFactory }) => Promise<number>;
  listProfiles: () => Promise<readonly ReleaseProfileView[]>;
  findProfile: (profileId: string) => Promise<ReleaseProfileView | null>;
  recentReleases: (input: { profileId: string; limit: number }) => Promise<readonly SecretRelease[]>;
  credentialGrants: () => Promise<readonly CredentialReleaseGrant[]>;
  createProfile: (input: {
    secretId: string;
    build: (secret: ReleaseSecretFacts) => Result<ReleaseProfile, AppError>;
    audit: ReleaseAuditFactory;
  }) => Promise<Result<ReleaseProfileView, AppError>>;
  changeProfile: (input: {
    profileId: string;
    nowIso: string;
    change: (current: ReleaseProfileView, secret: ReleaseSecretFacts) => Result<ReleaseProfileChange, AppError>;
    audit: ReleaseAuditFactory;
  }) => Promise<Result<ReleaseProfileView, AppError>>;
  deleteProfile: (input: {
    profileId: string;
    nowIso: string;
    audit: ReleaseAuditFactory;
  }) => Promise<Result<{ view: ReleaseProfileView; removed: readonly ReleaseGrantView[] }, AppError>>;
  putGrant: (input: {
    profileId: string;
    credentialId: string;
    nowIso: string;
    grant: Pick<ReleaseGrant, 'mode' | 'leaseSeconds' | 'releasesPerDay'>;
    audit: ReleaseAuditFactory;
  }) => Promise<Result<ReleaseGrantChange, AppError>>;
  removeGrant: (input: { profileId: string; credentialId: string; nowIso: string; audit: ReleaseAuditFactory }) => Promise<Result<ReleaseGrantChange, AppError>>;
  endLease: (input: { profileId: string; credentialId: string; nowIso: string; audit: ReleaseAuditFactory }) => Promise<Result<ReleaseGrantChange, AppError>>;
}

export type OwnerInitialiseResult =
  | { ok: true; token: OwnerToken }
  | { ok: false; reason: 'already_initialised' | 'invalid_setup_code' };

type OwnerRotateResult =
  | { ok: true; token: OwnerToken }
  | { ok: false; reason: 'not_initialised' };

interface OwnerAuthRepository {
  hasActiveToken: () => Promise<boolean>;
  findActiveTokenById: (id: string) => Promise<OwnerToken | null>;
  findSessionByHash: (sessionHash: string) => Promise<OwnerSession | null>;
  listActiveSessions: () => Promise<readonly OwnerSession[]>;
  createSession: (input: { session: OwnerSession; auditEvent: AuditAppendInput; activeSessionLimit: number }) => Promise<OwnerSession>;
  touchSession: (input: { id: string; lastSeenAt: string; idleExpiresAt: string }) => Promise<OwnerSession | null>;
  revokeSession: (input: { id: string; revokedAt: string; auditEvent: AuditAppendInput }) => Promise<OwnerSession | null>;
  revokeAllSessions: (input: { revokedAt: string; auditEvent: AuditAppendInput }) => Promise<number>;
  replaceSetupCode: (input: { codeHash: string; createdAt: string }) => Promise<void>;
  initialise: (input: {
    codeHash: string;
    token: OwnerToken;
    consumedAt: string;
    auditEvent: AuditAppendInput;
  }) => Promise<OwnerInitialiseResult>;
  rotate: (input: { token: OwnerToken; revokedAt: string; auditEvent: AuditAppendInput }) => Promise<OwnerRotateResult>;
  reset: (input: { revokedAt: string; auditEvent: AuditAppendInput }) => Promise<void>;
}

interface LedgerMaintenanceRepository {
  countEncryptedBlobs: () => Promise<KeyRotationCounts>;
  encryptedBlobKeyIds?: () => Promise<readonly string[]>;
  rotateEncryptedBlobs: (target: EncryptorPort) => Promise<KeyRotationCounts>;
  sweepRetention: (input: { purgeBeforeIso: string; purgedAt: string }) => Promise<LedgerRetentionSweepResult>;
}

interface DoctorPathFacts {
  exists: boolean;
  mode: number | null;
  uid: number | null;
  stDev: number | null;
  mtimeIso: string | null;
  kind: 'file' | 'directory' | 'other' | null;
}

interface DoctorBackupManifestFacts {
  createdAt: string;
}

export interface DoctorFilesystemPort {
  pathFacts: (path: string) => Promise<DoctorPathFacts>;
  readText: (path: string) => Promise<string | null>;
  newestBackupManifest: (path: string) => Promise<DoctorBackupManifestFacts | null>;
}

export interface LedgerRepositories {
  googleConnections: GoogleConnectionRepository;
  credentials: CredentialRepository;
  projects: ProjectRepository;
  operationRecords: OperationRecordRepository;
  approvals: ApprovalRepository;
  auditEvents: AuditEventRepository;
  ownerAuth: OwnerAuthRepository;
  secrets: SecretRepository;
  releases: ReleaseRepository;
  maintenance: LedgerMaintenanceRepository;
}

export type ConnectionRepository = LedgerRepositories['googleConnections'];

interface ProjectFreezeSequence {
  operationRecordId: string;
  sequence: number;
  fromStatus: OperationRecord['status'];
  status: OperationRecord['status'];
}

interface ProjectFreezeInput {
  projectId: string;
  sequences: readonly ProjectFreezeSequence[];
  submittedAt: string;
  expiresAt: string;
  projectHash: string;
  projectStatus: Project['status'];
  startedAt: string | null;
  boundExecutionMode: NonNullable<Project['boundExecutionMode']>;
  boundAllowHighRiskAuto: NonNullable<Project['boundAllowHighRiskAuto']>;
}

type ProjectFreezeResult =
  | { ok: true; project: Project }
  | { ok: false; reason: 'conflict' | 'not_found' };

interface ProjectApproveItemsInput {
  projectId: string;
  approvals: readonly Approval[];
  approvedTransitions: readonly OperationStatusTransition[];
  rejectedTransitions: readonly OperationStatusTransition[];
  rejectItemIds: readonly string[];
  decidedAt: string;
  projectStatus: Project['status'];
  startedAt: string;
}

type ProjectApproveItemsResult =
  | { ok: true; project: Project }
  | { ok: false; reason: 'conflict' | 'not_found' };

type ProjectDecisionResult =
  | { ok: true; project: Project }
  | { ok: false; reason: 'conflict' | 'not_found' };

interface ProjectExecutionStatusInput {
  projectId: string;
  status: Project['status'];
  nowIso: string;
}

interface OperationRecordPreviewInput {
  operationRecordId: string;
  preview: JsonValue;
  previewedAt: string;
  preStateHash: string | null;
}

interface OperationRecordResultPreviewInput {
  operationRecordId: string;
  resultPreview: JsonValue;
}

interface OperationStatusTransition {
  operationRecordId: string;
  fromStatus: OperationRecord['status'];
  toStatus: OperationRecord['status'];
}

interface OperationRecordStartExecutionInput {
  recordId: string;
  approvalId: string | null;
  preState: JsonValue | null;
  preStateHash: string | null;
  startedAt: string;
  maxAttempts: number;
  fromStatus: OperationRecord['status'];
  toStatus: OperationRecord['status'];
}

type OperationRecordStartExecutionResult =
  | { ok: true; record: OperationRecordPlaintext; approval: Approval | null }
  | { ok: false; reason: 'not_found' | 'approval_mismatch' | 'conflict' | 'attempts_exhausted' };

type OperationRecordExecutionOutcome =
  | { ok: true; result: JsonValue }
  | { ok: false; error: OperationRecord['error'] };

interface OperationRecordFinishExecutionInput {
  recordId: string;
  outcome: OperationRecordExecutionOutcome;
  finishedAt: string;
  fromStatus: OperationRecord['status'];
  successStatus: OperationRecord['status'];
  failureStatus: OperationRecord['status'];
  audit: AuditAppendInput;
}

interface OperationRecordFailBeforeExecutionInput {
  recordId: string;
  error: OperationRecord['error'];
  finishedAt: string;
  fromStatus: OperationRecord['status'];
  toStatus: OperationRecord['status'];
}

interface OperationRecordInterruptInput {
  nowIso: string;
  error: OperationRecord['error'];
  fromStatus: OperationRecord['status'];
  toStatus: OperationRecord['status'];
}

interface OperationRecordStartUndoInput {
  originalId: string;
  undoRecord: OperationRecordPlaintext;
  startedAt: string;
  originalFromStatus: OperationRecord['status'];
  originalToStatus: OperationRecord['status'];
  audits: readonly AuditAppendInput[];
}

type OperationRecordStartUndoResult =
  | { ok: true; original: OperationRecordPlaintext; undoRecord: OperationRecordPlaintext }
  | { ok: false; reason: 'not_found' | 'conflict' };

interface OperationRecordFinishUndoInput {
  originalId: string;
  undoRecordId: string;
  outcome: OperationRecordExecutionOutcome;
  finishedAt: string;
  originalFromStatus: OperationRecord['status'];
  successOriginalStatus: OperationRecord['status'];
  failureOriginalStatus: OperationRecord['status'];
  undoFromStatus: OperationRecord['status'];
  successUndoStatus: OperationRecord['status'];
  failureUndoStatus: OperationRecord['status'];
  audit: AuditAppendInput;
}

type OperationRecordFinishUndoResult =
  | { ok: true; original: OperationRecordPlaintext; undoRecord: OperationRecordPlaintext }
  | { ok: false; reason: 'not_found' | 'conflict' };

interface ProjectSweepResult {
  projects: number;
  operations: number;
}

export interface ExecutorQueuePort {
  enqueueProject: (projectId: string) => Promise<Result<void, AppError>>;
}

export interface StatusEventPublisher {
  publish: (event: StatusEvent) => void;
}

export interface EventStreamSubscriber {
  principal: string;
  deliver: (event: StatusEvent) => void;
  shutdown: () => void;
}

interface EventStreamCounts {
  openForPrincipal: number;
  openInProcess: number;
}

export interface EventBusPort extends StatusEventPublisher {
  openStreams: (principal: string) => EventStreamCounts;
  subscribe: (subscriber: EventStreamSubscriber) => { close: () => void };
  shutdown: () => void;
}

export interface TimerPort {
  every: (milliseconds: number, tick: () => void) => { cancel: () => void };
}

export interface NotifierPort {
  enabled: boolean;
  enqueue: (event: NotificationEvent) => Promise<{ deliveryId: string } | null>;
  lastDeliveryFailed: () => Promise<boolean>;
}

export interface NotificationDelivery {
  id: string;
  event: NotificationEvent;
  createdAt: string;
  attempt: number;
}

export type NotificationAttemptOutcome =
  | { kind: 'delivered' }
  | { kind: 'retry'; nextAttemptAt: string }
  | { kind: 'failed' };

export interface NotificationOutboxPort {
  insert: (input: { id: string; event: NotificationEvent; dedupeKey: string | null; createdAt: string }) => Promise<boolean>;
  claimDue: (input: { nowIso: string; leaseUntilIso: string; limit: number }) => Promise<readonly NotificationDelivery[]>;
  recordAttempt: (input: {
    id: string;
    attempt: number;
    httpStatus: number | null;
    nowIso: string;
    outcome: NotificationAttemptOutcome;
  }) => Promise<void>;
  latestAttemptDelivered: () => Promise<boolean | null>;
}
