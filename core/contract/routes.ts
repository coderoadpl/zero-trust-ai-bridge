import { z } from 'zod';

import {
  CAPABILITY_MATRIX,
  CredentialRateLimitSchema,
  CONTAINMENT_WAIVER_KEY,
  type ActorKind,
  EffectiveApprovalSchema,
  ERROR_CODES,
  type Capability,
  type ErrorCode,
  auditActionSchema,
  auditActorSchema,
  auditSubjectSchema,
  googleCallKindSchema,
  jsonObjectSchema,
  jsonValueSchema,
  OperationErrorSchema,
  ownerTokenValueSchema,
  operationProviderSetSchema,
  operationKindSchema,
  operationStatusSchema,
  OPERATION_CUSTODIES,
  ProjectSchema,
  executionModeSchema,
  googleConnectionStatusSchema,
  GrantSchema,
  RELEASE_PROFILE_WARNING_REASONS,
  ReleasableModeSchema,
  ReleaseCommandInputSchema,
  ReleaseCommandSchema,
  ReleaseGrantSchema,
  ReleaseReportSchema,
  ReleaseStatusSchema,
  ReleaseSubcommandSchema,
  SecretReleaseSchema,
  ReleaseTargetInputSchema,
  ReleaseTargetSchema,
  SecretApprovalPolicySchema,
  SecretHostRuleSchema,
  SecretPlacementSchema,
  SecretRateLimitSchema,
  SecretReleaseModeSchema,
  SecretSchema,
  hostNameSchema,
  secretSlugSchema,
  uuidSchema,
} from '#core/domain/index.js';

export type HttpMethod = 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';

const route = <Method extends HttpMethod, Path extends string>(method: Method, path: Path) => ({
  method,
  path,
});

import { websocketTargetSchema } from './websocket.js';

export const API_PATHS = {
  health: '/api/health',
  healthLive: '/api/health/live',
  healthReady: '/api/health/ready',
  operationsCatalog: '/api/registry/operations',
  read: '/api/read',
  websocket: '/api/websocket',
  projects: '/api/projects',
  project: '/api/projects/:id',
  projectOperations: '/api/projects/:id/operations',
  projectSubmit: '/api/projects/:id/submit',
  projectPreview: '/api/projects/:id/preview',
  projectApprove: '/api/projects/:id/approve',
  projectReject: '/api/projects/:id/reject',
  projectCancel: '/api/projects/:id/cancel',
  projectUndo: '/api/projects/:id/undo',
  operation: '/api/operations/:id',
  operationUndo: '/api/operations/:id/undo',
  operationRetry: '/api/operations/:id/retry',
  credentials: '/api/credentials',
  credentialRevoke: '/api/credentials/:id/revoke',
  connectionStart: '/api/connections/start',
  connections: '/api/connections',
  connectionComplete: '/api/connections/:pendingId/complete',
  connectionReconnect: '/api/connections/:id/reconnect',
  connection: '/api/connections/:id',
  connectionProbe: '/api/connections/probe',
  audit: '/api/audit',
  auditVerify: '/api/audit/verify',
  keysRotate: '/api/keys/rotate',
  ownerInit: '/api/owner/init',
  ownerSessions: '/api/owner/sessions',
  ownerSessionCurrent: '/api/owner/sessions/current',
  ownerSessionsRevokeAll: '/api/owner/sessions/revoke-all',
  ownerTokenRotate: '/api/owner/token/rotate',
  ownerWhoami: '/api/owner/whoami',
  ownerDoctor: '/api/owner/doctor',
  ownerHealth: '/api/owner/health',
  ownerBackups: '/api/owner/backups',
  ownerBackupCheckpoint: '/api/owner/backup/checkpoint',
  ownerDrillCheck: '/api/owner/drill/check',
  ownerCheckpointVerify: '/api/owner/audit/checkpoint/verify',
  ownerNotificationsTest: '/api/owner/notifications/test',
  secretPools: '/api/secret-pools',
  secretPool: '/api/secret-pools/:id',
  secrets: '/api/secrets',
  secret: '/api/secrets/:id',
  secretRotate: '/api/secrets/:id/rotate',
  secretRollback: '/api/secrets/:id/rollback',
  secretRevoke: '/api/secrets/:id/revoke',
  secretUsage: '/api/secrets/:id/usage',
  secretProbe: '/api/secrets/:id/probe',
  registrySecrets: '/api/registry/secrets',
  releaseProfiles: '/api/release-profiles',
  releaseProfile: '/api/release-profiles/:id',
  releaseGrant: '/api/release-profiles/:id/grants/:credentialId',
  releaseGrantEndLease: '/api/release-profiles/:id/grants/:credentialId/end-lease',
  releases: '/api/releases',
  release: '/api/releases/:id',
  releaseApprove: '/api/releases/:id/approve',
  releaseReject: '/api/releases/:id/reject',
  releaseCancel: '/api/releases/:id/cancel',
  releaseCollect: '/api/releases/:id/collect',
  releaseReport: '/api/releases/:id/report',
  registryReleases: '/api/registry/releases',
  cliBundle: '/api/cli/bundle',
  cliBundleManifest: '/api/cli/manifest',
  agentEvents: '/api/events',
  ownerEvents: '/api/owner/events',
} as const;

export const API_ROUTES = {
  health: route('GET', API_PATHS.health),
  healthLive: route('GET', API_PATHS.healthLive),
  healthReady: route('GET', API_PATHS.healthReady),
  operationsCatalog: route('GET', API_PATHS.operationsCatalog),
  read: route('POST', API_PATHS.read),
  websocket: route('GET', API_PATHS.websocket),
  projectsList: route('GET', API_PATHS.projects),
  projectCreate: route('POST', API_PATHS.projects),
  projectGet: route('GET', API_PATHS.project),
  projectOperationPropose: route('POST', API_PATHS.projectOperations),
  projectSubmit: route('POST', API_PATHS.projectSubmit),
  projectPreview: route('GET', API_PATHS.projectPreview),
  projectApprove: route('POST', API_PATHS.projectApprove),
  projectReject: route('POST', API_PATHS.projectReject),
  projectCancel: route('POST', API_PATHS.projectCancel),
  projectUndo: route('POST', API_PATHS.projectUndo),
  operationGet: route('GET', API_PATHS.operation),
  operationUndo: route('POST', API_PATHS.operationUndo),
  operationRetry: route('POST', API_PATHS.operationRetry),
  credentialsList: route('GET', API_PATHS.credentials),
  credentialIssue: route('POST', API_PATHS.credentials),
  credentialRevoke: route('POST', API_PATHS.credentialRevoke),
  connectionsList: route('GET', API_PATHS.connections),
  connectionStart: route('POST', API_PATHS.connectionStart),
  connectionComplete: route('POST', API_PATHS.connectionComplete),
  connectionReconnect: route('POST', API_PATHS.connectionReconnect),
  connectionRevoke: route('DELETE', API_PATHS.connection),
  connectionProbe: route('POST', API_PATHS.connectionProbe),
  auditList: route('GET', API_PATHS.audit),
  auditVerify: route('POST', API_PATHS.auditVerify),
  keysRotate: route('POST', API_PATHS.keysRotate),
  ownerInit: route('POST', API_PATHS.ownerInit),
  ownerSessionsList: route('GET', API_PATHS.ownerSessions),
  ownerSessionCreate: route('POST', API_PATHS.ownerSessions),
  ownerSessionCurrentDelete: route('DELETE', API_PATHS.ownerSessionCurrent),
  ownerSessionsRevokeAll: route('POST', API_PATHS.ownerSessionsRevokeAll),
  ownerTokenRotate: route('POST', API_PATHS.ownerTokenRotate),
  ownerWhoami: route('GET', API_PATHS.ownerWhoami),
  ownerDoctor: route('GET', API_PATHS.ownerDoctor),
  ownerHealth: route('GET', API_PATHS.ownerHealth),
  ownerBackupCreate: route('POST', API_PATHS.ownerBackups),
  ownerBackupCheckpoint: route('POST', API_PATHS.ownerBackupCheckpoint),
  ownerDrillCheck: route('POST', API_PATHS.ownerDrillCheck),
  ownerCheckpointVerify: route('POST', API_PATHS.ownerCheckpointVerify),
  ownerBackupsList: route('GET', API_PATHS.ownerBackups),
  ownerNotificationsTest: route('POST', API_PATHS.ownerNotificationsTest),
  secretPoolsList: route('GET', API_PATHS.secretPools),
  secretPoolCreate: route('POST', API_PATHS.secretPools),
  secretPoolDelete: route('DELETE', API_PATHS.secretPool),
  secretsList: route('GET', API_PATHS.secrets),
  secretCreate: route('POST', API_PATHS.secrets),
  secretGet: route('GET', API_PATHS.secret),
  secretUpdate: route('PATCH', API_PATHS.secret),
  secretRotate: route('POST', API_PATHS.secretRotate),
  secretRollback: route('POST', API_PATHS.secretRollback),
  secretRevoke: route('POST', API_PATHS.secretRevoke),
  secretUsage: route('GET', API_PATHS.secretUsage),
  secretProbe: route('POST', API_PATHS.secretProbe),
  registrySecrets: route('GET', API_PATHS.registrySecrets),
  releaseProfilesList: route('GET', API_PATHS.releaseProfiles),
  releaseProfileCreate: route('POST', API_PATHS.releaseProfiles),
  releaseProfileGet: route('GET', API_PATHS.releaseProfile),
  releaseProfileUpdate: route('PATCH', API_PATHS.releaseProfile),
  releaseProfileDelete: route('DELETE', API_PATHS.releaseProfile),
  releaseGrantPut: route('PUT', API_PATHS.releaseGrant),
  releaseGrantDelete: route('DELETE', API_PATHS.releaseGrant),
  releaseGrantEndLease: route('POST', API_PATHS.releaseGrantEndLease),
  releasesList: route('GET', API_PATHS.releases),
  releaseGet: route('GET', API_PATHS.release),
  releaseApprove: route('POST', API_PATHS.releaseApprove),
  releaseReject: route('POST', API_PATHS.releaseReject),
  releaseCancel: route('POST', API_PATHS.releaseCancel),
  registryReleases: route('GET', API_PATHS.registryReleases),
  releaseRequest: route('POST', API_PATHS.releases),
  releaseCollect: route('POST', API_PATHS.releaseCollect),
  releaseReport: route('POST', API_PATHS.releaseReport),
  cliBundle: route('GET', API_PATHS.cliBundle),
  cliBundleManifest: route('GET', API_PATHS.cliBundleManifest),
  agentEvents: route('GET', API_PATHS.agentEvents),
  ownerEvents: route('GET', API_PATHS.ownerEvents),
} as const;

interface ApiRouteDoc {
  route: keyof typeof API_ROUTES;
  capability: Capability | null;
  callers?: readonly ActorKind[];
  listener?: 'owner';
  purpose: string;
  notableErrors: readonly ErrorCode[];
}

export const apiRouteCallers = (doc: Pick<ApiRouteDoc, 'capability' | 'callers'>): readonly ActorKind[] | 'public' => {
  if (doc.capability === null) return 'public';
  return doc.callers ?? CAPABILITY_MATRIX[doc.capability];
};

export const apiRouteListeners = (doc: ApiRouteDoc): readonly ('agent' | 'owner')[] => {
  if (doc.listener === 'owner') return ['owner'];
  const callers = apiRouteCallers(doc);
  return callers === 'public' ? ['agent', 'owner'] : callers.filter((caller) => caller !== 'system');
};

export const API_ROUTE_DOCS = [
  { route: 'health', capability: null, purpose: 'ZTAB and broker commits, verified migrations head, database and broker readiness, and last verified backup time', notableErrors: [] },
  { route: 'healthLive', capability: null, purpose: 'process liveness', notableErrors: [] },
  { route: 'healthReady', capability: null, purpose: 'database readiness', notableErrors: ['internal'] },
  { route: 'operationsCatalog', capability: 'registry:read', purpose: 'operation catalog with descriptor metadata', notableErrors: [] },
  { route: 'read', capability: 'read:execute', purpose: 'execute a granted read operation immediately', notableErrors: ['forbidden', 'constraint_violation', 'rate_limited'] },
  { route: 'websocket', capability: 'project:create', callers: ['agent'], purpose: 'authorize one Home Assistant WebSocket upgrade; retry with projectId after approval', notableErrors: ['unauthorized', 'approval_required', 'approval_invalid', 'egress_refused', 'forbidden', 'provider_error', 'rate_limited'] },
  { route: 'projectsList', capability: 'project:read', purpose: 'list visible projects', notableErrors: [] },
  { route: 'projectCreate', capability: 'project:create', purpose: 'create a draft project', notableErrors: ['unauthorized', 'rate_limited'] },
  { route: 'projectGet', capability: 'project:read', purpose: 'return a project and its operations', notableErrors: ['not_found'] },
  { route: 'projectOperationPropose', capability: 'project:propose', purpose: 'propose one or more write operations', notableErrors: ['constraint_violation', 'forbidden', 'validation', 'conflict'] },
  { route: 'projectSubmit', capability: 'project:submit', purpose: 'freeze and submit a project', notableErrors: ['approval_required', 'conflict'] },
  { route: 'projectPreview', capability: 'project:preview', purpose: 'store Google-refetched previews for submitted items', notableErrors: ['provider_error'] },
  { route: 'projectApprove', capability: 'project:approve', purpose: 'mint approvals and enqueue execution', notableErrors: ['approval_invalid', 'conflict'] },
  { route: 'projectReject', capability: 'project:reject', purpose: 'reject a submitted project', notableErrors: ['conflict'] },
  { route: 'projectCancel', capability: 'project:cancel', purpose: 'cancel a draft, submitted or executing project', notableErrors: ['conflict'] },
  { route: 'projectUndo', capability: 'project:undo', purpose: 'undo executed write items in LIFO order', notableErrors: ['not_reversible'] },
  { route: 'operationGet', capability: 'project:read', purpose: 'return one visible operation record', notableErrors: ['not_found'] },
  { route: 'operationUndo', capability: 'project:undo', purpose: 'undo one operation record', notableErrors: ['not_reversible', 'undo_failed'] },
  { route: 'operationRetry', capability: 'project:approve', purpose: 'retry a failed or interrupted operation record', notableErrors: ['conflict', 'approval_invalid'] },
  { route: 'credentialsList', capability: 'credential:read', purpose: 'list credentials without secrets', notableErrors: [] },
  { route: 'credentialIssue', capability: 'credential:issue', purpose: 'issue a credential and return its token once', notableErrors: ['not_reversible', 'validation'] },
  { route: 'credentialRevoke', capability: 'credential:revoke', purpose: 'revoke a credential', notableErrors: ['not_found'] },
  { route: 'connectionsList', capability: 'connection:read', purpose: 'list Google connections', notableErrors: [] },
  { route: 'connectionStart', capability: 'connection:manage', purpose: 'start Google OAuth connection', notableErrors: ['conflict'] },
  { route: 'connectionComplete', capability: 'connection:manage', purpose: 'complete Google OAuth connection', notableErrors: ['validation', 'provider_error'] },
  { route: 'connectionReconnect', capability: 'connection:manage', purpose: 'start Google OAuth reconnection', notableErrors: ['not_found'] },
  { route: 'connectionRevoke', capability: 'connection:manage', purpose: 'revoke a Google connection and clear tokens', notableErrors: ['not_found', 'provider_error'] },
  { route: 'connectionProbe', capability: 'connection:manage', purpose: 'probe whether a connection has an operation scope', notableErrors: ['scope_missing', 'provider_error'] },
  { route: 'auditList', capability: 'audit:read', purpose: 'list audit events', notableErrors: [] },
  { route: 'auditVerify', capability: 'audit:read', purpose: 'verify the audit hash chain', notableErrors: ['internal'] },
  { route: 'keysRotate', capability: 'keys:manage', purpose: 'rotate encrypted ledger payloads to a new key', notableErrors: ['validation', 'internal'] },
  { route: 'ownerInit', capability: null, listener: 'owner', purpose: 'exchange the one-time setup code for the owner token', notableErrors: ['conflict', 'unauthorized'] },
  { route: 'ownerSessionsList', capability: 'owner:manage', purpose: 'list active browser owner sessions', notableErrors: ['unauthorized'] },
  { route: 'ownerSessionCreate', capability: null, listener: 'owner', purpose: 'create a browser owner session', notableErrors: ['unauthorized', 'rate_limited'] },
  { route: 'ownerSessionCurrentDelete', capability: 'owner:manage', purpose: 'revoke the current browser owner session', notableErrors: ['unauthorized'] },
  { route: 'ownerSessionsRevokeAll', capability: 'owner:manage', purpose: 'revoke every browser owner session', notableErrors: ['unauthorized'] },
  { route: 'ownerTokenRotate', capability: 'owner:manage', purpose: 'rotate the owner token and revoke every session', notableErrors: ['unauthorized', 'forbidden', 'conflict'] },
  { route: 'ownerWhoami', capability: null, listener: 'owner', purpose: 'report the resolved caller and owner-auth status', notableErrors: [] },
  { route: 'ownerHealth', capability: 'ops:manage', purpose: 'owner-only detailed runtime diagnostics', notableErrors: [] },
  { route: 'ownerDoctor', capability: 'ops:manage', purpose: 'server-side preflight checks', notableErrors: [] },
  { route: 'ownerBackupCheckpoint', capability: 'ops:manage', purpose: 'export the audit checkpoint of a verified backup', notableErrors: ['validation', 'not_found'] },
  { route: 'ownerDrillCheck', capability: 'ops:manage', purpose: 'compare the decrypted restore control with its expected SHA-256, without revealing the control', notableErrors: ['validation', 'conflict'] },
  { route: 'ownerCheckpointVerify', capability: 'ops:manage', purpose: 'verify the restored audit chain and key against an owner checkpoint, without an anchor volume', notableErrors: ['validation', 'conflict', 'internal'] },
  { route: 'ownerBackupCreate', capability: 'ops:manage', purpose: 'create a verified PGlite backup', notableErrors: ['validation', 'conflict', 'internal'] },
  { route: 'ownerBackupsList', capability: 'ops:manage', purpose: 'list verified PGlite backup manifests', notableErrors: ['validation'] },
  { route: 'ownerNotificationsTest', capability: 'ops:manage', purpose: 'enqueue a test webhook delivery', notableErrors: ['validation'] },
  { route: 'secretPoolsList', capability: 'secret:read', purpose: 'list secret pools with secret counts', notableErrors: [] },
  { route: 'secretPoolCreate', capability: 'secret:manage', purpose: 'create a secret pool', notableErrors: ['validation', 'conflict'] },
  { route: 'secretPoolDelete', capability: 'secret:manage', purpose: 'delete an empty secret pool', notableErrors: ['not_found', 'conflict'] },
  { route: 'secretsList', capability: 'secret:read', purpose: 'list secret metadata, never values', notableErrors: [] },
  { route: 'secretCreate', capability: 'secret:manage', purpose: 'store a secret; returns metadata and warnings', notableErrors: ['validation', 'conflict'] },
  { route: 'secretGet', capability: 'secret:read', purpose: 'return secret metadata and versions, never values', notableErrors: ['not_found'] },
  { route: 'secretUpdate', capability: 'secret:manage', purpose: 'change a secret binding, which bumps configVersion, or on its own the release mode, which does not', notableErrors: ['validation', 'not_found', 'conflict'] },
  { route: 'secretRotate', capability: 'secret:manage', purpose: 'store a new secret version', notableErrors: ['validation', 'not_found', 'conflict'] },
  { route: 'secretRollback', capability: 'secret:manage', purpose: 'restore the previous version within its grace window', notableErrors: ['not_found', 'conflict'] },
  { route: 'secretRevoke', capability: 'secret:manage', purpose: 'revoke a secret and destroy every version', notableErrors: ['not_found', 'conflict'] },
  { route: 'secretUsage', capability: 'secret:read', purpose: 'recent calls, credentials able to use the secret and bucket state', notableErrors: ['not_found'] },
  { route: 'secretProbe', capability: 'secret:manage', purpose: 'owner GET or HEAD to an allowlisted host, scrubbed and audited as a probe', notableErrors: ['not_found', 'egress_refused', 'provider_error', 'validation'] },
  { route: 'registrySecrets', capability: 'secret:discover', purpose: 'secrets the calling credential may use, including granted WebSocket origin and path pairs when available', notableErrors: [] },
  { route: 'releaseProfilesList', capability: 'release:read', callers: ['owner'], purpose: 'owner: list command profiles with their grants and lease state', notableErrors: [] },
  { route: 'releaseProfileCreate', capability: 'release:manage', purpose: 'create a command profile; returns warnings', notableErrors: ['validation', 'conflict', 'not_found'] },
  { route: 'releaseProfileGet', capability: 'release:read', callers: ['owner'], purpose: 'owner: one command profile, its grants and recent releases', notableErrors: ['not_found'] },
  { route: 'releaseProfileUpdate', capability: 'release:manage', purpose: 'change a profile target, command or acknowledgement; bumps configVersion and ends leases', notableErrors: ['validation', 'not_found'] },
  { route: 'releaseProfileDelete', capability: 'release:manage', purpose: 'soft-delete a profile; removes its grants and ends leases', notableErrors: ['not_found'] },
  { route: 'releaseGrantPut', capability: 'release:manage', purpose: 'add or change the grant of a profile to a connection-less credential', notableErrors: ['validation', 'not_found'] },
  { route: 'releaseGrantDelete', capability: 'release:manage', purpose: 'remove a grant; ends its lease', notableErrors: ['not_found'] },
  { route: 'releaseGrantEndLease', capability: 'release:manage', purpose: 'end the lease of a grant now', notableErrors: ['not_found'] },
  { route: 'releasesList', capability: 'release:read', purpose: 'list releases with status, profile and credential filters; an agent sees its own', notableErrors: [] },
  { route: 'releaseGet', capability: 'release:read', purpose: 'one release with its binding and the lease an approval would open; an agent sees its own release with the profile only while the registry lists it', notableErrors: ['not_found'] },
  {
    route: 'releaseApprove',
    capability: 'release:approve',
    purpose: 'approve a pending release bound to expectedReleaseHash; may open a lease of a lease grant',
    notableErrors: ['approval_invalid', 'conflict', 'not_found', 'validation'],
  },
  { route: 'releaseReject', capability: 'release:approve', purpose: 'reject a pending release', notableErrors: ['conflict', 'not_found'] },
  { route: 'releaseCancel', capability: 'release:read', purpose: 'cancel a pending release (agent: its own)', notableErrors: ['conflict', 'not_found'] },
  { route: 'registryReleases', capability: 'release:request', purpose: 'command profiles granted to the calling credential, with grant mode and lease end', notableErrors: [] },
  { route: 'releaseRequest', capability: 'release:request', purpose: 'request the release of a granted profile; pending, or approved under a live lease', notableErrors: ['forbidden', 'validation', 'rate_limited', 'conflict'] },
  {
    route: 'releaseCollect',
    capability: 'release:request',
    purpose: 'the value, once, to the requesting credential, after every condition is checked again; never logged',
    notableErrors: ['forbidden', 'conflict', 'not_found', 'credential_expired', 'rate_limited'],
  },
  { route: 'releaseReport', capability: 'release:request', purpose: 'exit code, signal and duration of the command, once, after the collect', notableErrors: ['conflict', 'not_found'] },
  {
    route: 'cliBundle',
    capability: null,
    purpose: 'the self-contained CLI bundle of the running commit as JavaScript, not an envelope; its digest is attested at /api/cli/manifest',
    notableErrors: ['not_found'],
  },
  { route: 'cliBundleManifest', capability: null, purpose: 'attest the served CLI bundle commit and SHA-256', notableErrors: ['not_found'] },
  {
    route: 'agentEvents',
    capability: 'event:subscribe',
    purpose: 'server-sent status events of the calling credential projects and releases: ids and statuses only, not an envelope; read the detail through the GET routes',
    notableErrors: ['unauthorized', 'credential_expired', 'forbidden', 'not_found', 'rate_limited'],
  },
  {
    route: 'ownerEvents',
    capability: 'event:watch',
    purpose: 'owner: server-sent status events of every project and release: ids and statuses only, not an envelope; read the detail through the GET routes',
    notableErrors: ['unauthorized', 'forbidden', 'not_found', 'rate_limited'],
  },
] satisfies readonly ApiRouteDoc[];

const attestationSchema = z.object({
  version: z.string(),
  sha: z.string(),
});

export const healthLiveOutputSchema = attestationSchema.extend({
  status: z.literal('ok'),
});

export const healthReadyOutputSchema = attestationSchema.extend({
  status: z.literal('ok'),
  database: z.literal('up'),
});

export const commitAttestationSchema = z.union([z.literal('local'), z.string().regex(/^(?:[0-9a-f]{7,12}|[0-9a-f]{40}|[0-9a-f]{64})$/u)]);

export const healthOutputSchema = z.strictObject({
  sha: commitAttestationSchema.nullable(),
  brokerSha: z.string().regex(/^(?:[0-9a-f]{40}|[0-9a-f]{64})$/u).nullable(),
  migrationsHead: z.string().regex(/^[0-9a-f]{64}$/u).nullable(),
  database: z.enum(['up', 'down']),
  broker: z.enum(['up', 'down']),
  lastVerifiedBackupAt: z.iso.datetime().nullable(),
});

export const ownerHealthOutputSchema = attestationSchema.extend({
  status: z.literal('ok'),
  database: z.enum(['up', 'down']),
  ownerAllowRemote: z.boolean(),
  ownerPeerAllowlist: z.string().array(),
  auditAnchor: z.enum(['configured', 'off']),
  killSwitch: z.enum(['off', 'agent-writes', 'all']),
  retentionDays: z.number().int().nonnegative(),
  sweepIntervalSeconds: z.number().int().positive().nullable(),
  warnings: z.string().array(),
  providerAdapter: z.enum(['real', 'fake']),
  providerAdapters: z.record(z.string().min(1), z.enum(['real', 'fake'])),
  ownerAuth: z.enum(['not_initialised', 'initialised']),
  globalLimiter: z.literal('shared'),
  lastVerifiedBackupAt: z.iso.datetime().nullable().optional(),
  cliBundleSha256: z.string().regex(/^[0-9a-f]{64}$/u).nullable().optional(),
});

export type HealthOutput = z.output<typeof healthOutputSchema>;

export const CLI_BUNDLE_FILE = 'ztab.mjs';
export const CLI_BUNDLE_MANIFEST_FILE = 'manifest.json';

export const cliBundleManifestSchema = z.strictObject({
  commit: z.string().min(1),
  sha256: z.string().regex(/^[0-9a-f]{64}$/u),
});

export const ownerWhoamiOutputSchema = z
  .object({
    actor: z.enum(['agent', 'owner', 'anonymous']),
    via: z.enum(['token', 'session']).optional(),
    authId: uuidSchema.nullable().optional(),
    sessionExpiresAt: z.iso.datetime().optional(),
    ownerAuth: z.enum(['not_initialised', 'initialised']),
  })
  .strict();

export type OwnerWhoamiOutput = z.output<typeof ownerWhoamiOutputSchema>;

const operationCatalogItemSchema = z.object({
  id: z.string().min(1),
  provider: z.string().min(1),
  version: z.string().min(1),
  title: z.string().min(1),
  scopes: z.string().min(1).array(),
  kind: z.enum(['read', 'write']),
  readOnly: z.boolean(),
  reversible: z.boolean().optional(),
  undoReversible: z.boolean().optional(),
  idempotent: z.boolean(),
  riskClass: z.enum(['low', 'medium', 'high', 'irreversible']),
  custody: z.enum(OPERATION_CUSTODIES),
  resourceAutoPolicy: z.literal(true).optional(),
  constrainable: z
    .object({
      path: z.string().min(1),
      mustConstrain: z.literal(true).optional(),
      namedValues: z.string().min(1).array().min(1).optional(),
      absenceWidens: z.boolean().optional(),
      absenceWidening: z.string().min(1).optional(),
      advisory: z.string().min(1).optional(),
      containment: z
        .object({
          relation: z.string().min(1),
          self: z.enum(['allowed', 'denied']),
          required: z.boolean(),
        })
        .strict()
        .optional(),
    })
    .array(),
});

export const operationsCatalogOutputSchema = z.array(operationCatalogItemSchema);

export type OperationsCatalogOutput = z.output<typeof operationsCatalogOutputSchema>;

export const readOperationInputSchema = z
  .object({
    operationId: z.string().min(1),
    input: jsonObjectSchema,
    projectId: uuidSchema.optional(),
  })
  .strict();

export const readOperationOutputSchema = z
  .object({
    operationId: z.string().min(1),
    operationRecordId: uuidSchema,
    result: jsonValueSchema,
  })
  .strict();

export type ReadOperationInput = z.output<typeof readOperationInputSchema>;

export type ReadOperationOutput = z.output<typeof readOperationOutputSchema>;

const projectPublicSchema = ProjectSchema;

const operationRecordPublicSchema = z
  .object({
    id: uuidSchema,
    projectId: uuidSchema.nullable(),
    sequence: z.number().int().positive().nullable(),
    operationId: z.string().min(1),
    kind: operationKindSchema,
    clientRef: z.string().min(1).max(64).nullable(),
    input: jsonValueSchema.nullable(),
    inputHash: z.string().min(1),
    status: operationStatusSchema,
    preState: jsonValueSchema.nullable().optional(),
    preStateHash: z.string().min(1).nullable(),
    preStatePurgedAt: z.iso.datetime().nullable(),
    preview: jsonValueSchema.nullable().optional(),
    previewedAt: z.iso.datetime().nullable(),
    resultPreview: jsonValueSchema.nullable().optional(),
    result: jsonValueSchema.nullable(),
    error: OperationErrorSchema.nullable(),
    attempts: z.number().int().nonnegative(),
    undoesOperationId: uuidSchema.nullable(),
    undoneByOperationId: uuidSchema.nullable(),
    boundRegistryVersion: z.string().min(1).nullable(),
    proposedAt: z.iso.datetime().nullable(),
    decidedAt: z.iso.datetime().nullable(),
    startedAt: z.iso.datetime().nullable(),
    finishedAt: z.iso.datetime().nullable(),
  })
  .strict();

const projectDetailSchema = z
  .object({
    project: projectPublicSchema,
    operations: operationRecordPublicSchema.array(),
  })
  .strict();

export const projectCreateInputSchema = z
  .object({
    name: z.string().min(1).max(120),
    note: z.string().max(2000).nullable().optional(),
  })
  .strict();

export const projectCreateOutputSchema = projectDetailSchema;

const projectOperationItemInputSchema = z
  .object({
    operationId: z.string().min(1),
    input: jsonObjectSchema,
    clientRef: z.string().min(1).max(64).optional(),
  })
  .strict();

export const projectOperationProposeInputSchema = z.union([
  projectOperationItemInputSchema,
  z.object({ items: projectOperationItemInputSchema.array().min(1).max(10_000) }).strict(),
]);

export const projectOperationProposeOutputSchema = z
  .object({
    records: operationRecordPublicSchema.array(),
    created: z.boolean(),
    items: z
      .object({
        index: z.number().int().nonnegative(),
        clientRef: z.string().min(1).max(64).nullable(),
        created: z.boolean(),
        recordId: uuidSchema,
      })
      .array()
      .optional(),
  })
  .strict();

const projectSecretCallSchema = z
  .object({
    pool: z.string().min(1),
    secret: z.string().min(1),
    method: z.string().min(1).nullable(),
    host: z.string().min(1).nullable(),
    path: z.string().min(1).nullable(),
    upstreamStatus: z.number().int().nullable(),
  })
  .strict();

const projectChangeKindSchema = z
  .object({
    operationId: z.string().min(1),
    provider: z.string().min(1),
    title: z.string().min(1),
    count: z.number().int().positive(),
    reversible: z.boolean(),
  })
  .strict();

const projectListItemSchema = projectPublicSchema.extend({
  secretCall: projectSecretCallSchema.nullable(),
  changes: projectChangeKindSchema.array().optional(),
});

export const projectsListOutputSchema = projectListItemSchema.array();

export const projectGetOutputSchema = projectDetailSchema;

export const projectSubmitOutputSchema = projectDetailSchema.extend({
  awaiting: z.literal('owner').optional(),
  executorEnqueued: z.boolean(),
});

export const projectSubmitInputSchema = z.object({}).strict();

export const projectPreviewOutputSchema = projectDetailSchema;

export const projectApproveInputSchema = z
  .object({
    expectedProjectHash: z.string().min(1),
    expectedItems: z
      .object({
        operationRecordId: uuidSchema,
        preStateHash: z.string().min(1).nullable(),
      })
      .array()
      .optional(),
    rejectItemIds: uuidSchema.array().optional(),
    allowStale: z.boolean().optional(),
  })
  .strict();

export const projectApproveOutputSchema = projectDetailSchema.extend({
  executorEnqueued: z.boolean(),
});

export const projectRejectOutputSchema = projectDetailSchema;

export const projectCancelOutputSchema = projectDetailSchema;

export const operationRetryInputSchema = z
  .object({
    confirmedOutcome: z.boolean().optional(),
  })
  .strict();

export const operationGetOutputSchema = operationRecordPublicSchema;

export type OperationGetOutput = z.output<typeof operationGetOutputSchema>;

export const operationUndoOutputSchema = z
  .object({
    original: operationRecordPublicSchema,
    undoRecord: operationRecordPublicSchema,
  })
  .strict();

export const projectUndoOutputSchema = z
  .object({
    undone: operationUndoOutputSchema.array(),
    skipped: z
      .object({
        operationRecordId: uuidSchema,
        reason: z.string().min(1),
      })
      .array(),
  })
  .strict();

export type ProjectCreateInput = z.output<typeof projectCreateInputSchema>;

export type ProjectCreateOutput = z.output<typeof projectCreateOutputSchema>;

export type ProjectOperationItemInput = z.output<typeof projectOperationItemInputSchema>;

export type ProjectOperationProposeInput = z.output<typeof projectOperationProposeInputSchema>;

export type ProjectOperationProposeOutput = z.output<typeof projectOperationProposeOutputSchema>;

export type ProjectsListOutput = z.output<typeof projectsListOutputSchema>;

export type ProjectSecretCall = z.output<typeof projectSecretCallSchema>;

export type ProjectChangeKind = z.output<typeof projectChangeKindSchema>;

export type ProjectGetOutput = z.output<typeof projectGetOutputSchema>;

export type ProjectSubmitOutput = z.output<typeof projectSubmitOutputSchema>;

export type ProjectSubmitInput = z.output<typeof projectSubmitInputSchema>;

export type ProjectPreviewOutput = z.output<typeof projectPreviewOutputSchema>;

export type ProjectApproveInput = z.output<typeof projectApproveInputSchema>;

export type ProjectApproveOutput = z.output<typeof projectApproveOutputSchema>;

export type ProjectRejectOutput = z.output<typeof projectRejectOutputSchema>;

export type ProjectCancelOutput = z.output<typeof projectCancelOutputSchema>;

type OperationRecordPublic = z.output<typeof operationRecordPublicSchema>;

export interface OperationUndoOutput {
  original: OperationRecordPublic;
  undoRecord: OperationRecordPublic;
}

export interface ProjectUndoOutput {
  undone: OperationUndoOutput[];
  skipped: { operationRecordId: string; reason: string }[];
}

export type OperationRetryInput = z.output<typeof operationRetryInputSchema>;

const credentialPublicSchema = z
  .object({
    id: uuidSchema,
    name: z.string().min(1).max(64),
    connectionId: uuidSchema.nullable(),
    executionMode: executionModeSchema,
    grants: GrantSchema.array(),
    expiresAt: z.iso.datetime().nullable(),
    rateLimit: CredentialRateLimitSchema,
    allowHighRiskAuto: z.boolean(),
    revokedAt: z.iso.datetime().nullable(),
    createdAt: z.iso.datetime(),
    lastUsedAt: z.iso.datetime(),
    releaseGrants: z
      .object({
        profileId: uuidSchema,
        profile: secretSlugSchema,
        mode: ReleaseGrantSchema.shape.mode,
        releasesPerDay: z.number().int().positive(),
        leaseUntil: z.iso.datetime().nullable(),
      })
      .strict()
      .array()
      .min(1)
      .optional(),
  })
  .strict();

const credentialWarningSchema = z
  .object({
    operationId: z.string().min(1),
    path: z.string().min(1),
    reason: z.enum([
      'absence_widens_without_required',
      'unconstrained_grant',
      'advisory_constraint',
      'shared_root',
      'shared_ancestor',
      'containment_waiver_auto',
      'secret_cross_product',
    ]),
    message: z.string().min(1),
  })
  .strict();

export const CONTAINMENT_WAIVER_AUTO_WARNING = 'wholeDrive auto: shared destinations are refused unless allowShared';

const contractGrantWaiverSchema = z.looseObject({ wholeDrive: z.boolean().optional() });

const credentialGrantInputSchema = z.preprocess((value) => {
  const parsed = contractGrantWaiverSchema.safeParse(value);
  if (!parsed.success || parsed.data.wholeDrive === undefined) return value;
  const { wholeDrive, ...grant } = parsed.data;
  return { ...grant, [CONTAINMENT_WAIVER_KEY]: wholeDrive };
}, GrantSchema);

export const credentialIssueInputSchema = z
  .object({
    name: z.string().min(1).max(64),
    connectionId: uuidSchema.optional(),
    executionMode: executionModeSchema,
    grants: credentialGrantInputSchema.array(),
    expiresAt: z.iso.datetime().nullable().optional(),
    rateLimit: CredentialRateLimitSchema.partial().optional(),
    allowHighRiskAuto: z.boolean().optional(),
  })
  .strict()
  .refine((input) => input.grants.length > 0 || input.connectionId === undefined, {
    path: ['grants'],
    message: 'A credential with a connection needs at least one grant; only a connection-less credential may hold release grants alone',
  });

export const credentialIssueOutputSchema = z
  .object({
    credential: credentialPublicSchema,
    token: z.string().regex(/^ztab_[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}_[A-Za-z0-9_-]{43}$/u),
    warnings: credentialWarningSchema.array(),
  })
  .strict();

export const credentialsListOutputSchema = credentialPublicSchema.array();

export const credentialRevokeOutputSchema = z
  .object({
    credential: credentialPublicSchema,
  })
  .strict();

export type CredentialIssueInput = z.output<typeof credentialIssueInputSchema>;

export type CredentialIssueOutput = z.output<typeof credentialIssueOutputSchema>;

export type CredentialsListOutput = z.output<typeof credentialsListOutputSchema>;

export type CredentialRevokeOutput = z.output<typeof credentialRevokeOutputSchema>;

const connectionPublicSchema = z
  .object({
    id: uuidSchema,
    label: z.string().min(1).max(64),
    accountEmail: z.email(),
    providers: operationProviderSetSchema,
    grantedScopes: z.string().min(1).array(),
    status: googleConnectionStatusSchema,
    refreshTokenIssuedAt: z.iso.datetime().optional(),
    createdAt: z.iso.datetime(),
    lastRefreshedAt: z.iso.datetime(),
    lastUsedAt: z.iso.datetime(),
  })
  .strict();

export const connectionStartInputSchema = z
  .object({
    label: z.string().min(1).max(64),
    providers: operationProviderSetSchema.default(['gmail']),
  })
  .strict();

export const connectionStartOutputSchema = z
  .object({
    pendingId: uuidSchema,
    authUrl: z.url(),
    port: z.number().int().min(1).max(65_535),
  })
  .strict();

export const connectionCompleteInputSchema = z
  .object({
    code: z.string().min(1),
    state: z.string().min(1),
  })
  .strict();

export const connectionCompleteOutputSchema = z
  .object({
    connection: connectionPublicSchema,
  })
  .strict();

export const connectionsListOutputSchema = connectionPublicSchema.array();

export const connectionRevokeOutputSchema = z
  .object({
    connection: connectionPublicSchema,
  })
  .strict();

export const connectionProbeInputSchema = z
  .object({
    operationId: z.string().min(1),
    connectionId: uuidSchema.optional(),
  })
  .strict();

export const connectionProbeOutputSchema = z
  .object({
    connectionId: uuidSchema,
    accountEmail: z.email(),
    operationId: z.string().min(1),
    scopes: z.string().min(1).array(),
    outcome: z.enum(['granted', 'scope_missing', 'inconclusive']),
    status: z.number().int().nullable(),
    errorCode: z.enum(ERROR_CODES).nullable(),
  })
  .strict();

export type ConnectionProbeInput = z.output<typeof connectionProbeInputSchema>;

export type ConnectionProbeOutput = z.output<typeof connectionProbeOutputSchema>;

export type ConnectionPublic = z.output<typeof connectionPublicSchema>;

export type ConnectionStartInput = z.output<typeof connectionStartInputSchema>;

export type ConnectionStartOutput = z.output<typeof connectionStartOutputSchema>;

export type ConnectionsListOutput = z.output<typeof connectionsListOutputSchema>;

export type ConnectionCompleteInput = z.output<typeof connectionCompleteInputSchema>;

export type ConnectionCompleteOutput = z.output<typeof connectionCompleteOutputSchema>;

export type ConnectionRevokeOutput = z.output<typeof connectionRevokeOutputSchema>;

const auditEventPublicSchema = z
  .object({
    id: uuidSchema,
    seq: z.number().int().positive(),
    at: z.iso.datetime(),
    actor: auditActorSchema,
    action: auditActionSchema,
    subject: auditSubjectSchema,
    callKind: googleCallKindSchema.nullable(),
    payload: jsonValueSchema.nullable(),
    payloadHash: z.string().min(1),
    prevHash: z.string().min(1),
    hash: z.string().min(1),
  })
  .strict();

export const auditListInputSchema = z
  .object({
    since: z.iso.datetime().optional(),
    cursor: z.coerce.number().int().nonnegative().optional(),
    limit: z.coerce.number().int().min(1).max(500).default(100),
  })
  .strict();

export const auditListOutputSchema = z
  .object({
    events: auditEventPublicSchema.array(),
    nextCursor: z.number().int().positive().nullable(),
  })
  .strict();

export type AuditListInput = z.output<typeof auditListInputSchema>;

export type AuditListOutput = z.output<typeof auditListOutputSchema>;

export const auditVerifyInputSchema = z
  .object({
    atSeq: z.number().int().nonnegative().optional(),
  })
  .strict();

export const auditVerifyOutputSchema = z.object({
  seq: z.number().int().nonnegative(),
  hash: z.string().min(1),
  hashAtSeq: z.string().min(1).nullable().optional(),
});

export type AuditVerifyInput = z.output<typeof auditVerifyInputSchema>;

export type AuditVerifyOutput = z.output<typeof auditVerifyOutputSchema>;

export const keysRotateInputSchema = z
  .object({
    newKey: z.base64(),
    dryRun: z.boolean().optional(),
    confirmEnvUpdate: z.boolean().optional(),
  })
  .strict();

const keyRotationCountsSchema = z
  .object({
    googleConnectionRefreshTokens: z.number().int().nonnegative(),
    googleConnectionAccessTokens: z.number().int().nonnegative(),
    operationInputs: z.number().int().nonnegative(),
    operationPreStates: z.number().int().nonnegative(),
    operationPreviews: z.number().int().nonnegative(),
    operationResultPreviews: z.number().int().nonnegative(),
    operationResults: z.number().int().nonnegative(),
    auditPayloads: z.number().int().nonnegative(),
    secretValues: z.number().int().nonnegative(),
    total: z.number().int().nonnegative(),
  })
  .strict();

export const keysRotateOutputSchema = z
  .object({
    dryRun: z.boolean(),
    kid: z.string().min(1),
    counts: keyRotationCountsSchema,
  })
  .strict();

export type KeysRotateInput = z.output<typeof keysRotateInputSchema>;

export type KeysRotateOutput = z.output<typeof keysRotateOutputSchema>;

export const ownerInitInputSchema = z
  .object({
    setupCode: z.string().min(1),
  })
  .strict();

export const ownerInitOutputSchema = z
  .object({
    ownerToken: ownerTokenValueSchema,
  })
  .strict();

export type OwnerInitInput = z.output<typeof ownerInitInputSchema>;

export type OwnerInitOutput = z.output<typeof ownerInitOutputSchema>;

export const ownerSessionCreateInputSchema = z
  .object({
    ownerToken: ownerTokenValueSchema,
  })
  .strict();

export const ownerSessionCreateOutputSchema = z
  .object({
    sessionExpiresAt: z.iso.datetime(),
    idleExpiresAt: z.iso.datetime(),
    absoluteExpiresAt: z.iso.datetime(),
  })
  .strict();

export const ownerSessionDeleteOutputSchema = z
  .object({
    revoked: z.boolean(),
  })
  .strict();

export const ownerSessionListItemSchema = z
  .object({
    idPrefix: z.string().min(1),
    createdAt: z.iso.datetime(),
    lastSeenAt: z.iso.datetime(),
    idleExpiresAt: z.iso.datetime(),
    absoluteExpiresAt: z.iso.datetime(),
    peer: z.string().min(1),
    current: z.boolean(),
  })
  .strict();

export const ownerSessionsListOutputSchema = z
  .object({
    sessions: ownerSessionListItemSchema.array(),
  })
  .strict();

export const ownerSessionsRevokeAllOutputSchema = z
  .object({
    revoked: z.number().int().nonnegative(),
  })
  .strict();

export const ownerTokenRotateOutputSchema = z
  .object({
    ownerToken: ownerTokenValueSchema,
  })
  .strict();

export type OwnerSessionCreateInput = z.output<typeof ownerSessionCreateInputSchema>;

export type OwnerSessionCreateOutput = z.output<typeof ownerSessionCreateOutputSchema>;

export type OwnerSessionDeleteOutput = z.output<typeof ownerSessionDeleteOutputSchema>;

export type OwnerSessionsListOutput = z.output<typeof ownerSessionsListOutputSchema>;

export type OwnerSessionsRevokeAllOutput = z.output<typeof ownerSessionsRevokeAllOutputSchema>;

export type OwnerTokenRotateOutput = z.output<typeof ownerTokenRotateOutputSchema>;

export const doctorCheckStatusSchema = z.enum(['ok', 'warn', 'fail']);

export const doctorCheckSchema = z
  .object({
    id: z.string().min(1),
    status: doctorCheckStatusSchema,
    message: z.string().min(1),
    remedy: z.string().min(1).optional(),
  })
  .strict();

export const doctorOutputSchema = z
  .object({
    checks: doctorCheckSchema.array(),
    worst: doctorCheckStatusSchema,
    serverUid: z.number().int().nonnegative().nullable().optional(),
  })
  .strict();

export type DoctorCheckStatus = z.output<typeof doctorCheckStatusSchema>;

export type DoctorCheck = z.output<typeof doctorCheckSchema>;

export type DoctorOutput = z.output<typeof doctorOutputSchema>;

export const secretPoolPublicSchema = z
  .object({
    id: uuidSchema,
    name: secretSlugSchema,
    description: z.string().max(500),
    createdAt: z.iso.datetime(),
    updatedAt: z.iso.datetime(),
  })
  .strict();

export const secretPoolCreateInputSchema = z
  .object({
    name: secretSlugSchema,
    description: z.string().max(500).optional(),
  })
  .strict();

export const secretPoolsListOutputSchema = secretPoolPublicSchema.extend({ secretCount: z.number().int().nonnegative() }).array();

export const secretPoolDeleteOutputSchema = z.object({ pool: secretPoolPublicSchema }).strict();

const secretVersionPublicSchema = z
  .object({
    version: z.number().int().positive(),
    valueLength: z.number().int().nonnegative(),
    createdAt: z.iso.datetime(),
    supersededAt: z.iso.datetime().nullable(),
    usableUntil: z.iso.datetime().nullable(),
    destroyedAt: z.iso.datetime().nullable(),
  })
  .strict();

export const secretPublicSchema = z
  .object({
    id: uuidSchema,
    pool: secretSlugSchema,
    name: secretSlugSchema,
    description: z.string().max(500),
    placement: SecretPlacementSchema,
    hosts: SecretHostRuleSchema.array(),
    extraRequestHeaders: z.string().array(),
    approvalPolicy: SecretApprovalPolicySchema,
    rateLimit: SecretRateLimitSchema,
    graceSeconds: z.number().int().nonnegative(),
    configVersion: z.number().int().positive(),
    currentVersion: z.number().int().positive(),
    releaseMode: ReleasableModeSchema.optional(),
    versions: secretVersionPublicSchema.array(),
    createdAt: z.iso.datetime(),
    updatedAt: z.iso.datetime(),
    lastUsedAt: z.iso.datetime().nullable(),
    revokedAt: z.iso.datetime().nullable(),
  })
  .strict();

const secretValueInputSchema = z.union([z.string(), z.object({ username: z.string(), password: z.string() }).strict()]);

const secretWarningSchema = z
  .object({
    reason: z.enum([
      'query_placement',
      'insecure_transport',
      'credential_gains_secret',
      'credential_loses_secret',
      'credential_gains_host',
      'auto_policy',
    ]),
    message: z.string().min(1),
  })
  .strict();

export const secretCreateInputSchema = z
  .object({
    poolId: uuidSchema,
    name: secretSlugSchema,
    value: secretValueInputSchema,
    placement: SecretPlacementSchema,
    hosts: SecretSchema.shape.hosts,
    extraRequestHeaders: SecretSchema.shape.extraRequestHeaders.optional(),
    approvalPolicy: SecretApprovalPolicySchema.optional(),
    rateLimit: SecretRateLimitSchema.optional(),
    graceSeconds: z.number().int().nonnegative().optional(),
    description: z.string().max(500).optional(),
  })
  .strict();

const secretWithWarningsSchema = z
  .object({
    secret: secretPublicSchema,
    warnings: secretWarningSchema.array(),
  })
  .strict();

export const secretCreateOutputSchema = secretWithWarningsSchema;

export const secretUpdateInputSchema = z
  .object({
    description: z.string().max(500).optional(),
    placement: SecretPlacementSchema.optional(),
    hosts: SecretSchema.shape.hosts.optional(),
    extraRequestHeaders: SecretSchema.shape.extraRequestHeaders.optional(),
    approvalPolicy: SecretApprovalPolicySchema.optional(),
    rateLimit: SecretRateLimitSchema.optional(),
    graceSeconds: z.number().int().nonnegative().optional(),
    poolId: uuidSchema.optional(),
    releaseMode: SecretReleaseModeSchema.optional(),
    dryRun: z.literal(true).optional(),
  })
  .strict()
  .refine((input) => Object.entries(input).some(([key, value]) => key !== 'dryRun' && value !== undefined), {
    message: 'At least one field must change',
  })
  .refine(
    (input) => input.releaseMode === undefined || Object.entries(input).every(([key, value]) => ['releaseMode', 'dryRun'].includes(key) || value === undefined),
    { path: ['releaseMode'], message: 'releaseMode is changed on its own' },
  );

export const secretUpdateOutputSchema = secretWithWarningsSchema;

export const secretRotateInputSchema = z
  .object({
    value: secretValueInputSchema,
    graceSeconds: z.number().int().nonnegative().optional(),
  })
  .strict();

const secretOnlySchema = z.object({ secret: secretPublicSchema }).strict();

export const secretRotateOutputSchema = secretOnlySchema;

export const secretRollbackOutputSchema = secretOnlySchema;

export const secretRevokeOutputSchema = secretOnlySchema;

export const secretsListOutputSchema = secretPublicSchema.array();

export const secretUsageInputSchema = z
  .object({
    cursor: z.coerce.number().int().nonnegative().optional(),
    limit: z.coerce.number().int().min(1).max(500).default(100),
  })
  .strict();

const secretBucketStateSchema = z
  .object({
    limit: z.number().int().positive(),
    used: z.number().int().nonnegative(),
  })
  .strict();

export const secretUsageOutputSchema = z
  .object({
    secretId: uuidSchema,
    records: z
      .object({
        seq: z.number().int().positive(),
        at: z.iso.datetime(),
        callKind: googleCallKindSchema.nullable(),
        operationRecordId: uuidSchema.nullable(),
        credentialId: uuidSchema.nullable(),
        projectId: uuidSchema.nullable().optional(),
        host: z.string().min(1).nullable().optional(),
        outcome: z.enum(['ok', 'refused', 'failed', 'waiting']).nullable().optional(),
        upstreamStatus: z.number().int().nullable().optional(),
      })
      .strict()
      .array(),
    nextCursor: z.number().int().positive().nullable(),
    credentials: z
      .object({
        id: uuidSchema,
        name: z.string().min(1).max(64),
        executionMode: executionModeSchema,
      })
      .strict()
      .array(),
    buckets: z
      .object({
        callsPerMinute: secretBucketStateSchema,
        callsPerDay: secretBucketStateSchema,
      })
      .strict(),
  })
  .strict();

export const secretProbeInputSchema = z
  .object({
    method: z.enum(['GET', 'HEAD']),
    host: hostNameSchema.optional(),
    path: z.string().min(1).max(2048),
    query: z.tuple([z.string().min(1).max(256), z.string().max(4096)]).array().max(100).optional(),
  })
  .strict();

const headerRecordSchema = z.record(z.string(), z.string());

export const secretProbeOutputSchema = z
  .object({
    secret: z
      .object({
        id: uuidSchema,
        version: z.number().int().positive(),
        configVersion: z.number().int().positive(),
        approvalPolicy: SecretApprovalPolicySchema,
      })
      .strict(),
    request: z
      .object({
        method: z.enum(['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE']),
        url: z.string(),
        headers: headerRecordSchema,
      })
      .strict(),
    response: z
      .object({
        status: z.number().int(),
        headers: headerRecordSchema,
        body: z
          .discriminatedUnion('encoding', [
            z.object({ encoding: z.literal('json'), value: jsonValueSchema }).strict(),
            z.object({ encoding: z.literal('text'), value: z.string() }).strict(),
          ])
          .nullable(),
        bodyOmitted: z
          .object({
            reason: z.enum(['too_large', 'unsupported_type', 'unsupported_encoding']),
            bytesRead: z.number().int().nonnegative(),
          })
          .strict()
          .nullable(),
        scrubbed: z.number().int().nonnegative(),
      })
      .strict(),
    egress: z
      .object({
        address: z.string(),
        port: z.number().int().min(1).max(65_535),
        tls: z.string().nullable(),
        durationMs: z.number().int().nonnegative(),
      })
      .strict(),
  })
  .strict();

export const secretsAvailableOutputSchema = z
  .object({
    pool: secretSlugSchema,
    name: secretSlugSchema,
    placement: SecretPlacementSchema,
    hosts: SecretHostRuleSchema.array(),
    websocketTargets: websocketTargetSchema.array().optional(),
    approvalPolicy: SecretApprovalPolicySchema,
    releaseMode: ReleasableModeSchema.optional(),
    effectiveApproval: EffectiveApprovalSchema.optional(),
  })
  .strict()
  .array();

export type SecretPoolPublic = z.output<typeof secretPoolPublicSchema>;

export type SecretPoolCreateInput = z.output<typeof secretPoolCreateInputSchema>;

export type SecretPoolsListOutput = z.output<typeof secretPoolsListOutputSchema>;

export type SecretPublic = z.output<typeof secretPublicSchema>;

export type SecretCreateInput = z.output<typeof secretCreateInputSchema>;

export type SecretCreateOutput = z.output<typeof secretCreateOutputSchema>;

export type SecretUpdateInput = z.output<typeof secretUpdateInputSchema>;

export type SecretRotateInput = z.output<typeof secretRotateInputSchema>;

export type SecretUsageInput = z.output<typeof secretUsageInputSchema>;

export type SecretUsageOutput = z.output<typeof secretUsageOutputSchema>;

export type SecretProbeInput = z.output<typeof secretProbeInputSchema>;

export type SecretProbeOutput = z.output<typeof secretProbeOutputSchema>;

export type SecretsAvailableOutput = z.output<typeof secretsAvailableOutputSchema>;

const releaseProfileSecretSchema = z.object({ id: uuidSchema, pool: secretSlugSchema, name: secretSlugSchema }).strict();

const releaseGrantPublicSchema = z
  .object({
    credentialId: uuidSchema,
    credential: z.string().min(1).max(64),
    mode: ReleaseGrantSchema.shape.mode,
    leaseSeconds: z.number().int().positive().nullable(),
    releasesPerDay: z.number().int().positive(),
    leaseUntil: z.iso.datetime().nullable(),
    leaseConfigVersion: z.number().int().positive().nullable(),
    leaseLive: z.boolean(),
    createdAt: z.iso.datetime(),
    removedAt: z.iso.datetime().nullable(),
  })
  .strict();

const releaseProfilePublicSchema = z
  .object({
    id: uuidSchema,
    name: secretSlugSchema,
    description: z.string().max(500),
    secret: releaseProfileSecretSchema,
    target: ReleaseTargetSchema,
    command: ReleaseCommandSchema.nullable(),
    argvAcknowledged: z.boolean(),
    configVersion: z.number().int().positive(),
    createdAt: z.iso.datetime(),
    updatedAt: z.iso.datetime(),
    deletedAt: z.iso.datetime().nullable(),
    grants: releaseGrantPublicSchema.array(),
  })
  .strict();

const releaseProfileWarningSchema = z
  .object({
    reason: z.enum(RELEASE_PROFILE_WARNING_REASONS),
    message: z.string().min(1),
    credentials: z.string().min(1).max(64).array().optional(),
  })
  .strict();

const releaseSummarySchema = z
  .object({
    id: uuidSchema,
    credentialId: uuidSchema,
    status: ReleaseStatusSchema,
    profileConfigVersion: z.number().int().positive(),
    decidedBy: z.enum(['owner', 'lease']).nullable(),
    openedLease: z.boolean(),
    secretVersion: z.number().int().positive().nullable(),
    createdAt: z.iso.datetime(),
    decidedAt: z.iso.datetime().nullable(),
    collectedAt: z.iso.datetime().nullable(),
  })
  .strict();

export const releaseProfileCreateInputSchema = z
  .object({
    name: secretSlugSchema,
    description: z.string().max(500).optional(),
    secretId: uuidSchema,
    target: ReleaseTargetInputSchema,
    command: ReleaseCommandInputSchema.nullable().optional(),
    argvAcknowledged: z.boolean().optional(),
  })
  .strict();

export const releaseProfileUpdateInputSchema = z
  .object({
    description: z.string().max(500).optional(),
    target: ReleaseTargetInputSchema.optional(),
    command: ReleaseCommandInputSchema.nullable().optional(),
    argvAcknowledged: z.boolean().optional(),
  })
  .strict()
  .refine((input) => Object.values(input).some((value) => value !== undefined), { message: 'At least one field must change' });

export const releaseGrantPutInputSchema = z
  .object({
    mode: ReleaseGrantSchema.shape.mode,
    leaseSeconds: z.number().int().optional(),
    releasesPerDay: z.number().int().positive().optional(),
  })
  .strict();

export const releaseProfilesListOutputSchema = releaseProfilePublicSchema.array();

export const releaseProfileGetOutputSchema = z.object({ profile: releaseProfilePublicSchema, releases: releaseSummarySchema.array() }).strict();

export const releaseProfileChangeOutputSchema = z.object({ profile: releaseProfilePublicSchema, warnings: releaseProfileWarningSchema.array() }).strict();

export const releaseGrantOutputSchema = z.object({ profile: releaseProfilePublicSchema, grant: releaseGrantPublicSchema }).strict();

export type ReleaseProfilePublic = z.output<typeof releaseProfilePublicSchema>;

export type ReleaseGrantPublic = z.output<typeof releaseGrantPublicSchema>;

export type ReleaseSummary = z.output<typeof releaseSummarySchema>;

export type ReleaseProfileCreateInput = z.output<typeof releaseProfileCreateInputSchema>;

export type ReleaseProfileUpdateInput = z.output<typeof releaseProfileUpdateInputSchema>;

export type ReleaseGrantPutInput = z.output<typeof releaseGrantPutInputSchema>;

export type ReleaseProfileGetOutput = z.output<typeof releaseProfileGetOutputSchema>;

export type ReleaseProfileChangeOutput = z.output<typeof releaseProfileChangeOutputSchema>;

export type ReleaseGrantOutput = z.output<typeof releaseGrantOutputSchema>;

const withoutNulText = z.string().refine((text) => !text.includes('\u0000'), 'no NUL character');

const releaseClaimInputSchema = z
  .object({
    freeArgs: withoutNulText.array(),
    hostname: withoutNulText,
    cwd: withoutNulText,
    cliVersion: withoutNulText,
    subcommand: ReleaseSubcommandSchema,
  })
  .strict();

const releaseEffectiveModeSchema = z.enum(['approval', 'lease']);

export const releasePublicSchema = SecretReleaseSchema.omit({ credentialId: true, profileId: true, secretId: true }).extend({
  credential: z.object({ id: uuidSchema, name: z.string().min(1).max(64) }).strict(),
  profile: z.object({ id: uuidSchema, name: secretSlugSchema }).strict(),
  secret: releaseProfileSecretSchema,
});

export const releaseDetailOutputSchema = z
  .object({
    release: releasePublicSchema,
    profile: z
      .object({
        description: z.string().max(500),
        target: ReleaseTargetSchema,
        command: ReleaseCommandSchema.nullable(),
        configVersion: z.number().int().positive(),
        deletedAt: z.iso.datetime().nullable(),
      })
      .strict(),
    secret: z.object({ releaseMode: SecretReleaseModeSchema, currentVersion: z.number().int().positive(), revoked: z.boolean() }).strict(),
    grant: z
      .object({
        mode: ReleaseGrantSchema.shape.mode,
        leaseSeconds: z.number().int().positive().nullable(),
        leaseUntil: z.iso.datetime().nullable(),
        leaseLive: z.boolean(),
      })
      .strict()
      .nullable(),
    effectiveMode: releaseEffectiveModeSchema.nullable(),
    leaseWouldOpen: z.object({ seconds: z.number().int().positive() }).strict().nullable(),
    bindingCurrent: z.boolean(),
  })
  .strict();

export const releasesListInputSchema = z
  .object({
    status: ReleaseStatusSchema.optional(),
    profile: uuidSchema.optional(),
    credential: uuidSchema.optional(),
  })
  .strict();

export const releasesListOutputSchema = releasePublicSchema.array();

export const releaseApproveInputSchema = z
  .object({
    expectedReleaseHash: z.string().min(1).max(128),
    openLease: z.boolean().optional(),
  })
  .strict();

export const releaseRequestInputSchema = z
  .object({
    profile: secretSlugSchema,
    claim: releaseClaimInputSchema,
    clientRef: z.string().min(1).max(64).optional(),
  })
  .strict();

export const releaseReportInputSchema = ReleaseReportSchema;

const releaseProfileAgentSchema = z
  .object({
    id: uuidSchema,
    name: secretSlugSchema,
    description: z.string().max(500),
    secret: z.object({ pool: secretSlugSchema, name: secretSlugSchema }).strict(),
    target: ReleaseTargetSchema,
    command: ReleaseCommandSchema.nullable(),
    grantMode: ReleaseGrantSchema.shape.mode,
    leaseUntil: z.iso.datetime().nullable(),
  })
  .strict();

export const registryReleasesOutputSchema = releaseProfileAgentSchema.array();

export const releaseAgentDetailOutputSchema = z.strictObject({ release: releasePublicSchema, profile: releaseProfileAgentSchema.nullable() });

export const releaseGetOutputSchema = z.union([releaseDetailOutputSchema, releaseAgentDetailOutputSchema]);

export const releaseCollectOutputSchema = z.strictObject({
  release: releasePublicSchema,
  profile: releaseProfileAgentSchema,
  secret: z.strictObject({ pool: secretSlugSchema, name: secretSlugSchema, version: z.number().int().positive() }),
  value: z.discriminatedUnion('kind', [
    z.strictObject({ kind: z.literal('token'), value: z.string() }),
    z.strictObject({ kind: z.literal('basic'), username: z.string(), password: z.string() }),
  ]),
  leaseUntil: z.iso.datetime().nullable(),
});

export type ReleasePublic = z.output<typeof releasePublicSchema>;

export type ReleaseDetailOutput = z.output<typeof releaseDetailOutputSchema>;

export type ReleasesListInput = z.output<typeof releasesListInputSchema>;

export type ReleaseApproveInput = z.output<typeof releaseApproveInputSchema>;

export type ReleaseRequestInput = z.output<typeof releaseRequestInputSchema>;

export type ReleaseReportInput = z.output<typeof releaseReportInputSchema>;

export type ReleaseProfileAgent = z.output<typeof releaseProfileAgentSchema>;

export type ReleaseAgentDetailOutput = z.output<typeof releaseAgentDetailOutputSchema>;

export type ReleaseGetOutput = z.output<typeof releaseGetOutputSchema>;

export type ReleaseCollectOutput = z.output<typeof releaseCollectOutputSchema>;
