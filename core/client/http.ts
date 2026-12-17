import type { z } from 'zod';

import {
  API_ROUTES,
  backupCreateOutputSchema,
  checkpointSchema,
  drillControlOutputSchema,
  type CheckpointExportInput,
  type AuditCheckpoint,
  type DrillControlInput,
  backupListOutputSchema,
  auditListInputSchema,
  auditListOutputSchema,
  auditVerifyOutputSchema,
  connectionCompleteOutputSchema,
  connectionProbeOutputSchema,
  connectionStartOutputSchema,
  connectionRevokeOutputSchema,
  connectionsListOutputSchema,
  credentialIssueOutputSchema,
  credentialRevokeOutputSchema,
  credentialsListOutputSchema,
  doctorOutputSchema,
  healthLiveOutputSchema,
  healthOutputSchema,
  ownerHealthOutputSchema,
  healthReadyOutputSchema,
  keysRotateOutputSchema,
  looseEnvelopeSchema,
  notificationTestOutputSchema,
  ownerInitOutputSchema,
  ownerSessionCreateOutputSchema,
  ownerSessionDeleteOutputSchema,
  ownerSessionsListOutputSchema,
  ownerSessionsRevokeAllOutputSchema,
  ownerTokenRotateOutputSchema,
  ownerWhoamiOutputSchema,
  operationGetOutputSchema,
  operationUndoOutputSchema,
  operationsCatalogOutputSchema,
  projectCancelOutputSchema,
  projectApproveOutputSchema,
  projectPreviewOutputSchema,
  projectCreateOutputSchema,
  projectGetOutputSchema,
  projectOperationProposeOutputSchema,
  projectRejectOutputSchema,
  projectSubmitOutputSchema,
  projectUndoOutputSchema,
  projectsListOutputSchema,
  readOperationOutputSchema,
  releaseGrantOutputSchema,
  releaseProfileChangeOutputSchema,
  releaseProfileGetOutputSchema,
  releaseProfilesListOutputSchema,
  registryReleasesOutputSchema,
  releaseCollectOutputSchema,
  releaseDetailOutputSchema,
  releaseGetOutputSchema,
  releasePublicSchema,
  releasesListInputSchema,
  releasesListOutputSchema,
  secretCreateOutputSchema,
  secretPoolDeleteOutputSchema,
  secretPoolPublicSchema,
  secretPoolsListOutputSchema,
  secretPublicSchema,
  secretRevokeOutputSchema,
  secretRollbackOutputSchema,
  secretProbeOutputSchema,
  secretRotateOutputSchema,
  canonicalAgentRequest,
  websocketUpgradeSchema,
  type WebsocketUpgradeInput,
  secretsAvailableOutputSchema,
  secretsListOutputSchema,
  secretUpdateOutputSchema,
  secretUsageInputSchema,
  secretUsageOutputSchema,
  type ConnectionCompleteInput,
  type ConnectionProbeInput,
  type ConnectionStartInput,
  type CredentialIssueInput,
  type HttpMethod,
  type KeysRotateInput,
  type OwnerInitInput,
  type OwnerSessionCreateInput,
  type ProjectCreateInput,
  type ProjectApproveInput,
  type ProjectOperationProposeInput,
  type ReadOperationInput,
  type ReleaseApproveInput,
  type ReleaseGrantPutInput,
  type ReleaseReportInput,
  type ReleaseRequestInput,
  type ReleasesListInput,
  type ReleaseProfileCreateInput,
  type ReleaseProfileUpdateInput,
  type OperationRetryInput,
  type AuditVerifyInput,
  type SecretCreateInput,
  type SecretPoolCreateInput,
  type SecretProbeInput,
  type SecretRotateInput,
  type SecretUpdateInput,
} from '#core/contract/index.js';
import { err, internal, ok, type AppError, type Result } from '#core/domain/index.js';

import { openEventStream } from './events.js';
import { gatewayError, isGatewayStatus, networkError } from './transport.js';

export interface ApiClientOptions {
  baseUrl: string;
  fetchImpl?: typeof fetch;
  redirect?: RequestRedirect;
  headers?: () => Record<string, string>;
  signAgentRequest?: ((canonical: string) => Promise<Record<string, string>>) | undefined;
}

interface SecretUsageQueryInput {
  cursor?: number | undefined;
  limit?: number | undefined;
}

const withId = (path: string, id: string): string => path.replace(':id', encodeURIComponent(id));

const withGrant = (path: string, profileId: string, credentialId: string): string =>
  withId(path, profileId).replace(':credentialId', encodeURIComponent(credentialId));

interface AuditListQueryInput {
  since?: string | undefined;
  cursor?: number | undefined;
  limit?: number | undefined;
}

const request = async <Schema extends z.ZodType>(
  options: ApiClientOptions,
  method: HttpMethod,
  path: string,
  outputSchema: Schema,
  body?: unknown,
  signal?: AbortSignal,
): Promise<Result<z.output<Schema>, AppError>> => {
  const fetchImpl = options.fetchImpl ?? fetch;
  let response: Response;
  try {
    const headers = options.headers?.();
    const requestHeaders = body === undefined ? headers : { ...headers, 'content-type': 'application/json' };
    response = await fetchImpl(`${options.baseUrl}${path}`, {
      method,
      credentials: 'same-origin',
      ...(options.redirect === undefined ? {} : { redirect: options.redirect }),
      ...(requestHeaders === undefined ? {} : { headers: requestHeaders }),
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
      signal: signal ?? null,
    });
  } catch {
    return err(networkError(path, options.baseUrl));
  }

  let payload: unknown;
  try {
    payload = await response.json();
  } catch {
    return err(isGatewayStatus(response.status) ? gatewayError(path, response.status, options.baseUrl) : internal(`Non-JSON response from ${path} (HTTP ${response.status})`));
  }

  const envelope = looseEnvelopeSchema.safeParse(payload);
  if (!envelope.success) {
    return err(isGatewayStatus(response.status) ? gatewayError(path, response.status, options.baseUrl) : internal(`Response from ${path} does not match the contract envelope`));
  }
  if (!envelope.data.ok) return err(envelope.data.error);

  const data = outputSchema.safeParse(envelope.data.data);
  if (!data.success) return err(internal(`Response data from ${path} does not match the contract`));
  return ok(data.data);
};

const queryString = (input: Record<string, string | number | undefined>): string => {
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(input)) {
    if (value !== undefined) params.set(key, String(value));
  }
  const query = params.toString();
  return query.length === 0 ? '' : `?${query}`;
};

export const createApiClient = (options: ApiClientOptions) => ({
  websocketUpgrade: async (input: WebsocketUpgradeInput): Promise<{ url: string; headers: Record<string, string> }> => {
    const target = websocketUpgradeSchema.parse(input);
    const url = new URL(`${options.baseUrl.replace(/\/+$/u, '')}${API_ROUTES.websocket.path}${queryString(target)}`);
    url.protocol = url.protocol === 'https:' ? 'wss:' : 'ws:';
    const { method, path } = API_ROUTES.websocket;
    const proof = await options.signAgentRequest?.(canonicalAgentRequest({ method, path, parameters: target }));
    return { url: url.href, headers: { ...proof, ...options.headers?.() } };
  },
  health: (signal?: AbortSignal) =>
    request(options, API_ROUTES.health.method, API_ROUTES.health.path, healthOutputSchema, undefined, signal),
  ownerHealth: (signal?: AbortSignal) =>
    request(options, API_ROUTES.ownerHealth.method, API_ROUTES.ownerHealth.path, ownerHealthOutputSchema, undefined, signal),
  healthLive: (signal?: AbortSignal) =>
    request(options, API_ROUTES.healthLive.method, API_ROUTES.healthLive.path, healthLiveOutputSchema, undefined, signal),
  healthReady: (signal?: AbortSignal) =>
    request(options, API_ROUTES.healthReady.method, API_ROUTES.healthReady.path, healthReadyOutputSchema, undefined, signal),
  operationsCatalog: (signal?: AbortSignal) =>
    request(
      options,
      API_ROUTES.operationsCatalog.method,
      API_ROUTES.operationsCatalog.path,
      operationsCatalogOutputSchema,
      undefined,
      signal,
    ),
  projectsList: (signal?: AbortSignal) =>
    request(options, API_ROUTES.projectsList.method, API_ROUTES.projectsList.path, projectsListOutputSchema, undefined, signal),
  read: (input: ReadOperationInput, signal?: AbortSignal) =>
    request(options, API_ROUTES.read.method, API_ROUTES.read.path, readOperationOutputSchema, input, signal),
  projectCreate: (input: ProjectCreateInput, signal?: AbortSignal) =>
    request(options, API_ROUTES.projectCreate.method, API_ROUTES.projectCreate.path, projectCreateOutputSchema, input, signal),
  projectGet: (id: string, signal?: AbortSignal) =>
    request(
      options,
      API_ROUTES.projectGet.method,
      API_ROUTES.projectGet.path.replace(':id', encodeURIComponent(id)),
      projectGetOutputSchema,
      undefined,
      signal,
    ),
  projectOperationPropose: (id: string, input: ProjectOperationProposeInput, signal?: AbortSignal) =>
    request(
      options,
      API_ROUTES.projectOperationPropose.method,
      API_ROUTES.projectOperationPropose.path.replace(':id', encodeURIComponent(id)),
      projectOperationProposeOutputSchema,
      input,
      signal,
    ),
  projectSubmit: (id: string, signal?: AbortSignal) =>
    request(
      options,
      API_ROUTES.projectSubmit.method,
      API_ROUTES.projectSubmit.path.replace(':id', encodeURIComponent(id)),
      projectSubmitOutputSchema,
      undefined,
      signal,
    ),
  projectPreview: (id: string, signal?: AbortSignal) =>
    request(
      options,
      API_ROUTES.projectPreview.method,
      API_ROUTES.projectPreview.path.replace(':id', encodeURIComponent(id)),
      projectPreviewOutputSchema,
      undefined,
      signal,
    ),
  projectApprove: (id: string, input: ProjectApproveInput, signal?: AbortSignal) =>
    request(
      options,
      API_ROUTES.projectApprove.method,
      API_ROUTES.projectApprove.path.replace(':id', encodeURIComponent(id)),
      projectApproveOutputSchema,
      input,
      signal,
    ),
  projectReject: (id: string, signal?: AbortSignal) =>
    request(
      options,
      API_ROUTES.projectReject.method,
      API_ROUTES.projectReject.path.replace(':id', encodeURIComponent(id)),
      projectRejectOutputSchema,
      undefined,
      signal,
    ),
  projectCancel: (id: string, signal?: AbortSignal) =>
    request(
      options,
      API_ROUTES.projectCancel.method,
      API_ROUTES.projectCancel.path.replace(':id', encodeURIComponent(id)),
      projectCancelOutputSchema,
      undefined,
      signal,
    ),
  projectUndo: (id: string, signal?: AbortSignal) =>
    request(
      options,
      API_ROUTES.projectUndo.method,
      API_ROUTES.projectUndo.path.replace(':id', encodeURIComponent(id)),
      projectUndoOutputSchema,
      undefined,
      signal,
    ),
  operationGet: (id: string, signal?: AbortSignal) =>
    request(
      options,
      API_ROUTES.operationGet.method,
      API_ROUTES.operationGet.path.replace(':id', encodeURIComponent(id)),
      operationGetOutputSchema,
      undefined,
      signal,
    ),
  operationUndo: (id: string, signal?: AbortSignal) =>
    request(
      options,
      API_ROUTES.operationUndo.method,
      API_ROUTES.operationUndo.path.replace(':id', encodeURIComponent(id)),
      operationUndoOutputSchema,
      undefined,
      signal,
    ),
  operationRetry: (id: string, input: OperationRetryInput, signal?: AbortSignal) =>
    request(
      options,
      API_ROUTES.operationRetry.method,
      API_ROUTES.operationRetry.path.replace(':id', encodeURIComponent(id)),
      operationGetOutputSchema,
      input,
      signal,
    ),
  credentialsList: (signal?: AbortSignal) =>
    request(
      options,
      API_ROUTES.credentialsList.method,
      API_ROUTES.credentialsList.path,
      credentialsListOutputSchema,
      undefined,
      signal,
    ),
  credentialIssue: (input: CredentialIssueInput, signal?: AbortSignal) =>
    request(
      options,
      API_ROUTES.credentialIssue.method,
      API_ROUTES.credentialIssue.path,
      credentialIssueOutputSchema,
      input,
      signal,
    ),
  credentialRevoke: (id: string, signal?: AbortSignal) =>
    request(
      options,
      API_ROUTES.credentialRevoke.method,
      API_ROUTES.credentialRevoke.path.replace(':id', encodeURIComponent(id)),
      credentialRevokeOutputSchema,
      undefined,
      signal,
    ),
  connectionStart: (input: ConnectionStartInput, signal?: AbortSignal) =>
    request(
      options,
      API_ROUTES.connectionStart.method,
      API_ROUTES.connectionStart.path,
      connectionStartOutputSchema,
      input,
      signal,
    ),
  connectionsList: (signal?: AbortSignal) =>
    request(
      options,
      API_ROUTES.connectionsList.method,
      API_ROUTES.connectionsList.path,
      connectionsListOutputSchema,
      undefined,
      signal,
    ),
  connectionComplete: (pendingId: string, input: ConnectionCompleteInput, signal?: AbortSignal) =>
    request(
      options,
      API_ROUTES.connectionComplete.method,
      API_ROUTES.connectionComplete.path.replace(':pendingId', encodeURIComponent(pendingId)),
      connectionCompleteOutputSchema,
      input,
      signal,
    ),
  connectionRevoke: (id: string, signal?: AbortSignal) =>
    request(
      options,
      API_ROUTES.connectionRevoke.method,
      API_ROUTES.connectionRevoke.path.replace(':id', encodeURIComponent(id)),
      connectionRevokeOutputSchema,
      undefined,
      signal,
    ),
  connectionProbe: (input: ConnectionProbeInput, signal?: AbortSignal) =>
    request(
      options,
      API_ROUTES.connectionProbe.method,
      API_ROUTES.connectionProbe.path,
      connectionProbeOutputSchema,
      input,
      signal,
    ),
  connectionReconnect: (id: string, signal?: AbortSignal) =>
    request(
      options,
      API_ROUTES.connectionReconnect.method,
      API_ROUTES.connectionReconnect.path.replace(':id', encodeURIComponent(id)),
      connectionStartOutputSchema,
      undefined,
      signal,
    ),
  auditList: (input: AuditListQueryInput = {}, signal?: AbortSignal) => {
    const parsed = auditListInputSchema.partial().parse(input);
    return request(
      options,
      API_ROUTES.auditList.method,
      `${API_ROUTES.auditList.path}${queryString(parsed)}`,
      auditListOutputSchema,
      undefined,
      signal,
    );
  },
  auditVerify: (input: AuditVerifyInput = {}, signal?: AbortSignal) =>
    request(options, API_ROUTES.auditVerify.method, API_ROUTES.auditVerify.path, auditVerifyOutputSchema, input, signal),
  keysRotate: (input: KeysRotateInput, signal?: AbortSignal) =>
    request(options, API_ROUTES.keysRotate.method, API_ROUTES.keysRotate.path, keysRotateOutputSchema, input, signal),
  ownerInit: (input: OwnerInitInput, signal?: AbortSignal) =>
    request(options, API_ROUTES.ownerInit.method, API_ROUTES.ownerInit.path, ownerInitOutputSchema, input, signal),
  ownerSessionCreate: (input: OwnerSessionCreateInput, signal?: AbortSignal) =>
    request(
      options,
      API_ROUTES.ownerSessionCreate.method,
      API_ROUTES.ownerSessionCreate.path,
      ownerSessionCreateOutputSchema,
      input,
      signal,
    ),
  ownerSessionDelete: (signal?: AbortSignal) =>
    request(
      options,
      API_ROUTES.ownerSessionCurrentDelete.method,
      API_ROUTES.ownerSessionCurrentDelete.path,
      ownerSessionDeleteOutputSchema,
      undefined,
      signal,
    ),
  ownerSessionsList: (signal?: AbortSignal) =>
    request(
      options,
      API_ROUTES.ownerSessionsList.method,
      API_ROUTES.ownerSessionsList.path,
      ownerSessionsListOutputSchema,
      undefined,
      signal,
    ),
  ownerSessionsRevokeAll: (signal?: AbortSignal) =>
    request(
      options,
      API_ROUTES.ownerSessionsRevokeAll.method,
      API_ROUTES.ownerSessionsRevokeAll.path,
      ownerSessionsRevokeAllOutputSchema,
      undefined,
      signal,
    ),
  ownerTokenRotate: (signal?: AbortSignal) =>
    request(
      options,
      API_ROUTES.ownerTokenRotate.method,
      API_ROUTES.ownerTokenRotate.path,
      ownerTokenRotateOutputSchema,
      undefined,
      signal,
    ),
  ownerWhoami: (signal?: AbortSignal) =>
    request(options, API_ROUTES.ownerWhoami.method, API_ROUTES.ownerWhoami.path, ownerWhoamiOutputSchema, undefined, signal),
  ownerDoctor: (signal?: AbortSignal) =>
    request(options, API_ROUTES.ownerDoctor.method, API_ROUTES.ownerDoctor.path, doctorOutputSchema, undefined, signal),
  backupCheckpoint: (input: CheckpointExportInput, signal?: AbortSignal) =>
    request(options, API_ROUTES.ownerBackupCheckpoint.method, API_ROUTES.ownerBackupCheckpoint.path, checkpointSchema, input, signal),
  verifyCheckpoint: (input: AuditCheckpoint, signal?: AbortSignal) =>
    request(options, API_ROUTES.ownerCheckpointVerify.method, API_ROUTES.ownerCheckpointVerify.path, auditVerifyOutputSchema, input, signal),
  checkDrillControl: (input: DrillControlInput, signal?: AbortSignal) =>
    request(options, API_ROUTES.ownerDrillCheck.method, API_ROUTES.ownerDrillCheck.path, drillControlOutputSchema, input, signal),
  backupCreate: (signal?: AbortSignal) =>
    request(options, API_ROUTES.ownerBackupCreate.method, API_ROUTES.ownerBackupCreate.path, backupCreateOutputSchema, undefined, signal),
  backupsList: (signal?: AbortSignal) =>
    request(options, API_ROUTES.ownerBackupsList.method, API_ROUTES.ownerBackupsList.path, backupListOutputSchema, undefined, signal),
  secretPoolsList: (signal?: AbortSignal) =>
    request(options, API_ROUTES.secretPoolsList.method, API_ROUTES.secretPoolsList.path, secretPoolsListOutputSchema, undefined, signal),
  secretPoolCreate: (input: SecretPoolCreateInput, signal?: AbortSignal) =>
    request(options, API_ROUTES.secretPoolCreate.method, API_ROUTES.secretPoolCreate.path, secretPoolPublicSchema, input, signal),
  secretPoolDelete: (id: string, signal?: AbortSignal) =>
    request(
      options,
      API_ROUTES.secretPoolDelete.method,
      withId(API_ROUTES.secretPoolDelete.path, id),
      secretPoolDeleteOutputSchema,
      undefined,
      signal,
    ),
  secretsList: (signal?: AbortSignal) =>
    request(options, API_ROUTES.secretsList.method, API_ROUTES.secretsList.path, secretsListOutputSchema, undefined, signal),
  secretCreate: (input: SecretCreateInput, signal?: AbortSignal) =>
    request(options, API_ROUTES.secretCreate.method, API_ROUTES.secretCreate.path, secretCreateOutputSchema, input, signal),
  secretGet: (id: string, signal?: AbortSignal) =>
    request(options, API_ROUTES.secretGet.method, withId(API_ROUTES.secretGet.path, id), secretPublicSchema, undefined, signal),
  secretUpdate: (id: string, input: SecretUpdateInput, signal?: AbortSignal) =>
    request(options, API_ROUTES.secretUpdate.method, withId(API_ROUTES.secretUpdate.path, id), secretUpdateOutputSchema, input, signal),
  secretRotate: (id: string, input: SecretRotateInput, signal?: AbortSignal) =>
    request(options, API_ROUTES.secretRotate.method, withId(API_ROUTES.secretRotate.path, id), secretRotateOutputSchema, input, signal),
  secretRollback: (id: string, signal?: AbortSignal) =>
    request(
      options,
      API_ROUTES.secretRollback.method,
      withId(API_ROUTES.secretRollback.path, id),
      secretRollbackOutputSchema,
      undefined,
      signal,
    ),
  secretRevoke: (id: string, signal?: AbortSignal) =>
    request(options, API_ROUTES.secretRevoke.method, withId(API_ROUTES.secretRevoke.path, id), secretRevokeOutputSchema, undefined, signal),
  secretUsage: (id: string, input: SecretUsageQueryInput = {}, signal?: AbortSignal) =>
    request(
      options,
      API_ROUTES.secretUsage.method,
      `${withId(API_ROUTES.secretUsage.path, id)}${queryString(secretUsageInputSchema.partial().parse(input))}`,
      secretUsageOutputSchema,
      undefined,
      signal,
    ),
  secretProbe: (id: string, input: SecretProbeInput, signal?: AbortSignal) =>
    request(options, API_ROUTES.secretProbe.method, withId(API_ROUTES.secretProbe.path, id), secretProbeOutputSchema, input, signal),
  secretsAvailable: (signal?: AbortSignal) =>
    request(options, API_ROUTES.registrySecrets.method, API_ROUTES.registrySecrets.path, secretsAvailableOutputSchema, undefined, signal),
  releaseProfilesList: (signal?: AbortSignal) =>
    request(options, API_ROUTES.releaseProfilesList.method, API_ROUTES.releaseProfilesList.path, releaseProfilesListOutputSchema, undefined, signal),
  releaseProfileCreate: (input: ReleaseProfileCreateInput, signal?: AbortSignal) =>
    request(options, API_ROUTES.releaseProfileCreate.method, API_ROUTES.releaseProfileCreate.path, releaseProfileChangeOutputSchema, input, signal),
  releaseProfileGet: (id: string, signal?: AbortSignal) =>
    request(options, API_ROUTES.releaseProfileGet.method, withId(API_ROUTES.releaseProfileGet.path, id), releaseProfileGetOutputSchema, undefined, signal),
  releaseProfileUpdate: (id: string, input: ReleaseProfileUpdateInput, signal?: AbortSignal) =>
    request(options, API_ROUTES.releaseProfileUpdate.method, withId(API_ROUTES.releaseProfileUpdate.path, id), releaseProfileChangeOutputSchema, input, signal),
  releaseProfileDelete: (id: string, signal?: AbortSignal) =>
    request(options, API_ROUTES.releaseProfileDelete.method, withId(API_ROUTES.releaseProfileDelete.path, id), releaseProfileChangeOutputSchema, undefined, signal),
  releaseGrantPut: (profileId: string, credentialId: string, input: ReleaseGrantPutInput, signal?: AbortSignal) =>
    request(options, API_ROUTES.releaseGrantPut.method, withGrant(API_ROUTES.releaseGrantPut.path, profileId, credentialId), releaseGrantOutputSchema, input, signal),
  releaseGrantDelete: (profileId: string, credentialId: string, signal?: AbortSignal) =>
    request(
      options,
      API_ROUTES.releaseGrantDelete.method,
      withGrant(API_ROUTES.releaseGrantDelete.path, profileId, credentialId),
      releaseGrantOutputSchema,
      undefined,
      signal,
    ),
  releaseGrantEndLease: (profileId: string, credentialId: string, signal?: AbortSignal) =>
    request(
      options,
      API_ROUTES.releaseGrantEndLease.method,
      withGrant(API_ROUTES.releaseGrantEndLease.path, profileId, credentialId),
      releaseGrantOutputSchema,
      undefined,
      signal,
    ),
  releasesList: (input: Partial<ReleasesListInput> = {}, signal?: AbortSignal) =>
    request(
      options,
      API_ROUTES.releasesList.method,
      `${API_ROUTES.releasesList.path}${queryString(releasesListInputSchema.parse(input))}`,
      releasesListOutputSchema,
      undefined,
      signal,
    ),
  releaseGet: (id: string, signal?: AbortSignal) =>
    request(options, API_ROUTES.releaseGet.method, withId(API_ROUTES.releaseGet.path, id), releaseDetailOutputSchema, undefined, signal),
  releaseStatus: (id: string, signal?: AbortSignal) =>
    request(options, API_ROUTES.releaseGet.method, withId(API_ROUTES.releaseGet.path, id), releaseGetOutputSchema, undefined, signal),
  releaseApprove: (id: string, input: ReleaseApproveInput, signal?: AbortSignal) =>
    request(options, API_ROUTES.releaseApprove.method, withId(API_ROUTES.releaseApprove.path, id), releaseDetailOutputSchema, input, signal),
  releaseReject: (id: string, signal?: AbortSignal) =>
    request(options, API_ROUTES.releaseReject.method, withId(API_ROUTES.releaseReject.path, id), releasePublicSchema, undefined, signal),
  releaseCancel: (id: string, signal?: AbortSignal) =>
    request(options, API_ROUTES.releaseCancel.method, withId(API_ROUTES.releaseCancel.path, id), releasePublicSchema, undefined, signal),
  registryReleases: (signal?: AbortSignal) =>
    request(options, API_ROUTES.registryReleases.method, API_ROUTES.registryReleases.path, registryReleasesOutputSchema, undefined, signal),
  releaseRequest: (input: ReleaseRequestInput, signal?: AbortSignal) =>
    request(options, API_ROUTES.releaseRequest.method, API_ROUTES.releaseRequest.path, releasePublicSchema, input, signal),
  releaseCollect: (id: string, signal?: AbortSignal) =>
    request(options, API_ROUTES.releaseCollect.method, withId(API_ROUTES.releaseCollect.path, id), releaseCollectOutputSchema, undefined, signal),
  releaseReport: (id: string, input: ReleaseReportInput, signal?: AbortSignal) =>
    request(options, API_ROUTES.releaseReport.method, withId(API_ROUTES.releaseReport.path, id), releasePublicSchema, input, signal),
  notificationTest: (signal?: AbortSignal) =>
    request(
      options,
      API_ROUTES.ownerNotificationsTest.method,
      API_ROUTES.ownerNotificationsTest.path,
      notificationTestOutputSchema,
      undefined,
      signal,
    ),
  agentEvents: (signal?: AbortSignal) => openEventStream(options, API_ROUTES.agentEvents.path, signal),
  ownerEvents: (signal?: AbortSignal) => openEventStream(options, API_ROUTES.ownerEvents.path, signal),
});
