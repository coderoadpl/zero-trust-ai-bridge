import { z } from 'zod';

import type { createApiClient } from '#core/client/index.js';
import type { ProjectGetOutput, ProjectOperationProposeOutput } from '#core/contract/index.js';
import {
  appError,
  conflict,
  err,
  hostRulePort,
  ok,
  schemeDefaultPort,
  validation,
  type AppError,
  type JsonObject,
  type JsonValue,
  type Result,
  type SecretHostRule,
} from '#core/domain/index.js';

import { ownerWaitLine } from './live-waits.js';
import { escaped, table } from './output.js';

type ApiClient = ReturnType<typeof createApiClient>;

export interface CallDestination {
  pool: string;
  secret: string;
  scheme: SecretHostRule['scheme'];
  host: string;
  port?: number;
}

export interface CallOptions {
  destination: CallDestination;
  ref: string;
  project?: string | undefined;
  clientRef?: string | undefined;
  note?: string | undefined;
  wait: boolean;
  waitTimeoutSeconds: number;
  failHttp: boolean;
}

export interface CallIo {
  waitForProject: WaitForProject;
  notice: (line: string) => void;
}

interface CallPending {
  status: string;
  awaiting: 'owner' | null;
  projectId: string;
  operationId: string;
}

interface CallExecuted {
  status: 'executed';
  projectId: string;
  operationId: string;
  result: JsonValue | null;
}

export type CallOutput = ProjectOperationProposeOutput | CallPending | CallExecuted;

type WaitForProject = (api: ApiClient, id: string, timeoutSeconds: number) => Promise<Result<ProjectGetOutput, AppError>>;

const upstreamSchema = z.looseObject({
  response: z.looseObject({
    status: z.number(),
    headers: z.record(z.string(), z.string()),
    body: z.union([z.looseObject({ encoding: z.literal('json'), value: z.unknown() }), z.looseObject({ encoding: z.literal('text'), value: z.string() })]).nullable(),
    bodyOmitted: z.looseObject({ reason: z.string(), bytesRead: z.number() }).nullable(),
  }),
});

const awaitingOwnerSchema = z.looseObject({ awaiting: z.literal('owner') });

const detailsObject = (details: unknown): Record<string, unknown> => z.record(z.string(), z.unknown()).safeParse(details).data ?? {};

const withCall = (error: AppError, projectId: string, operationId: string): AppError =>
  appError(error.code, error.message, { ...detailsObject(error.details), projectId, operationId });

const proposedId = (proposed: ProjectOperationProposeOutput): string => proposed.records[0]?.id ?? '';

const draftProject = async (api: ApiClient, ref: string, note: string | undefined): Promise<Result<string, AppError>> => {
  const created = await api.projectCreate({ name: `ztab call ${ref}`.slice(0, 120), ...(note === undefined ? {} : { note }) });
  return created.ok ? ok(created.value.project.id) : created;
};

const abandon = async <Output>(api: ApiClient, projectId: string, refusal: Result<Output, AppError>): Promise<Result<Output, AppError>> => {
  await api.projectCancel(projectId);
  return refusal;
};

const settled = (waited: ProjectGetOutput, operationId: string, failHttp: boolean): Result<CallOutput, AppError> => {
  const projectId = waited.project.id;
  const operation = waited.operations.find((item) => item.id === operationId);
  const notExecuted = (status: string): AppError => conflict('The call did not execute', { reason: 'not_executed', status, projectId, operationId });
  if (operation === undefined) return err(notExecuted(waited.project.status));
  if (operation.status !== 'executed') return err(operation.error === null ? notExecuted(operation.status) : withCall(operation.error, projectId, operationId));
  const status = upstreamSchema.safeParse(operation.result).data?.response.status;
  if (failHttp && status !== undefined && status >= 400) {
    return err(
      appError('provider_error', `The upstream answered ${String(status)}`, { reason: 'upstream_status', status, projectId, operationId, result: operation.result }),
    );
  }
  return ok({ status: 'executed', projectId, operationId, result: operation.result });
};

const awaited = async (
  api: ApiClient,
  pending: CallPending,
  options: CallOptions,
  io: CallIo,
): Promise<Result<CallOutput, AppError>> => {
  if (pending.awaiting === 'owner') io.notice(ownerWaitLine('project', pending.projectId));
  const waited = await io.waitForProject(api, pending.projectId, options.waitTimeoutSeconds);
  if (waited.ok) return settled(waited.value, pending.operationId, options.failHttp);
  if (waited.error.code === 'conflict' && awaitingOwnerSchema.safeParse(waited.error.details).success) {
    return ok({ ...pending, status: 'submitted', awaiting: 'owner' });
  }
  return waited;
};

// why: http.request carries no scheme and the server reads an absent port as the rule's own default, so a typed scheme the rules lack would go out under the other one
const schemeAllowed = async (api: ApiClient, destination: CallDestination): Promise<Result<void, AppError>> => {
  const listed = await api.secretsAvailable();
  if (!listed.ok) return listed;
  const rules = listed.value.find((item) => item.pool === destination.pool && item.name === destination.secret)?.hosts ?? [];
  const hostRules = rules.filter((rule) => rule.host === destination.host);
  if (hostRules.length === 0) return ok(undefined);
  const port = destination.port ?? schemeDefaultPort(destination.scheme);
  return hostRules.some((rule) => rule.scheme === destination.scheme && hostRulePort(rule) === port)
    ? ok(undefined)
    : err(
        validation(`No host rule of ${destination.pool}/${destination.secret} allows ${destination.scheme} on ${destination.host}:${String(port)}`, {
          reason: 'scheme_mismatch',
        }),
      );
};

export const runCall = async (
  api: ApiClient,
  input: JsonObject,
  options: CallOptions,
  io: CallIo,
): Promise<Result<CallOutput, AppError>> => {
  const allowed = await schemeAllowed(api, options.destination);
  if (!allowed.ok) return allowed;
  const item = { operationId: 'http.request', input, ...(options.clientRef === undefined ? {} : { clientRef: options.clientRef }) };
  if (options.project !== undefined) return api.projectOperationPropose(options.project, item);
  const projectId = await draftProject(api, options.ref, options.note);
  if (!projectId.ok) return projectId;
  const proposed = await api.projectOperationPropose(projectId.value, item);
  if (!proposed.ok) return abandon(api, projectId.value, proposed);
  const submitted = await api.projectSubmit(projectId.value);
  if (!submitted.ok) return abandon(api, projectId.value, submitted);
  const pending: CallPending = {
    status: submitted.value.project.status,
    awaiting: submitted.value.awaiting ?? null,
    projectId: projectId.value,
    operationId: proposedId(proposed.value),
  };
  return options.wait ? awaited(api, pending, options, io) : ok(pending);
};

const bodyText = (body: z.output<typeof upstreamSchema>['response']['body']): string => {
  if (body === null) return '';
  return body.encoding === 'json' ? JSON.stringify(body.value, null, 2) : body.value;
};

const responseText = (result: JsonValue | null): string => {
  const parsed = upstreamSchema.safeParse(result);
  if (!parsed.success) return escaped(JSON.stringify(result, null, 2));
  const { response } = parsed.data;
  return [
    `status ${String(response.status)}`,
    ...Object.entries(response.headers).map(([name, value]) => `${name}: ${value}`),
    ...(response.bodyOmitted === null ? [] : [`body omitted: ${response.bodyOmitted.reason}`]),
    '',
    bodyText(response.body),
  ]
    .map(escaped)
    .join('\n');
};

export const callHuman = (output: CallOutput): string => {
  if ('records' in output) return table([['records', String(output.records.length)], ['created', String(output.created)]]);
  if ('result' in output) return responseText(output.result);
  return table([
    ['project', output.projectId],
    ['operation', output.operationId],
    ['status', output.status],
    ...(output.awaiting === 'owner' ? [['awaiting', 'owner'] as const] : []),
  ]);
};
