import { createHash } from 'node:crypto';

import { z } from 'zod';

import {
  appError,
  approvalRequired,
  canonicalize,
  err,
  forbidden,
  jsonValueSchema,
  ok,
  staleTarget,
  validation,
  type AppError,
  type JsonObject,
  type JsonValue,
  type OperationPreview,
  type PreviewBlock,
  type Result,
  type UntrustedText,
} from '#core/domain/index.js';
import { httpRequestMeta, type HttpRequestInput } from '#core/domain/operations/http/index.js';
import {
  secretsCustodyHandlers,
  type EgressCall,
  type OperationHandlers,
  type SecretsOperationDescriptor,
  type SecretsProviderCtx,
  type SecretState,
} from '#core/server/index.js';

import { prepareRequest, type PreparedHttpRequest } from './prepare-request.js';

export interface HttpOperationLimits {
  maxRequestBytes: number;
  maxPreviewChars: number;
}

interface ResolvedSecret {
  pool: string;
  state: SecretState;
}

interface ResolvedRequest extends ResolvedSecret {
  input: HttpRequestInput;
  prepared: PreparedHttpRequest;
}

const anchorSchema = z.strictObject({
  secretId: z.string(),
  poolId: z.string(),
  configVersion: z.number(),
  placementKind: z.string(),
  hostRule: z.strictObject({ host: z.string(), port: z.number(), scheme: z.string() }),
});

type Anchor = z.output<typeof anchorSchema>;

const selectorSchema = z.looseObject({ pool: z.string(), secret: z.string(), host: z.string(), port: z.number().optional() });

const resultSchema = z.looseObject({
  response: z.looseObject({
    status: z.number(),
    headers: z.record(z.string(), z.string()),
    body: z.union([z.looseObject({ encoding: z.literal('json'), value: jsonValueSchema }), z.looseObject({ encoding: z.literal('text'), value: z.string() })]).nullable(),
    bodyOmitted: z.looseObject({ reason: z.string(), bytesRead: z.number() }).nullable(),
    scrubbed: z.number(),
  }),
});

const detailsObject = (details: unknown): Record<string, unknown> =>
  typeof details === 'object' && details !== null && !Array.isArray(details) ? Object.fromEntries(Object.entries(details)) : {};

const notSent = (error: AppError): AppError => appError(error.code, error.message, { ...detailsObject(error.details), requestSent: false });

const secretNotFound = (): AppError => appError('not_found', 'Secret not found', { reason: 'secret_not_found' });

const parsedInput = (raw: JsonObject): Result<HttpRequestInput, AppError> => {
  const parsed = httpRequestMeta.input.safeParse(raw);
  return parsed.success ? ok(parsed.data) : err(validation('Invalid http.request input', { reason: 'input_invalid' }));
};

const usableSecret = async (ctx: SecretsProviderCtx, input: Pick<HttpRequestInput, 'pool' | 'secret'>): Promise<Result<ResolvedSecret, AppError>> => {
  const pool = await ctx.secrets.findPoolByName(input.pool);
  const state = pool === null ? null : await ctx.secrets.findByName({ poolId: pool.id, name: input.secret });
  if (pool === null || state === null) return err(secretNotFound());
  if (state.secret.revokedAt !== null) return err(forbidden('Secret is revoked', { reason: 'secret_revoked' }));
  const current = state.versions.find((version) => version.version === state.secret.currentVersion);
  if (current === undefined || current.destroyedAt !== null) {
    return err(forbidden('Secret has no usable version', { reason: 'secret_no_usable_version' }));
  }
  return ok({ pool: pool.name, state });
};

const resolvedRequest = async (ctx: SecretsProviderCtx, raw: JsonObject, limits: HttpOperationLimits): Promise<Result<ResolvedRequest, AppError>> => {
  const input = parsedInput(raw);
  if (!input.ok) return input;
  const secret = await usableSecret(ctx, input.value);
  if (!secret.ok) return secret;
  const prepared = prepareRequest(raw, { pool: secret.value.pool, secret: secret.value.state.secret }, { maxRequestBytes: limits.maxRequestBytes });
  return prepared.ok ? ok({ ...secret.value, input: input.value, prepared: prepared.value }) : prepared;
};

const anchorOf = (resolved: ResolvedRequest): Anchor => ({
  secretId: resolved.state.secret.id,
  poolId: resolved.state.secret.poolId,
  configVersion: resolved.state.secret.configVersion,
  placementKind: resolved.state.secret.placement.kind,
  hostRule: { host: resolved.prepared.request.host, port: resolved.prepared.request.port, scheme: resolved.prepared.request.scheme },
});

const sha256Hex = (value: string): string => createHash('sha256').update(value, 'utf8').digest('hex');

const capped = (value: string, maxChars: number): string =>
  value.length <= maxChars
    ? value
    : `${value.slice(0, maxChars)}\n[truncated: showing ${String(maxChars)} of ${String(value.length)} characters, sha256 ${sha256Hex(value)}]`;

const pairLines = (pairs: readonly (readonly [string, string])[], separator: string): string => pairs.map(([name, value]) => `${name}${separator}${value}`).join('\n');

const bodyText = (body: NonNullable<HttpRequestInput['body']>): string => {
  if (body.kind === 'json') return JSON.stringify(body.value, null, 2);
  if (body.kind === 'text') return body.value;
  return pairLines(body.fields, '=');
};

const untrustedRequest = (input: HttpRequestInput, maxChars: number): UntrustedText[] => [
  { label: 'Path', value: capped(input.path, maxChars) },
  ...(input.query === undefined || input.query.length === 0 ? [] : [{ label: 'Query', value: capped(pairLines(input.query, '='), maxChars) }]),
  ...(input.headers === undefined || Object.keys(input.headers).length === 0
    ? []
    : [{ label: 'Headers', value: capped(pairLines(Object.entries(input.headers), ': '), maxChars) }]),
  ...(input.body === undefined ? [] : [{ label: 'Body', value: capped(bodyText(input.body), maxChars) }]),
];

const transportWarnings = (resolved: ResolvedRequest): PreviewBlock[] => [
  ...(resolved.prepared.request.scheme === 'http' ? [{ kind: 'text' as const, label: 'Warning', value: 'this host rule uses http: the value travels without TLS' }] : []),
  ...(resolved.state.secret.placement.kind === 'query'
    ? [{ kind: 'text' as const, label: 'Warning', value: "query placement: the value lands in the provider's URL logs" }]
    : []),
];

const requestPreview = (resolved: ResolvedRequest, maxChars: number): OperationPreview => {
  const { secret } = resolved.state;
  const { request } = resolved.prepared;
  const secretName = `${resolved.pool}/${secret.name}`;
  const hostId = `${request.host}:${String(request.port)}`;
  return {
    block: {
      kind: 'group',
      blocks: [
        {
          kind: 'resource',
          role: 'Secret',
          provider: httpRequestMeta.provider,
          id: secretName,
          title: secretName,
          meta: {
            placement: secret.placement.kind,
            currentVersion: String(secret.currentVersion),
            approvalPolicy: secret.approvalPolicy,
            configVersion: String(secret.configVersion),
          },
        },
        { kind: 'resource', role: 'Host', provider: httpRequestMeta.provider, id: hostId, title: hostId, meta: { scheme: request.scheme } },
        { kind: 'text', label: 'Method', value: request.method },
        { kind: 'count', label: 'request body bytes', value: resolved.prepared.bodyBytes },
        ...transportWarnings(resolved),
      ],
    },
    untrusted: untrustedRequest(resolved.input, maxChars),
  };
};

const responseBodyText = (body: z.output<typeof resultSchema>['response']['body']): string | null => {
  if (body === null) return null;
  return body.encoding === 'json' ? JSON.stringify(body.value, null, 2) : body.value;
};

const resultPreview = (result: JsonValue, maxChars: number): Result<OperationPreview, AppError> => {
  const parsed = resultSchema.safeParse(result);
  if (!parsed.success) return err(validation('Result does not have the http.request shape'));
  const { response } = parsed.data;
  const body = responseBodyText(response.body);
  const headers = Object.entries(response.headers);
  return ok({
    block: {
      kind: 'group',
      blocks: [
        { kind: 'text', label: 'Status', value: String(response.status) },
        { kind: 'count', label: 'scrubbed', value: response.scrubbed },
        ...(response.bodyOmitted === null
          ? []
          : [{ kind: 'text' as const, label: 'Body omitted', value: `${response.bodyOmitted.reason} (${String(response.bodyOmitted.bytesRead)} bytes read)` }]),
      ],
    },
    untrusted: [
      ...(headers.length === 0 ? [] : [{ label: 'Response headers', value: capped(pairLines(headers, ': '), maxChars) }]),
      ...(body === null ? [] : [{ label: 'Response body', value: capped(body, maxChars) }]),
    ],
  });
};

const failedCall = (call: EgressCall, error: AppError): AppError =>
  appError(error.code, error.message, {
    ...detailsObject(error.details),
    requestSent: call.record.requestSent,
    ...(call.record.response === null ? {} : { response: { status: call.record.response.status, headers: { ...call.record.response.headers } } }),
  });

const execute = async (ctx: SecretsProviderCtx, raw: JsonObject, pre: JsonValue | null, limits: HttpOperationLimits): Promise<Result<JsonValue, AppError>> => {
  const resolved = await resolvedRequest(ctx, raw, limits);
  if (!resolved.ok) return err(notSent(resolved.error));
  const anchor = anchorSchema.safeParse(pre);
  if (!anchor.success || canonicalize(anchor.data) !== canonicalize(anchorOf(resolved.value))) {
    return err(notSent(staleTarget('The secret binding changed', { reason: 'secret_config_changed' })));
  }
  const { secret } = resolved.value.state;
  if (ctx.executionMode === 'auto' && secret.approvalPolicy !== 'auto') {
    return err(notSent(approvalRequired('The secret requires owner approval', { reason: 'secret_policy_batch' })));
  }
  const quota = await ctx.quota.consumeSecretCall(secret);
  if (!quota.ok) return err(notSent(quota.error));
  const call = await ctx.egress.send(resolved.value.prepared.request, { secretId: secret.id });
  if (!call.outcome.ok) return err(failedCall(call, call.outcome.error));
  const { request, response, egress } = call.outcome.value;
  return ok(
    jsonValueSchema.parse({
      secret: { ...call.outcome.value.secret, executionMode: ctx.executionMode },
      request: { method: request.method, url: request.url, headers: { ...request.headers } },
      response: {
        status: response.status,
        headers: { ...response.headers },
        body: response.body === null ? null : { ...response.body },
        bodyOmitted: response.bodyOmitted === null ? null : { ...response.bodyOmitted },
        scrubbed: response.scrubbed,
      },
      egress: { ...egress },
    }),
  );
};

const createHttpRequestHandlers = (limits: HttpOperationLimits): OperationHandlers<SecretsProviderCtx> => ({
  resourceSelector: (raw) => {
    const input = selectorSchema.parse(raw);
    return [`secret:${input.pool}/${input.secret}`, `host:${input.host}:${input.port === undefined ? 'default' : String(input.port)}`];
  },
  captureState: async (ctx, raw) => {
    const resolved = await resolvedRequest(ctx, raw, limits);
    return resolved.ok ? ok(anchorOf(resolved.value)) : resolved;
  },
  execute: (ctx, raw, pre) => execute(ctx, raw, pre, limits),
  preview: async (ctx, raw) => {
    const resolved = await resolvedRequest(ctx, raw, limits);
    return resolved.ok ? ok(requestPreview(resolved.value, limits.maxPreviewChars)) : resolved;
  },
  previewResult: (_ctx, result) => Promise.resolve(resultPreview(result, limits.maxPreviewChars)),
  autoAllowed: async (ctx, raw) => {
    const input = parsedInput(raw);
    if (!input.ok) return input;
    const secret = await usableSecret(ctx, input.value);
    return secret.ok ? ok(secret.value.state.secret.approvalPolicy === 'auto') : secret;
  },
});

export const createHttpOperationDescriptors = (limits: HttpOperationLimits): readonly SecretsOperationDescriptor[] => [
  { meta: httpRequestMeta, handlers: secretsCustodyHandlers(createHttpRequestHandlers(limits)) },
];
