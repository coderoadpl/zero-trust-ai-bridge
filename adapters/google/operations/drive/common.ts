import { z } from 'zod';

import {
  err,
  jsonObjectSchema,
  jsonValueSchema,
  ok,
  validation,
  type AppError,
  type JsonObject,
  type JsonValue,
  type OperationPreview,
  type PreviewBlock,
  type Result,
  type UntrustedText,
} from '#core/domain/index.js';
import type { GoogleCallKind, ProviderCtx } from '#core/server/index.js';

import { driveApiFromUnknown, type DriveApiPort } from '../../drive-api.js';
import { mapGoogleFailure } from '../../errors.js';

type DriveRun = (api: DriveApiPort) => Promise<Result<JsonValue, AppError>>;

interface DriveCall {
  callKind: GoogleCallKind;
  method: string;
}

type Parsed<Output> = { success: true; data: Output } | { success: false; error: { issues: unknown } };

export const parsedOrValidation = <Output>(
  parsed: Parsed<Output>,
  message: string,
): Result<Output, AppError> => (parsed.success ? ok(parsed.data) : err(validation(message, parsed.error.issues)));

export const jsonInput = (value: unknown): JsonObject => jsonObjectSchema.parse(value);

const jsonValue = (value: unknown): Result<JsonValue, AppError> => {
  const parsed = jsonValueSchema.safeParse(value);
  return parsed.success ? ok(parsed.data) : err(validation('Drive response is not JSON-shaped', parsed.error.issues));
};

const driveCall = (
  ctx: ProviderCtx,
  call: DriveCall,
  request: JsonObject,
  run: DriveRun,
): Promise<Result<JsonValue, AppError>> =>
  ctx.tokenSupplier.withProviderClient('drive', async (client) => {
    const api = driveApiFromUnknown(client);
    if (!api.ok) return api;
    const quota = await ctx.quota.consumeOutboundCall();
    if (!quota.ok) return quota;
    let outcome: Result<JsonValue, AppError>;
    try {
      outcome = await run(api.value);
    } catch (cause) {
      outcome = err(mapGoogleFailure(cause));
    }
    const response = outcome.ok
      ? outcome.value
      : { error: { code: outcome.error.code, message: outcome.error.message } };
    const audited = await ctx.audit.providerCall({
      callKind: call.callKind,
      request: { method: call.method, ...request },
      response,
    });
    if (!audited.ok) return audited;
    return outcome;
  });

export const driveJsonCall = async <Output>(
  ctx: ProviderCtx,
  call: DriveCall,
  request: JsonObject,
  run: (api: DriveApiPort) => Promise<Result<Output, AppError>>,
): Promise<Result<JsonValue, AppError>> =>
  driveCall(ctx, call, request, async (api) => {
    const result = await run(api);
    return result.ok ? jsonValue(result.value) : result;
  });

const driveRootAliases: ReadonlySet<string> = new Set(['root', 'my-drive']);

const driveFileIdShape = z.object({ id: z.string().min(1) });

export const canonicalFolderId = async (
  ctx: ProviderCtx,
  callKind: GoogleCallKind,
  folderId: string | undefined,
): Promise<Result<string, AppError>> => {
  const requested = folderId ?? 'root';
  if (!driveRootAliases.has(requested)) return ok(requested);
  const root = await driveJsonCall(ctx, { callKind, method: 'files.get' }, { fileId: 'root' }, (api) => api.getFile({ fileId: 'root' }));
  if (!root.ok) return root;
  const shaped = driveFileIdShape.safeParse(root.value);
  return shaped.success ? ok(shaped.data.id) : err(validation('Drive root response is invalid', shaped.error.issues));
};

export const childrenOf = <File extends { parents: readonly string[] }>(files: readonly File[], parentId: string): File[] =>
  files.filter((file) => file.parents.includes(parentId));

export const previewOf = (
  block: PreviewBlock,
  untrusted: readonly UntrustedText[] = [],
): Result<OperationPreview, AppError> => ok({ block, untrusted });

export const READ_PREVIEW_REASON = 'Read operations are served directly and are never previewed';

export const unavailablePreview = (reason: string): Promise<Result<OperationPreview, AppError>> =>
  Promise.resolve(previewOf({ kind: 'unavailable', reason }));
