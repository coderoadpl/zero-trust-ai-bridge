import { z } from 'zod';

import {
  err,
  jsonObjectSchema,
  ok,
  providerError,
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

import { asUncertainOutcome, isRetryableFailure, isUncertainFailure, mapGoogleFailure } from '../../errors.js';
import { gmailApiFromUnknown, type GmailApiPort } from '../../gmail-api.js';

export type GmailRun = (api: GmailApiPort) => Promise<Result<JsonValue, AppError>>;

export interface GmailCall {
  callKind: GoogleCallKind;
  method: string;
  idempotent: boolean;
}

export const gmailMessageStateSchema = z.object({
  id: z.string(),
  labelIds: z.string().array(),
  historyId: z.string(),
});

export type GmailMessageState = z.infer<typeof gmailMessageStateSchema>;

const gmailMessagePreviewSchema = gmailMessageStateSchema.extend({
  from: z.string(),
  subject: z.string(),
  date: z.string(),
});

type GmailMessagePreview = z.infer<typeof gmailMessagePreviewSchema>;

const gmailThreadPreviewSchema = z.object({ id: z.string(), messages: gmailMessagePreviewSchema.array() });

type GmailThreadPreview = z.infer<typeof gmailThreadPreviewSchema>;

const gmailLabelListSchema = z.object({ labels: z.object({ id: z.string(), name: z.string() }).array() });

export type LabelNames = ReadonlyMap<string, string>;

export const parsedOrValidation = <Output>(
  parsed: { success: true; data: Output } | { success: false; error: { issues: unknown } },
  message: string,
): Result<Output, AppError> => (parsed.success ? ok(parsed.data) : err(validation(message, parsed.error.issues)));

export const unexpectedProviderShape = (message: string): AppError => providerError(message, { status: null });

export const jsonInput = (value: unknown): JsonObject => jsonObjectSchema.parse(value);

const attempt = async (api: GmailApiPort, run: GmailRun, call: GmailCall): Promise<Result<JsonValue, AppError>> => {
  let outcome: Result<JsonValue, AppError>;
  try {
    outcome = await run(api);
  } catch (cause) {
    outcome = err(mapGoogleFailure(cause));
  }
  if (outcome.ok || call.idempotent || !isUncertainFailure(outcome.error)) return outcome;
  return err(asUncertainOutcome(outcome.error, call.method));
};

export const googleCall = (
  ctx: ProviderCtx,
  call: GmailCall,
  request: JsonObject,
  run: GmailRun,
): Promise<Result<JsonValue, AppError>> =>
  ctx.tokenSupplier.withProviderClient('gmail', async (client) => {
    const api = gmailApiFromUnknown(client);
    if (!api.ok) return api;
    const maxAttempts = call.idempotent ? Math.max(api.value.retry.attempts, 1) : 1;
    for (let round = 1; ; round += 1) {
      const quota = await ctx.quota.consumeOutboundCall();
      if (!quota.ok) return quota;
      const outcome = await attempt(api.value, run, call);
      const response = outcome.ok
        ? outcome.value
        : { error: { code: outcome.error.code, message: outcome.error.message } };
      const audited = await ctx.audit.providerCall({
        callKind: call.callKind,
        request: { method: call.method, ...request },
        response,
      });
      if (!audited.ok) return audited;
      if (outcome.ok || round >= maxAttempts || !isRetryableFailure(outcome.error)) return outcome;
      await api.value.retry.waitBeforeRetry(round);
    }
  });

export const previewOf = (
  block: PreviewBlock,
  untrusted: readonly UntrustedText[] = [],
): Result<OperationPreview, AppError> => ok({ block, untrusted });

export const READ_PREVIEW_REASON = 'Read operations are served directly and are never previewed';

export const unavailablePreview = (reason: string): Promise<Result<OperationPreview, AppError>> =>
  Promise.resolve(previewOf({ kind: 'unavailable', reason }));

export const labelNameIndex = async (ctx: ProviderCtx): Promise<Result<LabelNames, AppError>> => {
  const labels = await googleCall(ctx, { callKind: 'preview', method: 'labels.list', idempotent: true }, {}, (api) =>
    api.listLabels({}),
  );
  if (!labels.ok) return labels;
  const parsed = gmailLabelListSchema.safeParse(labels.value);
  return parsed.success
    ? ok(new Map(parsed.data.labels.map((label) => [label.id, label.name])))
    : err(unexpectedProviderShape('Gmail label list is invalid'));
};

const resolvedLabelNames = (ids: readonly string[], names: LabelNames): readonly string[] =>
  ids.map((id) => names.get(id) ?? id);

export const knownLabelIds = (ids: readonly string[], names: LabelNames): readonly string[] =>
  ids.filter((id) => names.has(id));

export const unknownLabelText = (ids: readonly string[], names: LabelNames): readonly UntrustedText[] => {
  const unknown = ids.filter((id) => !names.has(id));
  return unknown.length === 0 ? [] : [{ label: 'Unknown labels', value: unknown.join(', ') }];
};

type ComposedMessage = {
  to: readonly string[];
  cc?: readonly string[] | undefined;
  bcc?: readonly string[] | undefined;
  subject: string;
  body: string;
};

const recipientBlock = (label: string, addresses: readonly string[] | undefined): readonly PreviewBlock[] =>
  addresses === undefined || addresses.length === 0 ? [] : [{ kind: 'text', label, value: addresses.join(', ') }];

export const recipientCount = (message: ComposedMessage): number =>
  message.to.length + (message.cc?.length ?? 0) + (message.bcc?.length ?? 0);

export const recipientBlocks = (message: ComposedMessage): readonly PreviewBlock[] => [
  { kind: 'count', label: 'Recipients', value: recipientCount(message) },
  ...recipientBlock('To', message.to),
  ...recipientBlock('Cc', message.cc),
  ...recipientBlock('Bcc', message.bcc),
];

export const composeUntrusted = (message: ComposedMessage): readonly UntrustedText[] => [
  { label: 'Subject', value: message.subject },
  { label: 'Body', value: message.body },
];

export const fetchMessagePreview = async (
  ctx: ProviderCtx,
  id: string,
): Promise<Result<GmailMessagePreview, AppError>> => {
  const message = await googleCall(
    ctx,
    { callKind: 'preview', method: 'messages.get', idempotent: true },
    { id, format: 'metadata' },
    (api) => api.getMessage({ id, format: 'metadata' }),
  );
  if (!message.ok) return message;
  const parsed = gmailMessagePreviewSchema.safeParse(message.value);
  return parsed.success ? ok(parsed.data) : err(unexpectedProviderShape('Gmail message state is invalid'));
};

export const fetchThreadPreview = async (
  ctx: ProviderCtx,
  id: string,
): Promise<Result<GmailThreadPreview, AppError>> => {
  const thread = await googleCall(
    ctx,
    { callKind: 'preview', method: 'threads.get', idempotent: true },
    { id, format: 'metadata' },
    (api) => api.getThread({ id, format: 'metadata' }),
  );
  if (!thread.ok) return thread;
  const parsed = gmailThreadPreviewSchema.safeParse(thread.value);
  return parsed.success ? ok(parsed.data) : err(unexpectedProviderShape('Gmail thread state is invalid'));
};

export const threadLabelIds = (thread: GmailThreadPreview): readonly string[] => [
  ...new Set(thread.messages.flatMap((message) => message.labelIds)),
];

export const threadResourceBlock = (ctx: ProviderCtx, thread: GmailThreadPreview, names: LabelNames): PreviewBlock => {
  const first = thread.messages.at(0);
  return {
    kind: 'resource',
    provider: 'gmail',
    id: thread.id,
    title: first?.subject ?? thread.id,
    ...(first === undefined ? {} : { titleOrigin: 'provider' as const }),
    subtitle: ctx.connection.label,
    meta: {
      ...(first === undefined ? {} : { from: first.from, date: first.date }),
      labels: resolvedLabelNames(threadLabelIds(thread), names).join(', '),
    },
    ...(first === undefined ? {} : { metaOrigin: 'provider' as const }),
  };
};

export const messageResourceBlock = (
  ctx: ProviderCtx,
  message: GmailMessagePreview,
  names: LabelNames,
): PreviewBlock => ({
  kind: 'resource',
  provider: 'gmail',
  id: message.id,
  title: message.subject,
  titleOrigin: 'provider',
  subtitle: ctx.connection.label,
  meta: {
    from: message.from,
    date: message.date,
    labels: resolvedLabelNames(message.labelIds, names).join(', '),
  },
  metaOrigin: 'provider',
});

export const labelChangeBlock = (
  current: readonly string[],
  adding: readonly string[],
  removing: readonly string[],
  names: LabelNames,
): PreviewBlock => ({
  kind: 'diff',
  label: 'Labels',
  adding: resolvedLabelNames(
    adding.filter((id) => !current.includes(id)),
    names,
  ),
  removing: resolvedLabelNames(
    removing.filter((id) => current.includes(id)),
    names,
  ),
});

export const labelDiffTo = (current: readonly string[], target: readonly string[]): JsonObject => ({
  addLabelIds: target.filter((labelId) => !current.includes(labelId)),
  removeLabelIds: current.filter((labelId) => !target.includes(labelId)),
});
