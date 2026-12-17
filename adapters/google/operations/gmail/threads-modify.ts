import { z } from 'zod';

import {
  appError,
  err,
  ok,
  type AppError,
  type JsonObject,
  type JsonValue,
  type Result,
} from '#core/domain/index.js';
import { gmailThreadsModifyMeta } from '#core/domain/operations/gmail/index.js';
import type { OperationHandlers, ProviderCtx } from '#core/server/index.js';

import { providerCallStatus } from '../../errors.js';

import {
  fetchThreadPreview,
  gmailMessageStateSchema,
  googleCall,
  jsonInput,
  knownLabelIds,
  labelChangeBlock,
  labelDiffTo,
  labelNameIndex,
  parsedOrValidation,
  previewOf,
  threadLabelIds,
  threadResourceBlock,
  unexpectedProviderShape,
  unknownLabelText,
  type GmailMessageState,
} from './common.js';

const threadStateSchema = z.object({
  id: z.string(),
  messages: gmailMessageStateSchema.array(),
});

interface MessageUndoOutcome {
  id: string;
  status: 'restored' | 'failed';
  code?: string;
}

const parsedInput = (input: JsonObject) =>
  parsedOrValidation(gmailThreadsModifyMeta.input.safeParse(input), 'Invalid gmail.threads.modify input');

const fetchThreadState = async (ctx: ProviderCtx, id: string) => {
  const thread = await googleCall(
    ctx,
    { callKind: 'capture', method: 'threads.get', idempotent: true },
    { id, format: 'metadata' },
    (api) => api.getThread({ id, format: 'metadata' }),
  );
  if (!thread.ok) return thread;
  const state = threadStateSchema.safeParse(thread.value);
  return state.success ? ok(state.data) : err(unexpectedProviderShape('Gmail thread state is invalid'));
};

const restoreMessage = async (ctx: ProviderCtx, message: GmailMessageState): Promise<Result<JsonValue, AppError>> => {
  const current = await googleCall(
    ctx,
    { callKind: 'undo', method: 'messages.get', idempotent: true },
    { id: message.id, format: 'metadata' },
    (api) => api.getMessage({ id: message.id, format: 'metadata' }),
  );
  if (!current.ok) return current;
  const currentState = gmailMessageStateSchema.safeParse(current.value);
  if (!currentState.success) return err(unexpectedProviderShape('Current message state is invalid'));
  const diff = labelDiffTo(currentState.data.labelIds, message.labelIds);
  return googleCall(
    ctx,
    { callKind: 'undo', method: 'messages.modify', idempotent: gmailThreadsModifyMeta.idempotent },
    { id: message.id, ...diff },
    (api) => api.modifyMessage({ id: message.id, ...diff }),
  );
};

const partialUndoFailure = (failure: AppError, outcomes: readonly MessageUndoOutcome[], restored: number): AppError => {
  const status = providerCallStatus(failure);
  return appError(failure.code, `Restored ${String(restored)} of ${String(outcomes.length)} thread messages`, {
    ...(status === undefined ? {} : { status }),
    messages: outcomes,
  });
};

export const gmailThreadsModifyHandlers: OperationHandlers = {
  resourceSelector: (input) => {
    const parsed = gmailThreadsModifyMeta.input.safeParse(input);
    return parsed.success ? [parsed.data.id] : [];
  },
  captureState: async (ctx, input) => {
    const parsed = parsedInput(input);
    return parsed.ok ? fetchThreadState(ctx, parsed.value.id) : parsed;
  },
  execute: async (ctx, input) => {
    const parsed = parsedInput(input);
    if (!parsed.ok) return parsed;
    const request = jsonInput(parsed.value);
    return googleCall(
      ctx,
      { callKind: 'execute', method: 'threads.modify', idempotent: gmailThreadsModifyMeta.idempotent },
      request,
      (api) => api.modifyThread(request),
    );
  },
  undo: async (ctx, pre) => {
    const parsed = threadStateSchema.safeParse(pre);
    if (!parsed.success) return err(unexpectedProviderShape('Stored thread pre-state is invalid'));
    const outcomes: MessageUndoOutcome[] = [];
    const restored: JsonValue[] = [];
    let failure: AppError | null = null;
    for (const message of parsed.data.messages) {
      const outcome = await restoreMessage(ctx, message);
      if (outcome.ok) {
        restored.push(outcome.value);
        outcomes.push({ id: message.id, status: 'restored' });
        continue;
      }
      failure ??= outcome.error;
      outcomes.push({ id: message.id, status: 'failed', code: outcome.error.code });
    }
    return failure === null
      ? ok({ id: parsed.data.id, messages: restored })
      : err(partialUndoFailure(failure, outcomes, restored.length));
  },
  preview: async (ctx, input) => {
    const parsed = parsedInput(input);
    if (!parsed.ok) return parsed;
    const thread = await fetchThreadPreview(ctx, parsed.value.id);
    if (!thread.ok) return thread;
    const names = await labelNameIndex(ctx);
    if (!names.ok) return names;
    const adding = parsed.value.addLabelIds ?? [];
    const removing = parsed.value.removeLabelIds ?? [];
    return previewOf(
      {
        kind: 'group',
        blocks: [
          threadResourceBlock(ctx, thread.value, names.value),
          { kind: 'count', label: 'Affected messages', value: thread.value.messages.length },
          labelChangeBlock(
            threadLabelIds(thread.value),
            knownLabelIds(adding, names.value),
            knownLabelIds(removing, names.value),
            names.value,
          ),
        ],
      },
      unknownLabelText([...adding, ...removing], names.value),
    );
  },
};
