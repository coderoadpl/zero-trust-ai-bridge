import { z } from 'zod';

import {
  err,
  ok,
  undoFailed,
  type AppError,
  type JsonObject,
  type PreviewBlock,
  type Result,
} from '#core/domain/index.js';
import { gmailDraftsCreateMeta } from '#core/domain/operations/gmail/index.js';
import type { GoogleCallKind, OperationHandlers, ProviderCtx } from '#core/server/index.js';

import {
  composeUntrusted,
  fetchThreadPreview,
  googleCall,
  jsonInput,
  labelNameIndex,
  parsedOrValidation,
  previewOf,
  recipientBlocks,
  recipientCount,
  threadResourceBlock,
  unexpectedProviderShape,
} from './common.js';

const createdDraftSchema = z.object({
  id: z.string(),
  message: z.object({ id: z.string(), threadId: z.string(), labelIds: z.string().array() }),
  historyId: z.string(),
  snippet: z.string(),
});

const draftStateSchema = z.object({
  id: z.string(),
  message: z.object({
    id: z.string(),
    threadId: z.string(),
    labelIds: z.string().array(),
    historyId: z.string(),
    to: z.string().array(),
    cc: z.string().array().optional(),
    bcc: z.string().array().optional(),
    subject: z.string(),
    body: z.string(),
    snippet: z.string(),
  }),
});

type DraftState = z.infer<typeof draftStateSchema>;

const parsedInput = (input: JsonObject) =>
  parsedOrValidation(gmailDraftsCreateMeta.input.safeParse(input), 'Invalid gmail.drafts.create input');

const fetchDraft = async (
  ctx: ProviderCtx,
  callKind: GoogleCallKind,
  id: string,
): Promise<Result<DraftState, AppError>> => {
  const draft = await googleCall(ctx, { callKind, method: 'drafts.get', idempotent: true }, { id }, (api) =>
    api.getDraft({ id }),
  );
  if (!draft.ok) return draft;
  const state = draftStateSchema.safeParse(draft.value);
  return state.success ? ok(state.data) : err(unexpectedProviderShape('Gmail draft state is invalid'));
};

const threadContext = async (ctx: ProviderCtx, threadId: string | undefined): Promise<Result<readonly PreviewBlock[], AppError>> => {
  if (threadId === undefined) return ok([]);
  const thread = await fetchThreadPreview(ctx, threadId);
  if (!thread.ok) return thread;
  const names = await labelNameIndex(ctx);
  if (!names.ok) return names;
  return ok([
    threadResourceBlock(ctx, thread.value, names.value),
    { kind: 'count', label: 'Messages already in the thread', value: thread.value.messages.length },
  ]);
};

export const gmailDraftsCreateHandlers: OperationHandlers = {
  resourceSelector: (input) => {
    const parsed = gmailDraftsCreateMeta.input.safeParse(input);
    return parsed.success ? [...parsed.data.to] : [];
  },
  captureState: () => Promise.resolve(ok({})),
  execute: async (ctx, input) => {
    const parsed = parsedInput(input);
    if (!parsed.ok) return parsed;
    const request = jsonInput(parsed.value);
    const created = await googleCall(
      ctx,
      { callKind: 'execute', method: 'drafts.create', idempotent: gmailDraftsCreateMeta.idempotent },
      request,
      (api) => api.createDraft(request),
    );
    if (!created.ok) return created;
    const draft = createdDraftSchema.safeParse(created.value);
    if (!draft.success) return err(unexpectedProviderShape('Gmail draft result is invalid'));
    const stored = await fetchDraft(ctx, 'execute', draft.data.id);
    // why: the draft already exists, so a failed read-back must still yield its id; the weaker anchor it falls back to can only make the guarded undo refuse, never delete the wrong draft
    const anchor = stored.ok
      ? { historyId: stored.value.message.historyId, snippet: stored.value.message.snippet }
      : { historyId: draft.data.historyId, snippet: draft.data.snippet };
    return ok({ id: draft.data.id, message: draft.data.message, ...anchor });
  },
  undo: async (ctx, _pre, result) => {
    const created = createdDraftSchema.safeParse(result);
    if (!created.success) return err(unexpectedProviderShape('Stored draft result is invalid'));
    const current = await fetchDraft(ctx, 'undo', created.data.id);
    if (!current.ok) {
      return current.error.code === 'not_found'
        ? err(undoFailed(`Draft ${created.data.id} no longer exists`, { guard: 'exists' }))
        : current;
    }
    if (current.value.message.historyId !== created.data.historyId) {
      return err(undoFailed(`Draft ${created.data.id} changed since creation`, { guard: 'historyId' }));
    }
    if (current.value.message.snippet !== created.data.snippet) {
      return err(undoFailed(`Draft ${created.data.id} changed since creation`, { guard: 'snippet' }));
    }
    return googleCall(
      ctx,
      { callKind: 'undo', method: 'drafts.delete', idempotent: true },
      { id: created.data.id },
      (api) => api.deleteDraft({ id: created.data.id }),
    );
  },
  preview: async (ctx, input) => {
    const parsed = parsedInput(input);
    if (!parsed.ok) return parsed;
    const thread = await threadContext(ctx, parsed.value.threadId);
    if (!thread.ok) return thread;
    return previewOf(
      {
        kind: 'group',
        blocks: [
          {
            kind: 'resource',
            provider: 'gmail',
            id: ctx.connection.id,
            title: ctx.connection.label,
            subtitle: ctx.connection.accountEmail,
            meta: {},
          },
          ...recipientBlocks(parsed.value),
          ...thread.value,
        ],
      },
      composeUntrusted(parsed.value),
    );
  },
  previewResult: async (ctx, result) => {
    const created = createdDraftSchema.safeParse(result);
    if (!created.success) return err(unexpectedProviderShape('Stored draft result is invalid'));
    const draft = await fetchDraft(ctx, 'preview', created.data.id);
    if (!draft.ok) return draft;
    return previewOf({
      kind: 'group',
      blocks: [
          {
            kind: 'resource',
            provider: 'gmail',
            id: draft.value.id,
            title: ctx.connection.label,
            subtitle: ctx.connection.accountEmail,
            meta: {},
          },
        { kind: 'count', label: 'Recipients', value: recipientCount(draft.value.message) },
      ],
    });
  },
};
