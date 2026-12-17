import { z } from 'zod';

import { err, ok, type AppError, type JsonObject, type Result } from '#core/domain/index.js';
import {
  gmailMessagesModifyMeta,
  gmailMessagesTrashMeta,
  gmailMessagesUntrashMeta,
} from '#core/domain/operations/gmail/index.js';
import type { OperationHandlers } from '#core/server/index.js';

import {
  fetchMessagePreview,
  gmailMessageStateSchema,
  googleCall,
  labelChangeBlock,
  labelDiffTo,
  labelNameIndex,
  messageResourceBlock,
  parsedOrValidation,
  previewOf,
  unexpectedProviderShape,
} from './common.js';

const TRASH_LABEL = 'TRASH';
const INBOX_LABEL = 'INBOX';

const trashStateSchema = gmailMessageStateSchema.extend({ trashed: z.boolean() });

interface TrashCall {
  api: 'trashMessage' | 'untrashMessage';
  method: string;
  idempotent: boolean;
  adding: readonly string[];
  removing: readonly string[];
}

const trashCall: TrashCall = {
  api: 'trashMessage',
  method: 'messages.trash',
  idempotent: gmailMessagesTrashMeta.idempotent,
  adding: [TRASH_LABEL],
  removing: [INBOX_LABEL],
};

const untrashCall: TrashCall = {
  api: 'untrashMessage',
  method: 'messages.untrash',
  idempotent: gmailMessagesUntrashMeta.idempotent,
  adding: [INBOX_LABEL],
  removing: [TRASH_LABEL],
};

const parsedTrash = (input: JsonObject) =>
  parsedOrValidation(gmailMessagesTrashMeta.input.safeParse(input), 'Invalid gmail.messages.trash input');

const parsedUntrash = (input: JsonObject) =>
  parsedOrValidation(gmailMessagesUntrashMeta.input.safeParse(input), 'Invalid gmail.messages.untrash input');

const trashHandlers = (
  parseInput: (input: JsonObject) => Result<{ id: string }, AppError>,
  call: TrashCall,
): OperationHandlers => ({
  resourceSelector: (input) => {
    const parsed = parseInput(input);
    return parsed.ok ? [parsed.value.id] : [];
  },
  captureState: async (ctx, input) => {
    const parsed = parseInput(input);
    if (!parsed.ok) return parsed;
    const message = await googleCall(
      ctx,
      { callKind: 'capture', method: 'messages.get', idempotent: true },
      { id: parsed.value.id, format: 'metadata' },
      (api) => api.getMessage({ id: parsed.value.id, format: 'metadata' }),
    );
    if (!message.ok) return message;
    const state = gmailMessageStateSchema.safeParse(message.value);
    return state.success
      ? ok({ ...state.data, trashed: state.data.labelIds.includes(TRASH_LABEL) })
      : err(unexpectedProviderShape('Gmail message state is invalid'));
  },
  execute: async (ctx, input) => {
    const parsed = parseInput(input);
    return parsed.ok
      ? googleCall(ctx, { callKind: 'execute', method: call.method, idempotent: call.idempotent }, parsed.value, (api) =>
          api[call.api](parsed.value),
        )
      : parsed;
  },
  undo: async (ctx, pre) => {
    const parsed = trashStateSchema.safeParse(pre);
    if (!parsed.success) return err(unexpectedProviderShape('Stored message pre-state is invalid'));
    const restore = parsed.data.trashed ? trashCall : untrashCall;
    const moved = await googleCall(
      ctx,
      { callKind: 'undo', method: restore.method, idempotent: restore.idempotent },
      { id: parsed.data.id },
      (api) => api[restore.api]({ id: parsed.data.id }),
    );
    if (!moved.ok) return moved;
    const currentState = gmailMessageStateSchema.safeParse(moved.value);
    if (!currentState.success) return err(unexpectedProviderShape('Current message state is invalid'));
    const diff = labelDiffTo(currentState.data.labelIds, parsed.data.labelIds);
    return googleCall(
      ctx,
      { callKind: 'undo', method: 'messages.modify', idempotent: gmailMessagesModifyMeta.idempotent },
      { id: parsed.data.id, ...diff },
      (api) => api.modifyMessage({ id: parsed.data.id, ...diff }),
    );
  },
  preview: async (ctx, input) => {
    const parsed = parseInput(input);
    if (!parsed.ok) return parsed;
    const message = await fetchMessagePreview(ctx, parsed.value.id);
    if (!message.ok) return message;
    const names = await labelNameIndex(ctx);
    if (!names.ok) return names;
    return previewOf({
      kind: 'group',
      blocks: [
        messageResourceBlock(ctx, message.value, names.value),
        labelChangeBlock(message.value.labelIds, call.adding, call.removing, names.value),
      ],
    });
  },
});

export const gmailMessagesTrashHandlers = trashHandlers(parsedTrash, trashCall);

export const gmailMessagesUntrashHandlers = trashHandlers(parsedUntrash, untrashCall);
