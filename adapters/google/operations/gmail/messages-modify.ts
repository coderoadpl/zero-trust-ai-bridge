import { err, ok, type JsonObject } from '#core/domain/index.js';
import { gmailMessagesModifyMeta } from '#core/domain/operations/gmail/index.js';
import type { OperationHandlers } from '#core/server/index.js';

import {
  fetchMessagePreview,
  gmailMessageStateSchema,
  googleCall,
  jsonInput,
  knownLabelIds,
  labelChangeBlock,
  labelDiffTo,
  labelNameIndex,
  messageResourceBlock,
  parsedOrValidation,
  previewOf,
  unexpectedProviderShape,
  unknownLabelText,
} from './common.js';

const parsedInput = (input: JsonObject) =>
  parsedOrValidation(gmailMessagesModifyMeta.input.safeParse(input), 'Invalid gmail.messages.modify input');

export const gmailMessagesModifyHandlers: OperationHandlers = {
  resourceSelector: (input) => {
    const parsed = gmailMessagesModifyMeta.input.safeParse(input);
    return parsed.success ? [parsed.data.id] : [];
  },
  captureState: async (ctx, input) => {
    const parsed = parsedInput(input);
    if (!parsed.ok) return parsed;
    const message = await googleCall(
      ctx,
      { callKind: 'capture', method: 'messages.get', idempotent: true },
      { id: parsed.value.id, format: 'metadata' },
      (api) => api.getMessage({ id: parsed.value.id, format: 'metadata' }),
    );
    if (!message.ok) return message;
    const state = gmailMessageStateSchema.safeParse(message.value);
    return state.success ? ok(state.data) : err(unexpectedProviderShape('Gmail message state is invalid'));
  },
  execute: async (ctx, input) => {
    const parsed = parsedInput(input);
    if (!parsed.ok) return parsed;
    const request = jsonInput(parsed.value);
    return googleCall(
      ctx,
      { callKind: 'execute', method: 'messages.modify', idempotent: gmailMessagesModifyMeta.idempotent },
      request,
      (api) => api.modifyMessage(request),
    );
  },
  undo: async (ctx, pre) => {
    const parsed = gmailMessageStateSchema.safeParse(pre);
    if (!parsed.success) return err(unexpectedProviderShape('Stored message pre-state is invalid'));
    const current = await googleCall(
      ctx,
      { callKind: 'undo', method: 'messages.get', idempotent: true },
      { id: parsed.data.id, format: 'metadata' },
      (api) => api.getMessage({ id: parsed.data.id, format: 'metadata' }),
    );
    if (!current.ok) return current;
    const currentState = gmailMessageStateSchema.safeParse(current.value);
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
    const parsed = parsedInput(input);
    if (!parsed.ok) return parsed;
    const message = await fetchMessagePreview(ctx, parsed.value.id);
    if (!message.ok) return message;
    const names = await labelNameIndex(ctx);
    if (!names.ok) return names;
    const adding = parsed.value.addLabelIds ?? [];
    const removing = parsed.value.removeLabelIds ?? [];
    return previewOf(
      {
        kind: 'group',
        blocks: [
          messageResourceBlock(ctx, message.value, names.value),
          labelChangeBlock(
            message.value.labelIds,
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
