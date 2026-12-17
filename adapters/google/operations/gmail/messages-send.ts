import type { JsonObject } from '#core/domain/index.js';
import { gmailMessagesSendMeta } from '#core/domain/operations/gmail/index.js';
import type { OperationHandlers } from '#core/server/index.js';

import { composeUntrusted, googleCall, jsonInput, parsedOrValidation, previewOf, recipientBlocks } from './common.js';

type SendInput = ReturnType<typeof gmailMessagesSendMeta.input.parse>;

const parsedInput = (input: JsonObject) =>
  parsedOrValidation(gmailMessagesSendMeta.input.safeParse(input), 'Invalid gmail.messages.send input');

const recipients = (message: SendInput): readonly string[] => [
  ...message.to,
  ...(message.cc ?? []),
  ...(message.bcc ?? []),
];

export const gmailMessagesSendHandlers: OperationHandlers = {
  resourceSelector: (input) => {
    const parsed = gmailMessagesSendMeta.input.safeParse(input);
    return parsed.success ? recipients(parsed.data) : [];
  },
  execute: async (ctx, input) => {
    const parsed = parsedInput(input);
    if (!parsed.ok) return parsed;
    const request = jsonInput(parsed.value);
    return googleCall(
      ctx,
      { callKind: 'execute', method: 'messages.send', idempotent: gmailMessagesSendMeta.idempotent },
      request,
      (api) => api.sendMessage(request),
    );
  },
  preview: (ctx, input) => {
    const parsed = parsedInput(input);
    if (!parsed.ok) return Promise.resolve(parsed);
    const message = parsed.value;
    return Promise.resolve(
      previewOf(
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
            ...recipientBlocks(message),
          ],
        },
        composeUntrusted(message),
      ),
    );
  },
};
