import { z } from 'zod';

import { jsonObjectSchema, ok, type JsonObject, type JsonValue, type PreviewBlock } from '#core/domain/index.js';
import {
  GMAIL_MESSAGE_LIST_DEFAULT_MAX_RESULTS,
  gmailMessagesGetMeta,
  gmailMessagesListMeta,
  gmailThreadsGetMeta,
} from '#core/domain/operations/gmail/index.js';
import type { OperationHandlers, ProviderCtx } from '#core/server/index.js';

import { googleCall, jsonInput, parsedOrValidation, previewOf, READ_PREVIEW_REASON, unavailablePreview } from './common.js';

const messageListPageSchema = z.looseObject({
  messages: jsonObjectSchema.array().optional(),
  nextPageToken: z.string().min(1).optional(),
});

const messageListInput = (input: JsonObject) =>
  parsedOrValidation(gmailMessagesListMeta.input.safeParse(input), 'Invalid gmail.messages.list input');

const messageListPage = (page: JsonValue) =>
  parsedOrValidation(messageListPageSchema.safeParse(page), 'Invalid gmail.messages.list response');

const messageGetInput = (input: JsonObject) =>
  parsedOrValidation(gmailMessagesGetMeta.input.safeParse(input), 'Invalid gmail.messages.get input');

const threadGetInput = (input: JsonObject) =>
  parsedOrValidation(gmailThreadsGetMeta.input.safeParse(input), 'Invalid gmail.threads.get input');

const readResource = (ctx: ProviderCtx, id: string): PreviewBlock => ({
  kind: 'resource',
  provider: 'gmail',
  id,
  title: id,
  subtitle: ctx.connection.label,
  meta: {},
});

export const gmailMessagesListHandlers: OperationHandlers = {
  resourceSelector: () => [],
  execute: async (ctx, input) => {
    const parsed = messageListInput(input);
    if (!parsed.ok) return parsed;
    const cap = parsed.value.maxResults ?? GMAIL_MESSAGE_LIST_DEFAULT_MAX_RESULTS;
    const messages: JsonObject[] = [];
    const pages: JsonValue[] = [];
    let pageToken = parsed.value.pageToken;
    while (messages.length < cap) {
      const request = jsonInput({
        ...parsed.value,
        maxResults: cap - messages.length,
        ...(pageToken === undefined ? {} : { pageToken }),
      });
      const called = await googleCall(ctx, { callKind: 'execute', method: 'messages.list', idempotent: true }, request, (api) =>
        api.listMessages(request),
      );
      if (!called.ok) return called;
      const page = messageListPage(called.value);
      if (!page.ok) return page;
      pages.push(called.value);
      const found = page.value.messages ?? [];
      messages.push(...found.slice(0, cap - messages.length));
      pageToken = page.value.nextPageToken;
      if (pageToken === undefined || found.length === 0) break;
    }
    return ok({ messages, nextPageToken: pageToken ?? null, pages });
  },
  preview: () => unavailablePreview(READ_PREVIEW_REASON),
};

export const gmailMessagesGetHandlers: OperationHandlers = {
  resourceSelector: (input) => {
    const parsed = gmailMessagesGetMeta.input.safeParse(input);
    return parsed.success ? [parsed.data.id] : [];
  },
  execute: async (ctx, input) => {
    const parsed = messageGetInput(input);
    if (!parsed.ok) return parsed;
    const request = jsonInput(parsed.value);
    return googleCall(ctx, { callKind: 'execute', method: 'messages.get', idempotent: true }, request, (api) => api.getMessage(request));
  },
  preview: (ctx, input) => {
    const parsed = messageGetInput(input);
    return Promise.resolve(parsed.ok ? previewOf(readResource(ctx, parsed.value.id)) : parsed);
  },
};

export const gmailThreadsGetHandlers: OperationHandlers = {
  resourceSelector: (input) => {
    const parsed = gmailThreadsGetMeta.input.safeParse(input);
    return parsed.success ? [parsed.data.id] : [];
  },
  execute: async (ctx, input) => {
    const parsed = threadGetInput(input);
    if (!parsed.ok) return parsed;
    const request = jsonInput(parsed.value);
    return googleCall(ctx, { callKind: 'execute', method: 'threads.get', idempotent: true }, request, (api) => api.getThread(request));
  },
  preview: (ctx, input) => {
    const parsed = threadGetInput(input);
    return Promise.resolve(parsed.ok ? previewOf(readResource(ctx, parsed.value.id)) : parsed);
  },
};
