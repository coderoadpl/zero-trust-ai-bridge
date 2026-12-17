import { randomInt } from 'node:crypto';

import { OAuth2Client } from 'google-auth-library';
import { gmail } from 'googleapis/build/src/apis/gmail/index.js';
import type { gmail_v1 } from 'googleapis/build/src/apis/gmail/v1.js';
import { z } from 'zod';

import { err, ok, providerError, validation, type AppError, type JsonObject, type JsonValue, type Result } from '#core/domain/index.js';

import { mapGoogleFailure } from './errors.js';
import { GmailApiPort, type GmailRetryPolicy } from './gmail-api.js';

const USER_ID = 'me';
const DEFAULT_TIMEOUT_MS = 30_000;
const RETRY_BASE_MS = 250;

export const retryDelayMs = (attempt: number): number => {
  const base = RETRY_BASE_MS * 2 ** Math.max(attempt - 1, 0);
  return base + randomInt(base);
};

export const createRetryPolicy = (attempts: number): GmailRetryPolicy => ({
  attempts,
  waitBeforeRetry: (attempt) =>
    new Promise((resolve) => {
      setTimeout(resolve, retryDelayMs(attempt));
    }),
});

export interface GmailClientConfig {
  accessToken: string;
  retry: GmailRetryPolicy;
  rootUrl?: string;
  timeoutMs?: number;
}

interface CallOptions {
  rootUrl?: string;
  timeout: number;
  retry: boolean;
}

type ApiResponse = { data: unknown };

type Parsed<Output> = { success: true; data: Output } | { success: false; error: { issues: unknown } };

const parsedOr = <Output>(parsed: Parsed<Output>, fail: (issues: unknown) => AppError): Result<Output, AppError> =>
  parsed.success ? ok(parsed.data) : err(fail(parsed.error.issues));

const badRequest = (message: string) => (issues: unknown) => validation(message, issues);

// why: Zod issues raised on a Google response would carry provider material into persisted error details
const unexpectedShape = (what: string): AppError =>
  providerError(`Gmail returned an unexpected ${what}`, { status: null });

const labelInputSchema = z.object({
  name: z.string().min(1),
  labelListVisibility: z.string().min(1).optional(),
  messageListVisibility: z.string().min(1).optional(),
});

const idInputSchema = z.object({ id: z.string().min(1) });

const formatInputSchema = z.object({ id: z.string().min(1), format: z.string().min(1).optional() });

const listInputSchema = z.object({
  q: z.string().optional(),
  labelIds: z.string().array().optional(),
  maxResults: z.number().int().positive().optional(),
  includeSpamTrash: z.boolean().optional(),
  pageToken: z.string().min(1).optional(),
});

const modifyInputSchema = z.object({
  id: z.string().min(1),
  addLabelIds: z.string().array().optional(),
  removeLabelIds: z.string().array().optional(),
});

const addressSchema = z.email();

const composeInputSchema = z.object({
  to: addressSchema.array(),
  cc: addressSchema.array().optional(),
  bcc: addressSchema.array().optional(),
  subject: z.string(),
  body: z.string(),
  threadId: z.string().min(1).optional(),
});

const apiLabelSchema = z.object({
  id: z.string(),
  name: z.string(),
  labelListVisibility: z.string().nullish(),
  messageListVisibility: z.string().nullish(),
  messagesTotal: z.number().nullish(),
});

const apiLabelListSchema = z.object({ labels: apiLabelSchema.array().nullish() });

const apiBodySchema = z.object({ data: z.string().nullish() });

interface ApiPart {
  mimeType?: string | null | undefined;
  body?: { data?: string | null | undefined } | null | undefined;
  parts?: ApiPart[] | null | undefined;
}

const apiPartSchema: z.ZodType<ApiPart> = z.lazy(() =>
  z.object({
    mimeType: z.string().nullish(),
    body: apiBodySchema.nullish(),
    parts: apiPartSchema.array().nullish(),
  }),
);

const apiPayloadSchema = z.object({
  mimeType: z.string().nullish(),
  headers: z.object({ name: z.string().nullish(), value: z.string().nullish() }).array().nullish(),
  body: apiBodySchema.nullish(),
  parts: apiPartSchema.array().nullish(),
});

const apiMessageSchema = z.object({
  id: z.string(),
  threadId: z.string(),
  historyId: z.string().nullish(),
  labelIds: z.string().array().nullish(),
  snippet: z.string().nullish(),
  internalDate: z.string().nullish(),
  payload: apiPayloadSchema.nullish(),
});

const apiThreadSchema = z.object({ id: z.string(), messages: apiMessageSchema.array().nullish() });

const apiMessageListSchema = z.object({
  messages: z.object({ id: z.string(), threadId: z.string().nullish() }).array().nullish(),
  nextPageToken: z.string().nullish(),
  resultSizeEstimate: z.number().nullish(),
});

const apiFullDraftSchema = z.object({ id: z.string(), message: apiMessageSchema });

const apiDraftSchema = z.object({
  id: z.string(),
  message: z
    .object({
      id: z.string(),
      threadId: z.string().nullish(),
      labelIds: z.string().array().nullish(),
      historyId: z.string().nullish(),
      snippet: z.string().nullish(),
    })
    .nullish(),
});

type ApiPayload = z.output<typeof apiPayloadSchema>;
type ApiMessage = z.output<typeof apiMessageSchema>;

const headerValue = (payload: ApiPayload | null | undefined, name: string): string =>
  (payload?.headers ?? []).find((header) => (header.name ?? '').toLowerCase() === name)?.value ?? '';

const addressList = (value: string): readonly string[] =>
  value
    .split(',')
    .map((entry) => entry.trim())
    .filter((entry) => entry.length > 0);

const decodedData = (data: string | null | undefined): string =>
  typeof data === 'string' && data.length > 0 ? Buffer.from(data, 'base64url').toString('utf8') : '';

const firstPlainText = (parts: readonly ApiPart[]): string => {
  for (const part of parts) {
    const text = part.mimeType === 'text/plain' ? decodedData(part.body?.data) : firstPlainText(part.parts ?? []);
    if (text.length > 0) return text;
  }
  return '';
};

const messageBody = (payload: ApiPayload | null | undefined): string => {
  const direct = decodedData(payload?.body?.data);
  return direct.length > 0 ? direct : firstPlainText(payload?.parts ?? []);
};

const messageDate = (message: ApiMessage): string => {
  const epoch = Number(message.internalDate ?? '');
  return Number.isFinite(epoch) && epoch > 0 ? new Date(epoch).toISOString() : headerValue(message.payload, 'date');
};

const normalizedMessage = (message: ApiMessage): JsonValue => {
  const cc = addressList(headerValue(message.payload, 'cc'));
  const bcc = addressList(headerValue(message.payload, 'bcc'));
  return {
    id: message.id,
    threadId: message.threadId,
    labelIds: [...(message.labelIds ?? [])],
    historyId: message.historyId ?? '',
    from: headerValue(message.payload, 'from'),
    to: [...addressList(headerValue(message.payload, 'to'))],
    ...(cc.length === 0 ? {} : { cc: [...cc] }),
    ...(bcc.length === 0 ? {} : { bcc: [...bcc] }),
    subject: headerValue(message.payload, 'subject'),
    body: messageBody(message.payload),
    snippet: message.snippet ?? '',
    date: messageDate(message),
  };
};

const asciiOnly = /^[ -~]*$/u;

const encodedHeader = (value: string): string =>
  asciiOnly.test(value) ? value : `=?UTF-8?B?${Buffer.from(value, 'utf8').toString('base64')}?=`;

const addressHeader = (name: string, addresses: readonly string[] | undefined): readonly string[] =>
  addresses === undefined || addresses.length === 0 ? [] : [`${name}: ${addresses.join(', ')}`];

const rawMessage = (input: z.output<typeof composeInputSchema>): string => {
  const headers = [
    ...addressHeader('To', input.to),
    ...addressHeader('Cc', input.cc),
    ...addressHeader('Bcc', input.bcc),
    `Subject: ${encodedHeader(input.subject)}`,
    'MIME-Version: 1.0',
    'Content-Type: text/plain; charset="UTF-8"',
    'Content-Transfer-Encoding: base64',
  ];
  const body = Buffer.from(input.body, 'utf8').toString('base64');
  return Buffer.from(`${headers.join('\r\n')}\r\n\r\n${body}`, 'utf8').toString('base64url');
};

const deleted = (id: string): JsonValue => ({ id, deleted: true });

const labelCount = (messagesTotal: number | null | undefined) =>
  messagesTotal === null || messagesTotal === undefined ? {} : { messagesTotal };

const labelResult = (data: unknown): Result<JsonValue, AppError> => {
  const label = apiLabelSchema.safeParse(data);
  return label.success
    ? ok({ id: label.data.id, name: label.data.name, ...labelCount(label.data.messagesTotal) })
    : err(unexpectedShape('label'));
};

const messageResult = (data: unknown): Result<JsonValue, AppError> => {
  const parsed = apiMessageSchema.safeParse(data);
  return parsed.success
    ? ok(normalizedMessage(parsed.data))
    : err(unexpectedShape('message shape'));
};

class GmailClient extends GmailApiPort {
  readonly retry: GmailRetryPolicy;
  private readonly api: gmail_v1.Gmail;
  private readonly options: CallOptions;

  constructor(api: gmail_v1.Gmail, config: GmailClientConfig) {
    super();
    this.api = api;
    this.retry = config.retry;
    this.options = {
      ...(config.rootUrl === undefined ? {} : { rootUrl: config.rootUrl }),
      timeout: config.timeoutMs ?? DEFAULT_TIMEOUT_MS,
      retry: false,
    };
  }

  private async send(
    run: (api: gmail_v1.Gmail, options: CallOptions) => Promise<ApiResponse>,
    shape: (data: unknown) => Result<JsonValue, AppError>,
  ): Promise<Result<JsonValue, AppError>> {
    try {
      const response = await run(this.api, this.options);
      return shape(response.data);
    } catch (cause) {
      return err(mapGoogleFailure(cause));
    }
  }

  listLabels(): Promise<Result<JsonValue, AppError>> {
    return this.send(
      (api, options) => api.users.labels.list({ userId: USER_ID }, options),
      (data) => {
        const parsed = apiLabelListSchema.safeParse(data);
        if (!parsed.success) return err(unexpectedShape('label list'));
        return ok({
          labels: (parsed.data.labels ?? []).map((label) => ({
            id: label.id,
            name: label.name,
            ...(label.labelListVisibility === null || label.labelListVisibility === undefined
              ? {}
              : { labelListVisibility: label.labelListVisibility }),
            ...(label.messageListVisibility === null || label.messageListVisibility === undefined
              ? {}
              : { messageListVisibility: label.messageListVisibility }),
            ...labelCount(label.messagesTotal),
          })),
        });
      },
    );
  }

  getLabel(input: JsonObject): Promise<Result<JsonValue, AppError>> {
    const parsed = parsedOr(idInputSchema.safeParse(input), badRequest('Invalid Gmail label id'));
    if (!parsed.ok) return Promise.resolve(parsed);
    return this.send((api, options) => api.users.labels.get({ userId: USER_ID, id: parsed.value.id }, options), labelResult);
  }

  createLabel(input: JsonObject): Promise<Result<JsonValue, AppError>> {
    const parsed = parsedOr(labelInputSchema.safeParse(input), badRequest('Invalid Gmail label input'));
    if (!parsed.ok) return Promise.resolve(parsed);
    return this.send(
      (api, options) =>
        api.users.labels.create(
          {
            userId: USER_ID,
            requestBody: {
              name: parsed.value.name,
              ...(parsed.value.labelListVisibility === undefined
                ? {}
                : { labelListVisibility: parsed.value.labelListVisibility }),
              ...(parsed.value.messageListVisibility === undefined
                ? {}
                : { messageListVisibility: parsed.value.messageListVisibility }),
            },
          },
          options,
        ),
      labelResult,
    );
  }

  deleteLabel(input: JsonObject): Promise<Result<JsonValue, AppError>> {
    const parsed = parsedOr(idInputSchema.safeParse(input), badRequest('Invalid Gmail label id'));
    if (!parsed.ok) return Promise.resolve(parsed);
    return this.send(
      (api, options) => api.users.labels.delete({ userId: USER_ID, id: parsed.value.id }, options),
      () => ok(deleted(parsed.value.id)),
    );
  }

  listMessages(input: JsonObject): Promise<Result<JsonValue, AppError>> {
    const parsed = parsedOr(listInputSchema.safeParse(input), badRequest('Invalid Gmail message list input'));
    if (!parsed.ok) return Promise.resolve(parsed);
    return this.send(
      (api, options) =>
        api.users.messages.list(
          {
            userId: USER_ID,
            ...(parsed.value.q === undefined ? {} : { q: parsed.value.q }),
            ...(parsed.value.labelIds === undefined ? {} : { labelIds: [...parsed.value.labelIds] }),
            ...(parsed.value.maxResults === undefined ? {} : { maxResults: parsed.value.maxResults }),
            ...(parsed.value.includeSpamTrash === undefined
              ? {}
              : { includeSpamTrash: parsed.value.includeSpamTrash }),
            ...(parsed.value.pageToken === undefined ? {} : { pageToken: parsed.value.pageToken }),
          },
          options,
        ),
      (data) => {
        const list = apiMessageListSchema.safeParse(data);
        if (!list.success) return err(unexpectedShape('message list'));
        const messages = (list.data.messages ?? []).map((message) => ({
          id: message.id,
          threadId: message.threadId ?? message.id,
        }));
        const nextPageToken = list.data.nextPageToken ?? null;
        return ok({
          messages,
          resultSizeEstimate: list.data.resultSizeEstimate ?? messages.length,
          ...(nextPageToken === null ? {} : { nextPageToken }),
        });
      },
    );
  }

  getMessage(input: JsonObject): Promise<Result<JsonValue, AppError>> {
    const parsed = parsedOr(formatInputSchema.safeParse(input), badRequest('Invalid Gmail message id'));
    if (!parsed.ok) return Promise.resolve(parsed);
    return this.send(
      (api, options) =>
        api.users.messages.get(
          {
            userId: USER_ID,
            id: parsed.value.id,
            ...(parsed.value.format === undefined ? {} : { format: parsed.value.format }),
          },
          options,
        ),
      messageResult,
    );
  }

  getThread(input: JsonObject): Promise<Result<JsonValue, AppError>> {
    const parsed = parsedOr(formatInputSchema.safeParse(input), badRequest('Invalid Gmail thread id'));
    if (!parsed.ok) return Promise.resolve(parsed);
    return this.send(
      (api, options) =>
        api.users.threads.get(
          {
            userId: USER_ID,
            id: parsed.value.id,
            ...(parsed.value.format === undefined ? {} : { format: parsed.value.format }),
          },
          options,
        ),
      (data) => {
        const thread = apiThreadSchema.safeParse(data);
        if (!thread.success) return err(unexpectedShape('thread'));
        return ok({ id: thread.data.id, messages: (thread.data.messages ?? []).map(normalizedMessage) });
      },
    );
  }

  modifyMessage(input: JsonObject): Promise<Result<JsonValue, AppError>> {
    const parsed = parsedOr(modifyInputSchema.safeParse(input), badRequest('Invalid Gmail modify input'));
    if (!parsed.ok) return Promise.resolve(parsed);
    return this.send(
      (api, options) =>
        api.users.messages.modify(
          {
            userId: USER_ID,
            id: parsed.value.id,
            requestBody: {
              addLabelIds: [...(parsed.value.addLabelIds ?? [])],
              removeLabelIds: [...(parsed.value.removeLabelIds ?? [])],
            },
          },
          options,
        ),
      messageResult,
    );
  }

  modifyThread(input: JsonObject): Promise<Result<JsonValue, AppError>> {
    const parsed = parsedOr(modifyInputSchema.safeParse(input), badRequest('Invalid Gmail modify input'));
    if (!parsed.ok) return Promise.resolve(parsed);
    return this.send(
      (api, options) =>
        api.users.threads.modify(
          {
            userId: USER_ID,
            id: parsed.value.id,
            requestBody: {
              addLabelIds: [...(parsed.value.addLabelIds ?? [])],
              removeLabelIds: [...(parsed.value.removeLabelIds ?? [])],
            },
          },
          options,
        ),
      (data) => {
        const thread = apiThreadSchema.safeParse(data);
        if (!thread.success) return err(unexpectedShape('thread'));
        return ok({ id: thread.data.id, messages: (thread.data.messages ?? []).map(normalizedMessage) });
      },
    );
  }

  getDraft(input: JsonObject): Promise<Result<JsonValue, AppError>> {
    const parsed = parsedOr(idInputSchema.safeParse(input), badRequest('Invalid Gmail draft id'));
    if (!parsed.ok) return Promise.resolve(parsed);
    return this.send(
      (api, options) => api.users.drafts.get({ userId: USER_ID, id: parsed.value.id, format: 'full' }, options),
      (data) => {
        const draft = apiFullDraftSchema.safeParse(data);
        return draft.success
          ? ok({ id: draft.data.id, message: normalizedMessage(draft.data.message) })
          : err(unexpectedShape('draft'));
      },
    );
  }

  createDraft(input: JsonObject): Promise<Result<JsonValue, AppError>> {
    const parsed = parsedOr(composeInputSchema.safeParse(input), badRequest('Invalid Gmail draft input'));
    if (!parsed.ok) return Promise.resolve(parsed);
    return this.send(
      (api, options) =>
        api.users.drafts.create(
          {
            userId: USER_ID,
            requestBody: {
              message: {
                raw: rawMessage(parsed.value),
                ...(parsed.value.threadId === undefined ? {} : { threadId: parsed.value.threadId }),
              },
            },
          },
          options,
        ),
      (data) => {
        const draft = apiDraftSchema.safeParse(data);
        if (!draft.success) return err(unexpectedShape('draft'));
        const message = draft.data.message;
        return ok({
          id: draft.data.id,
          message: {
            id: message?.id ?? '',
            threadId: message?.threadId ?? '',
            labelIds: [...(message?.labelIds ?? [])],
          },
          historyId: message?.historyId ?? '',
          snippet: message?.snippet ?? '',
        });
      },
    );
  }

  deleteDraft(input: JsonObject): Promise<Result<JsonValue, AppError>> {
    const parsed = parsedOr(idInputSchema.safeParse(input), badRequest('Invalid Gmail draft id'));
    if (!parsed.ok) return Promise.resolve(parsed);
    return this.send(
      (api, options) => api.users.drafts.delete({ userId: USER_ID, id: parsed.value.id }, options),
      () => ok(deleted(parsed.value.id)),
    );
  }

  sendMessage(input: JsonObject): Promise<Result<JsonValue, AppError>> {
    const parsed = parsedOr(composeInputSchema.safeParse(input), badRequest('Invalid Gmail send input'));
    if (!parsed.ok) return Promise.resolve(parsed);
    return this.send(
      (api, options) =>
        api.users.messages.send({ userId: USER_ID, requestBody: { raw: rawMessage(parsed.value) } }, options),
      messageResult,
    );
  }

  trashMessage(input: JsonObject): Promise<Result<JsonValue, AppError>> {
    const parsed = parsedOr(idInputSchema.safeParse(input), badRequest('Invalid Gmail message id'));
    if (!parsed.ok) return Promise.resolve(parsed);
    return this.send(
      (api, options) => api.users.messages.trash({ userId: USER_ID, id: parsed.value.id }, options),
      messageResult,
    );
  }

  untrashMessage(input: JsonObject): Promise<Result<JsonValue, AppError>> {
    const parsed = parsedOr(idInputSchema.safeParse(input), badRequest('Invalid Gmail message id'));
    if (!parsed.ok) return Promise.resolve(parsed);
    return this.send(
      (api, options) => api.users.messages.untrash({ userId: USER_ID, id: parsed.value.id }, options),
      messageResult,
    );
  }
}

export const createGmailClient = (config: GmailClientConfig): Promise<GmailApiPort> => {
  const auth = new OAuth2Client();
  auth.setCredentials({ access_token: config.accessToken });
  return Promise.resolve(new GmailClient(gmail({ version: 'v1', auth }), config));
};
