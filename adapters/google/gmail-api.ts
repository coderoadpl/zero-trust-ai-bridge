import type { AppError, JsonObject, JsonValue, Result } from '#core/domain/index.js';

export interface GmailLabel {
  id: string;
  name: string;
  labelListVisibility?: string;
  messageListVisibility?: string;
  messagesTotal?: number;
}

export interface GmailMessage {
  id: string;
  threadId: string;
  labelIds: readonly string[];
  historyId: string;
  from: string;
  to: readonly string[];
  cc?: readonly string[];
  bcc?: readonly string[];
  subject: string;
  body: string;
  snippet: string;
  date: string;
}

export interface GmailDraft {
  id: string;
  message: GmailMessage;
}

export interface GmailRetryPolicy {
  attempts: number;
  waitBeforeRetry: (attempt: number) => Promise<void>;
}

export abstract class GmailApiPort {
  abstract readonly retry: GmailRetryPolicy;
  abstract listLabels(input: JsonObject): Promise<Result<JsonValue, AppError>>;
  abstract getLabel(input: JsonObject): Promise<Result<JsonValue, AppError>>;
  abstract createLabel(input: JsonObject): Promise<Result<JsonValue, AppError>>;
  abstract deleteLabel(input: JsonObject): Promise<Result<JsonValue, AppError>>;
  abstract listMessages(input: JsonObject): Promise<Result<JsonValue, AppError>>;
  abstract getMessage(input: JsonObject): Promise<Result<JsonValue, AppError>>;
  abstract getThread(input: JsonObject): Promise<Result<JsonValue, AppError>>;
  abstract modifyMessage(input: JsonObject): Promise<Result<JsonValue, AppError>>;
  abstract modifyThread(input: JsonObject): Promise<Result<JsonValue, AppError>>;
  abstract getDraft(input: JsonObject): Promise<Result<JsonValue, AppError>>;
  abstract createDraft(input: JsonObject): Promise<Result<JsonValue, AppError>>;
  abstract deleteDraft(input: JsonObject): Promise<Result<JsonValue, AppError>>;
  abstract sendMessage(input: JsonObject): Promise<Result<JsonValue, AppError>>;
  abstract trashMessage(input: JsonObject): Promise<Result<JsonValue, AppError>>;
  abstract untrashMessage(input: JsonObject): Promise<Result<JsonValue, AppError>>;
}

export const gmailApiFromUnknown = (client: unknown): Result<GmailApiPort, AppError> =>
  client instanceof GmailApiPort
    ? { ok: true, value: client }
    : { ok: false, error: { code: 'provider_error', message: 'Gmail client is not connected' } };
