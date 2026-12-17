import {
  err,
  notFound,
  ok,
  providerError,
  type AppError,
  type JsonObject,
  type JsonValue,
  type Result,
} from '#core/domain/index.js';

import { GmailApiPort, type GmailDraft, type GmailLabel, type GmailMessage, type GmailRetryPolicy } from '../gmail-api.js';

export interface FakeGmailCall {
  kind: string;
  args: JsonObject;
}

export type FakeGmailCallSink = (call: FakeGmailCall) => void;

type FakeGmailLabel = GmailLabel & { messagesTotal: number };

export interface FakeGmailMailbox {
  labels: FakeGmailLabel[];
  messages: GmailMessage[];
  drafts: GmailDraft[];
  sent: GmailMessage[];
}

const sorted = (values: readonly string[]): readonly string[] => [...new Set(values)].sort((left, right) => left.localeCompare(right));

const historyIdAfter = (historyId: string): string => String(Number(historyId) + 1);

const mailboxMessage = (message: GmailMessage): JsonValue => ({
  id: message.id,
  threadId: message.threadId,
  labelIds: [...message.labelIds],
  historyId: message.historyId,
  from: message.from,
  to: [...message.to],
  ...(message.cc === undefined ? {} : { cc: [...message.cc] }),
  ...(message.bcc === undefined ? {} : { bcc: [...message.bcc] }),
  subject: message.subject,
  body: message.body,
  snippet: message.snippet,
  date: message.date,
});

const stringArray = (value: JsonValue | undefined): readonly string[] =>
  Array.isArray(value) ? value.filter((item) => typeof item === 'string') : [];

const optionalCc = (value: JsonValue | undefined): Pick<GmailMessage, 'cc'> => {
  const cc = stringArray(value);
  return cc.length === 0 ? {} : { cc };
};

const optionalBcc = (value: JsonValue | undefined): Pick<GmailMessage, 'bcc'> => {
  const bcc = stringArray(value);
  return bcc.length === 0 ? {} : { bcc };
};

const stringValue = (value: JsonValue | undefined): string | null => (typeof value === 'string' ? value : null);

const queryTerms = (value: JsonValue | undefined): readonly string[] =>
  typeof value === 'string' ? value.split(' OR ').map((term) => term.trim().toLocaleLowerCase()) : [];

const matchesTerms = (message: GmailMessage, terms: readonly string[]): boolean =>
  terms.length === 0 ||
  terms.some((term) => `${message.from} ${message.subject} ${message.snippet}`.toLocaleLowerCase().includes(term));

const seededFakeGmailMailbox = (): FakeGmailMailbox => ({
  labels: [
    { id: 'INBOX', name: 'INBOX', labelListVisibility: 'labelShow', messageListVisibility: 'hide', messagesTotal: 4 },
    { id: 'UNREAD', name: 'UNREAD', messagesTotal: 2 },
    { id: 'TRASH', name: 'TRASH', messagesTotal: 0 },
    { id: 'X', name: 'X', messagesTotal: 0 },
    { id: 'Y', name: 'Y', messagesTotal: 0 },
  ],
  messages: [
    {
      id: 'msg-1',
      threadId: 'thr-1',
      labelIds: ['INBOX', 'UNREAD'],
      historyId: '101',
      from: 'alice@example.com',
      to: ['owner@example.com'],
      subject: 'Alpha',
      body: 'Alpha body',
      snippet: 'Alpha body',
      date: '2026-09-22T08:00:00.000Z',
    },
    {
      id: 'msg-2',
      threadId: 'thr-1',
      labelIds: ['INBOX'],
      historyId: '102',
      from: 'bob@example.com',
      to: ['owner@example.com'],
      cc: ['carol@example.com'],
      subject: 'Beta',
      body: 'Beta body',
      snippet: 'Beta body',
      date: '2026-09-22T09:00:00.000Z',
    },
    {
      id: 'msg-3',
      threadId: 'thr-2',
      labelIds: ['INBOX', 'UNREAD'],
      historyId: '103',
      from: 'carol@example.com',
      to: ['owner@example.com'],
      subject: 'Gamma',
      body: 'Gamma body',
      snippet: 'Gamma body',
      date: '2026-09-22T10:00:00.000Z',
    },
    {
      id: 'msg-4',
      threadId: 'thr-2',
      labelIds: ['INBOX'],
      historyId: '104',
      from: 'dave@example.com',
      to: ['owner@example.com'],
      subject: 'Delta',
      body: 'Delta body',
      snippet: 'Delta body',
      date: '2026-09-22T11:00:00.000Z',
    },
  ],
  drafts: [],
  sent: [],
});

const instantRetry = (): GmailRetryPolicy => ({ attempts: 3, waitBeforeRetry: () => Promise.resolve() });

export class FakeGmailProvider extends GmailApiPort {
  readonly calls: FakeGmailCall[] = [];
  readonly mailbox: FakeGmailMailbox = seededFakeGmailMailbox();
  readonly retry: GmailRetryPolicy;
  private readonly onCall: FakeGmailCallSink | undefined;
  failNext: string | null = null;
  pageSize: number | null = null;
  private readonly faults = new Map<string, AppError[]>();
  private readonly crashes = new Map<string, Error>();

  constructor(retry: GmailRetryPolicy = instantRetry(), onCall?: FakeGmailCallSink) {
    super();
    this.retry = retry;
    this.onCall = onCall;
  }

  failWith(kind: string, ...errors: readonly AppError[]): void {
    this.faults.set(kind, [...(this.faults.get(kind) ?? []), ...errors]);
  }

  throwOn(kind: string, cause: Error): void {
    this.crashes.set(kind, cause);
  }

  record(kind: string, args: JsonObject): void {
    const call = { kind, args };
    this.calls.push(call);
    this.onCall?.(call);
  }

  callsOf(kind: string): readonly FakeGmailCall[] {
    return this.calls.filter((call) => call.kind === kind);
  }

  labelsForMessage(id: string): readonly string[] {
    const message = this.messageById(id);
    return message.ok ? message.value.labelIds : [];
  }

  setMessageLabels(id: string, labelIds: readonly string[]): void {
    const message = this.messageById(id);
    if (message.ok) this.replaceLabels(message.value, labelIds);
  }

  appendToThread(threadId: string, message: Pick<GmailMessage, 'id' | 'labelIds'>): void {
    this.mailbox.messages.push({
      threadId,
      id: message.id,
      labelIds: sorted(message.labelIds),
      historyId: '200',
      from: 'eve@example.com',
      to: ['owner@example.com'],
      subject: 'Reply',
      body: 'Reply body',
      snippet: 'Reply body',
      date: '2026-09-22T13:00:00.000Z',
    });
    this.refreshLabelCounts();
  }

  private maybeFail(kind: string) {
    const crash = this.crashes.get(kind);
    if (crash !== undefined) {
      this.crashes.delete(kind);
      throw crash;
    }
    const queued = this.faults.get(kind) ?? [];
    const next = queued.shift();
    if (next !== undefined) return err(next);
    if (this.failNext !== kind) return null;
    this.failNext = null;
    return err(providerError(`Fake Gmail failure for ${kind}`));
  }

  private messageById(id: string) {
    const message = this.mailbox.messages.find((item) => item.id === id);
    return message === undefined ? err(notFound('Gmail message not found')) : ok(message);
  }

  private draftById(id: string) {
    const draft = this.mailbox.drafts.find((item) => item.id === id);
    return draft === undefined ? err(notFound('Gmail draft not found')) : ok(draft);
  }

  private labelById(id: string) {
    const label = this.mailbox.labels.find((item) => item.id === id);
    return label === undefined ? err(notFound('Gmail label not found')) : ok(label);
  }

  private replaceLabels(message: GmailMessage, labelIds: readonly string[]): JsonValue {
    message.labelIds = sorted(labelIds);
    message.historyId = historyIdAfter(message.historyId);
    this.refreshLabelCounts();
    return mailboxMessage(message);
  }

  private refreshLabelCounts(): void {
    for (const label of this.mailbox.labels) {
      label.messagesTotal = this.mailbox.messages.filter((message) => message.labelIds.includes(label.id)).length;
    }
  }

  renameLabel(id: string, name: string): void {
    const label = this.mailbox.labels.find((item) => item.id === id);
    if (label !== undefined) label.name = name;
  }

  editDraft(id: string, body: string): void {
    const draft = this.mailbox.drafts.find((item) => item.id === id);
    if (draft === undefined) return;
    draft.message.body = body;
    draft.message.snippet = body.slice(0, 64);
    draft.message.historyId = historyIdAfter(draft.message.historyId);
  }

  listLabels(input: JsonObject): Promise<Result<JsonValue, AppError>> {
    this.record('labels.list', input);
    const failure = this.maybeFail('labels.list');
    if (failure !== null) return Promise.resolve(failure);
    return Promise.resolve(ok({ labels: this.mailbox.labels.map((label) => ({ ...label })) }));
  }

  getLabel(input: JsonObject): Promise<Result<JsonValue, AppError>> {
    this.record('labels.get', input);
    const failure = this.maybeFail('labels.get');
    if (failure !== null) return Promise.resolve(failure);
    const id = stringValue(input.id);
    if (id === null) return Promise.resolve(err(providerError('Label id is required')));
    const label = this.labelById(id);
    return Promise.resolve(
      label.ok ? ok({ id: label.value.id, name: label.value.name, messagesTotal: label.value.messagesTotal }) : label,
    );
  }

  createLabel(input: JsonObject): Promise<Result<JsonValue, AppError>> {
    this.record('labels.create', input);
    const failure = this.maybeFail('labels.create');
    if (failure !== null) return Promise.resolve(failure);
    const name = stringValue(input.name);
    if (name === null) return Promise.resolve(err(providerError('Label name is required')));
    if (this.mailbox.labels.some((label) => label.name === name)) return Promise.resolve(err(providerError('Label already exists')));
    const label = {
      id: `Label_${String(this.mailbox.labels.length + 1)}`,
      name,
      ...(typeof input.labelListVisibility === 'string' ? { labelListVisibility: input.labelListVisibility } : {}),
      ...(typeof input.messageListVisibility === 'string' ? { messageListVisibility: input.messageListVisibility } : {}),
      messagesTotal: 0,
    };
    this.mailbox.labels.push(label);
    return Promise.resolve(ok({ id: label.id, name: label.name }));
  }

  deleteLabel(input: JsonObject) {
    this.record('labels.delete', input);
    const failure = this.maybeFail('labels.delete');
    if (failure !== null) return Promise.resolve(failure);
    const id = stringValue(input.id);
    if (id === null) return Promise.resolve(err(providerError('Label id is required')));
    const label = this.labelById(id);
    if (!label.ok) return Promise.resolve(label);
    if (label.value.messagesTotal !== 0) return Promise.resolve(err(providerError('Label is not empty')));
    this.mailbox.labels = this.mailbox.labels.filter((item) => item.id !== id);
    return Promise.resolve(ok({ id, deleted: true }));
  }

  listMessages(input: JsonObject): Promise<Result<JsonValue, AppError>> {
    this.record('messages.list', input);
    const failure = this.maybeFail('messages.list');
    if (failure !== null) return Promise.resolve(failure);
    const labelIds = stringArray(input.labelIds);
    const requested = typeof input.maxResults === 'number' ? input.maxResults : 100;
    const pageSize = this.pageSize === null ? requested : Math.min(requested, this.pageSize);
    const terms = queryTerms(input.q);
    const includeSpamTrash = input.includeSpamTrash === true;
    const matching = this.mailbox.messages
      .filter((message) => includeSpamTrash || !message.labelIds.includes('TRASH'))
      .filter((message) => labelIds.every((labelId) => message.labelIds.includes(labelId)))
      .filter((message) => matchesTerms(message, terms));
    const start = Number(stringValue(input.pageToken) ?? '0');
    const end = start + pageSize;
    const messages = matching.slice(start, end).map((message) => ({ id: message.id, threadId: message.threadId }));
    return Promise.resolve(
      ok({
        messages,
        resultSizeEstimate: matching.length,
        ...(end < matching.length ? { nextPageToken: String(end) } : {}),
      }),
    );
  }

  getMessage(input: JsonObject) {
    this.record('messages.get', input);
    const failure = this.maybeFail('messages.get');
    if (failure !== null) return Promise.resolve(failure);
    const id = stringValue(input.id);
    if (id === null) return Promise.resolve(err(providerError('Message id is required')));
    const message = this.messageById(id);
    return Promise.resolve(message.ok ? ok(mailboxMessage(message.value)) : message);
  }

  getThread(input: JsonObject) {
    this.record('threads.get', input);
    const failure = this.maybeFail('threads.get');
    if (failure !== null) return Promise.resolve(failure);
    const id = stringValue(input.id);
    if (id === null) return Promise.resolve(err(providerError('Thread id is required')));
    const messages = this.mailbox.messages.filter((message) => message.threadId === id).map(mailboxMessage);
    return Promise.resolve(messages.length === 0 ? err(notFound('Gmail thread not found')) : ok({ id, messages }));
  }

  private applyLabelChange(message: GmailMessage, input: JsonObject): JsonValue {
    const next = new Set(message.labelIds);
    for (const labelId of stringArray(input.addLabelIds)) next.add(labelId);
    for (const labelId of stringArray(input.removeLabelIds)) next.delete(labelId);
    return this.replaceLabels(message, [...next]);
  }

  modifyMessage(input: JsonObject) {
    this.record('messages.modify', input);
    const failure = this.maybeFail('messages.modify');
    if (failure !== null) return Promise.resolve(failure);
    const id = stringValue(input.id);
    if (id === null) return Promise.resolve(err(providerError('Message id is required')));
    const message = this.messageById(id);
    if (!message.ok) return Promise.resolve(message);
    return Promise.resolve(ok(this.applyLabelChange(message.value, input)));
  }

  modifyThread(input: JsonObject) {
    this.record('threads.modify', input);
    const failure = this.maybeFail('threads.modify');
    if (failure !== null) return Promise.resolve(failure);
    const id = stringValue(input.id);
    if (id === null) return Promise.resolve(err(providerError('Thread id is required')));
    const messages = this.mailbox.messages.filter((message) => message.threadId === id);
    if (messages.length === 0) return Promise.resolve(err(notFound('Gmail thread not found')));
    return Promise.resolve(ok({ id, messages: messages.map((message) => this.applyLabelChange(message, input)) }));
  }

  getDraft(input: JsonObject): Promise<Result<JsonValue, AppError>> {
    this.record('drafts.get', input);
    const failure = this.maybeFail('drafts.get');
    if (failure !== null) return Promise.resolve(failure);
    const id = stringValue(input.id);
    if (id === null) return Promise.resolve(err(providerError('Draft id is required')));
    const draft = this.draftById(id);
    return Promise.resolve(draft.ok ? ok({ id: draft.value.id, message: mailboxMessage(draft.value.message) }) : draft);
  }

  createDraft(input: JsonObject): Promise<Result<JsonValue, AppError>> {
    this.record('drafts.create', input);
    const failure = this.maybeFail('drafts.create');
    if (failure !== null) return Promise.resolve(failure);
    const draftId = `draft-${String(this.mailbox.drafts.length + 1)}`;
    const message: GmailMessage = {
      id: `draft-message-${String(this.mailbox.drafts.length + 1)}`,
      threadId: stringValue(input.threadId) ?? `draft-thread-${String(this.mailbox.drafts.length + 1)}`,
      labelIds: ['DRAFT'],
      historyId: '1',
      from: 'owner@example.com',
      to: stringArray(input.to),
      ...optionalCc(input.cc),
      ...optionalBcc(input.bcc),
      subject: stringValue(input.subject) ?? '',
      body: stringValue(input.body) ?? '',
      snippet: stringValue(input.body)?.slice(0, 64) ?? '',
      date: '2026-09-22T11:00:00.000Z',
    };
    const draft = { id: draftId, message };
    this.mailbox.drafts.push(draft);
    return Promise.resolve(
      ok({
        id: draft.id,
        message: { id: message.id, threadId: message.threadId, labelIds: [...message.labelIds] },
        historyId: message.historyId,
        snippet: message.snippet,
      }),
    );
  }

  deleteDraft(input: JsonObject) {
    this.record('drafts.delete', input);
    const failure = this.maybeFail('drafts.delete');
    if (failure !== null) return Promise.resolve(failure);
    const id = stringValue(input.id);
    if (id === null) return Promise.resolve(err(providerError('Draft id is required')));
    const draft = this.draftById(id);
    if (!draft.ok) return Promise.resolve(draft);
    this.mailbox.drafts = this.mailbox.drafts.filter((item) => item.id !== id);
    return Promise.resolve(ok({ id, deleted: true }));
  }

  sendMessage(input: JsonObject) {
    this.record('messages.send', input);
    const failure = this.maybeFail('messages.send');
    if (failure !== null) return Promise.resolve(failure);
    const message: GmailMessage = {
      id: `sent-${String(this.mailbox.sent.length + 1)}`,
      threadId: `sent-thread-${String(this.mailbox.sent.length + 1)}`,
      labelIds: ['SENT'],
      historyId: '1',
      from: 'owner@example.com',
      to: stringArray(input.to),
      ...optionalCc(input.cc),
      ...optionalBcc(input.bcc),
      subject: stringValue(input.subject) ?? '',
      body: stringValue(input.body) ?? '',
      snippet: stringValue(input.body)?.slice(0, 64) ?? '',
      date: '2026-09-22T12:00:00.000Z',
    };
    this.mailbox.sent.push(message);
    this.mailbox.messages.push(message);
    return Promise.resolve(ok(mailboxMessage(message)));
  }

  trashMessage(input: JsonObject) {
    this.record('messages.trash', input);
    const failure = this.maybeFail('messages.trash');
    if (failure !== null) return Promise.resolve(failure);
    const id = stringValue(input.id);
    if (id === null) return Promise.resolve(err(providerError('Message id is required')));
    const message = this.messageById(id);
    if (!message.ok) return Promise.resolve(message);
    const next = new Set(message.value.labelIds);
    next.add('TRASH');
    next.delete('INBOX');
    return Promise.resolve(ok(this.replaceLabels(message.value, [...next])));
  }

  untrashMessage(input: JsonObject) {
    this.record('messages.untrash', input);
    const failure = this.maybeFail('messages.untrash');
    if (failure !== null) return Promise.resolve(failure);
    const id = stringValue(input.id);
    if (id === null) return Promise.resolve(err(providerError('Message id is required')));
    const message = this.messageById(id);
    if (!message.ok) return Promise.resolve(message);
    const next = new Set(message.value.labelIds);
    next.delete('TRASH');
    next.add('INBOX');
    return Promise.resolve(ok(this.replaceLabels(message.value, [...next])));
  }
}

export const createFakeGmailProvider = (retry?: GmailRetryPolicy, onCall?: FakeGmailCallSink): FakeGmailProvider =>
  new FakeGmailProvider(retry ?? instantRetry(), onCall);
