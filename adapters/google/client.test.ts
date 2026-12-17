import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { z } from 'zod';

import type { AppError, JsonValue, Result } from '#core/domain/index.js';

import { createGmailClient, createRetryPolicy, retryDelayMs } from './client.js';
import { isUncertainFailure } from './errors.js';
import { GMAIL_FIXTURES, GMAIL_FIXTURE_IDS } from './fake/fixtures.js';
import { GmailStub, type StubRequest } from './fake/stub-server.js';
import type { GmailApiPort } from './gmail-api.js';
import { gmailOperationDescriptors } from './operations/gmail/index.js';

const retry = { attempts: 3, waitBeforeRetry: () => Promise.resolve() };

const googleError = (code: number, status: string, reason: string): JsonValue => ({
  error: {
    code,
    message: 'Google said no',
    errors: [{ message: 'Google said no', domain: 'global', reason }],
    status,
  },
});

const rawSchema = z.object({ raw: z.string() });

const requestBody = (request: StubRequest | undefined): unknown => {
  const parsed: unknown = JSON.parse(request?.body ?? '{}');
  return parsed;
};

const draftSchema = z.object({ message: rawSchema });

const rawMessageOf = (request: StubRequest | undefined): string =>
  Buffer.from(rawSchema.parse(requestBody(request)).raw, 'base64url').toString('utf8');

const rawDraftOf = (request: StubRequest | undefined): string =>
  Buffer.from(draftSchema.parse(requestBody(request)).message.raw, 'base64url').toString('utf8');

const value = (result: Result<JsonValue, AppError>): JsonValue => {
  if (!result.ok) throw new Error(`Expected ok, got ${result.error.code}: ${result.error.message}`);
  return result.value;
};

const failure = (result: Result<JsonValue, AppError>): AppError => {
  if (result.ok) throw new Error('Expected a failure');
  return result.error;
};

let stub: GmailStub;
let client: GmailApiPort;

beforeEach(async () => {
  stub = new GmailStub();
  await stub.start();
  client = await createGmailClient({ accessToken: 'ya29.stub-access-token', retry, rootUrl: stub.rootUrl });
});

afterEach(async () => {
  await stub.stop();
});

describe('recorded Gmail fixtures', () => {
  it('covers every catalog operation', () => {
    const missing = gmailOperationDescriptors
      .map((descriptor) => descriptor.meta.id)
      .filter((id) => !Object.hasOwn(GMAIL_FIXTURES, id));
    expect(missing).toEqual([]);
  });

  it('records the compensation calls the undo handlers issue', () => {
    expect(Object.keys(GMAIL_FIXTURES)).toEqual(
      expect.arrayContaining(['gmail.labels.delete', 'gmail.drafts.delete']),
    );
  });
});

describe('createGmailClient', () => {
  it('sends the connection access token as a bearer', async () => {
    value(await client.listLabels({}));
    expect(stub.requests[0]?.authorization).toBe('Bearer ya29.stub-access-token');
  });

  it('normalises the label list', async () => {
    expect(value(await client.listLabels({}))).toEqual({
      labels: [
        {
          id: 'INBOX',
          name: 'INBOX',
          labelListVisibility: 'labelShow',
          messageListVisibility: 'hide',
          messagesTotal: 4,
        },
        { id: 'Label_9', name: 'triage', messagesTotal: 0 },
      ],
    });
  });

  it('creates and deletes a label', async () => {
    expect(value(await client.createLabel({ name: 'newsletter', labelListVisibility: 'labelShow' }))).toEqual({
      id: GMAIL_FIXTURE_IDS.labelId,
      name: 'newsletter',
    });
    expect(requestBody(stub.requests[0])).toEqual({
      name: 'newsletter',
      labelListVisibility: 'labelShow',
    });
    expect(value(await client.deleteLabel({ id: GMAIL_FIXTURE_IDS.labelId }))).toEqual({
      id: GMAIL_FIXTURE_IDS.labelId,
      deleted: true,
    });
  });

  it('reads a single label and a whole draft back from Google', async () => {
    expect(value(await client.getLabel({ id: GMAIL_FIXTURE_IDS.labelId }))).toEqual({
      id: GMAIL_FIXTURE_IDS.labelId,
      name: 'newsletter',
      messagesTotal: 0,
    });
    expect(value(await client.getDraft({ id: GMAIL_FIXTURE_IDS.draftId }))).toEqual({
      id: GMAIL_FIXTURE_IDS.draftId,
      message: {
        id: '18f9000000000002',
        threadId: '18f9000000000002',
        labelIds: ['DRAFT'],
        historyId: '992213',
        from: 'owner@example.com',
        to: ['friend@example.com'],
        subject: 'Hello',
        body: 'Body text',
        snippet: 'Body text',
        date: '2025-09-22T08:00:00.000Z',
      },
    });
    expect(stub.requests[1]?.query).toContain('format=full');

    expect(failure(await client.getLabel({}))).toMatchObject({ code: 'validation' });
    expect(failure(await client.getDraft({}))).toMatchObject({ code: 'validation' });

    stub.queued.push({ status: 200, body: { id: GMAIL_FIXTURE_IDS.draftId } });
    expect(failure(await client.getDraft({ id: GMAIL_FIXTURE_IDS.draftId }))).toMatchObject({
      code: 'provider_error',
      message: 'Gmail returned an unexpected draft',
    });
  });

  it('normalises a message list and forwards the query arguments', async () => {
    expect(
      value(
        await client.listMessages({
          q: 'older_than:1y',
          labelIds: ['INBOX'],
          maxResults: 2,
          includeSpamTrash: false,
          pageToken: '12345',
        }),
      ),
    ).toEqual({
      messages: [
        { id: GMAIL_FIXTURE_IDS.messageId, threadId: GMAIL_FIXTURE_IDS.threadId },
        { id: GMAIL_FIXTURE_IDS.siblingId, threadId: GMAIL_FIXTURE_IDS.threadId },
      ],
      nextPageToken: '09876543210',
      resultSizeEstimate: 2,
    });
    const query = stub.requests[0]?.query ?? '';
    expect(query).toContain('q=older_than%3A1y');
    expect(query).toContain('labelIds=INBOX');
    expect(query).toContain('maxResults=2');
    expect(query).toContain('includeSpamTrash=false');
    expect(query).toContain('pageToken=12345');
  });

  it('normalises a message into the port shape', async () => {
    expect(value(await client.getMessage({ id: GMAIL_FIXTURE_IDS.messageId, format: 'metadata' }))).toEqual({
      id: GMAIL_FIXTURE_IDS.messageId,
      threadId: GMAIL_FIXTURE_IDS.threadId,
      labelIds: ['INBOX', 'UNREAD'],
      historyId: '992211',
      from: 'alice@example.com',
      to: ['owner@example.com'],
      cc: ['bob@example.com', 'carol@example.com'],
      subject: 'Quarterly report',
      body: 'Quarterly report attached',
      snippet: 'Quarterly report attached',
      date: '2025-09-22T08:00:00.000Z',
    });
    expect(stub.requests[0]?.query).toContain('format=metadata');
  });

  it('reads the body out of a nested multipart message', async () => {
    const plain = (text: string): JsonValue => ({
      mimeType: 'text/plain',
      body: { data: Buffer.from(text, 'utf8').toString('base64url') },
    });
    stub.queued.push({
      status: 200,
      body: {
        id: GMAIL_FIXTURE_IDS.messageId,
        threadId: GMAIL_FIXTURE_IDS.threadId,
        payload: {
          mimeType: 'multipart/mixed',
          headers: [{ name: 'Subject', value: 'Nested' }],
          parts: [
            { mimeType: 'application/pdf', body: { data: 'JVBERi0=' } },
            { mimeType: 'multipart/alternative', parts: [plain('Zapłać fakturę — proszę')] },
          ],
        },
      },
    });

    expect(value(await client.getMessage({ id: GMAIL_FIXTURE_IDS.messageId }))).toMatchObject({
      subject: 'Nested',
      body: 'Zapłać fakturę — proszę',
    });
  });

  it('normalises a thread into a list of messages', async () => {
    const thread = value(await client.getThread({ id: GMAIL_FIXTURE_IDS.threadId }));
    expect(thread).toMatchObject({
      id: GMAIL_FIXTURE_IDS.threadId,
      messages: [{ id: GMAIL_FIXTURE_IDS.messageId }, { id: GMAIL_FIXTURE_IDS.siblingId }],
    });
  });

  it('modifies a message and a thread', async () => {
    expect(value(await client.modifyMessage({ id: GMAIL_FIXTURE_IDS.messageId, addLabelIds: [GMAIL_FIXTURE_IDS.labelId], removeLabelIds: ['UNREAD'] }))).toMatchObject({
      labelIds: ['INBOX', GMAIL_FIXTURE_IDS.labelId],
    });
    expect(requestBody(stub.requests[0])).toEqual({
      addLabelIds: [GMAIL_FIXTURE_IDS.labelId],
      removeLabelIds: ['UNREAD'],
    });
    expect(value(await client.modifyThread({ id: GMAIL_FIXTURE_IDS.threadId, addLabelIds: [GMAIL_FIXTURE_IDS.labelId] }))).toMatchObject({
      id: GMAIL_FIXTURE_IDS.threadId,
    });
  });

  it('trashes and untrashes a message', async () => {
    expect(value(await client.trashMessage({ id: GMAIL_FIXTURE_IDS.messageId }))).toMatchObject({
      labelIds: ['TRASH', 'UNREAD'],
    });
    expect(value(await client.untrashMessage({ id: GMAIL_FIXTURE_IDS.messageId }))).toMatchObject({
      labelIds: ['INBOX', 'UNREAD'],
    });
  });

  it('builds an RFC 2822 payload for a send', async () => {
    expect(value(await client.sendMessage({ to: ['friend@example.com'], cc: ['cc@example.com'], bcc: ['bcc@example.com'], subject: 'Hello', body: 'Body text' }))).toMatchObject({
      id: '18f9000000000001',
      labelIds: ['SENT'],
    });
    const raw = rawMessageOf(stub.requests[0]);
    expect(raw).toContain('To: friend@example.com');
    expect(raw).toContain('Cc: cc@example.com');
    expect(raw).toContain('Bcc: bcc@example.com');
    expect(raw).toContain('Subject: Hello');
    expect(raw).toContain(Buffer.from('Body text', 'utf8').toString('base64'));
  });

  it('encodes a non-ASCII subject as RFC 2047', async () => {
    value(await client.sendMessage({ to: ['friend@example.com'], subject: 'Zażółć gęślą', body: 'Body' }));
    const raw = rawMessageOf(stub.requests[0]);
    expect(raw).toContain(`Subject: =?UTF-8?B?${Buffer.from('Zażółć gęślą', 'utf8').toString('base64')}?=`);
    expect(raw).not.toContain('Cc:');
  });

  it('refuses a recipient carrying a header break and encodes one smuggled into a subject', async () => {
    expect(
      failure(
        await client.createDraft({ to: ['friend@example.com\r\nBcc: mallory@evil.test'], subject: 'Hello', body: 'Body' }),
      ).code,
    ).toBe('validation');
    expect(stub.requests).toHaveLength(0);

    value(await client.sendMessage({ to: ['friend@example.com'], subject: 'Hello\r\nBcc: mallory@evil.test', body: 'Body' }));
    const raw = rawMessageOf(stub.requests[0]);
    expect(raw).not.toContain('Bcc:');
    expect(raw).toContain(`Subject: =?UTF-8?B?${Buffer.from('Hello\r\nBcc: mallory@evil.test', 'utf8').toString('base64')}?=`);
  });

  it('creates and deletes a draft', async () => {
    expect(value(await client.createDraft({ to: ['friend@example.com'], subject: 'Draft', body: 'Body', threadId: GMAIL_FIXTURE_IDS.threadId }))).toEqual({
      id: GMAIL_FIXTURE_IDS.draftId,
      message: { id: '18f9000000000002', threadId: '18f9000000000002', labelIds: ['DRAFT'] },
      historyId: '',
      snippet: '',
    });
    expect(value(await client.deleteDraft({ id: GMAIL_FIXTURE_IDS.draftId }))).toEqual({
      id: GMAIL_FIXTURE_IDS.draftId,
      deleted: true,
    });
  });

  it('keeps a pre-flight refusal determinate while an unreadable response is uncertain', async () => {
    expect(isUncertainFailure(failure(await client.createLabel({})))).toBe(false);
    stub.queued.push({ status: 200, body: { nothing: true } });
    expect(isUncertainFailure(failure(await client.createLabel({ name: 'x' })))).toBe(true);
  });

  it('refuses input the Gmail surface cannot accept', async () => {
    expect(failure(await client.createLabel({})).code).toBe('validation');
    expect(failure(await client.deleteLabel({})).code).toBe('validation');
    expect(failure(await client.listMessages({ maxResults: -1 })).code).toBe('validation');
    expect(failure(await client.getMessage({})).code).toBe('validation');
    expect(failure(await client.getThread({})).code).toBe('validation');
    expect(failure(await client.modifyMessage({})).code).toBe('validation');
    expect(failure(await client.modifyThread({})).code).toBe('validation');
    expect(failure(await client.createDraft({})).code).toBe('validation');
    expect(failure(await client.deleteDraft({})).code).toBe('validation');
    expect(failure(await client.sendMessage({})).code).toBe('validation');
    expect(failure(await client.trashMessage({})).code).toBe('validation');
    expect(failure(await client.untrashMessage({})).code).toBe('validation');
    expect(stub.requests).toHaveLength(0);
  });

  it('maps an unexpected response shape to provider_error carrying nothing from the response', async () => {
    stub.queued.push({ status: 200, body: { labels: 'not-a-list' } });
    const shapeError = failure(await client.listLabels({}));
    expect(shapeError.code).toBe('provider_error');
    expect(shapeError.details).toEqual({ status: null });
    stub.queued.push({ status: 200, body: { id: 7 } });
    expect(failure(await client.getMessage({ id: GMAIL_FIXTURE_IDS.messageId })).code).toBe('provider_error');
    stub.queued.push({ status: 200, body: { nothing: true } });
    expect(failure(await client.getThread({ id: GMAIL_FIXTURE_IDS.threadId })).code).toBe('provider_error');
    stub.queued.push({ status: 200, body: { nothing: true } });
    expect(failure(await client.modifyThread({ id: GMAIL_FIXTURE_IDS.threadId })).code).toBe('provider_error');
    stub.queued.push({ status: 200, body: { nothing: true } });
    expect(failure(await client.createLabel({ name: 'x' })).code).toBe('provider_error');
    stub.queued.push({ status: 200, body: { nothing: true } });
    expect(failure(await client.createDraft({ to: ['a@example.com'], subject: 's', body: 'b' })).code).toBe('provider_error');
    stub.queued.push({ status: 200, body: { messages: [{ threadId: 1 }] } });
    expect(failure(await client.listMessages({})).code).toBe('provider_error');
  });

  it('maps an insufficient-scope refusal to scope_missing', async () => {
    stub.queued.push({ status: 403, body: googleError(403, 'PERMISSION_DENIED', 'insufficientPermissions') });
    const error = failure(await client.modifyMessage({ id: GMAIL_FIXTURE_IDS.messageId }));
    expect(error.code).toBe('scope_missing');
    expect(error.details).toEqual({ status: 403 });
  });

  it('maps a quota refusal and a 429 to rate_limited', async () => {
    stub.queued.push({ status: 403, body: googleError(403, 'RESOURCE_EXHAUSTED', 'userRateLimitExceeded') });
    expect(failure(await client.listLabels({})).code).toBe('rate_limited');
    stub.queued.push({ status: 429, body: googleError(429, 'RESOURCE_EXHAUSTED', 'rateLimitExceeded') });
    expect(failure(await client.listLabels({})).code).toBe('rate_limited');
  });

  it('maps 404 to not_found and 5xx to provider_error carrying the status', async () => {
    stub.queued.push({ status: 404, body: googleError(404, 'NOT_FOUND', 'notFound') });
    expect(failure(await client.getMessage({ id: GMAIL_FIXTURE_IDS.messageId })).code).toBe('not_found');
    stub.queued.push({ status: 500, body: googleError(500, 'INTERNAL', 'backendError') });
    const error = failure(await client.getMessage({ id: GMAIL_FIXTURE_IDS.messageId }));
    expect(error.code).toBe('provider_error');
    expect(error.details).toEqual({ status: 500 });
  });

  it('never retries inside the HTTP layer', async () => {
    stub.queued.push({ status: 503, body: googleError(503, 'UNAVAILABLE', 'backendError') });
    expect(failure(await client.listLabels({})).details).toEqual({ status: 503 });
    expect(stub.requests).toHaveLength(1);
  });

  it('maps a transport failure to a provider_error without a status', async () => {
    await stub.stop();
    const error = failure(await client.listLabels({}));
    expect(error.code).toBe('provider_error');
    expect(error.details).toEqual({ status: null });
  });
});

describe('createGmailClient fallbacks', () => {
  it('omits every optional argument Gmail does not need', async () => {
    value(await client.createLabel({ name: 'newsletter' }));
    expect(requestBody(stub.requests[0])).toEqual({ name: 'newsletter' });

    value(await client.getThread({ id: GMAIL_FIXTURE_IDS.threadId, format: 'metadata' }));
    expect(stub.requests[1]?.query).toContain('format=metadata');

    value(await client.listMessages({}));
    expect(stub.requests[2]?.query).toBe('');

    value(await client.createDraft({ to: ['friend@example.com'], subject: 'Draft', body: 'Body' }));
    expect(rawDraftOf(stub.requests[3])).toContain('To: friend@example.com');
  });

  it('leaves a message count Gmail did not report out instead of passing it off as zero', async () => {
    stub.queued.push({ status: 200, body: { labels: [{ id: 'Label_9', name: 'triage' }] } });
    expect(value(await client.listLabels({}))).toEqual({ labels: [{ id: 'Label_9', name: 'triage' }] });

    stub.queued.push({ status: 200, body: { id: 'Label_9', name: 'triage' } });
    expect(value(await client.getLabel({ id: 'Label_9' }))).toEqual({ id: 'Label_9', name: 'triage' });
  });

  it('fills in what a sparse Gmail response leaves out', async () => {
    stub.queued.push({
      status: 200,
      body: {
        id: 'abc',
        name: 'sparse',
        labelListVisibility: 'labelShow',
        messageListVisibility: 'show',
        messagesTotal: 3,
      },
    });
    expect(value(await client.createLabel({ name: 'sparse', messageListVisibility: 'show' }))).toEqual({
      id: 'abc',
      name: 'sparse',
      messagesTotal: 3,
    });

    stub.queued.push({ status: 200, body: { messages: [{ id: 'only-id' }] } });
    expect(value(await client.listMessages({ labelIds: [] }))).toEqual({
      messages: [{ id: 'only-id', threadId: 'only-id' }],
      resultSizeEstimate: 1,
    });

    stub.queued.push({ status: 200, body: { id: 'draft-1' } });
    expect(value(await client.createDraft({ to: [], subject: '', body: '' }))).toEqual({
      id: 'draft-1',
      message: { id: '', threadId: '', labelIds: [] },
      historyId: '',
      snippet: '',
    });
  });

  it('reads the body from a text part and the date from the Date header', async () => {
    stub.queued.push({
      status: 200,
      body: {
        id: 'abc',
        threadId: 'thr',
        historyId: '1',
        payload: {
          mimeType: 'multipart/alternative',
          headers: [{ name: 'Date', value: 'Mon, 22 Sep 2025 08:00:00 +0000' }],
          body: { size: 0 },
          parts: [
            { mimeType: 'text/html', body: { data: Buffer.from('<p>no</p>', 'utf8').toString('base64url') } },
            { mimeType: 'text/plain', body: { data: Buffer.from('plain part', 'utf8').toString('base64url') } },
          ],
        },
      },
    });

    expect(value(await client.getMessage({ id: GMAIL_FIXTURE_IDS.messageId }))).toMatchObject({
      body: 'plain part',
      date: 'Mon, 22 Sep 2025 08:00:00 +0000',
      snippet: '',
      labelIds: [],
    });
  });
});

describe('createRetryPolicy', () => {
  it('grows the delay exponentially and jitters inside the band', () => {
    const first = Array.from({ length: 32 }, () => retryDelayMs(1));
    const third = Array.from({ length: 32 }, () => retryDelayMs(3));
    expect(first.every((delay) => delay >= 250 && delay < 500)).toBe(true);
    expect(third.every((delay) => delay >= 1000 && delay < 2000)).toBe(true);
    expect(new Set(first).size).toBeGreaterThan(1);
  });

  it('waits before handing the attempt back', async () => {
    const policy = createRetryPolicy(2);
    const started = Date.now();
    await policy.waitBeforeRetry(1);
    expect(policy.attempts).toBe(2);
    expect(Date.now() - started).toBeGreaterThanOrEqual(200);
  });
});
