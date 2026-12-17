import { describe, expect, it } from 'vitest';

import { createFakeGmailProvider } from './gmail.js';

describe('fake Gmail labels', () => {
  it('notifies an observer for each recorded call', async () => {
    const calls: string[] = [];
    const gmail = createFakeGmailProvider(undefined, (call) => {
      calls.push(call.kind);
    });

    await gmail.listLabels({});

    expect(calls).toEqual(['labels.list']);
  });

  it('lists, creates and deletes labels and records every call', async () => {
    const gmail = createFakeGmailProvider();

    await expect(gmail.listLabels({})).resolves.toEqual({
      ok: true,
      value: {
        labels: [
          { id: 'INBOX', name: 'INBOX', labelListVisibility: 'labelShow', messageListVisibility: 'hide', messagesTotal: 4 },
          { id: 'UNREAD', name: 'UNREAD', messagesTotal: 2 },
          { id: 'TRASH', name: 'TRASH', messagesTotal: 0 },
          { id: 'X', name: 'X', messagesTotal: 0 },
          { id: 'Y', name: 'Y', messagesTotal: 0 },
        ],
      },
    });
    await expect(gmail.getLabel({ id: 'INBOX' })).resolves.toMatchObject({
      ok: true,
      value: { id: 'INBOX', name: 'INBOX', messagesTotal: 4 },
    });
    await expect(gmail.getLabel({})).resolves.toMatchObject({
      ok: false,
      error: { message: 'Label id is required' },
    });
    await expect(gmail.getLabel({ id: 'missing' })).resolves.toMatchObject({ ok: false, error: { code: 'not_found' } });

    await expect(
      gmail.createLabel({ name: 'Archive', labelListVisibility: 'labelShow', messageListVisibility: 'show' }),
    ).resolves.toEqual({
      ok: true,
      value: { id: 'Label_6', name: 'Archive' },
    });
    expect(gmail.mailbox.labels.at(-1)).toMatchObject({ labelListVisibility: 'labelShow', messageListVisibility: 'show' });

    await expect(gmail.createLabel({ name: 'Archive' })).resolves.toMatchObject({
      ok: false,
      error: { code: 'provider_error', message: 'Label already exists' },
    });
    await expect(gmail.createLabel({})).resolves.toMatchObject({
      ok: false,
      error: { message: 'Label name is required' },
    });

    const labelId = gmail.mailbox.labels.find((label) => label.name === 'Archive')?.id ?? '';
    await expect(gmail.deleteLabel({ id: labelId })).resolves.toMatchObject({ ok: true, value: { deleted: true } });
    await expect(gmail.deleteLabel({})).resolves.toMatchObject({ ok: false, error: { message: 'Label id is required' } });
    await expect(gmail.deleteLabel({ id: 'missing' })).resolves.toMatchObject({ ok: false, error: { code: 'not_found' } });
    await expect(gmail.deleteLabel({ id: 'INBOX' })).resolves.toMatchObject({
      ok: false,
      error: { message: 'Label is not empty' },
    });

    expect(gmail.callsOf('labels.create')).toHaveLength(3);
    expect(gmail.calls.map((call) => call.kind)).toContain('labels.list');
  });

  it('fails the next call of a chosen kind exactly once', async () => {
    const gmail = createFakeGmailProvider();
    gmail.failNext = 'labels.create';

    await expect(gmail.createLabel({ name: 'Once' })).resolves.toMatchObject({ ok: false, error: { code: 'provider_error' } });
    await expect(gmail.createLabel({ name: 'Once' })).resolves.toMatchObject({ ok: true });
  });
});

describe('fake Gmail reads', () => {
  it('filters the message list by label, query, spam-trash and maxResults', async () => {
    const gmail = createFakeGmailProvider();

    await expect(gmail.listMessages({})).resolves.toMatchObject({ ok: true, value: { resultSizeEstimate: 4 } });
    await expect(gmail.listMessages({ labelIds: ['UNREAD'] })).resolves.toMatchObject({
      ok: true,
      value: { messages: [{ id: 'msg-1' }, { id: 'msg-3' }] },
    });
    await expect(gmail.listMessages({ q: 'gamma' })).resolves.toMatchObject({
      ok: true,
      value: { messages: [{ id: 'msg-3' }] },
    });
    await expect(gmail.listMessages({ maxResults: 1 })).resolves.toEqual({
      ok: true,
      value: { messages: [{ id: 'msg-1', threadId: 'thr-1' }], resultSizeEstimate: 4, nextPageToken: '1' },
    });

    await gmail.trashMessage({ id: 'msg-4' });
    await expect(gmail.listMessages({})).resolves.toMatchObject({ ok: true, value: { resultSizeEstimate: 3 } });
    await expect(gmail.listMessages({ includeSpamTrash: true })).resolves.toMatchObject({
      ok: true,
      value: { resultSizeEstimate: 4 },
    });
  });

  it('pages the message list through pageToken and stops on the last page', async () => {
    const gmail = createFakeGmailProvider();
    gmail.pageSize = 2;

    const first = await gmail.listMessages({ maxResults: 10 });
    expect(first).toEqual({
      ok: true,
      value: {
        messages: [
          { id: 'msg-1', threadId: 'thr-1' },
          { id: 'msg-2', threadId: 'thr-1' },
        ],
        resultSizeEstimate: 4,
        nextPageToken: '2',
      },
    });
    await expect(gmail.listMessages({ maxResults: 10, pageToken: '2' })).resolves.toEqual({
      ok: true,
      value: {
        messages: [
          { id: 'msg-3', threadId: 'thr-2' },
          { id: 'msg-4', threadId: 'thr-2' },
        ],
        resultSizeEstimate: 4,
      },
    });
  });

  it('reads single messages and threads and reports missing ones', async () => {
    const gmail = createFakeGmailProvider();

    await expect(gmail.getMessage({ id: 'msg-1' })).resolves.toMatchObject({
      ok: true,
      value: { id: 'msg-1', threadId: 'thr-1', labelIds: ['INBOX', 'UNREAD'], subject: 'Alpha' },
    });
    await expect(gmail.getMessage({})).resolves.toMatchObject({ ok: false, error: { message: 'Message id is required' } });
    await expect(gmail.getMessage({ id: 'nope' })).resolves.toMatchObject({ ok: false, error: { code: 'not_found' } });

    await expect(gmail.getThread({ id: 'thr-1' })).resolves.toMatchObject({
      ok: true,
      value: { id: 'thr-1', messages: [{ id: 'msg-1' }, { id: 'msg-2' }] },
    });
    await expect(gmail.getThread({})).resolves.toMatchObject({ ok: false, error: { message: 'Thread id is required' } });
    await expect(gmail.getThread({ id: 'nope' })).resolves.toMatchObject({ ok: false, error: { code: 'not_found' } });
  });
});

describe('fake Gmail mutations', () => {
  it('applies label changes per message and per thread', async () => {
    const gmail = createFakeGmailProvider();

    await expect(gmail.modifyMessage({ id: 'msg-1', addLabelIds: ['X'], removeLabelIds: ['UNREAD'] })).resolves.toMatchObject({
      ok: true,
      value: { labelIds: ['INBOX', 'X'] },
    });
    expect(gmail.labelsForMessage('msg-1')).toEqual(['INBOX', 'X']);
    await expect(gmail.modifyMessage({})).resolves.toMatchObject({ ok: false, error: { message: 'Message id is required' } });
    await expect(gmail.modifyMessage({ id: 'nope' })).resolves.toMatchObject({ ok: false, error: { code: 'not_found' } });

    await expect(gmail.modifyThread({ id: 'thr-2', addLabelIds: ['Y'] })).resolves.toMatchObject({
      ok: true,
      value: { id: 'thr-2', messages: [{ id: 'msg-3' }, { id: 'msg-4' }] },
    });
    expect(gmail.labelsForMessage('msg-3')).toEqual(['INBOX', 'UNREAD', 'Y']);
    expect(gmail.labelsForMessage('msg-4')).toEqual(['INBOX', 'Y']);
    expect(gmail.callsOf('messages.modify')).toHaveLength(3);
    expect(gmail.callsOf('threads.modify')).toHaveLength(1);

    await expect(gmail.modifyThread({})).resolves.toMatchObject({ ok: false, error: { message: 'Thread id is required' } });
    await expect(gmail.modifyThread({ id: 'nope' })).resolves.toMatchObject({ ok: false, error: { code: 'not_found' } });
  });

  it('moves messages to and from the trash', async () => {
    const gmail = createFakeGmailProvider();

    await expect(gmail.trashMessage({ id: 'msg-2' })).resolves.toMatchObject({ ok: true, value: { labelIds: ['TRASH'] } });
    await expect(gmail.untrashMessage({ id: 'msg-2' })).resolves.toMatchObject({ ok: true, value: { labelIds: ['INBOX'] } });
    await expect(gmail.trashMessage({})).resolves.toMatchObject({ ok: false, error: { message: 'Message id is required' } });
    await expect(gmail.trashMessage({ id: 'nope' })).resolves.toMatchObject({ ok: false, error: { code: 'not_found' } });
    await expect(gmail.untrashMessage({})).resolves.toMatchObject({ ok: false, error: { message: 'Message id is required' } });
    await expect(gmail.untrashMessage({ id: 'nope' })).resolves.toMatchObject({ ok: false, error: { code: 'not_found' } });
  });

  it('creates and deletes drafts and appends sent messages', async () => {
    const gmail = createFakeGmailProvider();

    const draft = await gmail.createDraft({
      to: ['alice@example.com'],
      cc: ['bob@example.com'],
      subject: 'Hi',
      body: 'Body',
      threadId: 'thr-1',
    });
    expect(draft).toEqual({
      ok: true,
      value: {
        id: 'draft-1',
        message: { id: 'draft-message-1', threadId: 'thr-1', labelIds: ['DRAFT'] },
        historyId: '1',
        snippet: 'Body',
      },
    });
    expect(gmail.mailbox.drafts[0]?.message.cc).toEqual(['bob@example.com']);
    expect(gmail.mailbox.drafts).toHaveLength(1);
    gmail.editDraft('missing', 'Ignored');
    gmail.editDraft('draft-1', 'Updated draft body');
    expect(gmail.mailbox.drafts[0]?.message.body).toBe('Updated draft body');

    await expect(gmail.createDraft({})).resolves.toMatchObject({ ok: true, value: { id: 'draft-2' } });
    await expect(gmail.deleteDraft({ id: 'draft-2' })).resolves.toMatchObject({ ok: true, value: { deleted: true } });
    await expect(gmail.deleteDraft({})).resolves.toMatchObject({ ok: false, error: { message: 'Draft id is required' } });
    await expect(gmail.deleteDraft({ id: 'draft-2' })).resolves.toMatchObject({ ok: false, error: { code: 'not_found' } });

    await expect(gmail.sendMessage({ to: ['alice@example.com'], subject: 'Hi', body: 'Body' })).resolves.toMatchObject({
      ok: true,
      value: { id: 'sent-1', labelIds: ['SENT'], to: ['alice@example.com'] },
    });
    await expect(gmail.sendMessage({ to: ['alice@example.com'], bcc: ['hidden@example.com'] })).resolves.toMatchObject({
      ok: true,
      value: { id: 'sent-2', bcc: ['hidden@example.com'] },
    });
    await expect(gmail.sendMessage({})).resolves.toMatchObject({ ok: true, value: { id: 'sent-3', subject: '', body: '' } });
    expect(gmail.mailbox.sent).toHaveLength(3);
  });

  it('returns queued provider failures for draft, send and trash mutations', async () => {
    const gmail = createFakeGmailProvider();

    gmail.failWith('labels.list', { code: 'provider_error', message: 'labels failed' });
    gmail.failWith('labels.get', { code: 'provider_error', message: 'label failed' });
    gmail.failWith('messages.get', { code: 'provider_error', message: 'message failed' });
    gmail.failWith('threads.get', { code: 'provider_error', message: 'thread failed' });
    gmail.failWith('messages.modify', { code: 'provider_error', message: 'modify failed' });
    gmail.failWith('threads.modify', { code: 'provider_error', message: 'thread modify failed' });
    gmail.failWith('drafts.get', { code: 'provider_error', message: 'draft get failed' });
    gmail.failWith('drafts.delete', { code: 'provider_error', message: 'draft failed' });
    gmail.failWith('messages.send', { code: 'provider_error', message: 'send failed' });
    gmail.failWith('messages.trash', { code: 'provider_error', message: 'trash failed' });
    gmail.failWith('messages.untrash', { code: 'provider_error', message: 'untrash failed' });

    await expect(gmail.listLabels({})).resolves.toMatchObject({ ok: false, error: { message: 'labels failed' } });
    await expect(gmail.getLabel({ id: 'INBOX' })).resolves.toMatchObject({ ok: false, error: { message: 'label failed' } });
    await expect(gmail.getMessage({ id: 'msg-1' })).resolves.toMatchObject({ ok: false, error: { message: 'message failed' } });
    await expect(gmail.getThread({ id: 'thr-1' })).resolves.toMatchObject({ ok: false, error: { message: 'thread failed' } });
    await expect(gmail.modifyMessage({ id: 'msg-1' })).resolves.toMatchObject({ ok: false, error: { message: 'modify failed' } });
    await expect(gmail.modifyThread({ id: 'thr-1' })).resolves.toMatchObject({
      ok: false,
      error: { message: 'thread modify failed' },
    });
    await expect(gmail.getDraft({ id: 'draft-1' })).resolves.toMatchObject({ ok: false, error: { message: 'draft get failed' } });
    await expect(gmail.deleteDraft({ id: 'draft-1' })).resolves.toMatchObject({ ok: false, error: { message: 'draft failed' } });
    await expect(gmail.sendMessage({ to: ['alice@example.com'] })).resolves.toMatchObject({
      ok: false,
      error: { message: 'send failed' },
    });
    await expect(gmail.trashMessage({ id: 'msg-1' })).resolves.toMatchObject({ ok: false, error: { message: 'trash failed' } });
    await expect(gmail.untrashMessage({ id: 'msg-1' })).resolves.toMatchObject({
      ok: false,
      error: { message: 'untrash failed' },
    });
  });

  it('ignores label helpers for unknown messages', () => {
    const gmail = createFakeGmailProvider();

    gmail.setMessageLabels('nope', ['X']);

    expect(gmail.labelsForMessage('nope')).toEqual([]);
    expect(gmail.labelsForMessage('msg-1')).toEqual(['INBOX', 'UNREAD']);
  });
});
