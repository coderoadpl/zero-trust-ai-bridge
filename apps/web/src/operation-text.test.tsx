import { describe, expect, it } from 'vitest';

import { changeTense, diffSentence, httpCallOf, irreversibleEffect, labelChangeOf, labelListText, nothingChanged, undonePassive, undoSentence, type OperationRecord } from './operation-text.js';

const labels = (adding: readonly string[], removing: readonly string[]) => ({ kind: 'diff' as const, label: 'Labels', adding, removing });

const record = (overrides: Partial<OperationRecord>): OperationRecord => ({
  id: '22222222-2222-4222-8222-222222222222',
  projectId: null,
  sequence: 1,
  operationId: 'gmail.messages.send',
  kind: 'write',
  clientRef: null,
  input: {},
  inputHash: 'hash',
  status: 'proposed',
  preStateHash: null,
  preStatePurgedAt: null,
  previewedAt: null,
  result: null,
  error: null,
  attempts: 0,
  undoesOperationId: null,
  undoneByOperationId: null,
  boundRegistryVersion: null,
  proposedAt: null,
  decidedAt: null,
  startedAt: null,
  finishedAt: null,
  ...overrides,
});

describe('operation text', () => {
  it('writes a label change as a plan, as done and as reverted, with Gmail system labels in words, and a no-op as no change', () => {
    expect(diffSentence(labels(['Y'], []), 'planned')).toBe('Add label Y');
    expect(diffSentence(labels(['X', 'Y'], ['UNREAD']), 'planned')).toBe('Add labels X, Y and mark as read');
    expect(diffSentence(labels([], ['UNREAD']), 'planned')).toBe('Mark as read');
    expect(diffSentence(labels(['UNREAD'], ['INBOX']), 'planned')).toBe('Remove label Inbox and mark as unread');
    expect(diffSentence(labels(['X'], ['UNREAD']), 'done')).toBe('Added label X, marked as read');
    expect(diffSentence(labels(['Y'], ['UNREAD']), 'reverted')).toBe('Removed label Y, marked as unread again');
    expect(diffSentence(labels([], ['INBOX']), 'reverted')).toBe('Added label Inbox back');
    expect(undoSentence(labels(['X'], ['UNREAD']))).toBe('remove label X and mark it unread again');
    expect(undoSentence(labels(['X', 'Y'], []))).toBe('remove labels X, Y');
    expect(undonePassive(labels(['Y'], []))).toBe('label Y was removed');
    expect(undonePassive(labels(['X', 'Y'], ['UNREAD', 'STARRED']))).toBe('labels X, Y were removed, label Starred was added back and it was marked as unread again');
    expect(labelListText('INBOX, UNREAD, X')).toBe('Inbox, Unread, X');
    expect(diffSentence(labels([], []), 'done')).toBe('No label change');
    expect([changeTense('executed'), changeTense('undone'), changeTense('rejected')]).toEqual(['done', 'reverted', 'planned']);
  });

  it('reads a secret call and names what cannot be undone', () => {
    const call = record({ operationId: 'http.request', input: { pool: 'fleet', secret: 'nas', method: 'GET', host: 'nas.fleet.test', path: '/x' } });
    expect(httpCallOf(call)).toMatchObject({ method: 'GET', host: 'nas.fleet.test' });
    expect(httpCallOf(record({ operationId: 'http.request', input: { pool: 'fleet' } }))).toBeNull();
    expect(irreversibleEffect(call, [])).toEqual([{ text: 'calls GET nas.fleet.test', origin: 'bridge' }]);
    expect(irreversibleEffect(record({ input: { to: ['alice@example.com'] } }), [])).toEqual([
      { text: 'sends an email to ', origin: 'bridge' },
      { text: 'alice@example.com', origin: 'agent' },
    ]);
    expect(irreversibleEffect(record({ operationId: 'drive.files.replaceDocContent' }), [])).toEqual([{ text: 'drive.files.replacedoccontent', origin: 'bridge' }]);
  });

  it('reads the label change an agent asked for only from a modify request that carries one', () => {
    expect(labelChangeOf(record({ operationId: 'gmail.messages.modify', input: { id: 'msg-1', addLabelIds: ['X'] } }))).toEqual({ adding: ['X'], removing: [] });
    expect(labelChangeOf(record({ operationId: 'gmail.messages.modify', input: { id: 'msg-1', removeLabelIds: ['UNREAD'] } }))).toEqual({ adding: [], removing: ['UNREAD'] });
    expect(labelChangeOf(record({ operationId: 'gmail.messages.modify', input: { id: 'msg-1' } }))).toBeNull();
    expect(labelChangeOf(record({ operationId: 'gmail.messages.modify', input: { addLabelIds: 'X' } }))).toBeNull();
    expect(labelChangeOf(record({ operationId: 'gmail.messages.send', input: { addLabelIds: ['X'] } }))).toBeNull();
  });

  it('says nothing changed only when the request never left the bridge', () => {
    const error = { code: 'provider_error' as const, message: 'Could not connect to the host', details: { requestSent: false } };
    expect(nothingChanged(record({ status: 'failed', error }))).toBe(true);
    expect(nothingChanged(record({ status: 'failed', error: { ...error, details: { requestSent: true } } }))).toBe(false);
    expect(nothingChanged(record({ status: 'executed', error }))).toBe(false);
  });
});
