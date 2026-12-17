import type { JsonValue } from '#core/domain/index.js';

export interface GmailFixture {
  httpMethod: 'GET' | 'POST' | 'DELETE';
  path: string;
  status: number;
  response: JsonValue;
}

const MESSAGE_ID = '18f1a2b3c4d5e6f7';
const SIBLING_ID = '18f1a2b3c4d5e6f8';
const THREAD_ID = '18f1a2b3c4d5e6f0';
const LABEL_ID = 'Label_12';
const DRAFT_ID = 'r-4455667788';

const headers = (subject: string): JsonValue => [
  { name: 'From', value: 'alice@example.com' },
  { name: 'To', value: 'owner@example.com' },
  { name: 'Cc', value: 'bob@example.com, carol@example.com' },
  { name: 'Subject', value: subject },
  { name: 'Date', value: 'Mon, 22 Sep 2025 08:00:00 +0000' },
];

const message = (id: string, labelIds: readonly string[], subject: string): JsonValue => ({
  id,
  threadId: THREAD_ID,
  labelIds: [...labelIds],
  snippet: 'Quarterly report attached',
  historyId: '992211',
  internalDate: '1758528000000',
  sizeEstimate: 812,
  payload: {
    mimeType: 'text/plain',
    headers: headers(subject),
    body: { size: 25, data: 'UXVhcnRlcmx5IHJlcG9ydCBhdHRhY2hlZA' },
  },
});

const draftMessage = (): JsonValue => ({
  id: '18f9000000000002',
  threadId: '18f9000000000002',
  labelIds: ['DRAFT'],
  snippet: 'Body text',
  historyId: '992213',
  internalDate: '1758528000000',
  sizeEstimate: 402,
  payload: {
    mimeType: 'text/plain',
    headers: [
      { name: 'From', value: 'owner@example.com' },
      { name: 'To', value: 'friend@example.com' },
      { name: 'Subject', value: 'Hello' },
      { name: 'Date', value: 'Mon, 22 Sep 2025 08:00:00 +0000' },
    ],
    body: { size: 9, data: 'Qm9keSB0ZXh0' },
  },
});

export const GMAIL_FIXTURES: Readonly<Record<string, GmailFixture>> = {
  'gmail.labels.list': {
    httpMethod: 'GET',
    path: '/gmail/v1/users/me/labels',
    status: 200,
    response: {
      labels: [
        {
          id: 'INBOX',
          name: 'INBOX',
          type: 'system',
          labelListVisibility: 'labelShow',
          messageListVisibility: 'hide',
          messagesTotal: 4,
          messagesUnread: 2,
        },
        { id: 'Label_9', name: 'triage', type: 'user', messagesTotal: 0, messagesUnread: 0 },
      ],
    },
  },
  'gmail.labels.get': {
    httpMethod: 'GET',
    path: `/gmail/v1/users/me/labels/${LABEL_ID}`,
    status: 200,
    response: { id: LABEL_ID, name: 'newsletter', type: 'user', messagesTotal: 0, messagesUnread: 0 },
  },
  'gmail.labels.create': {
    httpMethod: 'POST',
    path: '/gmail/v1/users/me/labels',
    status: 200,
    response: {
      id: LABEL_ID,
      name: 'newsletter',
      type: 'user',
      labelListVisibility: 'labelShow',
      messageListVisibility: 'show',
    },
  },
  'gmail.labels.delete': {
    httpMethod: 'DELETE',
    path: `/gmail/v1/users/me/labels/${LABEL_ID}`,
    status: 204,
    response: null,
  },
  'gmail.messages.list': {
    httpMethod: 'GET',
    path: '/gmail/v1/users/me/messages',
    status: 200,
    response: {
      messages: [
        { id: MESSAGE_ID, threadId: THREAD_ID },
        { id: SIBLING_ID, threadId: THREAD_ID },
      ],
      nextPageToken: '09876543210',
      resultSizeEstimate: 2,
    },
  },
  'gmail.messages.get': {
    httpMethod: 'GET',
    path: `/gmail/v1/users/me/messages/${MESSAGE_ID}`,
    status: 200,
    response: message(MESSAGE_ID, ['INBOX', 'UNREAD'], 'Quarterly report'),
  },
  'gmail.threads.get': {
    httpMethod: 'GET',
    path: `/gmail/v1/users/me/threads/${THREAD_ID}`,
    status: 200,
    response: {
      id: THREAD_ID,
      historyId: '992211',
      messages: [
        message(MESSAGE_ID, ['INBOX', 'UNREAD'], 'Quarterly report'),
        message(SIBLING_ID, ['INBOX'], 'Re: Quarterly report'),
      ],
    },
  },
  'gmail.messages.modify': {
    httpMethod: 'POST',
    path: `/gmail/v1/users/me/messages/${MESSAGE_ID}/modify`,
    status: 200,
    response: message(MESSAGE_ID, ['INBOX', LABEL_ID], 'Quarterly report'),
  },
  'gmail.threads.modify': {
    httpMethod: 'POST',
    path: `/gmail/v1/users/me/threads/${THREAD_ID}/modify`,
    status: 200,
    response: {
      id: THREAD_ID,
      historyId: '992212',
      messages: [
        message(MESSAGE_ID, ['INBOX', LABEL_ID], 'Quarterly report'),
        message(SIBLING_ID, ['INBOX', LABEL_ID], 'Re: Quarterly report'),
      ],
    },
  },
  'gmail.drafts.create': {
    httpMethod: 'POST',
    path: '/gmail/v1/users/me/drafts',
    status: 200,
    response: {
      id: DRAFT_ID,
      message: { id: '18f9000000000002', threadId: '18f9000000000002', labelIds: ['DRAFT'] },
    },
  },
  'gmail.drafts.get': {
    httpMethod: 'GET',
    path: `/gmail/v1/users/me/drafts/${DRAFT_ID}`,
    status: 200,
    response: { id: DRAFT_ID, message: draftMessage() },
  },
  'gmail.drafts.delete': {
    httpMethod: 'DELETE',
    path: `/gmail/v1/users/me/drafts/${DRAFT_ID}`,
    status: 204,
    response: null,
  },
  'gmail.messages.send': {
    httpMethod: 'POST',
    path: '/gmail/v1/users/me/messages/send',
    status: 200,
    response: { id: '18f9000000000001', threadId: '18f9000000000001', labelIds: ['SENT'] },
  },
  'gmail.messages.trash': {
    httpMethod: 'POST',
    path: `/gmail/v1/users/me/messages/${MESSAGE_ID}/trash`,
    status: 200,
    response: message(MESSAGE_ID, ['TRASH', 'UNREAD'], 'Quarterly report'),
  },
  'gmail.messages.untrash': {
    httpMethod: 'POST',
    path: `/gmail/v1/users/me/messages/${MESSAGE_ID}/untrash`,
    status: 200,
    response: message(MESSAGE_ID, ['INBOX', 'UNREAD'], 'Quarterly report'),
  },
};

export const GMAIL_FIXTURE_IDS = {
  messageId: MESSAGE_ID,
  siblingId: SIBLING_ID,
  threadId: THREAD_ID,
  labelId: LABEL_ID,
  draftId: DRAFT_ID,
} as const;
