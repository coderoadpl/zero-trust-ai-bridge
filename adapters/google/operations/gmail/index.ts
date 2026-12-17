import {
  gmailDraftsCreateMeta,
  gmailLabelsCreateMeta,
  gmailLabelsListMeta,
  gmailMessagesGetMeta,
  gmailMessagesListMeta,
  gmailMessagesModifyMeta,
  gmailMessagesSendMeta,
  gmailMessagesTrashMeta,
  gmailMessagesUntrashMeta,
  gmailThreadsGetMeta,
  gmailThreadsModifyMeta,
} from '#core/domain/operations/gmail/index.js';
import type { OperationDescriptor } from '#core/server/index.js';

import { gmailDraftsCreateHandlers } from './drafts-create.js';
import { gmailLabelsCreateHandlers } from './labels-create.js';
import { gmailLabelsListHandlers } from './labels-list.js';
import {
  gmailMessagesGetHandlers,
  gmailMessagesListHandlers,
  gmailThreadsGetHandlers,
} from './messages-read.js';
import { gmailMessagesModifyHandlers } from './messages-modify.js';
import { gmailMessagesSendHandlers } from './messages-send.js';
import { gmailThreadsModifyHandlers } from './threads-modify.js';
import { gmailMessagesTrashHandlers, gmailMessagesUntrashHandlers } from './trash.js';

export const gmailOperationDescriptors = [
  { meta: gmailLabelsListMeta, handlers: gmailLabelsListHandlers },
  { meta: gmailMessagesListMeta, handlers: gmailMessagesListHandlers },
  { meta: gmailMessagesGetMeta, handlers: gmailMessagesGetHandlers },
  { meta: gmailThreadsGetMeta, handlers: gmailThreadsGetHandlers },
  { meta: gmailMessagesModifyMeta, handlers: gmailMessagesModifyHandlers },
  { meta: gmailThreadsModifyMeta, handlers: gmailThreadsModifyHandlers },
  { meta: gmailLabelsCreateMeta, handlers: gmailLabelsCreateHandlers },
  { meta: gmailDraftsCreateMeta, handlers: gmailDraftsCreateHandlers },
  { meta: gmailMessagesSendMeta, handlers: gmailMessagesSendHandlers },
  { meta: gmailMessagesTrashMeta, handlers: gmailMessagesTrashHandlers },
  { meta: gmailMessagesUntrashMeta, handlers: gmailMessagesUntrashHandlers },
] satisfies readonly OperationDescriptor[];
