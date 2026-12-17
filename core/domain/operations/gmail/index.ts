import { withCustody } from '../../operation.js';
import { gmailDraftsCreateMeta as draftsCreateMeta } from './drafts-create.meta.js';
import { gmailLabelsCreateMeta as labelsCreateMeta } from './labels-create.meta.js';
import { gmailLabelsListMeta as labelsListMeta } from './labels-list.meta.js';
import { gmailMessagesGetMeta as messagesGetMeta } from './messages-get.meta.js';
import { gmailMessagesListMeta as messagesListMeta } from './messages-list.meta.js';
import { gmailMessagesModifyMeta as messagesModifyMeta } from './messages-modify.meta.js';
import { gmailMessagesSendMeta as messagesSendMeta } from './messages-send.meta.js';
import { gmailMessagesTrashMeta as messagesTrashMeta } from './messages-trash.meta.js';
import { gmailMessagesUntrashMeta as messagesUntrashMeta } from './messages-untrash.meta.js';
import { gmailThreadsGetMeta as threadsGetMeta } from './threads-get.meta.js';
import { gmailThreadsModifyMeta as threadsModifyMeta } from './threads-modify.meta.js';

const custodied = withCustody('google');

export const gmailDraftsCreateMeta = custodied(draftsCreateMeta);
export const gmailLabelsCreateMeta = custodied(labelsCreateMeta);
export const gmailLabelsListMeta = custodied(labelsListMeta);
export const gmailMessagesGetMeta = custodied(messagesGetMeta);
export { GMAIL_MESSAGE_LIST_DEFAULT_MAX_RESULTS } from './messages-list.meta.js';
export const gmailMessagesListMeta = custodied(messagesListMeta);
export const gmailMessagesModifyMeta = custodied(messagesModifyMeta);
export const gmailMessagesSendMeta = custodied(messagesSendMeta);
export const gmailMessagesTrashMeta = custodied(messagesTrashMeta);
export const gmailMessagesUntrashMeta = custodied(messagesUntrashMeta);
export const gmailThreadsGetMeta = custodied(threadsGetMeta);
export const gmailThreadsModifyMeta = custodied(threadsModifyMeta);
