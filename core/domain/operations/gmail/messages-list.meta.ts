import { z } from 'zod';

import type { ConstrainableArg, OperationMetaWithoutCustody } from '../../operation.js';

export const GMAIL_MESSAGE_LIST_DEFAULT_MAX_RESULTS = 100;

const input = z.strictObject({
  q: z.string().min(1).optional(),
  labelIds: z.string().min(1).array().optional(),
  maxResults: z.number().int().positive().max(500).optional(),
  includeSpamTrash: z.boolean().optional(),
  pageToken: z.string().min(1).optional(),
});

const constrainable = [
  {
    path: 'q',
    absenceWidens: true,
    absenceWidening: 'an input omitting q lists the whole mailbox',
    advisory: 'use labelIds with required: true and includeSpamTrash exact false with required: true for enforceable read scoping',
  },
  {
    path: 'labelIds',
    absenceWidens: true,
    absenceWidening: 'an input omitting labelIds can search every label',
  },
  {
    path: 'maxResults',
    absenceWidens: true,
    absenceWidening: `an input omitting maxResults pages up to the bridge default of ${String(GMAIL_MESSAGE_LIST_DEFAULT_MAX_RESULTS)}`,
  },
  {
    path: 'includeSpamTrash',
    absenceWidens: true,
    absenceWidening: 'an input omitting includeSpamTrash uses the provider default',
  },
] satisfies readonly ConstrainableArg[];

export const gmailMessagesListMeta = {
  id: 'gmail.messages.list',
  provider: 'gmail',
  version: '3',
  title: 'List messages',
  scopes: ['https://www.googleapis.com/auth/gmail.readonly'],
  input,
  constrainable,
  idempotent: true,
  readOnly: true,
  riskClass: 'low',
} satisfies OperationMetaWithoutCustody;
