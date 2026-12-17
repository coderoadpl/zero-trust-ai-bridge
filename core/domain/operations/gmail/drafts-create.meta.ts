import { z } from 'zod';

import type { ConstrainableArg, OperationMetaWithoutCustody } from '../../operation.js';

const input = z.strictObject({
  to: z.email().array().min(1),
  cc: z.email().array().optional(),
  bcc: z.email().array().optional(),
  subject: z.string().min(1),
  body: z.string().min(1),
  threadId: z.string().min(1).optional(),
});

const constrainable = [
  { path: 'to' },
  { path: 'cc' },
  { path: 'bcc' },
  { path: 'subject' },
  { path: 'threadId' },
] satisfies readonly ConstrainableArg[];

export const gmailDraftsCreateMeta = {
  id: 'gmail.drafts.create',
  provider: 'gmail',
  version: '1',
  title: 'Create draft',
  scopes: ['https://www.googleapis.com/auth/gmail.modify'],
  input,
  constrainable,
  idempotent: false,
  readOnly: false,
  reversible: true,
  undoReversible: false,
  riskClass: 'medium',
} satisfies OperationMetaWithoutCustody;
