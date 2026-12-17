import { z } from 'zod';

import type { OperationMetaWithoutCustody } from '../../operation.js';

const input = z.strictObject({
  to: z.email().array().min(1),
  cc: z.email().array().optional(),
  bcc: z.email().array().optional(),
  subject: z.string().min(1),
  body: z.string().min(1),
});

export const gmailMessagesSendMeta = {
  id: 'gmail.messages.send',
  provider: 'gmail',
  version: '1',
  title: 'Send message',
  scopes: ['https://www.googleapis.com/auth/gmail.send'],
  input,
  constrainable: [{ path: 'to' }, { path: 'cc' }, { path: 'bcc' }, { path: 'subject' }],
  idempotent: false,
  readOnly: false,
  reversible: false,
  riskClass: 'irreversible',
} satisfies OperationMetaWithoutCustody;
