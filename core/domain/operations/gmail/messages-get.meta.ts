import { z } from 'zod';

import type { ConstrainableArg, OperationMetaWithoutCustody } from '../../operation.js';

const input = z.strictObject({
  id: z.string().min(1),
  format: z.enum(['minimal', 'full', 'metadata']).optional(),
});

const constrainable = [
  { path: 'id' },
  {
    path: 'format',
    absenceWidens: true,
    absenceWidening: 'an input omitting format returns the provider default representation',
  },
] satisfies readonly ConstrainableArg[];

export const gmailMessagesGetMeta = {
  id: 'gmail.messages.get',
  provider: 'gmail',
  version: '2',
  title: 'Get message',
  scopes: ['https://www.googleapis.com/auth/gmail.readonly'],
  input,
  constrainable,
  idempotent: true,
  readOnly: true,
  riskClass: 'low',
} satisfies OperationMetaWithoutCustody;
