import { z } from 'zod';

import type { ConstrainableArg, OperationMetaWithoutCustody } from '../../operation.js';

const input = z.strictObject({
  id: z.string().min(1),
});

const constrainable = [{ path: 'id' }] satisfies readonly ConstrainableArg[];

export const gmailMessagesUntrashMeta = {
  id: 'gmail.messages.untrash',
  provider: 'gmail',
  version: '1',
  title: 'Untrash message',
  scopes: ['https://www.googleapis.com/auth/gmail.modify'],
  input,
  constrainable,
  idempotent: true,
  readOnly: false,
  reversible: true,
  undoReversible: true,
  riskClass: 'medium',
} satisfies OperationMetaWithoutCustody;
