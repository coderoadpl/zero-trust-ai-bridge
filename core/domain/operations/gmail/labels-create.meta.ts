import { z } from 'zod';

import type { ConstrainableArg, OperationMetaWithoutCustody } from '../../operation.js';

const input = z.strictObject({
  name: z.string().min(1),
  labelListVisibility: z.enum(['labelShow', 'labelShowIfUnread', 'labelHide']).optional(),
  messageListVisibility: z.enum(['show', 'hide']).optional(),
});

const constrainable = [
  { path: 'name' },
  { path: 'labelListVisibility' },
  { path: 'messageListVisibility' },
] satisfies readonly ConstrainableArg[];

export const gmailLabelsCreateMeta = {
  id: 'gmail.labels.create',
  provider: 'gmail',
  version: '1',
  title: 'Create label',
  scopes: ['https://www.googleapis.com/auth/gmail.modify'],
  input,
  constrainable,
  idempotent: false,
  readOnly: false,
  reversible: true,
  undoReversible: false,
  riskClass: 'low',
} satisfies OperationMetaWithoutCustody;
