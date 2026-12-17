import { z } from 'zod';

import type { ConstrainableArg, OperationMetaWithoutCustody } from '../../operation.js';

const highRiskLabelIds = new Set(['TRASH', 'SPAM']);
const safeAddLabelId = z.string().min(1).refine((labelId) => !highRiskLabelIds.has(labelId), {
  message: 'Use gmail.messages.trash for TRASH and SPAM label additions',
});

const input = z.strictObject({
  id: z.string().min(1),
  addLabelIds: safeAddLabelId.array().optional(),
  removeLabelIds: z.string().min(1).array().optional(),
});

const constrainable = [{ path: 'id' }, { path: 'addLabelIds' }, { path: 'removeLabelIds' }] satisfies readonly ConstrainableArg[];

export const gmailMessagesModifyMeta = {
  id: 'gmail.messages.modify',
  provider: 'gmail',
  version: '1',
  title: 'Modify message labels',
  scopes: ['https://www.googleapis.com/auth/gmail.modify'],
  input,
  constrainable,
  idempotent: true,
  readOnly: false,
  reversible: true,
  undoReversible: true,
  riskClass: 'medium',
} satisfies OperationMetaWithoutCustody;
