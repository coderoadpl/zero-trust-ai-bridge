import { z } from 'zod';

import type { OperationMetaWithoutCustody } from '../../operation.js';

const input = z.strictObject({});

export const gmailLabelsListMeta = {
  id: 'gmail.labels.list',
  provider: 'gmail',
  version: '1',
  title: 'List labels',
  scopes: ['https://www.googleapis.com/auth/gmail.readonly'],
  input,
  constrainable: [],
  idempotent: true,
  readOnly: true,
  riskClass: 'low',
} satisfies OperationMetaWithoutCustody;
