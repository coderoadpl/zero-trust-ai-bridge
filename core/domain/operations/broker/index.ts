import { BROKER_OPERATIONS, brokerCallInputSchema } from '../../broker.js';
import { withCustody, type OperationMetaWithoutCustody } from '../../operation.js';

export const brokerCallMeta = withCustody('secrets')({
  id: 'broker.call',
  provider: 'broker',
  version: '1',
  title: 'Call an approved broker operation',
  scopes: [],
  input: brokerCallInputSchema,
  constrainable: [{ path: 'operation', mustConstrain: true, namedValues: [...BROKER_OPERATIONS] }],
  idempotent: false,
  readOnly: false,
  reversible: false,
  riskClass: 'irreversible',
} satisfies OperationMetaWithoutCustody);
