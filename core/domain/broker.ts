import { z } from 'zod';

import { jsonObjectSchema } from './canonical-json.js';

export const BROKER_OPERATIONS = ['ha.state.get', 'ha.state.list', 'ha.service.call'] as const;

export const brokerCallInputSchema = z.strictObject({
  operation: z.enum(BROKER_OPERATIONS),
  parameters: jsonObjectSchema,
});
