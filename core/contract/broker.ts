import { z } from 'zod';

import { brokerCallInputSchema } from '../domain/broker.js';

export { brokerCallInputSchema };

export type BrokerCallInput = z.output<typeof brokerCallInputSchema>;

export const brokerHealthSchema = z.strictObject({
  commit: z.string().regex(/^(?:[0-9a-f]{40}|[0-9a-f]{64})$/u).nullable(),
});

export type BrokerHealth = z.output<typeof brokerHealthSchema>;
