import { z } from 'zod';

import { uuidSchema } from '#core/domain/index.js';
import { httpWebsocketInputSchema } from '#core/domain/operations/http/websocket.meta.js';

export {
  homeAssistantAuthOkSchema,
  homeAssistantAuthRequiredSchema,
  homeAssistantCommandSchema,
  homeAssistantUpstreamFrameSchema,
  parseHomeAssistantJson,
} from '#core/domain/index.js';

export const websocketTargetSchema = httpWebsocketInputSchema.pick({ origin: true, path: true });
export const websocketUpgradeSchema = httpWebsocketInputSchema.extend({ projectId: uuidSchema.optional() });
export const websocketPendingSchema = z.object({ projectId: uuidSchema, awaiting: z.enum(['owner', 'execution']) });
export const websocketReceiptSchema = z.strictObject({ receipt: uuidSchema });
export type WebsocketUpgradeInput = z.output<typeof websocketUpgradeSchema>;
