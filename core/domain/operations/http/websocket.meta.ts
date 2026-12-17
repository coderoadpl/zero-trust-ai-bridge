import { z } from 'zod';

import { HOME_ASSISTANT_WEBSOCKET_OPERATION, websocketOriginSchema } from '../../home-assistant.js';
import { httpPathSchema } from '../../http-path.js';
import type { OperationMetaWithoutCustody } from '../../operation.js';
import { secretSlugSchema } from '../../secret.js';

export const httpWebsocketInputSchema = z.strictObject({
  pool: secretSlugSchema,
  secret: secretSlugSchema,
  origin: websocketOriginSchema,
  path: httpPathSchema,
});

export const httpWebsocketMeta = {
  id: HOME_ASSISTANT_WEBSOCKET_OPERATION,
  provider: 'http',
  version: '1',
  title: 'Open a Home Assistant WebSocket session through a stored secret',
  scopes: [],
  input: httpWebsocketInputSchema,
  constrainable: [
    { path: 'pool', mustConstrain: true },
    { path: 'secret', mustConstrain: true },
    { path: 'origin', mustConstrain: true },
  ],
  idempotent: false,
  readOnly: false,
  reversible: false,
  riskClass: 'irreversible',
  resourceAutoPolicy: true,
} satisfies OperationMetaWithoutCustody;
