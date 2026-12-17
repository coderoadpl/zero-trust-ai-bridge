import type { z } from 'zod';

import { withCustody } from '../../operation.js';
import { httpRequestMeta as requestMeta } from './request.meta.js';

import { httpWebsocketMeta as websocketMeta } from './websocket.meta.js';

export { isRequestPath } from '../../http-path.js';

export const httpWebsocketMeta = withCustody('secrets')(websocketMeta);

export const httpRequestMeta = withCustody('secrets')(requestMeta);

export type HttpRequestInput = z.output<typeof httpRequestMeta.input>;
