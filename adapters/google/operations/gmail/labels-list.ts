import type { OperationHandlers } from '#core/server/index.js';

import { googleCall, READ_PREVIEW_REASON, unavailablePreview } from './common.js';

export const gmailLabelsListHandlers: OperationHandlers = {
  resourceSelector: () => [],
  execute: (ctx, input) => googleCall(ctx, { callKind: 'execute', method: 'labels.list', idempotent: true }, input, (api) => api.listLabels(input)),
  preview: () => unavailablePreview(READ_PREVIEW_REASON),
};
