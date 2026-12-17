import { createApiClient } from '#core/client/index.js';

import { appBasePath } from './paths.js';

export const api = createApiClient({ baseUrl: appBasePath() });
