import { createAdaptorServer } from '@hono/node-server';
import { serveStatic } from '@hono/node-server/serve-static';

import { attachWebsocketUpgrade } from '#adapters/http/websocket-egress.js';
import { API_PATHS } from '#core/contract/index.js';

import { buildApp } from './app.js';
import type { AppDeps } from './composition.js';

export const createBridgeListener = (deps: AppDeps, role: 'owner' | 'agent' | 'combined', webRoot?: string) => {
  const app = buildApp(deps, role);
  if (role !== 'agent' && webRoot !== undefined) {
    app.use('*', serveStatic({ root: webRoot }));
    app.get('*', serveStatic({ path: `${webRoot}/index.html` }));
  }
  const server = createAdaptorServer({ fetch: app.fetch });
  if (role !== 'owner' && deps.websocketLimits !== undefined) {
    attachWebsocketUpgrade(server, API_PATHS.websocket, deps.publicBasePath, deps.websocketLimits, (request, bindings) => app.fetch(request, bindings));
  }
  return server;
};
