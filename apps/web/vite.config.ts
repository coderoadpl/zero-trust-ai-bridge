import react from '@vitejs/plugin-react';
import { defineConfig } from 'vite';

import { mountPrefixFromBasePath, publicBasePathSchema } from '../../core/contract/base-path';
import { DEFAULT_API_PORT, DEFAULT_WEB_PORT } from '../../core/contract/defaults';

const apiOrigin = `http://127.0.0.1:${String(DEFAULT_API_PORT)}`;
const basePath = publicBasePathSchema.parse(process.env.ZTAB_PUBLIC_BASE_PATH ?? '');

export default defineConfig({
  root: 'apps/web',
  base: mountPrefixFromBasePath(basePath),
  plugins: [react()],
  build: {
    outDir: '../../dist/web',
    emptyOutDir: true,
  },
  server: {
    port: DEFAULT_WEB_PORT,
    proxy: {
      [`${basePath}/api`]: {
        target: apiOrigin,
        rewrite: (path) => path.slice(basePath.length),
        configure: (proxy) => {
          proxy.on('proxyReq', (proxyRequest, request) => {
            // why: the API accepts only its own origin, so the dev server presents same-origin browser requests as the API's
            if (request.headers.origin === `http://${request.headers.host ?? ''}`) proxyRequest.setHeader('origin', apiOrigin);
          });
        },
      },
    },
  },
});
