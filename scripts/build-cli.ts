import { createHash } from 'node:crypto';
import { chmod, readFile, writeFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { parseArgs } from 'node:util';

import { build } from 'vite';

import { CLI_BUNDLE_FILE, CLI_BUNDLE_MANIFEST_FILE, cliBundleManifestSchema } from '#core/contract/index.js';

const rootDir = resolve(import.meta.dirname, '..');
const { values } = parseArgs({ options: { 'out-dir': { type: 'string', default: 'dist/cli' } } });
const outDir = resolve(rootDir, values['out-dir']);
const commit = (process.env.APP_COMMIT_SHA ?? '').trim();

await build({
  configFile: false,
  envDir: false,
  publicDir: false,
  root: rootDir,
  logLevel: 'warn',
  define: {
    'process.env.WS_NO_BUFFER_UTIL': 'true',
    'process.env.WS_NO_UTF_8_VALIDATE': 'true',
  },
  ssr: { target: 'node', noExternal: true },
  build: {
    ssr: join(rootDir, 'apps/cli/src/main.ts'),
    outDir,
    emptyOutDir: true,
    target: 'node24',
    minify: false,
    copyPublicDir: false,
    rollupOptions: {
      onwarn: (warning, warn) => {
        // why: zod ships annotations Rollup drops harmlessly; every other warning still prints
        if (warning.code !== 'INVALID_ANNOTATION') warn(warning);
      },
      output: { format: 'es', entryFileNames: CLI_BUNDLE_FILE, inlineDynamicImports: true, banner: '#!/usr/bin/env node' },
    },
  },
});

const bundlePath = join(outDir, CLI_BUNDLE_FILE);
const sha256 = createHash('sha256').update(await readFile(bundlePath)).digest('hex');
await chmod(bundlePath, 0o755);
const manifest = cliBundleManifestSchema.parse({ commit: commit === '' ? 'local' : commit, sha256 });
await writeFile(join(outDir, CLI_BUNDLE_MANIFEST_FILE), `${JSON.stringify(manifest, null, 2)}\n`);
process.stdout.write(`ztab CLI bundle ${bundlePath} sha256 ${sha256} commit ${manifest.commit}\n`);
