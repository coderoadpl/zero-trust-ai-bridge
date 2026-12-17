import { createHash } from 'node:crypto';
import { chmod, mkdir, readFile, writeFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { parseArgs } from 'node:util';

import { build } from 'vite';

import { repoRoot } from './v7-fixture.ts';

const entries = [
  ['ztab-v7-owner', 'apps/owner/src/main.ts'],
  ['ztab-v7-device', 'apps/executor/src/main.ts'],
  ['ztab-v7-transfer', 'apps/owner/src/transport/main.ts'],
  ['ztab-v7-mail', 'apps/cli/src/v7-mail/main.ts'],
  ['ztab-v7-executor-step', 'scripts/v7-executor-step.ts'],
] as const;

const { values } = parseArgs({ options: { 'out-dir': { type: 'string', default: 'dist/v7-seat' } } });
const outDir = resolve(values['out-dir']);
await mkdir(outDir, { mode: 0o700 });
const files = [];
for (const [name, entry] of entries) {
  const file = `${name}.mjs`;
  await build({
    root: repoRoot, configFile: false, envDir: false, publicDir: false, logLevel: 'error', ssr: { target: 'node', noExternal: true },
    build: { ssr: join(repoRoot, entry), outDir, emptyOutDir: false, target: 'node24', copyPublicDir: false,
      rollupOptions: { output: { format: 'es', entryFileNames: file, inlineDynamicImports: true, banner: '#!/usr/bin/env node' } } },
  });
  const path = join(outDir, file);
  await chmod(path, 0o700);
  files.push(`${createHash('sha256').update(await readFile(path)).digest('hex')}  ${file}`);
}
await writeFile(join(outDir, 'SHA256SUMS'), `${files.join('\n')}\n`, { flag: 'wx', mode: 0o600 });
process.stdout.write('V7_SEAT_BUILD=PASS\n');
