import { readFile } from 'node:fs/promises';
import { isBuiltin } from 'node:module';
import { join } from 'node:path';

import { cruise } from 'dependency-cruiser';
import extractDepcruiseOptions from 'dependency-cruiser/config-utl/extract-depcruise-options';
import { describe, expect, it } from 'vitest';
import { parse } from 'yaml';
import { z } from 'zod';

import { imageInventoryCheck } from './smoke-v7-checks.ts';
import { repoRoot } from './v7-fixture.ts';

const entry = 'apps/control-plane/src/entry.node.ts';
const dependencies = ['@electric-sql/pglite', '@hono/node-server', 'hono', 'zod'];
const approved = [
  'adapters/crypto/v7-object-id.ts', 'adapters/crypto/v7-process-lock.ts', 'adapters/v7-store/database.ts', 'adapters/v7-store/mailbox.ts',
  'apps/control-plane/src/app.ts', 'apps/control-plane/src/authority.ts', 'apps/control-plane/src/config.ts', entry, 'apps/control-plane/src/mailbox.ts',
  'core/contract/http-status.ts', 'core/contract/v7-mailbox.ts', 'core/contract/v7-record.ts', 'core/contract/v7-relay.ts', 'core/contract/v7-wire.ts',
  'core/domain/canonical-json.ts', 'core/domain/errors.ts', 'core/domain/primitives.ts', 'core/domain/result.ts', 'core/domain/v7-identity.ts',
  'core/server/v7-mailbox.ts', 'core/server/v7-objects.ts',
];
const graphSchema = z.object({ output: z.object({
  modules: z.array(z.object({ source: z.string() })),
  summary: z.object({ violations: z.array(z.unknown()) }),
}) });
const read = (file: string) => readFile(join(repoRoot, file), 'utf8');
const packageDir = 'apps/control-plane/image';
const dependencyShape = z.record(z.string(), z.string());

describe('shipping v7 image boundary', () => {
  it('copies exactly the import closure and uses only its positive-list entrypoint', async () => {
    const options = await extractDepcruiseOptions(join(repoRoot, '.dependency-cruiser.cjs'));
    const { output: { modules, summary } } = graphSchema.parse(await cruise([entry], { ...options, validate: true, baseDir: repoRoot }));
    expect(summary.violations).toEqual([]);
    const sources = modules.map(({ source }) => source);
    expect(sources.filter((source) => !isBuiltin(source) && !source.startsWith('node_modules/')).sort()).toEqual(approved);
    expect(sources.filter(isBuiltin).sort()).toEqual(['crypto', 'fs', 'fs/promises', 'path']);
    const packages = sources.filter((source) => source.startsWith('node_modules/')).map((source) =>
      source.replace(/^node_modules\/(?:\.pnpm\/[^/]+\/node_modules\/)?(?<pkg>@[^/]+\/[^/]+|[^/]+).*$/u, '$<pkg>'));
    expect(packages.sort()).toEqual(dependencies);
    const file = await read('Dockerfile');
    expect(file).toMatch(/FROM \$\{NODE_IMAGE\} AS runtime/u);
    const stage = file.split(' AS control-plane-v7\n')[1]?.split('\nFROM ')[0] ?? '';
    const copy = [...stage.matchAll(/^COPY (?!-)(.+) (\.\/\S+)$/gmu)].flatMap((record) => record[1]?.split(' ') ?? []);
    expect(copy.sort()).toEqual([...approved, `${packageDir}/package.image.json`].sort());
    const cryptoInventory = /readdirSync\('\/app\/adapters\/crypto'\)[^,]*,\[([^\]]+)\]/u.exec(imageInventoryCheck)?.[1];
    expect(cryptoInventory?.match(/[^'\s,]+\.ts/gu)).toEqual(copy.filter((source) => source.startsWith('adapters/crypto/')).map((source) => source.split('/').at(-1)));
    expect(stage.match(/^COPY --from=.*$/gmu)).toEqual(['COPY --from=v7-deps /app/node_modules ./node_modules']);
    expect(stage.match(/^RUN .*$/gmu)).toEqual(['RUN install -d -m 0700 -o node -g node /var/lib/ztab-v7']);
    expect(stage.match(/^CMD .*$/gmu)).toEqual([
      `CMD ["node", "--v8-pool-size=1", "--wasm-num-compilation-tasks=1", "--no-wasm-tier-up", "--no-wasm-dynamic-tiering", "--max-old-space-size=96", "--max-semi-space-size=4", "--wasm-max-mem-pages=4096", "${entry}"]`,
    ]);
    expect(stage.match(/^USER .*$/gmu)).toEqual(['USER node']);
    expect(stage.match(/^ENV .*$/gmu)).toEqual(['ENV ZTAB_V7_DATA=/var/lib/ztab-v7']);
  });

  it('locks only dependencies independently checked by the existing root audit', async () => {
    const { dependencies: versions } = z.object({ dependencies: dependencyShape }).parse(JSON.parse(await read(`${packageDir}/package.image.json`)));
    expect(Object.keys(versions).sort()).toEqual(dependencies);
    const { packages } = z.object({ packages: z.record(z.string(), z.unknown()) }).parse(JSON.parse(await read(`${packageDir}/package-lock.image.json`)));
    expect(Object.keys(packages).sort()).toEqual(['', ...dependencies.map((name) => `node_modules/${name}`)]);
    expect(z.object({ dependencies: dependencyShape }).parse(packages['']).dependencies).toEqual(versions);
    const audited = z.object({ packages: z.record(z.string(), z.object({ resolution: z.looseObject({ integrity: z.string() }) })) })
      .parse(parse(await read('pnpm-lock.yaml')));
    for (const [name, version] of Object.entries(versions)) {
      const record = z.object({ version: z.string(), integrity: z.string() }).parse(packages[`node_modules/${name}`]);
      expect(record.version).toBe(version);
      expect(record.integrity).toEqual(audited.packages[`${name}@${version}`]?.resolution.integrity);
    }
  });
});
