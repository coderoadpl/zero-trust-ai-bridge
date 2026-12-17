import { mkdir, mkdtemp, readFile, rm, symlink, writeFile } from 'node:fs/promises';
import { isBuiltin } from 'node:module';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { cruise } from 'dependency-cruiser';
import extractDepcruiseOptions from 'dependency-cruiser/config-utl/extract-depcruise-options';
import { ESLint } from 'eslint';
import { describe, expect, it } from 'vitest';
import { z } from 'zod';

import { entry as executorEntrypoint, productionClosure, roots, scheduler } from '../.v7-executor-closure.js';
import { implicitMultipart } from './v7-clock-fixtures.ts';

const repoRoot = fileURLToPath(new URL('../', import.meta.url));
const ownerEntrypoint = 'apps/owner/src/main.ts';
const config = join(repoRoot, '.dependency-cruiser.cjs');
const report = z.object({ output: z.object({
  modules: z.array(z.object({ source: z.string(), dependencies: z.array(z.object({ module: z.string(), couldNotResolve: z.boolean() })) })),
  summary: z.object({ violations: z.array(z.object({ from: z.string(), to: z.string(), rule: z.object({ name: z.string() }) })) }),
}) });

const inspect = async (entries: string[], baseDir = repoRoot) => {
  const options = await extractDepcruiseOptions(config);
  return report.parse(await cruise(entries, { ...options, validate: true, baseDir })).output;
};

const custodyGraph = () => inspect([executorEntrypoint, ownerEntrypoint]);
const external = (source: string) => source.startsWith('node_modules/');
const packageMetadata = async () => {
  const data: unknown = JSON.parse(await readFile(join(repoRoot, 'package.json'), 'utf8'));
  return z.object({ engines: z.object({ node: z.string() }), scripts: z.record(z.string(), z.string()) }).parse(data);
};

describe('v7 custody and scoped egress boundary', () => {
  it('resolves the same first-party deployed closure as the dependency graph', async () => {
    const { modules, summary } = await inspect([...roots]);
    const local = modules.map(({ source }) => source).filter((source) => !external(source) && !isBuiltin(source));
    expect(local.sort()).toEqual(productionClosure());
    expect(summary.violations).toEqual([]);
  });

  it('refuses dynamic loading in the deployed executor scheduler and its pass surface', async () => {
    const eslint = new ESLint({ cwd: repoRoot,
      overrideConfig: { languageOptions: { parserOptions: { projectService: false } } },
      ruleFilter: ({ ruleId }) => ruleId === 'zero-trust-ai-bridge/v7-executor-capability-boundary',
    });
    for (const filePath of [scheduler, 'apps/executor/src/mailbox-effect.ts', 'apps/executor/src/approval/composition.ts']) {
      const result = await eslint.lintText("export const late = () => import('./late.ts');", { filePath });
      expect(result.flatMap(({ messages }) => messages).map(({ messageId }) => messageId), filePath).toEqual(['loading']);
    }
  });

  it.each([
    [scheduler, "import { runV7PollPass } from '../apps/executor/src/approval/composition.ts'; export const pass = runV7PollPass;",
      'apps/executor/src/approval/composition.ts', 'v7-scheduler-reaches-only-the-pass-surface'],
    ['apps/executor/src/mailbox-effect.ts', "import { withSeat } from '../../../adapters/v7-executor/effect-runtime.ts'; export const seat = withSeat;",
      'adapters/v7-executor/effect-runtime.ts', 'v7-pass-surface-reaches-only-the-approval-composition'],
  ] as const)('confines %s to the runtime pass surface in ESLint and dependency-cruiser', async (file, source, target, rule) => {
    const root = await mkdtemp(join(tmpdir(), 'ztab-executor-pass-surface-'));
    try {
      await mkdir(dirname(join(root, file)), { recursive: true });
      await mkdir(dirname(join(root, target)), { recursive: true });
      await writeFile(join(root, file), source);
      await writeFile(join(root, target), 'export const runV7PollPass = 1; export const withSeat = 1;');
      const eslint = new ESLint({ cwd: repoRoot,
        overrideConfig: { languageOptions: { parserOptions: { projectService: false } } },
        ruleFilter: ({ ruleId }) => ruleId === 'boundaries/element-types',
      });
      const result = await eslint.lintText(source, { filePath: file });
      const { summary } = await inspect([file], root);
      expect(result.flatMap(({ messages }) => messages).map(({ ruleId }) => ruleId)).toEqual(['boundaries/element-types']);
      expect(summary.violations.filter(({ from }) => from === file).map(({ to, rule }) => [to, rule.name])).toContainEqual([target, rule]);
    } finally { await rm(root, { force: true, recursive: true }); }
  });

  it.each([
    ['fs/promises', "import { readFile } from 'node:fs/promises'; export const schedulerConfig = readFile;"],
    ['fs', "import { readFileSync } from 'node:fs'; export const schedulerConfig = readFileSync;"],
    ['cluster', "import cluster from 'node:cluster'; export const schedulerPort = cluster;"],
    ['perf_hooks', "import { performance as localClock } from 'node:perf_hooks'; export const schedulerClock = () => localClock.now();"],
  ] as const)('rejects undeclared scheduler builtin %s in ESLint and dependency-cruiser', async (builtin, source) => {
    const root = await mkdtemp(join(tmpdir(), 'ztab-executor-builtin-'));
    try {
      await mkdir(join(root, 'scripts'));
      await writeFile(join(root, scheduler), source);
      const eslint = new ESLint({ cwd: repoRoot,
        overrideConfig: { languageOptions: { parserOptions: { projectService: false } } },
        ruleFilter: ({ ruleId }) => ruleId === 'zero-trust-ai-bridge/v7-executor-capability-boundary',
      });
      const result = await eslint.lintText(source, { filePath: scheduler });
      const { summary } = await inspect([scheduler], root);
      expect({ lint: result.flatMap(({ messages }) => messages).map(({ messageId }) => messageId),
        graph: summary.violations.map(({ from, to, rule }) => [from, to, rule.name]).sort() })
        .toEqual({ lint: ['rawImport'], graph: [[scheduler, builtin, `v7-executor-primitive:${scheduler}`],
          [scheduler, builtin, 'v7-scheduler-reaches-only-the-pass-surface']] });
    } finally { await rm(root, { force: true, recursive: true }); }
  });

  it.each([scheduler, 'apps/executor/src/composition.ts', 'adapters/crypto/v7-local-store.ts'].flatMap((file) =>
    ['node:tls', 'node:net', 'node:http', 'node:https', 'undici'].map((specifier) => [file, specifier] as const)))(
    'rejects a network primitive outside the runtime-owned transport in %s importing %s in ESLint and dependency-cruiser', async (file, specifier) => {
      const root = await mkdtemp(join(tmpdir(), 'ztab-executor-network-'));
      const source = `import * as network from '${specifier}'; export const reach = network;`;
      try {
        await mkdir(dirname(join(root, file)), { recursive: true });
        await writeFile(join(root, file), source);
        const eslint = new ESLint({ cwd: repoRoot,
          overrideConfig: { languageOptions: { parserOptions: { projectService: false } } },
          ruleFilter: ({ ruleId }) => ruleId === 'zero-trust-ai-bridge/v7-executor-capability-boundary',
        });
        const result = await eslint.lintText(source, { filePath: file });
        const { summary } = await inspect([file], root);
        const name = specifier.replace(/^node:/u, '');
        expect(result.flatMap(({ messages }) => messages).map(({ messageId, message }) => [messageId, message]))
          .toEqual([['rawImport', `Raw primitive ${name} is outside this executor module boundary.`]]);
        expect(summary.violations.filter(({ from, to }) => from === file && to === name).map(({ rule }) => rule.name))
          .toContain(specifier === 'undici' ? 'v7-executor-no-network-package' : `v7-executor-primitive:${file}`);
      } finally { await rm(root, { force: true, recursive: true }); }
    });

  it('lints implicit File timestamps and accepts explicitly provided timestamps in the deployed contract', async () => {
    const eslint = new ESLint({ cwd: repoRoot,
      overrideConfig: { languageOptions: { parserOptions: { projectService: false } } },
      ruleFilter: ({ ruleId }) => ruleId === 'zero-trust-ai-bridge/v7-executor-capability-boundary',
    });
    const lint = async (text: string) => (await eslint.lintText(text, { filePath: 'core/contract/v7-wire.ts' }))
      .flatMap(({ messages }) => messages).map(({ messageId }) => messageId);
    expect(await lint("export const file = new File([], 'row');")).toEqual(['clock']);
    expect(await lint("export const form = new FormData(); form.append('row', new Blob(['row']));")).toEqual(['clock']);
    expect(await lint(implicitMultipart)).toEqual(['clock']);
    expect(await lint("export const file = (at: number) => new File([], 'row', { lastModified: at });")).toEqual([]);
  });

  it.each([['hono', true], ['zod/v4', true], ['zod', false]] as const)(
    'checks the resolved external edge %s in ESLint and dependency-cruiser', async (name, blocked) => {
      const path = 'core/contract/v7-wire.ts';
      const root = await mkdtemp(join(tmpdir(), 'ztab-executor-package-'));
      try {
        await mkdir(dirname(join(root, scheduler)), { recursive: true });
        await mkdir(dirname(join(root, path)), { recursive: true });
        await symlink(join(repoRoot, 'node_modules'), join(root, 'node_modules'), 'dir');
        await writeFile(join(root, scheduler), `export * from '../${path}';`);
        const source = `export * from '${name}';`;
        await writeFile(join(root, path), source);
        const eslint = new ESLint({ cwd: repoRoot,
          overrideConfig: { languageOptions: { parserOptions: { projectService: false } } },
          ruleFilter: ({ ruleId }) => ruleId === 'zero-trust-ai-bridge/v7-executor-capability-boundary',
        });
        const result = await eslint.lintText(source, { filePath: path });
        const { summary, modules } = await inspect([scheduler], root);
        const edges = summary.violations.filter(({ from, rule }) => from === path && rule.name.startsWith('v7-executor-external:')).map(({ rule }) => rule.name);
        expect(modules.find(({ source }) => source === path)?.dependencies).toMatchObject([{ module: name, couldNotResolve: false }]);
        expect({ lint: result.flatMap(({ messages }) => messages).map(({ messageId }) => messageId), edges })
          .toEqual({ lint: blocked ? ['externalPackage'] : [], edges: blocked ? [`v7-executor-external:${path}`] : [] });
      } finally { await rm(root, { force: true, recursive: true }); }
    });

  it('declares Node 24.3.0 as the minimum for the warning-free process contract', async () => {
    expect((await packageMetadata()).engines.node).toBe('>=24.3.0');
  });

  it('does not advertise a package script that could log the executor arguments', async () => {
    const { scripts } = await packageMetadata();
    expect(scripts).not.toHaveProperty('executor');
    expect(scripts).not.toHaveProperty('owner');
  });

  it('only reaches the v7 commands, custody modules and the private pinned transport', async () => {
    const { modules, summary } = await custodyGraph();
    const sources = modules.map(({ source }) => source);
    expect(sources.filter((source) => !external(source)).sort()).toEqual([
      'adapters/crypto/v7-approval-journal.ts', 'adapters/crypto/v7-approval-seal.ts', 'adapters/crypto/v7-approval.ts',
      'adapters/crypto/v7-credentials.ts', 'adapters/crypto/v7-enrollment.ts', 'adapters/crypto/v7-hpke.ts', 'adapters/crypto/v7-keys.ts',
      'adapters/crypto/v7-kit.ts', 'adapters/crypto/v7-local-store.ts', 'adapters/crypto/v7-object-id.ts', 'adapters/crypto/v7-policy.ts', 'adapters/crypto/v7-process-lock.ts',
      'adapters/crypto/v7-record.ts',
      'adapters/http/v7-relay-transport.ts', 'adapters/http/v7-scoped-read.ts',
      'adapters/v7-executor/effect-permit.ts', 'adapters/v7-executor/effect-runtime.ts', 'adapters/v7-executor/seat-record.ts',
      'apps/executor/src/approval/composition.ts', 'apps/executor/src/command.ts', 'apps/executor/src/composition.ts', 'apps/executor/src/main.ts',
      'apps/owner/src/approval/composition.ts', 'apps/owner/src/command.ts', 'apps/owner/src/composition.ts', 'apps/owner/src/main.ts',
      'core/contract/http-status.ts', 'core/contract/v7-approval.ts', 'core/contract/v7-enrollment.ts', 'core/contract/v7-mailbox.ts', 'core/contract/v7-record.ts', 'core/contract/v7-relay.ts', 'core/contract/v7-scoped-read.ts', 'core/contract/v7-seat.ts', 'core/contract/v7-wire.ts',
      'core/domain/canonical-json.ts', 'core/domain/errors.ts', 'core/domain/primitives.ts', 'core/domain/result.ts', 'core/domain/v7-identity.ts',
      'crypto', 'fs', 'fs/promises', 'http', 'path', 'tls',
    ]);
    const externals = sources.filter(external);
    expect(externals).toHaveLength(2);
    expect(externals.every((source) => /^node_modules\/(?:\.pnpm\/[^/]+\/node_modules\/)?(zod|@hpke\/core)(\/|$)/u.test(source))).toBe(true);
    expect(summary.violations).toEqual([]);
  });

  it('does not ship the owner commands or kit reader in the executor graph', async () => {
    const { modules, summary } = await inspect([executorEntrypoint]);
    expect(modules.some(({ source }) => source.startsWith('apps/owner/') || source === 'adapters/crypto/v7-kit.ts')).toBe(false);
    expect(summary.violations).toEqual([]);
  });

  it('keeps the owner executable offline and exposes no direct or generic network entrypoint in the executor', async () => {
    const network = ['dns/promises', 'http', 'https', 'net', 'tls'];
    const owner = await inspect([ownerEntrypoint]);
    expect(owner.modules.map(({ source }) => source).filter((source) => source.startsWith('adapters/http/') || network.includes(source))).toEqual([]);
    expect(owner.summary.violations).toEqual([]);
    const executor = await inspect([executorEntrypoint]);
    expect(executor.modules.map(({ source }) => source).filter((source) => network.includes(source)).sort()).toEqual(['http', 'tls']);
    expect(executor.modules.map(({ source }) => source).filter((source) => source.startsWith('adapters/http/')).sort())
      .toEqual(['adapters/http/v7-relay-transport.ts', 'adapters/http/v7-scoped-read.ts']);
    expect(executor.summary.violations).toEqual([]);
  });

  it('rejects network imports, legacy dependencies, access to crypto outside composition and reverse custody imports', async () => {
    const root = await mkdtemp(join(tmpdir(), 'ztab-executor-boundary-'));
    const plants = {
      'apps/executor/src/composition.ts': "import '../../../adapters/http/egress-client.js'; import '../../../adapters/crypto/v7-kit.js'; import 'node:http'; import 'node:fs/promises';",
      'adapters/crypto/v7-kit.ts': 'export {};',
      'adapters/v7-executor/effect-runtime.ts': 'export {};',
      'apps/owner/src/composition.ts': "import 'node:net'; import '../../../adapters/http/v7-scoped-read.js'; import '../../../adapters/http/v7-relay-transport.js'; import '../../../adapters/v7-executor/effect-runtime.js';",
      'apps/executor/src/command.ts': "import '../../../adapters/crypto/v7-keys.js';",
      'adapters/crypto/v7-keys.ts': "import './encryptor.js'; export { sealV7EffectPermit } from '../v7-executor/effect-permit.js';",
      'adapters/v7-executor/effect-permit.ts': 'export const sealV7EffectPermit = () => 1;',
      'apps/server/src/app.ts': "import '../../../adapters/crypto/v7-keys.js'; import '../../owner/src/main.js';",
      'apps/owner/src/main.ts': 'export {};',
      'adapters/http/egress-client.ts': 'export {};',
      'adapters/http/v7-scoped-read.ts': "import 'node:tls'; import 'node:net'; import './egress-client.js';",
      'adapters/http/v7-relay-transport.ts': "import 'node:tls'; import 'node:http'; import 'node:net'; import './egress-client.js';",
      'adapters/crypto/encryptor.ts': 'export {};',
    };
    try {
      for (const [file, body] of Object.entries(plants)) {
        await mkdir(dirname(join(root, file)), { recursive: true });
        await writeFile(join(root, file), body);
      }
      const { summary } = await inspect(Object.keys(plants), root);
      const violations = summary.violations.map(({ from, to, rule }) => [from, to, rule.name]);
      expect(violations).not.toContainEqual(['adapters/http/v7-scoped-read.ts', 'tls', expect.any(String)]);
      expect(violations).not.toContainEqual(['adapters/http/v7-relay-transport.ts', 'tls', expect.any(String)]);
      expect(violations).not.toContainEqual(['adapters/http/v7-relay-transport.ts', 'http', expect.any(String)]);
      expect(violations).toEqual(expect.arrayContaining([
        ['apps/executor/src/composition.ts', 'http', 'executor-offline-runtime'],
        ['apps/owner/src/composition.ts', 'net', 'executor-offline-runtime'],
        ['apps/owner/src/composition.ts', 'adapters/http/v7-scoped-read.ts', 'only-executor-composes-v7-scoped-read'],
        ['apps/owner/src/composition.ts', 'adapters/v7-executor/effect-runtime.ts', 'v7-effect-runtime-exact-importers'],
        ['adapters/http/v7-scoped-read.ts', 'net', 'v7-scoped-read-pinned-transport-only'],
        ['adapters/http/v7-scoped-read.ts', 'adapters/http/egress-client.ts', 'v7-scoped-read-pinned-transport-only'],
        ['adapters/http/v7-scoped-read.ts', 'adapters/http/egress-client.ts', 'v7-executor-never-reaches-shared-egress'],
        ['apps/owner/src/composition.ts', 'adapters/http/v7-relay-transport.ts', 'only-executor-composes-v7-relay-transport'],
        ['adapters/http/v7-relay-transport.ts', 'net', 'v7-relay-transport-pinned-only'],
        ['adapters/http/v7-relay-transport.ts', 'adapters/http/egress-client.ts', 'v7-relay-transport-pinned-only'],
        ['adapters/http/v7-relay-transport.ts', 'adapters/http/egress-client.ts', 'v7-executor-never-reaches-shared-egress'],
        ['apps/executor/src/composition.ts', 'adapters/http/egress-client.ts', 'v7-executor-never-reaches-shared-egress'],
        ['apps/executor/src/composition.ts', 'fs/promises', 'offline-files-through-local-store'],
        ['apps/executor/src/composition.ts', 'adapters/crypto/v7-kit.ts', 'executor-no-owner-kit'],
        ['apps/server/src/app.ts', 'apps/owner/src/main.ts', 'executor-is-not-an-a1-dependency'],
        ['apps/executor/src/composition.ts', 'adapters/http/egress-client.ts', 'executor-offline-runtime'],
        ['apps/executor/src/command.ts', 'adapters/crypto/v7-keys.ts', 'executor-crypto-composition-only'],
        ['adapters/crypto/v7-keys.ts', 'adapters/crypto/encryptor.ts', 'executor-offline-runtime'],
        ['adapters/crypto/v7-keys.ts', 'adapters/v7-executor/effect-permit.ts', 'v7-effect-permit-issued-by-runtime-only'],
        ['apps/server/src/app.ts', 'adapters/crypto/v7-keys.ts', 'executor-is-not-an-a1-dependency'],
      ]));
    } finally {
      await rm(root, { force: true, recursive: true });
    }
  });

  it('rejects a scheduler effect laundered through an adapter re-export', async () => {
    const root = await mkdtemp(join(tmpdir(), 'ztab-executor-scheduler-closure-'));
    const adapter = 'adapters/crypto/v7-credentials.ts';
    const fixtures = {
      [scheduler]: "import '../adapters/crypto/v7-credentials.js';",
      [adapter]: "export { connect } from 'node:net';",
    };
    try {
      for (const [file, text] of Object.entries(fixtures)) {
        await mkdir(dirname(join(root, file)), { recursive: true });
        await writeFile(join(root, file), text);
      }
      const { summary } = await inspect([scheduler], root);
      expect(summary.violations).toContainEqual({ from: adapter, to: 'net', rule: { name: `v7-executor-primitive:${adapter}` } });
    } finally {
      await rm(root, { force: true, recursive: true });
    }
  });

  it('restricts seat I/O to its exact runtime and only admits its approved composition edge', async () => {
    const root = await mkdtemp(join(tmpdir(), 'ztab-executor-snapshot-boundary-'));
    const fixtures = {
      'adapters/v7-executor/effect-runtime.ts': "import 'node:fs/promises';",
      'adapters/v7-executor/seat-record.ts': "import 'node:fs/promises'; import './effect-runtime.js';",
      'apps/executor/src/composition.ts': "import '../../../adapters/v7-executor/effect-runtime.js';",
      'apps/executor/src/approval/composition.ts': "import '../../../../adapters/v7-executor/effect-runtime.js';",
      'apps/executor/src/command.ts': "import '../../../adapters/v7-executor/effect-runtime.js';",
    };
    try {
      for (const [file, body] of Object.entries(fixtures)) {
        await mkdir(dirname(join(root, file)), { recursive: true });
        await writeFile(join(root, file), body);
      }
      const { summary } = await inspect(Object.keys(fixtures), root);
      const relevant = summary.violations.filter(({ rule }) =>
        ['v7-effect-runtime-exact-importers', 'offline-files-through-local-store'].includes(rule.name));
      expect(relevant.map(({ from, to, rule }) => `${from} → ${to} (${rule.name})`).sort()).toEqual([
        'adapters/v7-executor/seat-record.ts → adapters/v7-executor/effect-runtime.ts (v7-effect-runtime-exact-importers)',
        'adapters/v7-executor/seat-record.ts → fs/promises (offline-files-through-local-store)',
        'apps/executor/src/command.ts → adapters/v7-executor/effect-runtime.ts (v7-effect-runtime-exact-importers)',
      ]);
    } finally {
      await rm(root, { force: true, recursive: true });
    }
  });

  it('applies the production ESLint rules to the new composition and planner', async () => {
    const eslint = new ESLint({ cwd: repoRoot,
      overrideConfig: { languageOptions: { parserOptions: { projectService: false } } },
      ruleFilter: ({ ruleId }) => ruleId === 'boundaries/element-types' || ruleId === 'zero-trust-ai-bridge/v7-executor-capability-boundary',
    });
    const lint = async (filePath: string, text: string) => (await eslint.lintText(text, { filePath }))
      .flatMap(({ messages }) => messages.map(({ ruleId }) => ruleId));
    const runtime = "import '#adapters/v7-executor/effect-runtime.ts';";
    expect(await lint('apps/executor/src/composition.ts', runtime)).toEqual([]);
    expect(await lint('apps/executor/src/approval/composition.ts', runtime)).toEqual([]);
    expect(await lint('apps/executor/src/command.ts', runtime)).toEqual(['boundaries/element-types']);
    expect(await lint('adapters/v7-executor/seat-record.ts', 'export const issue = WebSocket;'))
      .toEqual(['zero-trust-ai-bridge/v7-executor-capability-boundary']);
  });

  it('refuses wrapper I/O both directly and through the resolved pure planner closure', async () => {
    const root = await mkdtemp(join(tmpdir(), 'ztab-executor-planner-boundary-'));
    const fixtures = {
      'adapters/v7-executor/seat-record.ts': "import '../crypto/v7-local-store.js'; import '../crypto/v7-credentials.js';",
      'adapters/crypto/v7-credentials.ts': "export * from './v7-local-store.js';",
      'adapters/crypto/v7-local-store.ts': 'export {};',
    };
    try {
      for (const [file, body] of Object.entries(fixtures)) {
        await mkdir(dirname(join(root, file)), { recursive: true });
        await writeFile(join(root, file), body);
      }
      const { summary } = await inspect(['adapters/v7-executor/seat-record.ts'], root);
      const violations = summary.violations.map(({ from, to, rule }) => [from, to, rule.name]);
      expect(violations).toEqual(expect.arrayContaining([
        ['adapters/v7-executor/seat-record.ts', 'adapters/crypto/v7-local-store.ts', 'v7-seat-planner-direct-pure'],
        ['adapters/v7-executor/seat-record.ts', 'adapters/crypto/v7-local-store.ts', 'v7-seat-planner-transitive-pure'],
      ]));
      expect(violations.some(([, to]) => to === 'adapters/crypto/v7-credentials.ts')).toBe(false);
      await writeFile(join(root, 'adapters/v7-executor/seat-record.ts'), "import '../crypto/v7-credentials.js';");
      const indirect = await inspect(['adapters/v7-executor/seat-record.ts'], root);
      expect(indirect.summary.violations.map(({ from, to, rule }) => [from, to, rule.name])).toEqual([
        ['adapters/v7-executor/seat-record.ts', 'adapters/crypto/v7-local-store.ts', 'v7-seat-planner-transitive-pure'],
      ]);
    } finally {
      await rm(root, { force: true, recursive: true });
    }
  });

  it('lints the planner and crypto re-exports with the exact pure import list', async () => {
    const eslint = new ESLint({ cwd: repoRoot,
      overrideConfig: { languageOptions: { parserOptions: { projectService: false } } },
      ruleFilter: ({ ruleId }) => ruleId === 'no-restricted-imports',
    });
    const lint = async (filePath: string, text: string) => (await eslint.lintText(text, { filePath }))
      .flatMap(({ messages }) => messages.map(({ ruleId }) => ruleId));
    expect(await lint('adapters/v7-executor/seat-record.ts', "import '#adapters/crypto/v7-local-store.ts';")).toEqual(['no-restricted-imports']);
    expect(await lint('adapters/crypto/v7-credentials.ts', "export * from './v7-local-store.ts';")).toEqual(['no-restricted-imports']);
    expect(await lint('adapters/v7-executor/seat-record.ts', "import { v7Verify } from '#adapters/crypto/v7-credentials.ts'; export { v7Verify };")).toEqual([]);
  });

  it('blocks import-free network globals in every first-party module reachable from the custody entrypoints', async () => {
    const { modules } = await custodyGraph();
    const localSources = modules.map(({ source }) => source).filter((source) => !external(source) && !isBuiltin(source));
    const eslint = new ESLint({ cwd: repoRoot,
      overrideConfig: { languageOptions: { parserOptions: { projectService: false } } },
      ruleFilter: ({ ruleId }) => ruleId === 'no-restricted-globals',
    });
    expect(localSources).toEqual(expect.arrayContaining([executorEntrypoint, ownerEntrypoint]));
    const globals = ['fetch', 'WebSocket', 'EventSource', 'XMLHttpRequest', 'globalThis', 'global', 'self', 'window'];
    for (const filePath of localSources) {
      const results = await eslint.lintText(`export const outlets = [${globals.join(', ')}];`, { filePath });
      expect(results.flatMap(({ messages }) => messages).map(({ ruleId }) => ruleId), filePath).toEqual(Array<string>(globals.length).fill('no-restricted-globals'));
    }
  });
});
