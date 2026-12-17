import { cp, mkdir, mkdtemp, readdir, readFile, rm, symlink, writeFile } from 'node:fs/promises';
import { builtinModules } from 'node:module';
import { tmpdir } from 'node:os';
import { dirname, extname, join, relative } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

import { cruise } from 'dependency-cruiser';
import extractDepcruiseOptions from 'dependency-cruiser/config-utl/extract-depcruise-options';
import { ESLint, Linter } from 'eslint';
import globals from 'globals';
import tseslint from 'typescript-eslint';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { z } from 'zod';

const repoRoot = fileURLToPath(new URL('../../', import.meta.url));

const createLintMirror = async (): Promise<string> => {
  const mirror = await mkdtemp(join(tmpdir(), 'ztab-lint-mirror-'));
  for (const path of ['eslint.config.js', 'eslint-plugin-zero-trust-ai-bridge', 'tsconfig.json', 'package.json']) await cp(join(repoRoot, path), join(mirror, path), { recursive: true });
  await symlink(join(repoRoot, 'node_modules'), join(mirror, 'node_modules'), 'dir');
  await symlink(join(repoRoot, '.v7-executor-closure.js'), join(mirror, '.v7-executor-closure.js'), 'file');
  return mirror;
};

const plantedSource = [
  "import { request } from 'node:https';",
  "import { connect } from 'tls';",
  "import { createConnection } from 'node:net';",
  "import { lookup } from 'node:dns/promises';",
  "import { fetch } from 'undici';",
  'export const planted = [request, connect, createConnection, lookup, fetch];',
  '',
].join('\n');

const violationsSchema = z.object({
  output: z.object({
    summary: z.object({
      violations: z.array(z.object({ from: z.string(), to: z.string(), rule: z.object({ name: z.string(), severity: z.string() }) })),
    }),
  }),
});

const serverTreeViolations = async (root: string): Promise<string[]> => {
  const eslint = new ESLint({ cwd: root });
  const dataFiles = ['adapters/CLAUDE.md', 'adapters/AGENTS.md'];
  const violations: string[] = [];
  const walk = async (directory: string): Promise<void> => {
    for (const entry of await readdir(join(root, directory), { withFileTypes: true })) {
      const file = `${directory}/${entry.name}`;
      if (entry.isDirectory()) {
        await walk(file);
      } else if (!dataFiles.includes(file)) {
        if (entry.name === 'package.json' || await eslint.isPathIgnored(join(root, file))) {
          violations.push(file);
          continue;
        }
        const config = z.object({ rules: z.record(z.string(), z.custom<Linter.RuleEntry>()) }).parse(await eslint.calculateConfigForFile(join(root, file)));
        const exempt = /^adapters\/google\/.*\.ts$|\.test\.ts$/u.test(file);
        if (config.rules['no-restricted-syntax'] === undefined || (!exempt && config.rules['no-restricted-globals'] === undefined)) violations.push(file);
        if (['.jsx', '.cjs', '.cts', '.mjs', '.mts'].includes(extname(file)) && !JSON.stringify(config.rules['no-restricted-syntax']).includes('whole file')) violations.push(file);
      }
    }
  };
  const serverSideRoots = ['core/server', 'adapters', 'apps/server', 'apps/executor'];
  const rootPackage = z.object({ type: z.literal('module') }).loose().safeParse(JSON.parse(await readFile(join(root, 'package.json'), 'utf8').catch(() => '{}')));
  if (!rootPackage.success) violations.push('package.json');
  for (const directory of serverSideRoots) {
    const ancestors = directory.split('/').slice(0, -1).map((_, index, parts) => parts.slice(0, index + 1).join('/'));
    for (const ancestor of ancestors) if ((await readdir(join(root, ancestor))).includes('package.json')) violations.push(`${ancestor}/package.json`);
    await walk(directory);
  }
  return [...new Set(violations)].sort();
};

const processPlants: Readonly<Record<string, boolean>> = {
  'core/server/planted.ts': true,
  'adapters/http/planted.ts': true,
  'apps/server/src/planted.ts': true,
  'apps/executor/src/planted.ts': true,
  'adapters/google/planted.ts': false,
  'adapters/http/planted.test.ts': false,
  'apps/cli/src/planted.ts': false,
};

const processPlantSource = ["export const loaded = [import('node:child_process'), import('node:dgram')];", ''].join('\n');

describe('egress-client-only boundary', () => {
  let plantedDir = '';

  beforeAll(async () => {
    plantedDir = await mkdtemp(join(tmpdir(), 'ztab-planted-egress-'));
    await writeFile(join(plantedDir, 'planted.ts'), plantedSource);
  });

  afterAll(async () => {
    await rm(plantedDir, { recursive: true, force: true });
  });

  it('dependency-cruiser refuses a planted socket import anywhere but the egress client', async () => {
    const options = await extractDepcruiseOptions(join(repoRoot, '.dependency-cruiser.cjs'));
    const planted = relative(repoRoot, join(plantedDir, 'planted.ts'));
    const result = violationsSchema.parse(
      await cruise([planted, 'adapters/http/egress-client.ts', 'adapters/http/websocket-egress.ts', 'adapters/http/v7-scoped-read.ts', 'adapters/http/fake.ts'], { ...options, validate: true, baseDir: repoRoot }),
    );
    const egressViolations = result.output.summary.violations.filter((violation) => violation.rule.name === 'egress-client-only');

    expect(egressViolations.map((violation) => [violation.from, violation.to]).sort()).toEqual(
      [
        [planted, 'dns/promises'],
        [planted, 'https'],
        [planted, 'net'],
        [planted, 'tls'],
        [planted, 'undici'],
      ].sort(),
    );
  });

  it('dependency-cruiser refuses a planted dynamic child process or datagram import on the server side outside adapters/google and tests', async () => {
    const plantRoot = await mkdtemp(join(tmpdir(), 'ztab-planted-process-'));
    try {
      for (const file of Object.keys(processPlants)) {
        await mkdir(dirname(join(plantRoot, file)), { recursive: true });
        await writeFile(join(plantRoot, file), processPlantSource);
      }
      const options = await extractDepcruiseOptions(join(repoRoot, '.dependency-cruiser.cjs'));
      const result = violationsSchema.parse(await cruise(Object.keys(processPlants), { ...options, validate: true, baseDir: plantRoot }));
      const processViolations = result.output.summary.violations.filter((violation) => violation.rule.name === 'server-side-no-process-or-datagram');

      expect(processViolations.map((violation) => [violation.from, violation.to]).sort()).toEqual(
        Object.entries(processPlants)
          .filter(([, refused]) => refused)
          .flatMap(([file]) => [
            [file, 'child_process'],
            [file, 'dgram'],
          ])
          .sort(),
      );
    } finally {
      await rm(plantRoot, { recursive: true, force: true });
    }
  });

  it('dependency-cruiser confines every server-side import form to resolved production modules', async () => {
    const mirror = await createLintMirror();
    const outside = await mkdtemp(join(tmpdir(), 'ztab-outside-module-'));
    const directories = ['core/server', 'core/server/usecases', 'adapters/http', 'adapters/db', 'apps/server/src'];
    const forms = [
      (target: string) => `import { planted } from ${JSON.stringify(target)}; export { planted };`,
      (target: string) => `import ${JSON.stringify(target)};`,
      (target: string) => `export { planted } from ${JSON.stringify(target)};`,
      (target: string) => `export const planted = import(${JSON.stringify(target)});`,
    ];
    const entries: string[] = [];
    const controls = ['adapters/http/clean.test.ts', 'adapters/http/clean.ts', 'apps/server/src/version.ts'];
    try {
      const outsideFile = join(outside, 'planted.ts');
      await writeFile(outsideFile, 'export const planted = 1;');
      for (const file of ['e2e/planted.ts', 'e2e-web/planted.ts', 'scripts/planted.ts', 'adapters/http/production.ts']) {
        await mkdir(dirname(join(mirror, file)), { recursive: true });
        await writeFile(join(mirror, file), 'export const planted = 1;');
      }
      await mkdir(join(mirror, 'apps/server/src'), { recursive: true });
      await writeFile(join(mirror, 'package.json'), '{"type":"module","version":"0.0.0"}');
      await writeFile(join(mirror, controls[0] ?? ''), "import '../../e2e/planted.js';");
      await writeFile(join(mirror, controls[1] ?? ''), "import './production.js';");
      await writeFile(join(mirror, controls[2] ?? ''), "import pkg from '../../../package.json' with { type: 'json' }; export const version = pkg.version;");
      for (const directory of directories) {
        await mkdir(join(mirror, directory), { recursive: true });
        await writeFile(join(mirror, directory, 'sibling.test.ts'), 'export const planted = 1;');
        const targets = [
          ...['e2e', 'e2e-web', 'scripts'].map((target) => `${relative(directory, target)}/planted.js`),
          './sibling.test.js', outsideFile, pathToFileURL(outsideFile).href, 'data:text/javascript,export const planted=1',
        ];
        for (const [targetIndex, target] of targets.entries()) {
          for (const [formIndex, form] of forms.entries()) {
            const file = `${directory}/planted-${String(targetIndex)}-${String(formIndex)}.ts`;
            await writeFile(join(mirror, file), form(target));
            entries.push(file);
          }
        }
      }
      const extraRefusals = ['adapters/http/missing.ts', 'apps/server/src/other-version.ts'];
      await writeFile(join(mirror, extraRefusals[0] ?? ''), "import './missing-target.js';");
      await writeFile(join(mirror, extraRefusals[1] ?? ''), "import '../../../package.json' with { type: 'json' };");
      const options = await extractDepcruiseOptions(join(repoRoot, '.dependency-cruiser.cjs'));
      const result = violationsSchema.parse(await cruise([...entries, ...controls, ...extraRefusals], { ...options, validate: true, baseDir: mirror }));
      const refused = result.output.summary.violations.filter(({ rule }) => rule.severity === 'error' && ['server-side-stays-inside', 'server-side-resolves'].includes(rule.name));
      expect(entries).toHaveLength(140);
      expect([...new Set(refused.map(({ from }) => from))].sort()).toEqual([...entries, ...extraRefusals].sort());
      expect(refused.filter(({ from }) => controls.includes(from))).toEqual([]);
      expect(result.output.summary.violations.filter(({ rule }) => rule.severity === 'ignore')).toEqual([
        { from: 'apps/server/src/version.ts', to: 'package.json', rule: { name: 'server-side-stays-inside', severity: 'ignore' } },
      ]);
      const eslint = new ESLint({ cwd: mirror });
      const versionPath = join(mirror, 'apps/server/src/version.ts');
      const versionResults = await eslint.lintText("import pkg from '../../../package.json' with { type: 'json' }; export const version = pkg.version;", { filePath: versionPath });
      expect(versionResults.flatMap(({ messages }) => messages)).toEqual([]);
      await writeFile(versionPath, "import '../../../e2e/planted.js';");
      const versionCruise = violationsSchema.parse(await cruise(['apps/server/src/version.ts'], { ...options, validate: true, baseDir: mirror }));
      expect(versionCruise.output.summary.violations.some(({ rule }) => rule.name === 'server-side-stays-inside' && rule.severity === 'error')).toBe(true);
      const versionLint = await eslint.lintText("import '../../../e2e/planted.js';", { filePath: versionPath });
      expect(versionLint.flatMap(({ messages }) => messages).some(({ ruleId }) => ruleId === 'boundaries/no-unknown')).toBe(true);
      for (const target of ['e2e', 'e2e-web']) {
        const filePath = join(mirror, 'adapters/http/clean.ts');
        const results = await eslint.lintText(`import '../../${target}/planted.js';`, { filePath });
        expect(results.flatMap(({ messages }) => messages).some(({ ruleId }) => ruleId === 'boundaries/no-unknown'), target).toBe(true);
      }
    } finally {
      await rm(mirror, { recursive: true, force: true });
      await rm(outside, { recursive: true, force: true });
    }
  }, 60_000);

  it('ESLint refuses the same imports outside the egress client and its exempt files', async () => {
    const eslint = new ESLint({ cwd: repoRoot });
    const restrictionFor = async (file: string): Promise<Linter.RuleEntry> => {
      const config = z.object({ rules: z.record(z.string(), z.custom<Linter.RuleEntry>()) }).parse(await eslint.calculateConfigForFile(join(repoRoot, file)));
      const entry = config.rules['no-restricted-imports'];
      if (entry === undefined) throw new Error(`no import restriction for ${file}`);
      return entry;
    };
    const linter = new Linter({ configType: 'flat' });
    const restrictedImports = async (file: string, source = plantedSource): Promise<readonly string[]> =>
      linter
        .verify(source, { languageOptions: { ecmaVersion: 2023, sourceType: 'module' }, rules: { 'no-restricted-imports': await restrictionFor(file) } })
        .map((message) => /'([^']+)' import is restricted/u.exec(message.message)?.[1] ?? message.message);

    for (const file of ['apps/server/src/composition.ts', 'adapters/http/fake.ts', 'core/server/provider-context.ts', 'apps/cli/src/cli.ts', 'apps/executor/src/main.ts']) {
      expect(await restrictedImports(file)).toEqual(['node:https', 'tls', 'node:net', 'node:dns/promises', 'undici']);
    }
    expect(await restrictedImports('adapters/http/egress-client.ts')).toEqual([]);
    expect(await restrictedImports('adapters/http/websocket-egress.ts')).toEqual([]);
    const websocketImport = "import Ws from 'ws';";
    for (const file of ['adapters/http/egress-client.ts', 'adapters/http/fake.ts', 'apps/server/src/app.ts', 'core/server/provider-context.ts']) {
      expect(await restrictedImports(file, websocketImport)).toEqual(['ws']);
    }
    expect(await restrictedImports('adapters/http/websocket-egress.ts', websocketImport)).toEqual([]);
  });

  it('ESLint refuses import-free network globals and process or datagram modules on the server side', async () => {
    const eslint = new ESLint({ cwd: repoRoot });
    const ruleNames = ['no-restricted-globals', 'no-restricted-properties', 'no-restricted-imports', 'no-restricted-syntax'] as const;
    const rulesFor = async (file: string): Promise<Linter.RulesRecord> => {
      const config = z.object({ rules: z.record(z.string(), z.custom<Linter.RuleEntry>()) }).parse(await eslint.calculateConfigForFile(join(repoRoot, file)));
      return Object.fromEntries(ruleNames.flatMap((name) => (config.rules[name] === undefined ? [] : [[name, config.rules[name]]])));
    };
    const source = [
      "import { spawn } from 'node:child_process';",
      "import { createSocket } from 'dgram';",
      "export const planted = [spawn, createSocket, fetch, WebSocket, EventSource, XMLHttpRequest, globalThis.fetch, globalThis.WebSocket];",
      "export const loaded = [import('node:child_process'), import('dgram'), createRequire(import.meta.url)('node:dgram'), require('child_process')];",
      '',
    ].join('\n');
    const linter = new Linter({ configType: 'flat' });
    const refused = async (file: string): Promise<readonly string[]> =>
      linter
        .verify(source, {
          languageOptions: { ecmaVersion: 2023, sourceType: 'module', globals: { fetch: 'readonly', WebSocket: 'readonly', EventSource: 'readonly', XMLHttpRequest: 'readonly' } },
          rules: await rulesFor(file),
        })
        .map((message) => `${message.ruleId ?? 'parse'}:${String(message.line)}:${String(message.column)}`);

    const everyUse = [
      'no-restricted-imports:1:1',
      'no-restricted-imports:2:1',
      'no-restricted-globals:3:46',
      'no-restricted-globals:3:53',
      'no-restricted-globals:3:64',
      'no-restricted-globals:3:77',
      'no-restricted-globals:3:93',
      'no-restricted-properties:3:93',
      'no-restricted-globals:3:111',
      'no-restricted-properties:3:111',
      'no-restricted-syntax:4:24',
      'no-restricted-syntax:4:54',
      'no-restricted-syntax:4:71',
      'no-restricted-syntax:4:71',
      'no-restricted-syntax:4:117',
      'no-restricted-syntax:4:117',
    ];
    const serverFiles = [
      'core/server/provider-context.ts',
      'core/server/usecases/secrets.ts',
      'adapters/db/client.ts',
      'adapters/http/fake.ts',
      'adapters/http/egress-client.ts',
      'apps/server/src/composition.ts',
      'apps/server/src/app.ts',
    ];
    for (const file of serverFiles) {
      expect([file, ...(await refused(file))]).toEqual([file, ...everyUse]);
    }
    expect(await refused('apps/server/src/notifier.ts')).toEqual(everyUse.filter((use) => use.startsWith('no-restricted-imports') || use.startsWith('no-restricted-syntax') || ['no-restricted-globals:3:93', 'no-restricted-globals:3:111'].includes(use)));
    for (const file of ['adapters/google/oauth.ts', 'core/server/usecases/secrets.test.ts', 'apps/server/src/app.test.ts']) {
      expect([file, ...(await refused(file))]).toEqual([file]);
    }
  });

  const syntaxRestrictionFor = async (file: string): Promise<Linter.RuleEntry | undefined> => {
    const config = z.object({ rules: z.record(z.string(), z.custom<Linter.RuleEntry>()) }).parse(await new ESLint({ cwd: repoRoot }).calculateConfigForFile(join(repoRoot, file)));
    return config.rules['no-restricted-syntax'];
  };

  const selectorsOf = (entry: Linter.RuleEntry | undefined): readonly string[] => {
    const [, ...options] = z.tuple([z.unknown()]).rest(z.object({ selector: z.string() }).loose()).parse(entry);
    return options.map((option) => option.selector);
  };

  it('ESLint refuses every module loader and every eval on the server side whatever names the module', async () => {
    const loaders = [
      'export const viaTemplate = import(`node:child_process`);',
      "export const viaConcatenation = import('node:' + 'dgram');",
      'export const viaVariable = (name) => import(name);',
      'export const viaTemplateRequire = require(`dgram`);',
      "export const viaRequire = require('node:fs');",
      'export const viaAlias = [require][0];',
      'export const viaCreateRequire = createRequire(import.meta.url)(`node:child_process`);',
      'export const viaModule = module.createRequire(import.meta.url);',
      "export const viaBuiltin = process.getBuiltinModule('child_process');",
      'export const viaBuiltinTemplate = process.getBuiltinModule(`node:dgram`);',
      "export const viaBinding = process.binding('spawn_sync');",
      "export const viaLinkedBinding = process._linkedBinding('x');",
      'export const viaGlobalProcess = globalThis.process.getBuiltinModule;',
      "export const viaEval = eval('1');",
      "export const viaFunction = new Function('return 1');",
      "export const viaTimer = setTimeout('1', 1);",
    ];
    const source = [...loaders, ''].join('\n');
    const ruleNames = ['no-restricted-syntax', 'no-eval', 'no-new-func', 'no-implied-eval'] as const;
    const eslint = new ESLint({ cwd: repoRoot });
    const linter = new Linter({ configType: 'flat' });
    const refusedLines = async (file: string): Promise<readonly number[]> => {
      const config = z.object({ rules: z.record(z.string(), z.custom<Linter.RuleEntry>()) }).parse(await eslint.calculateConfigForFile(join(repoRoot, file)));
      const rules = Object.fromEntries(ruleNames.flatMap((name) => (config.rules[name] === undefined ? [] : [[name, config.rules[name]]])));
      const messages = linter.verify(source, { languageOptions: { ecmaVersion: 2023, sourceType: 'module', globals: { ...globals.node } }, rules });
      return [...new Set(messages.map((message) => message.line))].sort((left, right) => left - right);
    };
    const everyLine = loaders.map((_, index) => index + 1);

    for (const file of ['core/server/provider-context.ts', 'adapters/http/fake.ts', 'adapters/db/client.ts', 'apps/server/src/app.ts', 'apps/server/src/notifier.ts', 'adapters/http/egress-client.ts']) {
      expect([file, ...(await refusedLines(file))]).toEqual([file, ...everyLine]);
    }
  }, 60_000);

  const serverRules = async (file: string, names: readonly string[]): Promise<Linter.RulesRecord> => {
    const config = z.object({ rules: z.record(z.string(), z.custom<Linter.RuleEntry>()) }).parse(await new ESLint({ cwd: repoRoot }).calculateConfigForFile(join(repoRoot, file)));
    return Object.fromEntries(names.flatMap((name) => (config.rules[name] === undefined ? [] : [[name, config.rules[name]]])));
  };

  const LOADER_MEMBERS = ['getBuiltinModule', 'binding', '_linkedBinding', 'dlopen'];
  const PROCESS_ACCESS_FORMS: readonly ((member: string) => string)[] = [
    (member) => `export const reached = process.${member};`,
    (member) => `export const reached = process['${member}'];`,
    (member) => `export const reached = process[\`${member}\`];`,
    (member) => `export const reached = globalThis.process.${member};`,
    (member) => `export const reached = global.process.${member};`,
    (member) => `const { ${member} } = process;\nexport const reached = ${member};`,
    (member) => `const { ${member}: reached } = process;\nexport { reached };`,
    (member) => `const aliased = process;\nexport const reached = aliased.${member};`,
  ];
  const PROCESS_PROPERTY_FORMS = [
    "export const reached = global['process'];",
    'export const reached = globalThis[`process`].env;',
    'const { process: aliased } = globalThis;\nexport const reached = aliased.env;',
    "const { 'process': aliased } = globalThis;\nexport const reached = aliased.env;",
    'export const passed = [process];',
    'export const named = (process) => process;',
    "export const computed = process[['env'][0]];",
  ];
  const GLOBAL_ACCESS_FORMS: readonly ((name: string) => string)[] = [
    (name) => `export const reached = Reflect.get(${name}, 'process');`,
    (name) => `export const reached = Reflect.get(${name}, \`process\`);`,
    (name) => `export const reached = Object.getOwnPropertyDescriptor(${name}, 'process');`,
    (name) => `export const reached = Object.entries(${name});`,
    (name) => `const aliased = ${name}; export const reached = aliased;`,
    (name) => `const { process: reached } = ${name}; export { reached };`,
    (name) => `const { 'process': reached } = ${name}; export { reached };`,
    (name) => `const { [\`process\`]: reached } = ${name}; export { reached };`,
    (name) => `const { ['pro' + 'cess']: reached } = ${name}; export { reached };`,
    (name) => `export const reached = ${name}['process'];`,
    (name) => `export const reached = ${name}[\`process\`];`,
    (name) => `export const reached = ${name}['pro' + 'cess'];`,
    (name) => `export const reached = ${name}.process;`,
    (name) => `export const reached = Array.of(${name});`,
  ];
  const globalRows = [...['globalThis', 'global'].flatMap((name) => GLOBAL_ACCESS_FORMS.map((form) => form(name))), 'export const reached = self;', 'export const reached = window;'];
  const SERVER_SIDE_BUILTINS = ['crypto', 'fs', 'fs/promises', 'path', 'readline', 'url', 'zlib'];
  const SOCKET_BUILTINS = ['http', 'https', 'http2', 'net', 'tls', 'dns', 'dns/promises'];
  const everyBuiltin = [...new Set(builtinModules.map((name) => name.replace(/^node:/u, '')))];

  const syntaxMessages = async (file: string, source: string): Promise<readonly Linter.LintMessage[]> =>
    new Linter({ configType: 'flat' }).verify(source, {
      languageOptions: { ecmaVersion: 2023, sourceType: 'module', globals: { ...globals.node } },
      rules: await serverRules(file, ['no-restricted-syntax', 'no-restricted-globals']),
    });

  it('ESLint refuses process reached by any access form outside its allow-listed members on the server side', async () => {
    const rows = [...LOADER_MEMBERS.flatMap((member) => PROCESS_ACCESS_FORMS.map((form) => form(member))), ...PROCESS_PROPERTY_FORMS, ...globalRows];
    const files = ['core/server/provider-context.ts', 'adapters/http/egress-client.ts', 'apps/server/src/app.ts', 'apps/server/src/notifier.ts'];
    const missed: string[] = [];
    for (const file of files) {
      for (const source of rows) if ((await syntaxMessages(file, source)).length === 0) missed.push(`${file}: ${source}`);
    }
    const allowed = await syntaxMessages('adapters/http/fake.ts', "export const used = [process.argv, process.env.HOME, process.exit, process.getuid, process.kill, process.once, process.pid, process.stderr, process.stdin, process.stdout];\nexport const message = 'process';");

    expect(rows).toHaveLength(LOADER_MEMBERS.length * PROCESS_ACCESS_FORMS.length + PROCESS_PROPERTY_FORMS.length + globalRows.length);
    for (const file of ['adapters/google/oauth.ts', 'adapters/http/planted.test.ts']) {
      for (const source of rows) expect(await syntaxMessages(file, source), `${file}: ${source}`).toEqual([]);
    }
    expect(files).toHaveLength(4);
    expect(GLOBAL_ACCESS_FORMS).toHaveLength(14);
    expect(globalRows).toHaveLength(30);
    expect(rows).toHaveLength(69);
    expect(missed).toEqual([]);
    expect(allowed).toEqual([]);
    expect(await syntaxMessages('apps/executor/src/main.ts', 'process.exitCode = 0;')).toEqual([]);
    expect(await syntaxMessages('apps/executor/src/main.ts', 'export const reached = process.env;')).not.toEqual([]);
    expect(await syntaxMessages('apps/executor/src/main.ts', "process.stdout.write('done');")).not.toEqual([]);
    expect(await syntaxMessages('apps/executor/src/command.ts', "process.stderr.write('usage');")).toEqual([]);
    expect(await syntaxMessages('apps/executor/src/command.ts', 'process.exitCode = 0;')).not.toEqual([]);
    expect(await syntaxMessages('apps/server/src/app.ts', 'process.exitCode = 0;')).not.toEqual([]);
    expect(await syntaxMessages('apps/server/src/app.ts', "export const property = obligation.self; export const text = 'self';")).toEqual([]);
    expect(await syntaxMessages('adapters/http/egress-client.ts', 'const globalThis = {}; export const local = globalThis;')).toEqual([]);
  }, 60_000);

  it('ESLint refuses the CommonJS scope objects by name through the full configuration on the server side', async () => {
    const scopeForms: readonly ((name: string) => string)[] = [
      (name) => `export const reached: unknown = ${name};`,
      (name) => `export const reached: unknown = ${name}.constructor;`,
      (name) => `export const reached: unknown = ${name}['constructor'];`,
      (name) => `export const reached: unknown = Reflect.get(${name}, 'constructor');`,
      (name) => `const aliased: unknown = ${name};\nexport const reached = aliased;`,
      (name) => `const { constructor: reached } = ${name};\nexport { reached };`,
    ];
    const files = ['core/server/planted-scope.ts', 'adapters/http/planted-scope.ts', 'apps/server/src/notifier.ts'];
    const rows = files.flatMap((file) => ['module', 'exports'].flatMap((name) => scopeForms.map((form) => ({ file, source: `${form(name)}\n` }))));
    const controls = [
      'export const local = (): number => {\n  const module = { id: 1 };\n  const exports = { id: 2 };\n  return module.id + exports.id;\n};\n',
      "const holder = { module: 1, exports: 2 };\nexport const property = holder.module + holder.exports;\nexport const text = 'module exports';\n",
    ];
    const mirror = await createLintMirror();
    const eslint = new ESLint({ cwd: mirror });
    const lint = async (file: string, source: string): Promise<readonly Linter.LintMessage[]> => {
      const filePath = join(mirror, file);
      await mkdir(dirname(filePath), { recursive: true });
      await writeFile(filePath, source);
      return (await eslint.lintText(source, { filePath })).flatMap((result) => result.messages);
    };
    const missed: string[] = [];
    const flaggedControls: string[] = [];
    try {
      for (const { file, source } of rows) {
        if (!(await lint(file, source)).some((message) => message.ruleId === 'no-restricted-globals')) missed.push(`${file}: ${source}`);
      }
      for (const file of files) {
        for (const source of controls) {
          if ((await lint(file, source)).some((message) => message.ruleId === 'no-restricted-globals')) flaggedControls.push(`${file}: ${source}`);
        }
      }
    } finally {
      await rm(mirror, { recursive: true, force: true });
    }

    expect(rows).toHaveLength(36);
    expect(missed).toEqual([]);
    expect(flaggedControls).toEqual([]);
  }, 120_000);

  it('ESLint refuses a static import of every Node builtin outside the server-side allow-list in both spellings', async () => {
    const linter = new Linter({ configType: 'flat' });
    const refusedImports = async (file: string): Promise<readonly string[]> => {
      const rules = await serverRules(file, ['no-restricted-imports']);
      return everyBuiltin
        .flatMap((name) => [name, `node:${name}`])
        .filter((name) => linter.verify(`import * as planted from '${name}';\nexport { planted };\n`, { languageOptions: { ecmaVersion: 2023, sourceType: 'module' }, rules }).length > 0);
    };
    const bothSpellings = (names: readonly string[]): readonly string[] => names.flatMap((name) => [name, `node:${name}`]);
    const expectedFor = (allowed: readonly string[]): readonly string[] => bothSpellings(everyBuiltin.filter((name) => !allowed.includes(name)));

    for (const file of ['core/server/provider-context.ts', 'adapters/http/fake.ts', 'adapters/db/client.ts', 'apps/server/src/app.ts', 'apps/server/src/notifier.ts']) {
      expect([file, ...(await refusedImports(file))]).toEqual([file, ...expectedFor(SERVER_SIDE_BUILTINS)]);
    }
    for (const file of ['adapters/google/oauth.ts', 'adapters/http/planted.test.ts']) expect(await refusedImports(file), file).toEqual([]);
    expect(await refusedImports('adapters/http/egress-client.ts')).toEqual(expectedFor([...SERVER_SIDE_BUILTINS, ...SOCKET_BUILTINS]));
    expect(expectedFor(SERVER_SIDE_BUILTINS).length).toBe(2 * (everyBuiltin.length - SERVER_SIDE_BUILTINS.length));
    expect(everyBuiltin.length).toBeGreaterThan(60);
    const dynamic = await syntaxMessages('adapters/http/fake.ts', "export const loaded = [import('node:vm'), import('worker_threads'), import('node:module'), import('node:stream/web'), import('node:crypto')];");
    expect(dynamic.map((message) => message.column)).toEqual([24, 43, 69, 92]);
  }, 60_000);

  it('ESLint refuses each CommonJS loader form by refusing the whole server-side file', async () => {
    const directories = ['core/server', 'core/server/usecases', 'adapters/http', 'adapters/db', 'apps/server/src'];
    const sources = ["module.constructor._load('node:vm');", "arguments[1]('node:vm');", '(function () { return this; })();'];
    const rows = directories.flatMap((directory) => ['cjs', 'cts'].flatMap((extension) => sources.map((source) => ({ file: `${directory}/planted-loader.${extension}`, source }))));
    const missed: string[] = [];
    for (const { file, source } of rows) {
      const messages = await syntaxMessages(file, source);
      if (!messages.some((message) => message.ruleId === 'no-restricted-syntax' && message.message.includes('whole file'))) missed.push(`${file}: ${source}`);
    }

    expect(rows).toHaveLength(30);
    expect(missed).toEqual([]);
  }, 60_000);

  it('ESLint reports a message rather than throwing through the full configuration for every server-side script extension', async () => {
    const mirror = await createLintMirror();
    const eslint = new ESLint({ cwd: mirror });
    const extensions = ['ts', 'tsx', 'mts', 'cts', 'js', 'jsx', 'mjs', 'cjs'];
    const directories = ['core/server', 'adapters/http', 'apps/server/src'];
    const source = "const reached = Reflect.get(globalThis, 'process'); void reached;\n";
    const listings = await Promise.all(directories.map((directory) => readdir(join(repoRoot, directory))));
    let rows = 0;
    const failed: string[] = [];
    try {
      for (const directory of directories) {
        const plantRoot = join(mirror, directory, 'planted-loader');
        await mkdir(plantRoot, { recursive: true });
        for (const extension of extensions) {
          const filePath = join(plantRoot, `planted-${extension}.${extension}`);
          await writeFile(filePath, source);
          expect(await Promise.all(directories.map((directory) => readdir(join(repoRoot, directory))))).toEqual(listings);
          try {
            const results = await eslint.lintText(source, { filePath });
            const messages = results.flatMap((result) => result.messages);
            if (messages.some((message) => message.fatal === true)) failed.push(`${filePath}: parse failure`);
            if (!messages.some((message) => message.ruleId === 'no-restricted-globals')) failed.push(`${filePath}: no global-object restriction`);
            if (['jsx', 'cjs', 'cts', 'mjs', 'mts'].includes(extension) && !messages.some((message) => message.message.includes('whole file'))) failed.push(`${filePath}: no whole-file refusal`);
          } catch {
            failed.push(`${filePath}: lint threw`);
          }
          rows += 1;
        }
      }
    } finally {
      await rm(mirror, { recursive: true, force: true });
    }
    expect(rows).toBe(24);
    expect(failed).toEqual([]);
  }, 60_000);

  it('ESLint gives a server-side file of every script extension the restrictions of a .ts file', async () => {
    const ruleNames = ['no-restricted-syntax', 'no-restricted-imports', 'no-restricted-globals', 'no-restricted-properties', 'no-eval', 'no-implied-eval', 'no-new-func'];
    const extensions = ['ts', 'tsx', 'mts', 'cts', 'js', 'jsx', 'mjs', 'cjs'];
    const directories = ['core/server', 'core/server/usecases', 'adapters/http', 'adapters/db', 'apps/server/src'];
    const rows = directories.flatMap((directory) => extensions.map((extension) => ({ directory, file: `${directory}/planted-loader.${extension}` })));
    const differing: string[] = [];
    for (const { directory, file } of rows) {
      const reference = await serverRules(`${directory}/planted-loader.ts`, ruleNames);
      const planted = await serverRules(file, ruleNames);
      const expected = ['jsx', 'cts', 'cjs', 'mts', 'mjs'].some((extension) => file.endsWith(`.${extension}`))
        ? { ...reference, 'no-restricted-syntax': [...z.array(z.unknown()).parse(reference['no-restricted-syntax']), { selector: 'Program', message: 'This whole file is refused on the server side; use a .ts, .tsx or .js ES module.' }] }
        : reference;
      if (JSON.stringify(planted) !== JSON.stringify(expected)) differing.push(file);
      if (Object.keys(planted).length !== ruleNames.length) differing.push(`${file}: ${Object.keys(planted).join(',')}`);
    }

    expect(rows).toHaveLength(40);
    expect(differing).toEqual([]);
  }, 60_000);

  it('governs every server-side file and refuses nested package metadata and unclassified data', async () => {
    expect(await serverTreeViolations(repoRoot)).toEqual([]);
    const mirror = await createLintMirror();
    const directories = ['core/server', 'adapters/http', 'apps/server/src', 'apps/executor/src'];
    try {
      for (const directory of directories) {
        await mkdir(join(mirror, directory, 'nested'), { recursive: true });
        await writeFile(join(mirror, directory, 'nested/package.json'), '{"type":"commonjs"}');
        await writeFile(join(mirror, directory, 'nested/unknown.bin'), 'unclassified');
        await writeFile(join(mirror, directory, 'nested/code.jsx'), 'export const reached = globalThis;');
      }
      const packageFiles = directories.map((directory) => `${directory}/nested/package.json`);
      const unknownFiles = directories.map((directory) => `${directory}/nested/unknown.bin`);
      expect(await serverTreeViolations(mirror)).toEqual([...packageFiles, ...unknownFiles].sort());
      expect(packageFiles).toHaveLength(4);
    } finally {
      await rm(mirror, { recursive: true, force: true });
    }
  }, 60_000);

  it('refuses a package.json in every directory between the repository root and a server-side file and requires a module root', async () => {
    const mirror = await createLintMirror();
    const leaves = ['core/server/usecases', 'adapters/http', 'apps/server/src', 'apps/executor/src'];
    const chain = [...new Set(leaves.flatMap((leaf) => leaf.split('/').map((_, index, parts) => parts.slice(0, index + 1).join('/'))))];
    const rows: { planted: string; reported: string[] }[] = [];
    try {
      for (const leaf of leaves) {
        await mkdir(join(mirror, leaf), { recursive: true });
        await writeFile(join(mirror, leaf, 'code.ts'), 'export const planted = 1;\n');
      }
      expect(await serverTreeViolations(mirror)).toEqual([]);
      for (const directory of chain) {
        const planted = `${directory}/package.json`;
        await writeFile(join(mirror, planted), '{"type":"commonjs"}');
        rows.push({ planted, reported: await serverTreeViolations(mirror) });
        await rm(join(mirror, planted));
      }
      for (const rootPackage of ['{"type":"commonjs"}', '{"name":"untyped"}']) {
        await writeFile(join(mirror, 'package.json'), rootPackage);
        rows.push({ planted: 'package.json', reported: await serverTreeViolations(mirror) });
      }
    } finally {
      await rm(mirror, { recursive: true, force: true });
    }

    expect(chain).toEqual(['core', 'core/server', 'core/server/usecases', 'adapters', 'adapters/http', 'apps', 'apps/server', 'apps/server/src', 'apps/executor', 'apps/executor/src']);
    expect(rows).toHaveLength(12);
    expect(rows.filter(({ planted, reported }) => JSON.stringify(reported) !== JSON.stringify([planted]))).toEqual([]);
  }, 120_000);

  it('keeps the type assertion ban and the earlier selectors in every computed no-restricted-syntax entry', async () => {
    const asBan = 'TSAsExpression:not([typeAnnotation.typeName.name="const"])';
    const drive = 'MemberExpression[object.name="google"][property.name="drive"]';
    const webNetwork = [
      'CallExpression[callee.name="fetch"]',
      'MemberExpression[property.name="fetch"]',
      'MemberExpression[property.name="XMLHttpRequest"]',
      'MemberExpression[property.name="EventSource"]',
      'MemberExpression[property.name="sendBeacon"]',
    ];
    const files = [
      'core/domain/index.ts',
      'core/server/provider-context.ts',
      'adapters/http/egress-client.ts',
      'adapters/http/scrub.test.ts',
      'adapters/google/oauth.ts',
      'apps/server/src/app.ts',
      'apps/cli/src/index.ts',
      'apps/web/src/App.tsx',
      'eslint.config.js',
    ];

    for (const file of files) {
      const selectors = selectorsOf(await syntaxRestrictionFor(file));
      expect({ file, asBan: selectors.includes(asBan) }).toEqual({ file, asBan: true });
      if (file.endsWith('.ts') || file.endsWith('.tsx')) expect({ file, drive: selectors.includes(drive) }).toEqual({ file, drive: true });
    }
    expect(selectorsOf(await syntaxRestrictionFor('apps/web/src/App.tsx'))).toEqual(expect.arrayContaining(webNetwork));
    expect(selectorsOf(await syntaxRestrictionFor('adapters/google/drive-client.ts'))).toEqual([asBan]);

    const planted = new Linter({ configType: 'flat' }).verify('export const widened = (value: unknown) => value as string;\n', {
      languageOptions: { parser: tseslint.parser, parserOptions: { tsconfigRootDir: repoRoot }, sourceType: 'module' },
      rules: { 'no-restricted-syntax': await syntaxRestrictionFor('adapters/http/placement.ts') },
    });
    expect(planted.map((message) => `${message.ruleId ?? 'parse'}:${message.message}`)).toEqual(['no-restricted-syntax:Type assertions are forbidden; parse or narrow instead.']);
  }, 60_000);
});
