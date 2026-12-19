import { builtinModules } from 'node:module';

import js from '@eslint/js';
import boundaries from 'eslint-plugin-boundaries';
import reactHooks from 'eslint-plugin-react-hooks';
import globals from 'globals';
import tseslint from 'typescript-eslint';

import zeroTrustAiBridge from './eslint-plugin-zero-trust-ai-bridge/index.js';
import { planner, productionClosure } from './.v7-executor-closure.js';

const asBan = {
  selector: 'TSAsExpression:not([typeAnnotation.typeName.name="const"])',
  message: 'Type assertions are forbidden; parse or narrow instead.'
};

const DRIVE_RESTRICTED_PATHS = [
  {
    name: 'googleapis',
    importNames: ['drive', 'drive_v3', 'google'],
    message: 'Only adapters/google/drive-client.ts may import generated Drive types.'
  }
];

const DRIVE_RESTRICTED_PATTERNS = [
  {
    group: ['googleapis/build/src/apis/drive', 'googleapis/build/src/apis/drive/*'],
    message: 'Only adapters/google/drive-client.ts may import the generated Drive API.'
  }
];

const EGRESS_MODULES = ['http', 'https', 'http2', 'net', 'tls', 'dns', 'dns/promises'];
const EGRESS_CLIENT_LIBRARIES = ['undici', 'axios', 'node-fetch', 'got', 'ky', 'superagent', 'needle', 'request', 'gaxios'];

const EGRESS_RESTRICTED_PATHS = [...EGRESS_MODULES.flatMap((name) => [name, `node:${name}`]), ...EGRESS_CLIENT_LIBRARIES].map((name) => ({
  name,
  message: 'Only adapters/http/egress-client.ts may open outbound connections (dependency-cruiser rule egress-client-only).'
}));

const WEBSOCKET_EGRESS_FILE = 'adapters/http/websocket-egress.ts';
const WS_IMPORT = { name: 'ws', message: 'Server-side WebSocket connections go through adapters/http/websocket-egress.ts.' };

const V7_PLANNER_CRYPTO_MODULES = ['approval', 'approval-journal', 'approval-seal', 'credentials', 'enrollment', 'hpke', 'keys', 'policy'];
const V7_PLANNER_CORE_IMPORTS = '#core/(contract/v7-(approval|enrollment|mailbox|record|scoped-read|seat|wire)|domain/(canonical-json|errors|primitives|result|v7-identity))[.]ts';
const V7_EFFECT_PERMIT_IMPORT = '#adapters/v7-executor/effect-permit[.]ts';
const V7_EFFECT_PERMIT_TYPE_IMPORT = { regex: '(?:^|/)effect-permit(?:[.]ts)?$', allowTypeImports: true, message: 'Only the effect runtime seals a durable permit.' };
const V7_PLANNER_PURE_IMPORTS = `^(?!(node:(crypto|path)|zod|@hpke/core|${V7_EFFECT_PERMIT_IMPORT}|${V7_PLANNER_CORE_IMPORTS}|(#adapters/crypto/|[.]/)v7-(${V7_PLANNER_CRYPTO_MODULES.join('|')})[.]ts)$)`;

const V7_SCOPED_READ_FILE = 'adapters/http/v7-scoped-read.ts';
const V7_SCOPED_READ_TRANSPORT = new Set(['http', 'node:http', 'tls', 'node:tls']);
const V7_SCOPED_READ_RESTRICTED_PATHS = EGRESS_RESTRICTED_PATHS.filter(({ name }) => !V7_SCOPED_READ_TRANSPORT.has(name));
const V7_SCOPED_READ_IMPORTS = `^(?!(node:(crypto|http|tls)|zod|#core/contract/v7-scoped-read[.]ts|${V7_EFFECT_PERMIT_IMPORT})$)`;

const V7_RELAY_TRANSPORT_FILE = 'adapters/http/v7-relay-transport.ts';
const V7_RELAY_TRANSPORT_IMPORTS = `^(?!(node:(crypto|http|tls)|zod|#core/contract/v7-(mailbox|relay|scoped-read)[.]ts|${V7_EFFECT_PERMIT_IMPORT})$)`;

const EGRESS_EXEMPT_FILES = [
  'broker/**/*.ts',
  'adapters/google/**/*.ts',
  'apps/cli/src/loopback.ts',
  'scripts/**/*.ts',
  'e2e/**/*.ts',
  'e2e-web/**/*.ts',
  '**/*.test.ts'
];

const SERVER_SIDE_EXTENSIONS = '{ts,tsx,mts,cts,js,jsx,mjs,cjs}';
const SERVER_SIDE_FILES = ['core/server', 'adapters', 'apps/server', 'apps/control-plane', 'apps/executor', 'apps/owner'].map((directory) => `${directory}/**/*.${SERVER_SIDE_EXTENSIONS}`);
const PURE_CORE_FILES = ['core/contract', 'core/domain'].map((directory) => `${directory}/**/*.${SERVER_SIDE_EXTENSIONS}`);
const SERVER_SIDE_NETWORK_EXEMPT_FILES = ['apps/server/src/notifier.ts', 'adapters/google/**/*.ts', '**/*.test.ts'];
const NETWORK_GLOBALS = ['fetch', 'WebSocket', 'EventSource', 'XMLHttpRequest'];
const GLOBAL_OBJECTS = ['globalThis', 'global', 'self', 'window'];
const GLOBAL_OBJECT_RESTRICTIONS = GLOBAL_OBJECTS.map((name) => ({ name, message: 'Server-side code must not reach or pass on the global object.' }));
const COMMONJS_SCOPE_RESTRICTIONS = ['module', 'exports'].map((name) => ({
  name,
  message: 'Server-side code is an ES module; it must not reach the CommonJS scope objects module and exports.'
}));
const REFUSED_SERVER_MODULE_FILES = ['core/server', 'adapters', 'apps/server', 'apps/control-plane', 'apps/executor', 'apps/owner'].map((directory) => `${directory}/**/*.{jsx,cjs,cts,mjs,mts}`);
const SERVER_MODULE_REFUSAL = { selector: 'Program', message: 'This whole file is refused on the server side; use a .ts, .tsx or .js ES module.' };
const NETWORK_GLOBAL_MESSAGE =
  'Only adapters/http/egress-client.ts may open outbound connections; the owner webhook and the Google adapters are the exempt callers.';

const PROCESS_MESSAGE = 'Server-side code opens no child processes or datagram sockets; they bypass the egress address policy.';

const PROCESS_RESTRICTED_PATHS = ['child_process', 'dgram'].flatMap((name) => [name, `node:${name}`]).map((name) => ({ name, message: PROCESS_MESSAGE }));

const PROCESS_MODULE_SOURCE = '/^(node:)?(child_process|dgram)$/';

const LOADER_MESSAGE =
  'Server-side code loads modules only through static imports and import() of a string literal, so dependency-cruiser and ESLint can see every module it reaches.';

const SERVER_SIDE_BUILTINS = ['crypto', 'fs', 'fs/promises', 'path', 'readline', 'url', 'zlib'];
const BUILTIN_MESSAGE = 'Server-side code imports only the Node builtins it already uses; widen the allow-list in eslint.config.js on review.';
const REFUSED_BUILTINS = [...new Set(builtinModules.map((name) => name.replace(/^node:/u, '')))].filter(
  (name) => !SERVER_SIDE_BUILTINS.includes(name) && !EGRESS_MODULES.includes(name) && !['child_process', 'dgram'].includes(name)
);
const BUILTIN_RESTRICTED_PATHS = REFUSED_BUILTINS.flatMap((name) => [name, `node:${name}`]).map((name) => ({ name, message: BUILTIN_MESSAGE }));
const escapedModuleName = (name) => name.replace(/[/.]/gu, (character) => `\\${character}`);
const REFUSED_BUILTIN_SOURCE = `/^(node:)?(${REFUSED_BUILTINS.map(escapedModuleName).join('|')})$/`;

const SERVER_SIDE_PROCESS_MEMBERS = ['argv', 'env', 'exit', 'getuid', 'kill', 'once', 'pid', 'stderr', 'stdin', 'stdout'];
const PROCESS_MEMBER_MESSAGE = 'Server-side code reaches process only as process.<member> for the members it already uses; widen the allow-list in eslint.config.js on review.';

const processRestrictedSyntax = (members = SERVER_SIDE_PROCESS_MEMBERS) => [
  { selector: `ImportExpression[source.value=${PROCESS_MODULE_SOURCE}]`, message: PROCESS_MESSAGE },
  { selector: `CallExpression[arguments.0.value=${PROCESS_MODULE_SOURCE}]`, message: PROCESS_MESSAGE },
  { selector: `ImportExpression[source.value=${REFUSED_BUILTIN_SOURCE}]`, message: BUILTIN_MESSAGE },
  { selector: 'ImportExpression:not([source.type="Literal"])', message: LOADER_MESSAGE },
  { selector: 'Identifier[name="require"]', message: LOADER_MESSAGE },
  { selector: 'Identifier[name="createRequire"]', message: LOADER_MESSAGE },
  { selector: 'Identifier[name="getBuiltinModule"]', message: LOADER_MESSAGE },
  {
    selector: `MemberExpression[object.type="Identifier"][object.name="process"]:not([computed=false][property.name=/^(${members.join('|')})$/])`,
    message: PROCESS_MEMBER_MESSAGE
  },
  { selector: 'Identifier[name="process"]:not(MemberExpression[computed=false] > Identifier.object)', message: PROCESS_MEMBER_MESSAGE },
  { selector: 'MemberExpression[property.name="process"]', message: PROCESS_MEMBER_MESSAGE },
  { selector: 'MemberExpression[property.value="process"]', message: PROCESS_MEMBER_MESSAGE },
  { selector: 'MemberExpression > TemplateLiteral.property[quasis.0.value.cooked="process"]', message: PROCESS_MEMBER_MESSAGE },
  { selector: 'ObjectPattern > Property[key.name="process"]', message: PROCESS_MEMBER_MESSAGE },
  { selector: 'ObjectPattern > Property[key.value="process"]', message: PROCESS_MEMBER_MESSAGE }
];

const DRIVE_RESTRICTED_SYNTAX = {
  selector: 'MemberExpression[object.name="google"][property.name="drive"]',
  message: 'Only adapters/google/drive-client.ts may construct the generated Drive API.'
};

const WEB_NETWORK_RESTRICTED_SYNTAX = [
  { selector: 'CallExpression[callee.name="fetch"]', message: 'apps/web must call the API through core/client, not direct fetch.' },
  { selector: 'MemberExpression[property.name="fetch"]', message: 'apps/web must call the API through core/client, not direct fetch.' },
  { selector: 'MemberExpression[property.name="XMLHttpRequest"]', message: 'apps/web must call the API through core/client, not XMLHttpRequest.' },
  { selector: 'MemberExpression[property.name="EventSource"]', message: 'apps/web must call the API through core/client, not EventSource.' },
  { selector: 'MemberExpression[property.name="sendBeacon"]', message: 'apps/web must call the API through core/client, not sendBeacon.' }
];

// why: flat config replaces each rule's options per block, so each builder composes every restriction its files need instead of dropping an earlier list
const restrictedSyntax = (...selectors) => ['error', asBan, ...selectors.flat()];
const restrictedGlobals = (...entries) => ['error', ...entries.flat()];

const FRAMEWORKS = ['react', 'react-dom', 'hono', 'drizzle-orm', 'pg', '@electric-sql/pglite', 'commander'];

export default tseslint.config(
  {
    ignores: ['coverage/**', 'dist/**', 'node_modules/**', 'pnpm-lock.yaml']
  },
  js.configs.recommended,
  ...tseslint.configs.strictTypeChecked,
  {
    files: ['**/*.{ts,tsx,mts,cts,js,jsx,mjs,cjs}'],
    languageOptions: {
      ecmaVersion: 2023,
      globals: { ...globals.browser, ...globals.node },
      parserOptions: { projectService: true, tsconfigRootDir: import.meta.dirname }
    },
    plugins: {
      boundaries,
      'zero-trust-ai-bridge': zeroTrustAiBridge
    },
    settings: {
      'boundaries/root-path': import.meta.dirname,
      'boundaries/elements': [
        { type: 'core-domain', pattern: 'core/domain/**', mode: 'full' },
        { type: 'core-contract', pattern: 'core/contract/**', mode: 'full' },
        { type: 'core-server', pattern: 'core/server/**', mode: 'full' },
        { type: 'core-client', pattern: 'core/client/**', mode: 'full' },
        { type: 'v7-snapshot-runtime', pattern: 'adapters/v7-executor/effect-runtime.ts', mode: 'full' },
        { type: 'v7-seat-record', pattern: 'adapters/v7-executor/seat-record.ts', mode: 'full' },
        { type: 'v7-seat-test', pattern: 'adapters/crypto/v7-seat.test.ts', mode: 'full' },
        { type: 'adapters', pattern: 'adapters/**', mode: 'full' },
        { type: 'apps-server', pattern: 'apps/server/**', mode: 'full' },
        { type: 'apps-control-plane', pattern: 'apps/control-plane/**', mode: 'full' },
        { type: 'apps-cli', pattern: 'apps/cli/**', mode: 'full' },
        { type: 'apps-v7-transport-composition', pattern: 'apps/owner/src/transport/composition.ts', mode: 'full' },
        { type: 'apps-v7-transport', pattern: 'apps/owner/src/transport/**', mode: 'full' },
        { type: 'apps-owner-composition', pattern: 'apps/owner/src/{composition,approval/composition}.ts', mode: 'full' },
        { type: 'apps-owner', pattern: 'apps/owner/**', mode: 'full' },
        { type: 'apps-executor-entry-composition', pattern: 'apps/executor/src/composition.ts', mode: 'full' },
        { type: 'apps-executor-composition', pattern: 'apps/executor/src/approval/composition.ts', mode: 'full' },
        { type: 'apps-executor-mailbox-effect', pattern: 'apps/executor/src/mailbox-effect.ts', mode: 'full' },
        { type: 'apps-executor-command', pattern: 'apps/executor/src/command.ts', mode: 'full' },
        { type: 'apps-executor', pattern: 'apps/executor/**', mode: 'full' },
        { type: 'apps-web', pattern: 'apps/web/**', mode: 'full' },
        { type: 'broker', pattern: 'broker/**', mode: 'full' },
        { type: 'scripts-v7-approval-custody', pattern: 'scripts/smoke-v7-approval.ts', mode: 'full' },
        { type: 'scripts-v7-executor-step', pattern: 'scripts/v7-executor-step.ts', mode: 'full' },
        { type: 'scripts', pattern: 'scripts/**', mode: 'full' }
      ],
      'import/resolver': {
        typescript: { project: './tsconfig.json' }
      }
    },
    rules: {
      '@typescript-eslint/consistent-type-imports': 'error',
      '@typescript-eslint/no-explicit-any': 'error',
      '@typescript-eslint/no-floating-promises': 'error',
      '@typescript-eslint/no-unnecessary-condition': 'error',
      '@typescript-eslint/restrict-template-expressions': ['error', { allowNumber: true, allowBoolean: true }],
      'boundaries/element-types': [
        'error',
        {
          default: 'disallow',
          message: '${file.type} is not allowed to import ${dependency.type}',
          rules: [
            { from: ['core-domain'], allow: ['core-domain'] },
            { from: ['core-contract'], allow: ['core-domain', 'core-contract'] },
            { from: ['core-server'], allow: ['core-domain', 'core-contract', 'core-server'] },
            { from: ['core-client'], allow: ['core-domain', 'core-contract', 'core-client'] },
            { from: ['adapters'], allow: ['core-domain', 'core-contract', 'core-server', 'adapters'] },
            { from: ['v7-snapshot-runtime'], allow: ['core-domain', 'core-contract', 'adapters', 'v7-seat-record'] },
            { from: ['v7-seat-record'], allow: ['core-contract', 'adapters'] },
            { from: ['v7-seat-test'], allow: ['core-domain', 'core-contract', 'adapters', 'v7-snapshot-runtime'] },
            {
              from: ['apps-server'],
              allow: ['core-domain', 'core-contract', 'core-server', 'adapters', 'apps-server']
            },
            { from: ['apps-control-plane'], allow: ['core-domain', 'core-contract', 'core-server', 'adapters', 'apps-control-plane'] },
            { from: ['apps-cli'], allow: ['core-domain', 'core-contract', 'core-client', 'apps-cli'] },
            { from: ['apps-web'], allow: ['core-domain', 'core-contract', 'core-client', 'apps-web'] },
            { from: ['apps-v7-transport'], allow: ['core-contract', 'apps-v7-transport-composition'] },
            { from: ['apps-v7-transport-composition'], allow: ['core-contract', 'core-client', 'adapters'] },
            { from: ['apps-owner'], allow: ['core-contract', 'apps-owner', 'apps-owner-composition'] },
            { from: ['apps-owner-composition'], allow: ['core-contract', 'adapters', 'apps-owner-composition'] },
            { from: ['apps-executor-mailbox-effect'], allow: ['apps-executor-composition'] },
            { from: ['apps-executor', 'apps-executor-command'], allow: ['core-contract', 'apps-executor', 'apps-executor-command', 'apps-executor-entry-composition', 'apps-executor-composition'] },
            { from: ['apps-executor-entry-composition'], allow: ['core-contract', 'adapters', 'v7-snapshot-runtime', 'apps-executor-composition'] },
            { from: ['apps-executor-composition'], allow: ['core-contract', 'adapters', 'v7-snapshot-runtime', 'apps-executor-composition'] },
            { from: ['broker'], allow: ['broker'] },
            { from: ['scripts-v7-approval-custody'], allow: ['core-domain', 'core-contract', 'core-client', 'scripts', 'scripts-v7-approval-custody', 'apps-executor-mailbox-effect'] },
            { from: ['scripts-v7-executor-step'], allow: ['apps-executor-mailbox-effect'] },
            { from: ['scripts'], allow: ['core-domain', 'core-contract', 'core-client', 'scripts', 'scripts-v7-approval-custody'] }
          ]
        }
      ],
      'boundaries/external': [
        'error',
        {
          default: 'allow',
          rules: [
            {
              from: ['core-domain', 'core-contract', 'core-server', 'core-client'],
              disallow: FRAMEWORKS,
              message: 'Core stays pure TypeScript: no frameworks, servers or drivers'
            },
            {
              from: ['core-domain'],
              disallow: ['*'],
              message: 'core/domain depends on zod only'
            },
            {
              from: ['core-domain'],
              allow: ['zod'],
              message: 'core/domain depends on zod only'
            }
          ]
        }
      ],
      'zero-trust-ai-bridge/no-code-comments': 'error',
      'no-restricted-syntax': restrictedSyntax()
    }
  },
  {
    files: productionClosure(),
    linterOptions: { noInlineConfig: true },
    rules: {
      'zero-trust-ai-bridge/v7-executor-capability-boundary': ['error', { mode: 'closure' }]
    }
  },
  {
    files: [planner],
    linterOptions: { noInlineConfig: true },
    rules: {
      'boundaries/no-unknown': 'error'
    }
  },
  {
    files: ['core/**/*.test.ts'],
    rules: {
      'boundaries/external': [
        'error',
        {
          default: 'allow',
          rules: [
            {
              from: ['core-domain', 'core-contract', 'core-server', 'core-client'],
              disallow: FRAMEWORKS,
              message: 'Core stays pure TypeScript: no frameworks, servers or drivers'
            }
          ]
        }
      ]
    }
  },
  {
    files: ['core/server/usecases/**/*.ts'],
    rules: {
      'zero-trust-ai-bridge/no-direct-usecase-primitives': 'error'
    }
  },
  {
    files: ['apps/server/**/*.ts', 'adapters/**/*.ts', 'core/**/*.ts'],
    ignores: ['apps/server/src/entry.node.ts', 'apps/server/src/env.ts', 'adapters/db/migrate.ts', 'adapters/db/seed.ts', 'adapters/http/scrub.test.ts'],
    rules: {
      'no-console': 'error'
    }
  },
  {
    files: ['**/*.{ts,tsx}'],
    ignores: ['adapters/google/drive-client.ts'],
    rules: {
      'no-restricted-imports': ['error', { paths: [...DRIVE_RESTRICTED_PATHS, ...EGRESS_RESTRICTED_PATHS], patterns: DRIVE_RESTRICTED_PATTERNS }],
      'no-restricted-syntax': restrictedSyntax(DRIVE_RESTRICTED_SYNTAX)
    }
  },
  {
    files: ['apps/web/**/*.{ts,tsx}'],
    plugins: { 'react-hooks': reactHooks },
    rules: {
      'react-hooks/exhaustive-deps': 'error',
      'react-hooks/rules-of-hooks': 'error',
      'no-restricted-globals': restrictedGlobals(
        { name: 'fetch', message: 'apps/web must call the API through core/client, not direct fetch.' },
        { name: 'XMLHttpRequest', message: 'apps/web must call the API through core/client, not XMLHttpRequest.' },
        { name: 'EventSource', message: 'apps/web must call the API through core/client, not EventSource.' }
      ),
      'no-restricted-syntax': restrictedSyntax(DRIVE_RESTRICTED_SYNTAX, WEB_NETWORK_RESTRICTED_SYNTAX)
    }
  },
  {
    files: SERVER_SIDE_FILES,
    ignores: ['adapters/google/drive-client.ts'],
    rules: {
      'no-restricted-imports': [
        'error',
        { paths: [...DRIVE_RESTRICTED_PATHS, ...EGRESS_RESTRICTED_PATHS, ...PROCESS_RESTRICTED_PATHS, ...BUILTIN_RESTRICTED_PATHS, WS_IMPORT], patterns: DRIVE_RESTRICTED_PATTERNS }
      ]
    }
  },
  {
    files: SERVER_SIDE_FILES,
    ignores: ['adapters/google/**/*.ts', '**/*.test.ts'],
    rules: {
      'boundaries/no-unknown': 'error',
      'no-restricted-globals': restrictedGlobals(GLOBAL_OBJECT_RESTRICTIONS, COMMONJS_SCOPE_RESTRICTIONS),
      'no-restricted-syntax': restrictedSyntax(DRIVE_RESTRICTED_SYNTAX, processRestrictedSyntax()),
      'no-eval': 'error',
      'no-implied-eval': 'error',
      'no-new-func': 'error'
    }
  },
  {
    files: [V7_SCOPED_READ_FILE],
    rules: {
      'no-restricted-imports': ['error', { paths: [...DRIVE_RESTRICTED_PATHS, ...V7_SCOPED_READ_RESTRICTED_PATHS, ...PROCESS_RESTRICTED_PATHS, ...BUILTIN_RESTRICTED_PATHS, WS_IMPORT],
        patterns: [...DRIVE_RESTRICTED_PATTERNS, V7_EFFECT_PERMIT_TYPE_IMPORT, { regex: V7_SCOPED_READ_IMPORTS, message: 'The v7 pinned read imports only node crypto, http and tls, zod and its contract.' }] }]
    }
  },
  {
    files: [V7_RELAY_TRANSPORT_FILE],
    rules: {
      'no-restricted-imports': ['error', { paths: [...DRIVE_RESTRICTED_PATHS, ...V7_SCOPED_READ_RESTRICTED_PATHS, ...PROCESS_RESTRICTED_PATHS, ...BUILTIN_RESTRICTED_PATHS, WS_IMPORT],
        patterns: [...DRIVE_RESTRICTED_PATTERNS, V7_EFFECT_PERMIT_TYPE_IMPORT, { regex: V7_RELAY_TRANSPORT_IMPORTS, message: 'The v7 relay transport imports only node crypto, http and tls, zod and its contracts.' }] }]
    }
  },
  {
    files: [planner, ...V7_PLANNER_CRYPTO_MODULES.map((name) => `adapters/crypto/v7-${name}.ts`)],
    rules: {
      'no-restricted-imports': ['error', { paths: [...DRIVE_RESTRICTED_PATHS, ...EGRESS_RESTRICTED_PATHS, ...PROCESS_RESTRICTED_PATHS, ...BUILTIN_RESTRICTED_PATHS, WS_IMPORT],
        patterns: [...DRIVE_RESTRICTED_PATTERNS, V7_EFFECT_PERMIT_TYPE_IMPORT, { regex: V7_PLANNER_PURE_IMPORTS, message: 'Keep seat-record and its crypto dependencies on the exact pure import list.' }] }]
    }
  },
  {
    files: ['apps/{executor,owner}/**/*.{ts,tsx,js}'],
    ignores: ['**/*.test.ts'],
    rules: {
      'no-restricted-syntax': restrictedSyntax(DRIVE_RESTRICTED_SYNTAX, processRestrictedSyntax([]))
    }
  },
  {
    files: ['apps/owner/src/main.ts'],
    rules: {
      'no-restricted-syntax': restrictedSyntax(DRIVE_RESTRICTED_SYNTAX, processRestrictedSyntax(['argv', 'stdout', 'stderr', 'exitCode']))
    }
  },
  {
    files: ['apps/executor/src/main.ts'],
    rules: {
      'no-restricted-syntax': restrictedSyntax(DRIVE_RESTRICTED_SYNTAX, processRestrictedSyntax(['argv', 'exitCode']))
    }
  },
  {
    files: ['apps/executor/src/command.ts'],
    rules: {
      'no-restricted-syntax': restrictedSyntax(DRIVE_RESTRICTED_SYNTAX, processRestrictedSyntax(['stdout', 'stderr']))
    }
  },
  {
    files: ['apps/owner/src/transport/main.ts'],
    rules: {
      'no-restricted-syntax': restrictedSyntax(DRIVE_RESTRICTED_SYNTAX, processRestrictedSyntax(['argv', 'execArgv', 'env', 'stdout', 'stderr', 'exitCode']))
    }
  },
  {
    files: [...SERVER_SIDE_FILES, ...PURE_CORE_FILES],
    ignores: SERVER_SIDE_NETWORK_EXEMPT_FILES,
    rules: {
      'no-restricted-globals': restrictedGlobals(
        GLOBAL_OBJECT_RESTRICTIONS,
        COMMONJS_SCOPE_RESTRICTIONS,
        NETWORK_GLOBALS.map((name) => ({ name, message: NETWORK_GLOBAL_MESSAGE }))
      ),
      'no-restricted-properties': [
        'error',
        ...GLOBAL_OBJECTS.flatMap((object) => NETWORK_GLOBALS.map((property) => ({ object, property, message: NETWORK_GLOBAL_MESSAGE })))
      ]
    }
  },
  {
    files: ['apps/server/src/version.ts'],
    settings: { 'boundaries/ignore': ['package.json'] }
  },
  {
    files: EGRESS_EXEMPT_FILES,
    ignores: ['adapters/google/drive-client.ts'],
    rules: {
      'no-restricted-imports': ['error', { paths: DRIVE_RESTRICTED_PATHS, patterns: DRIVE_RESTRICTED_PATTERNS }]
    }
  },
  {
    files: ['adapters/http/egress-client.ts', WEBSOCKET_EGRESS_FILE],
    rules: {
      'no-restricted-imports': ['error', { paths: [...DRIVE_RESTRICTED_PATHS, ...PROCESS_RESTRICTED_PATHS, ...BUILTIN_RESTRICTED_PATHS], patterns: DRIVE_RESTRICTED_PATTERNS }]
    }
  },
  {
    files: ['adapters/http/egress-client.ts'],
    rules: {
      'no-restricted-imports': ['error', { paths: [...DRIVE_RESTRICTED_PATHS, ...PROCESS_RESTRICTED_PATHS, ...BUILTIN_RESTRICTED_PATHS, WS_IMPORT], patterns: DRIVE_RESTRICTED_PATTERNS }]
    }
  },
  {
    files: ['broker/**/*.{ts,tsx,js,mjs,cjs,mts,cts}'],
    ignores: ['broker/**/*.test.ts'],
    rules: {
      'boundaries/no-unknown': 'error',
      'no-restricted-syntax': restrictedSyntax(
        {
          selector: ':matches(ImportDeclaration, ExportNamedDeclaration, ExportAllDeclaration)[source]:not([source.value=/^(node:(crypto|http|tls|util|net|fs\\/promises)|\\.\\/[^/]+\\.ts)$/])',
          message: 'The broker runtime imports only its own modules and approved node: builtins.'
        },
        { selector: 'ImportExpression', message: LOADER_MESSAGE },
        { selector: 'Identifier[name=/^(require|createRequire|getBuiltinModule)$/]', message: LOADER_MESSAGE }
      )
    }
  },
  {
    files: REFUSED_SERVER_MODULE_FILES,
    ...tseslint.configs.disableTypeChecked,
    rules: {
      ...tseslint.configs.disableTypeChecked.rules,
      'no-restricted-syntax': restrictedSyntax(DRIVE_RESTRICTED_SYNTAX, processRestrictedSyntax(), SERVER_MODULE_REFUSAL)
    }
  },
  {
    files: ['eslint-plugin-zero-trust-ai-bridge/**/*.js', 'eslint.config.js', '.dependency-cruiser.cjs', '.v7-executor-closure.js'],
    ...tseslint.configs.disableTypeChecked,
    languageOptions: {
      globals: { ...globals.node, module: 'readonly' }
    }
  },
  {
    files: ['.dependency-cruiser.cjs'],
    rules: { '@typescript-eslint/no-require-imports': ['error', { allow: ['^\\./[.]v7-executor-closure[.]js$'] }] }
  }
);
