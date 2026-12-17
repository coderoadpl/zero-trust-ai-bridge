import { configDefaults, defineConfig, type TestProjectInlineConfiguration } from 'vitest/config';

const postgresTestFiles = 'adapters/**/*.postgres.test.ts';

const postgresProject: TestProjectInlineConfiguration = {
  extends: true,
  test: {
    name: 'postgres',
    environment: 'node',
    include: [postgresTestFiles],
    hookTimeout: 60_000,
    testTimeout: 60_000,
  },
};

export default defineConfig({
  test: {
    maxWorkers: 4,
    coverage: {
      provider: 'v8',
      reporter: ['text', 'text-summary', 'json-summary'],
      include: ['broker/**/*.ts', 'core/**/*.ts', 'adapters/**/*.ts', 'apps/**/*.ts', 'apps/**/*.tsx'],
      exclude: [
        '**/*.test.ts',
        '**/*.test.tsx',
        'adapters/db/migrate.ts',
        'broker/main.ts',
        'adapters/db/postgres-lane-child.ts',
        'adapters/db/migration-backfill-suite.ts',
        'adapters/db/repository-suite.ts',
        'adapters/db/seed.ts',
        'apps/cli/src/main.ts',
        'apps/cli/src/test-processes.ts',
        'apps/server/src/entry.node.ts',
        'apps/web/src/main.tsx',
        'apps/web/vite.config.ts',
      ],
      thresholds: {
        statements: 98,
        branches: 96,
        functions: 98,
        lines: 98,
      },
    },
    projects: [
      {
        extends: true,
        test: {
          name: 'node',
          environment: 'node',
          include: [
            'core/**/*.test.ts',
            'adapters/**/*.test.ts',
            'apps/cli/**/*.test.ts',
            'apps/executor/**/*.test.ts',
            'apps/owner/**/*.test.ts',
            'apps/control-plane/**/*.test.ts',
            'apps/server/**/*.test.ts',
            'scripts/**/*.test.ts',
            'broker/**/*.test.ts',
            'eslint-plugin-zero-trust-ai-bridge/**/*.test.js',
          ],
          exclude: [...configDefaults.exclude, postgresTestFiles],
        },
      },
      {
        extends: true,
        test: {
          name: 'web',
          environment: 'jsdom',
          include: ['apps/web/**/*.test.tsx'],
          setupFiles: ['apps/web/src/test/setup.ts'],
        },
      },
      {
        extends: true,
        test: {
          name: 'e2e',
          environment: 'node',
          include: ['e2e/**/*.test.ts'],
          hookTimeout: 30_000,
          testTimeout: 30_000,
        },
      },
      ...(process.env.ZTAB_POSTGRES_LANE === '1' ? [postgresProject] : []),
    ],
  },
});
