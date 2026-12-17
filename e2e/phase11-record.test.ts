import { execFileSync, spawnSync } from 'node:child_process';
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { beforeAll, describe, expect, it } from 'vitest';

const repoRoot = fileURLToPath(new URL('..', import.meta.url));

interface ExceptionRow {
  id: string;
  paths: readonly string[];
}

interface RecordRow {
  paths: readonly string[];
  rowIds: readonly string[];
  reason: string;
}

const cellsOf = (line: string): string[] =>
  line
    .split(/(?<!\\)\|/u)
    .slice(1, -1)
    .map((cell) => cell.trim());

const pathsIn = (cell: string): string[] =>
  [...cell.matchAll(/`([^`\s]+)`/gu)].map((match) => match[1] ?? '').filter((token) => /^(\.|[\w-]+\/|[\w.-]+\.\w+$|Dockerfile$)/u.test(token));

const section = (markdown: string, heading: string): string => {
  const start = markdown.indexOf(heading);
  if (start === -1) return '';
  const rest = markdown.slice(start + heading.length);
  const level = /^#+/u.exec(heading)?.[0] ?? '#';
  const next = rest.search(new RegExp(`^#{1,${String(level.length)}} `, 'mu'));
  return next === -1 ? rest : rest.slice(0, next);
};

const tableRows = (text: string): string[][] =>
  text
    .split('\n')
    .filter((line) => line.startsWith('|') && !/^\|[-| ]+\|$/u.test(line))
    .map(cellsOf)
    .slice(1);

const covers = (row: ExceptionRow, file: string): boolean =>
  row.paths.some((path) => path === file || (path.endsWith('/**') && file.startsWith(path.slice(0, -2)))) ||
  (file.startsWith('drizzle/') && row.paths.some((path) => path.startsWith('drizzle/')));

const isTestOrRecord = (file: string): boolean => /\.(test|spec)\.tsx?$|-suite\.ts$/u.test(file) || /^(e2e|e2e-web|scripts|docs|tasks)\//u.test(file);

const matchesRecordPath = (path: string, file: string): boolean =>
  new RegExp(`^${path.replace(/[.+?^${}()|[\]\\]/gu, '\\$&').replace(/\*\*|\*/gu, (glob) => (glob === '**' ? '.*' : '[^/]*'))}$`, 'u').test(file);

const recordTables = [
  '## Shared files inside an E row of §3.61',
  '## New files inside an E row of §3.61',
  '## New files outside every E row',
  '## Shared files outside every E row (M28)',
  '## Tests, harnesses and records',
] as const;

const untouchedPaths = [
  'core/domain/state-machine.ts',
  'core/server/usecases/executor.ts',
  'core/server/usecases/undo.ts',
  'core/domain/operations/http/**',
  'adapters/http/**',
  'adapters/google/operations/**',
  '.dependency-cruiser.cjs',
] as const;

const git = (args: readonly string[]): string => execFileSync('git', args, { cwd: repoRoot, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim();

const auditedCommit = '8cdf4a0c438e6a55c84f3f2165024929ec587ae1';

const diffCasesRetired = (auditedCommitIsAncestorExit: number | null): boolean => auditedCommitIsAncestorExit === 0;

const changedSinceMain = (): { files: readonly string[] | null; skipped: string } => {
  if (diffCasesRetired(spawnSync('git', ['merge-base', '--is-ancestor', auditedCommit, 'origin/main'], { cwd: repoRoot, stdio: 'ignore' }).status)) {
    return { files: null, skipped: ' (retired: the audited Phase 11 commit 8cdf4a0 is in origin/main)' };
  }
  try {
    const base = git(['merge-base', 'origin/main', 'HEAD']);
    return { files: git(['diff', '--name-only', `${base}..HEAD`]).split('\n').filter((file) => file.length > 0), skipped: '' };
  } catch {
    return { files: null, skipped: ' (skipped: this checkout has no origin/main history to diff against)' };
  }
};

const branchHistory = changedSinceMain();

describe('Phase 11 M28 record against the E rows of PRD v4 §3.61', () => {
  let exceptionRows: ExceptionRow[] = [];
  let record = '';

  beforeAll(async () => {
    const prd = await readFile(join(repoRoot, 'tasks/prd-zero-trust-ai-bridge-v4.md'), 'utf8');
    exceptionRows = tableRows(section(prd, '### 3.61 Deliberate exceptions'))
      .filter((cells) => /^E\d+$/u.test(cells[0] ?? ''))
      .map((cells) => ({ id: cells[0] ?? '', paths: pathsIn(cells[1] ?? '') }));
    record = await readFile(join(repoRoot, 'docs/phase11-m28-record.md'), 'utf8');
  });

  const rowsOf = (heading: string): RecordRow[] =>
    tableRows(section(record, heading)).map((cells) => ({
      paths: pathsIn(cells[0] ?? ''),
      rowIds: [...(cells[1] ?? '').matchAll(/\bE\d+\b/gu)].map((match) => match[0]),
      reason: cells[1] ?? '',
    }));

  const uncoveredIn = (rows: readonly RecordRow[]): string[] => {
    const rowsById = new Map(exceptionRows.map((row) => [row.id, row]));
    const coveredBy = (id: string, file: string): boolean => {
      const row = rowsById.get(id);
      return row !== undefined && covers(row, file);
    };
    return rows.flatMap((recordRow) =>
      recordRow.paths.filter((file) => !recordRow.rowIds.some((id) => coveredBy(id, file))).map((file) => `${recordRow.rowIds.join('/')} ${file}`),
    );
  };

  it('reads the seventeen E rows E38 to E54 from the PRD', () => {
    expect(exceptionRows.map((row) => row.id)).toEqual(['E38', 'E39', 'E40', 'E41', 'E42', 'E43', 'E44', 'E45', 'E46', 'E47', 'E48', 'E49', 'E50', 'E51', 'E52', 'E53', 'E54']);
  });

  it('names an E row that covers every file the record lists inside the E rows', () => {
    const inside = [...rowsOf('## Shared files inside an E row of §3.61'), ...rowsOf('## New files inside an E row of §3.61')];

    expect(inside.length).toBeGreaterThan(0);
    expect(uncoveredIn(inside)).toEqual([]);
  });

  it('gives a reason for every file outside the E rows and none of them is covered by a row', () => {
    const outside = [...rowsOf('## Shared files outside every E row (M28)'), ...rowsOf('## New files outside every E row')];
    const coveredAnyway = outside.flatMap((row) => row.paths.filter((file) => exceptionRows.some((exception) => covers(exception, file))));

    expect(outside.every((row) => row.paths.length > 0 && row.reason.length > 20)).toBe(true);
    expect(coveredAnyway).toEqual([]);
  });

  it('states the M28 count that equals the shared files it lists outside every E row, at its target of 0', () => {
    const outsideShared = rowsOf('## Shared files outside every E row (M28)').flatMap((row) => row.paths);
    const stated = /M28 = (\d+) for Phase 11/u.exec(section(record, '## Shared files outside every E row (M28)'))?.[1];

    expect(Number(stated)).toBe(outsideShared.length);
    expect(stated).toBe('0');
    expect(new Set(outsideShared).size).toBe(outsideShared.length);
  });

  it('files only tests, harness scripts and records under the test section', () => {
    const misfiled = tableRows(section(record, '## Tests, harnesses and records'))
      .flatMap((cells) => pathsIn(cells[0] ?? ''))
      .filter((file) => !isTestOrRecord(file));

    expect(misfiled).toEqual([]);
  });

  it('accounts for every file an E row names', () => {
    const accounted = new Set([...rowsOf('## Shared files inside an E row of §3.61'), ...rowsOf('## New files inside an E row of §3.61')].flatMap((row) => row.paths));
    const unaccounted = exceptionRows.flatMap((row) =>
      row.paths.filter((path) => !path.endsWith('/**') && !path.includes('…') && !accounted.has(path)).map((path) => `${row.id} ${path}`),
    );

    expect(unaccounted).toEqual([]);
  });

  it.skipIf(branchHistory.files === null)(`lists every file the branch changed since its merge base with origin/main in one of its tables${branchHistory.skipped}`, () => {
    const listed = recordTables.flatMap((heading) => tableRows(section(record, heading)).flatMap((cells) => pathsIn(cells[0] ?? '')));
    const unlisted = (branchHistory.files ?? []).filter((file) => !listed.some((path) => matchesRecordPath(path, file)));

    expect(unlisted).toEqual([]);
  });

  it.skipIf(branchHistory.files === null)(`leaves every untouched surface out of the branch diff${branchHistory.skipped}`, () => {
    const touched = (branchHistory.files ?? []).filter((file) => untouchedPaths.some((path) => matchesRecordPath(path, file)));

    expect(touched).toEqual([]);
  });

  it('retires the two diff cases once git says the audited commit is an ancestor of origin/main', () => {
    expect(diffCasesRetired(0)).toBe(true);
  });

  it('keeps the two diff cases while git says the audited commit is not an ancestor of origin/main, or gives no answer', () => {
    expect(diffCasesRetired(1)).toBe(false);
    expect(diffCasesRetired(128)).toBe(false);
    expect(diffCasesRetired(null)).toBe(false);
  });

  it('names every surface PRD v4 §3.61 keeps untouched', () => {
    const untouched = section(record, '## Untouched surfaces').replace(/\s+/gu, ' ');

    for (const path of [
      'core/domain/state-machine.ts',
      'core/server/usecases/executor.ts',
      'core/server/usecases/undo.ts',
      'core/domain/operations/http/**',
      'adapters/http/',
      'adapters/google/operations/**',
      '.dependency-cruiser.cjs',
      'eslint.config.js',
    ]) {
      expect(untouched).toContain(`\`${path}\``);
    }
  });
});
