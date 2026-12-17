import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { beforeAll, describe, expect, it } from 'vitest';

const repoRoot = fileURLToPath(new URL('..', import.meta.url));

interface ExceptionRow {
  id: string;
  filesCell: string;
  change: string;
  paths: readonly string[];
}

interface RecordRow {
  paths: readonly string[];
  rowIds: readonly string[];
}

const cellsOf = (line: string): string[] =>
  line
    .split(/(?<!\\)\|/u)
    .slice(1, -1)
    .map((cell) => cell.trim());

const pathsIn = (cell: string): string[] =>
  [...cell.matchAll(/`([^`\s]+)`/gu)].map((match) => match[1] ?? '').filter((token) => /^(\.|[\w-]+\/)/u.test(token));

const section = (markdown: string, heading: string): string => {
  const start = markdown.indexOf(heading);
  if (start === -1) return '';
  const rest = markdown.slice(start + heading.length);
  const level = /^#+/u.exec(heading)?.[0] ?? '#';
  const next = rest.search(new RegExp(`^#{1,${level.length}} `, 'mu'));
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
  (file.startsWith('drizzle/') && /\bmigration\b/u.test(row.filesCell)) ||
  (file === 'adapters/db/schema.ts' && /\bschema\b/u.test(row.filesCell));

const isTestOrRecord = (file: string): boolean =>
  /\.(test|spec)\.tsx?$|-suite\.ts$/u.test(file) || /^(e2e|e2e-web|scripts|docs|tasks)\//u.test(file);

describe('Phase 9 G4 record against the E rows of PRD v3 §3.45', () => {
  let exceptionRows: ExceptionRow[] = [];
  let record = '';

  beforeAll(async () => {
    const prd = await readFile(join(repoRoot, 'tasks/prd-zero-trust-ai-bridge-v3.md'), 'utf8');
    exceptionRows = tableRows(section(prd, '### 3.45 Deliberate exceptions'))
      .filter((cells) => /^E\d+$/u.test(cells[0] ?? ''))
      .map((cells) => ({ id: cells[0] ?? '', filesCell: cells[1] ?? '', change: cells[2] ?? '', paths: pathsIn(cells[1] ?? '') }));
    record = await readFile(join(repoRoot, 'docs/phase9-g4-record.md'), 'utf8');
  });

  const insideRows = (): RecordRow[] =>
    tableRows(section(record, '## Shared files inside an E row of §3.45')).map((cells) => ({
      paths: pathsIn(cells[0] ?? ''),
      rowIds: [...(cells[1] ?? '').matchAll(/\bE\d+\b/gu)].map((match) => match[0]),
    }));

  it('names an E row that covers every shared file the record lists', () => {
    const rowsById = new Map(exceptionRows.map((row) => [row.id, row]));
    const coveredBy = (id: string, file: string): boolean => {
      const row = rowsById.get(id);
      return row !== undefined && covers(row, file);
    };
    const uncovered = insideRows().flatMap((recordRow) =>
      recordRow.paths.filter((file) => !recordRow.rowIds.some((id) => coveredBy(id, file))).map((file) => `${recordRow.rowIds.join('/')} ${file}`),
    );

    expect(insideRows().length).toBeGreaterThan(0);
    expect(uncovered).toEqual([]);
  });

  it('lists no shared file outside every E row (M25 = 0)', () => {
    expect(pathsIn(section(record, '## Shared files outside every E row'))).toEqual([]);
  });

  it('files only tests, harness scripts and records under the test section', () => {
    const misfiled = tableRows(section(record, '## Tests, harnesses and records'))
      .flatMap((cells) => pathsIn(cells[0] ?? ''))
      .filter((file) => !isTestOrRecord(file));

    expect(misfiled).toEqual([]);
  });

  it('names no file in an E row that the record does not account for', () => {
    const accounted = new Set([
      ...insideRows().flatMap((row) => row.paths),
      ...pathsIn(section(record, '## E-row files no story changed')),
    ]);
    const unaccounted = exceptionRows.flatMap((row) => row.paths.filter((path) => !path.endsWith('/**') && !accounted.has(path)).map((path) => `${row.id} ${path}`));

    expect(unaccounted).toEqual([]);
  });

  it('claims no retention-sweep change, since core/server/usecases/retention.ts is untouched', () => {
    expect(exceptionRows.filter((row) => /retention/iu.test(`${row.filesCell} ${row.change}`)).map((row) => row.id)).toEqual([]);
    expect(record).not.toMatch(/retention sweep/iu);
  });
});
