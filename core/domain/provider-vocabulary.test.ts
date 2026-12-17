import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { describe, expect, it } from 'vitest';

import { PREVIEW_BLOCK_KINDS } from './operation.js';

const root = dirname(dirname(dirname(fileURLToPath(import.meta.url))));

const sourceFiles = (dir: string): string[] =>
  readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) return sourceFiles(path);
    if (!entry.isFile() || !entry.name.endsWith('.ts') || entry.name.endsWith('.test.ts')) return [];
    return [path];
  });

const existingFiles = (files: readonly string[]): string[] =>
  files.map((file) => join(root, file)).filter((file) => existsSync(file));

describe('provider vocabulary boundaries', () => {
  it('keeps provider words out of generic engine files', () => {
    const files = [
      ...sourceFiles(join(root, 'core/server/usecases')),
      ...existingFiles([
        'core/domain/ledger.ts',
        'core/domain/approval.ts',
        'core/domain/constraints.ts',
        'core/domain/state-machine.ts',
      ]),
    ];

    const leaks = files.flatMap((file) => {
      const source = readFileSync(file, 'utf8');
      return /gmail|drive|google|http/iu.test(source) ? [file] : [];
    });

    expect(leaks).toEqual([]);
  });

  it('keeps usecases provider-neutral and PreviewBlock kinds unchanged for Phase 6', () => {
    const usecaseLeaks = sourceFiles(join(root, 'core/server/usecases')).flatMap((file) => {
      const source = readFileSync(file, 'utf8');
      return /gmail|drive|google|http/iu.test(source) ? [file] : [];
    });

    expect(usecaseLeaks).toEqual([]);
    expect(PREVIEW_BLOCK_KINDS).toEqual(['resource', 'diff', 'count', 'text', 'unavailable', 'group']);
  });
});
