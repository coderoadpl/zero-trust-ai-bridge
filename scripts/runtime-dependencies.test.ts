import { readFile } from 'node:fs/promises';

import { describe, expect, it } from 'vitest';
import { z } from 'zod';

const packageJsonSchema = z.object({
  scripts: z.record(z.string(), z.string()),
  dependencies: z.record(z.string(), z.string()),
});

const executableName = (command: string): string => command.split(/\s+/u)[0] ?? '';

describe('runtime executable dependencies', () => {
  it('keeps production entrypoint executables in dependencies', async () => {
    const packageJson = packageJsonSchema.parse(JSON.parse(await readFile(new URL('../package.json', import.meta.url), 'utf8')));
    const start = packageJson.scripts.start;
    if (start === undefined) throw new Error('missing start script');

    expect(packageJson.dependencies).toHaveProperty(executableName(start));
    expect(packageJson.dependencies).toHaveProperty('tsx');
  });
});
