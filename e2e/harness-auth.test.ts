import { readFile, readdir } from 'node:fs/promises';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';

describe('e2e harness owner authentication', () => {
  it('does not construct an unauthenticated owner client', async () => {
    const entries = await readdir(new URL('.', import.meta.url));
    const files = entries.filter((entry) => entry.endsWith('.ts'));
    const offenders: string[] = [];
    for (const file of files) {
      const text = await readFile(join(new URL('.', import.meta.url).pathname, file), 'utf8');
      if (/headers:\s*\(\)\s*=>\s*\(\{\s*\}\)/u.test(text)) offenders.push(file);
    }
    expect(offenders).toEqual([]);
  });
});
