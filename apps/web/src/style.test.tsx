import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';

import { expect, it } from 'vitest';

const selectorsUsing = (css: string, declaration: string): string[] =>
  [...css.matchAll(/([^{}]+)\{([^{}]*)\}/gu)].filter(([, , body]) => body?.includes(declaration) === true).map(([, selector]) => selector?.trim() ?? '');

it('reserves the untrusted background token for untrusted and provider-origin content and the key that explains its shading', async () => {
  const css = await readFile(resolve(import.meta.dirname, 'style.css'), 'utf8');

  expect(selectorsUsing(css, 'background: var(--untrusted-bg)')).toEqual(['.untrusted-name', '.mark-sample', '.provider-origin,\n.multiline-fence', '.untrusted']);
  expect(selectorsUsing(css, 'background: var(--untrusted-bg-on-page)')).toEqual([
    'h1.quiet-marks .inline-untrusted,\nh1.quiet-marks .inline-provider,\n.project-heading .agent-title .untrusted-name',
  ]);
  expect(css.match(/background: var\(--warning-bg\)/gu)).toHaveLength(3);
});
