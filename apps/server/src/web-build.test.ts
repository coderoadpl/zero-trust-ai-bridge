import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterEach, describe, expect, it } from 'vitest';

import { readWebIndex, webBuildMatchesBasePath } from './web-build.js';

const builtIndex = (prefix: string): string =>
  [
    '<!doctype html><html lang="en"><head>',
    '<link rel="icon" href="/favicon.svg">',
    `<script type="module" crossorigin src="${prefix}/assets/index-CeDa59-c.js"></script>`,
    `<link rel="stylesheet" crossorigin href="${prefix}/assets/index--ePhO4R0.css">`,
    '</head><body><div id="root"></div></body></html>',
  ].join('\n');

describe('webBuildMatchesBasePath', () => {
  it('refuses a web build whose asset prefix differs from the public base path', () => {
    const builtForPrefix = webBuildMatchesBasePath(builtIndex('/ztab'), '');
    const builtForRoot = webBuildMatchesBasePath(builtIndex(''), '/ztab');

    expect(builtForPrefix).toMatchObject({ ok: false, error: { code: 'validation' } });
    expect(builtForPrefix.ok ? '' : builtForPrefix.error.message).toContain('ZTAB_PUBLIC_BASE_PATH');
    expect(builtForRoot).toMatchObject({ ok: false, error: { code: 'validation' } });
    expect(webBuildMatchesBasePath(builtIndex('/ztab'), '/ztab/inner')).toMatchObject({ ok: false });
  });

  it('accepts a web build served under the public base path it was built for', () => {
    expect(webBuildMatchesBasePath(builtIndex('/ztab'), '/ztab')).toEqual({ ok: true, value: undefined });
    expect(webBuildMatchesBasePath(builtIndex(''), '')).toEqual({ ok: true, value: undefined });
    expect(webBuildMatchesBasePath(builtIndex('/ztab/inner'), '/ztab/inner')).toEqual({ ok: true, value: undefined });
  });

  it('has nothing to compare without a built page', () => {
    expect(webBuildMatchesBasePath(null, '/ztab')).toEqual({ ok: true, value: undefined });
    expect(webBuildMatchesBasePath('<script type="module" src="/src/main.tsx"></script>', '/ztab')).toEqual({ ok: true, value: undefined });
  });
});

describe('readWebIndex', () => {
  let dir: string | null = null;

  afterEach(async () => {
    if (dir !== null) await rm(dir, { recursive: true, force: true });
    dir = null;
  });

  it('reads the built index page and answers null when the web app was never built', async () => {
    dir = await mkdtemp(join(tmpdir(), 'ztab-web-build-'));

    await expect(readWebIndex(dir)).resolves.toBeNull();
    await writeFile(join(dir, 'index.html'), builtIndex('/ztab'));
    await expect(readWebIndex(dir)).resolves.toBe(builtIndex('/ztab'));
  });
});
