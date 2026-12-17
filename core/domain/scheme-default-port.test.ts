import { readdirSync, readFileSync } from 'node:fs';
import { dirname, join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';

import { describe, expect, it } from 'vitest';

import { hostRulePort, schemeDefaultPort } from './index.js';

const root = dirname(dirname(dirname(fileURLToPath(import.meta.url))));

const sourceFiles = (dir: string): string[] =>
  readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) return entry.name === 'node_modules' || entry.name === 'dist' ? [] : sourceFiles(path);
    if (!entry.isFile() || !/\.tsx?$/u.test(entry.name) || /\.test\.tsx?$/u.test(entry.name)) return [];
    return [path];
  });

describe('scheme default port', () => {
  it('maps https to 443 and http to 80, and an explicit rule port wins', () => {
    expect(schemeDefaultPort('https')).toBe(443);
    expect(schemeDefaultPort('http')).toBe(80);
    expect(hostRulePort({ host: 'api.example.com', scheme: 'http' })).toBe(80);
    expect(hostRulePort({ host: 'api.example.com', scheme: 'https', port: 8443 })).toBe(8443);
  });

  it('is defined only in core/domain/secret.ts, so discovery, admission, the CLI and the egress share one rule', () => {
    const copies = ['core', 'adapters', 'apps']
      .flatMap((dir) => sourceFiles(join(root, dir)))
      .filter((file) => /(?<![\w.])(?:443|80|0x1bb|0x50)(?![\w.])/iu.test(readFileSync(file, 'utf8')))
      .map((file) => relative(root, file));

    expect(copies).toEqual(['core/domain/secret.ts']);
  });
});
