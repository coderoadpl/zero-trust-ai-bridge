import { describe, expect, it } from 'vitest';

import { basePathFromMountPrefix, mountPrefixFromBasePath, publicBasePathSchema } from './base-path.js';

describe('publicBasePathSchema', () => {
  it.each(['', '/ztab', '/apps/ztab-1', '/a/b/c'])('accepts %j', (value) => {
    expect(publicBasePathSchema.parse(value)).toBe(value);
  });

  it.each(['/', 'ztab', '/ztab/', '/Ztab', '/zt_ab', '//ztab', '/ztab//x', '/zt ab', '/ztab/..', '/ztab?x'])('refuses %j', (value) => {
    expect(publicBasePathSchema.safeParse(value).success).toBe(false);
  });
});

describe('mount prefixes', () => {
  it('converts between a base path and the mount prefix a bundler and a cookie use', () => {
    expect(mountPrefixFromBasePath('')).toBe('/');
    expect(mountPrefixFromBasePath('/ztab')).toBe('/ztab/');
    expect(basePathFromMountPrefix('/')).toBe('');
    expect(basePathFromMountPrefix('/ztab/')).toBe('/ztab');
  });

  it('refuses a mount prefix that is not a valid base path', () => {
    expect(() => basePathFromMountPrefix('./')).toThrow();
  });
});
