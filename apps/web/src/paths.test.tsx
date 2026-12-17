import { afterEach, describe, expect, it, vi } from 'vitest';

import { appBasePath, appHref, appRoutePath } from './paths.js';

afterEach(() => {
  vi.unstubAllEnvs();
});

describe('web paths at the origin root', () => {
  it('leaves routes and links unprefixed', () => {
    expect(appBasePath()).toBe('');
    expect(appHref('/projects')).toBe('/projects');
    expect(appRoutePath('/admin')).toBe('/admin');
    expect(appRoutePath('/')).toBe('/');
  });
});

describe('web paths under a base path', () => {
  it('prefixes links and strips the prefix from route matches', () => {
    vi.stubEnv('BASE_URL', '/ztab/');

    expect(appBasePath()).toBe('/ztab');
    expect(appHref('/projects?status=submitted')).toBe('/ztab/projects?status=submitted');
    expect(appRoutePath('/ztab/projects/abc')).toBe('/projects/abc');
    expect(appRoutePath('/ztab/')).toBe('/');
    expect(appRoutePath('/ztab')).toBe('/');
  });

  it('does not treat a sibling path that shares the prefix text as inside the base', () => {
    vi.stubEnv('BASE_URL', '/ztab/');

    expect(appRoutePath('/ztabx/admin')).toBe('/ztabx/admin');
  });

  it('refuses a build base that is not a valid base path', () => {
    vi.stubEnv('BASE_URL', '/Bad Path/');

    expect(() => appBasePath()).toThrow();
  });
});
