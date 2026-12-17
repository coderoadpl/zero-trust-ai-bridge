import { describe, expect, it } from 'vitest';

import { agentTokenFileOf, cliEnvSchema, resolveCliConfig } from './config.js';

describe('CLI config', () => {
  it('falls back to the local API when nothing is configured', () => {
    expect(resolveCliConfig({ env: cliEnvSchema.parse({}) })).toEqual({
      server: 'http://127.0.0.1:47310',
      token: null,
      ownerTokenFile: null,
      auditAnchorFile: null,
    });
  });

  it('prefers the flag over the environment', () => {
    const env = cliEnvSchema.parse({ ZTAB_SERVER: 'http://env.test', ZTAB_TOKEN: 'secret' });
    expect(resolveCliConfig({ env, server: 'http://flag.test', token: 'flag-secret' })).toEqual({
      server: 'http://flag.test',
      token: 'flag-secret',
      ownerTokenFile: null,
      auditAnchorFile: null,
    });
  });

  it('treats blank environment values as unset', () => {
    expect(cliEnvSchema.parse({ ZTAB_SERVER: '', ZTAB_TOKEN: '', ZTAB_OWNER_TOKEN_FILE: '', ZTAB_AUDIT_ANCHOR_FILE: '' })).toEqual({
      ZTAB_SERVER: undefined,
      ZTAB_TOKEN: undefined,
      ZTAB_OWNER_TOKEN_FILE: undefined,
      ZTAB_AUDIT_ANCHOR_FILE: undefined,
    });
  });

  it('reads the optional owner token file path', () => {
    const env = cliEnvSchema.parse({ ZTAB_OWNER_TOKEN_FILE: '/tmp/ztab-owner-token' });
    expect(resolveCliConfig({ env })).toMatchObject({ ownerTokenFile: '/tmp/ztab-owner-token' });
  });

  it('reads the optional audit anchor file path', () => {
    const env = cliEnvSchema.parse({ ZTAB_AUDIT_ANCHOR_FILE: '/tmp/ztab-audit.anchor' });
    expect(resolveCliConfig({ env })).toMatchObject({ auditAnchorFile: '/tmp/ztab-audit.anchor' });
  });

  it('reads the agent token file path from ZTAB_TOKEN_FILE unless a flag names a token or a token file', () => {
    const env = cliEnvSchema.parse({ ZTAB_TOKEN_FILE: '/tmp/ztab-agent-token', ZTAB_TOKEN: 'shadowed' });
    expect(agentTokenFileOf({ env })).toBe('/tmp/ztab-agent-token');
    expect(agentTokenFileOf({ env, tokenFile: '/tmp/flag-token' })).toBe('/tmp/flag-token');
    expect(agentTokenFileOf({ env, token: 'flag-token' })).toBeUndefined();
    expect(agentTokenFileOf({ env: cliEnvSchema.parse({ ZTAB_TOKEN_FILE: '' }) })).toBeUndefined();
  });

  it('refuses a server URL that is not a URL', () => {
    expect(cliEnvSchema.safeParse({ ZTAB_SERVER: 'not-a-url' }).success).toBe(false);
  });
});
