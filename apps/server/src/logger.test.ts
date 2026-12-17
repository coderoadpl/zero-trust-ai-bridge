import { describe, expect, it, vi } from 'vitest';

import { logError, logInfo, logWarn } from './logger.js';

const bearer = 'ztab_00000000-0000-4000-8000-000000000002_abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNO12';
const ownerToken = 'ztabo_00000000-0000-4000-8000-000000000002_abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNO12';
const setupCode = 'ztabs_abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNO12';
const accessToken = 'ya29.google-access-token-secret';
const refreshToken = '1//google-refresh-token-secret';
const sessionCookie = 'ztab_session=abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNO12';
const hostSessionCookie = '__Host-ztab_session=abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNO12';
const oauthCode = '4/0AfxabcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNO12';
const masterKey = Buffer.alloc(32, 5).toString('base64');
const encryptedBlob = {
  v: 1,
  kid: 'primary',
  iv: Buffer.from('secret-iv-12!').toString('base64'),
  ct: Buffer.from('secret-ciphertext').toString('base64'),
  tag: Buffer.from('secret-tag').toString('base64'),
};

describe('server logger redaction', () => {
  it('keeps bearer tokens, Google tokens, master keys and encrypted blob contents out of emitted logs', () => {
    let captured = '';
    const write = vi.spyOn(process.stderr, 'write').mockImplementation((chunk: string | Uint8Array) => {
      captured += String(chunk);
      return true;
    });
    try {
      logError({
        level: 'error',
        event: 'planted.secret.test',
        authorization: `Bearer ${bearer}`,
        ownerToken,
        setupCode,
        accessToken,
        refreshToken,
        cookie: sessionCookie,
        'set-cookie': hostSessionCookie,
        code_verifier: 'plain-code-verifier',
        ZTAB_MASTER_KEY: masterKey,
        code: 'rate_limited',
        message: `failure with ${accessToken} ${refreshToken} ${masterKey} cookie ${sessionCookie} ${oauthCode}`,
        payload: encryptedBlob,
      });
    } finally {
      write.mockRestore();
    }

    expect(captured).toContain('planted.secret.test');
    expect(captured).not.toContain(bearer);
    expect(captured).not.toContain(ownerToken);
    expect(captured).not.toContain(setupCode);
    expect(captured).not.toContain(accessToken);
    expect(captured).not.toContain(refreshToken);
    expect(captured).not.toContain(sessionCookie);
    expect(captured).not.toContain(hostSessionCookie);
    expect(captured).not.toContain(oauthCode);
    expect(captured).not.toContain(masterKey);
    expect(captured).not.toContain(encryptedBlob.iv);
    expect(captured).not.toContain(encryptedBlob.ct);
    expect(captured).not.toContain(encryptedBlob.tag);
    expect(JSON.parse(captured)).toMatchObject({
      authorization: '[REDACTED]',
      ownerToken: '[REDACTED]',
      setupCode: '[REDACTED]',
      accessToken: '[REDACTED]',
      refreshToken: '[REDACTED]',
      cookie: '[REDACTED]',
      'set-cookie': '[REDACTED]',
      code: 'rate_limited',
      code_verifier: '[REDACTED]',
      ZTAB_MASTER_KEY: '[REDACTED]',
      payload: '[REDACTED]',
    });
  });

  it('emits info and warning events through the expected streams', () => {
    let stdout = '';
    let stderr = '';
    const out = vi.spyOn(process.stdout, 'write').mockImplementation((chunk: string | Uint8Array) => {
      stdout += String(chunk);
      return true;
    });
    const err = vi.spyOn(process.stderr, 'write').mockImplementation((chunk: string | Uint8Array) => {
      stderr += String(chunk);
      return true;
    });
    try {
      logInfo({ event: 'server.started', nested: [{ secret: bearer }] });
      logWarn({ event: 'server.warning', message: accessToken, count: 1, empty: null });
    } finally {
      out.mockRestore();
      err.mockRestore();
    }

    expect(JSON.parse(stdout)).toEqual({ event: 'server.started', nested: [{ secret: '[REDACTED]' }] });
    expect(JSON.parse(stderr)).toEqual({ event: 'server.warning', message: '[REDACTED]', count: 1, empty: null });
  });
});
