import { describe, expect, it } from 'vitest';

import { providerError } from '#core/domain/index.js';

import { createFakeGoogleAuth } from './oauth.js';

const scopes = ['https://www.googleapis.com/auth/gmail.modify'];

const authorize = (auth: ReturnType<typeof createFakeGoogleAuth>) => {
  const authorization = auth.createAuthorization({ scopes });
  if (!authorization.ok) throw new Error('expected an authorization');
  return authorization.value;
};

describe('createFakeGoogleAuth', () => {
  it('echoes the requested scopes plus the identity scope into the consent URL', () => {
    const auth = createFakeGoogleAuth({ redirectPort: 47_010 });
    const authorization = authorize(auth);

    const url = new URL(authorization.authUrl);
    expect(url.searchParams.get('scope')?.split(' ')).toEqual([
      ...scopes,
      'https://www.googleapis.com/auth/userinfo.email',
    ]);
    expect(url.searchParams.get('redirect_uri')).toBe('http://127.0.0.1:47010/callback');
    expect(auth.calls).toEqual([{ kind: 'authorize', scopes }]);
  });

  it('refuses a code verifier that does not match the flow it minted', async () => {
    const auth = createFakeGoogleAuth();
    authorize(auth);

    await expect(auth.exchangeCode({ code: 'auth-code', codeVerifier: 'forged' })).resolves.toMatchObject({
      ok: false,
      error: { code: 'reauth_required' },
    });
  });

  it('rotates the access token until a failure is injected', async () => {
    const auth = createFakeGoogleAuth({ accountEmail: 'owner@example.com' });
    const authorization = authorize(auth);

    await expect(
      auth.exchangeCode({ code: 'auth-code', codeVerifier: authorization.codeVerifier }),
    ).resolves.toMatchObject({ ok: true, value: { accountEmail: 'owner@example.com' } });
    await expect(auth.refreshAccessToken()).resolves.toMatchObject({ ok: true });

    auth.failNextRefresh(providerError('Google is unavailable'));
    await expect(auth.refreshAccessToken()).resolves.toMatchObject({
      ok: false,
      error: { code: 'provider_error' },
    });
  });
});
