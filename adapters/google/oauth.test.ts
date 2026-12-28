import { createHash } from 'node:crypto';
import { createServer, type IncomingMessage, type Server } from 'node:http';

import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import { CONNECT_REDIRECT_PORT_RANGE } from '#core/contract/index.js';

import { createGoogleOAuthAdapter, unconfiguredGoogleAuth } from './oauth.js';

const clientId = 'client-id.apps.googleusercontent.com';
const clientSecret = 'client-secret-value';
const scopes = ['https://www.googleapis.com/auth/gmail.modify', 'https://www.googleapis.com/auth/gmail.send'];

interface StubState {
  tokenRequests: URLSearchParams[];
  revokeRequests: URL[];
  tokenResponse: { status: number; body: Record<string, unknown> };
  tokenInfoResponse: { status: number; body: Record<string, unknown> };
  revokeResponse: { status: number; body: Record<string, unknown> };
}

const stub: StubState = {
  tokenRequests: [],
  revokeRequests: [],
  tokenResponse: { status: 200, body: {} },
  tokenInfoResponse: { status: 200, body: {} },
  revokeResponse: { status: 200, body: {} },
};

let server: Server;
let origin: string;

const readBody = (request: IncomingMessage): Promise<string> =>
  new Promise((resolve) => {
    let body = '';
    request.setEncoding('utf8');
    request.on('data', (chunk: string) => {
      body += chunk;
    });
    request.on('end', () => {
      resolve(body);
    });
  });

beforeAll(async () => {
  server = createServer((request, response) => {
    void (async () => {
      const url = new URL(request.url ?? '/', 'http://127.0.0.1');
      if (url.pathname === '/token') {
        stub.tokenRequests.push(new URLSearchParams(await readBody(request)));
        response.writeHead(stub.tokenResponse.status, { 'content-type': 'application/json' });
        response.end(JSON.stringify(stub.tokenResponse.body));
        return;
      }
      if (url.pathname === '/revoke') {
        stub.revokeRequests.push(url);
        response.writeHead(stub.revokeResponse.status, { 'content-type': 'application/json' });
        response.end(JSON.stringify(stub.revokeResponse.body));
        return;
      }
      response.writeHead(stub.tokenInfoResponse.status, { 'content-type': 'application/json' });
      response.end(JSON.stringify(stub.tokenInfoResponse.body));
    })();
  });
  await new Promise<void>((resolve) => {
    server.listen(0, '127.0.0.1', resolve);
  });
  const address = server.address();
  const port = typeof address === 'object' && address !== null ? address.port : 0;
  origin = `http://127.0.0.1:${String(port)}`;
});

afterAll(async () => {
  await new Promise<void>((resolve) => {
    server.close(() => {
      resolve();
    });
  });
});

const adapter = () =>
  createGoogleOAuthAdapter({
    clientId,
    clientSecret,
    reservedPorts: [],
    endpoints: { oauth2TokenUrl: `${origin}/token`, tokenInfoUrl: `${origin}/tokeninfo`, oauth2RevokeUrl: `${origin}/revoke` },
  });

const grantedResponse = {
  access_token: 'access-token-value',
  refresh_token: 'refresh-token-value',
  expires_in: 3599,
  scope: scopes.join(' '),
  token_type: 'Bearer',
};

const tokenInfoResponse = {
  aud: clientId,
  email: 'owner@example.com',
  email_verified: true,
  expires_in: 3599,
  scope: scopes.join(' '),
};

describe('createAuthorization', () => {
  it('builds a desktop loopback consent URL with PKCE and a state nonce', () => {
    const authorization = adapter().createAuthorization({ scopes });
    if (!authorization.ok) throw new Error('expected an authorization');

    const url = new URL(authorization.value.authUrl);
    expect(url.searchParams.get('response_type')).toBe('code');
    expect(url.searchParams.get('client_id')).toBe(clientId);
    expect(url.searchParams.get('access_type')).toBe('offline');
    expect(url.searchParams.get('prompt')).toBe('consent');
    expect(url.searchParams.get('include_granted_scopes')).toBe('false');
    expect(url.searchParams.get('state')).toBe(authorization.value.state);
    expect(url.searchParams.get('code_challenge_method')).toBe('S256');
    expect(url.searchParams.get('code_challenge')).toBe(
      createHash('sha256').update(authorization.value.codeVerifier).digest('base64url'),
    );
    expect(url.searchParams.get('redirect_uri')).toBe(
      `http://127.0.0.1:${String(authorization.value.redirectPort)}/callback`,
    );
    expect(url.searchParams.get('scope')?.split(' ')).toEqual([
      ...scopes,
      'https://www.googleapis.com/auth/userinfo.email',
    ]);
    expect(authorization.value.redirectPort).toBeGreaterThanOrEqual(CONNECT_REDIRECT_PORT_RANGE.min);
    expect(authorization.value.redirectPort).toBeLessThanOrEqual(CONNECT_REDIRECT_PORT_RANGE.max);
    expect(url.searchParams.has('client_secret')).toBe(false);
  });

  it('never hands back a port the bridge itself binds', () => {
    const free = 47_500;
    const allButOne = Array.from(
      { length: CONNECT_REDIRECT_PORT_RANGE.max - CONNECT_REDIRECT_PORT_RANGE.min + 1 },
      (_unused, index) => CONNECT_REDIRECT_PORT_RANGE.min + index,
    ).filter((port) => port !== free);
    const narrowed = createGoogleOAuthAdapter({ clientId, clientSecret, reservedPorts: allButOne });

    const drawn = Array.from({ length: 64 }, () => {
      const authorization = narrowed.createAuthorization({ scopes });
      if (!authorization.ok) throw new Error('expected an authorization');
      return authorization.value.redirectPort;
    });

    expect([...new Set(drawn)]).toEqual([free]);
  });

  it('adds only identity to a Drive consent scope set', () => {
    const authorization = adapter().createAuthorization({ scopes: ['https://www.googleapis.com/auth/drive'] });
    if (!authorization.ok) throw new Error('expected an authorization');

    const url = new URL(authorization.value.authUrl);
    expect(url.searchParams.get('scope')?.split(' ')).toEqual([
      'https://www.googleapis.com/auth/drive',
      'https://www.googleapis.com/auth/userinfo.email',
    ]);
  });

  it('mints a fresh verifier and nonce for every flow', () => {
    const first = adapter().createAuthorization({ scopes });
    const second = adapter().createAuthorization({ scopes });
    if (!first.ok || !second.ok) throw new Error('expected authorizations');

    expect(first.value.codeVerifier).not.toBe(second.value.codeVerifier);
    expect(first.value.state).not.toBe(second.value.state);
  });
});

describe('exchangeCode', () => {
  it('exchanges the code with the verifier and reads the account email back', async () => {
    stub.tokenRequests = [];
    stub.tokenResponse = { status: 200, body: grantedResponse };
    stub.tokenInfoResponse = { status: 200, body: tokenInfoResponse };

    const grant = await adapter().exchangeCode({ code: 'auth-code', codeVerifier: 'verifier', redirectPort: 47_111 });

    expect(grant).toMatchObject({
      ok: true,
      value: {
        accountEmail: 'owner@example.com',
        grantedScopes: scopes,
        refreshToken: 'refresh-token-value',
        accessToken: 'access-token-value',
      },
    });
    const sent = stub.tokenRequests[0];
    expect(sent?.get('grant_type')).toBe('authorization_code');
    expect(sent?.get('code_verifier')).toBe('verifier');
    expect(sent?.get('redirect_uri')).toBe('http://127.0.0.1:47111/callback');
  });

  it('refuses a grant without a refresh token', async () => {
    stub.tokenResponse = { status: 200, body: { ...grantedResponse, refresh_token: undefined } };

    await expect(
      adapter().exchangeCode({ code: 'auth-code', codeVerifier: 'verifier', redirectPort: 47_111 }),
    ).resolves.toMatchObject({ ok: false, error: { code: 'provider_error' } });
  });

  it('refuses a grant whose token carries no account email', async () => {
    stub.tokenResponse = { status: 200, body: grantedResponse };
    stub.tokenInfoResponse = { status: 200, body: { ...tokenInfoResponse, email: undefined } };

    await expect(
      adapter().exchangeCode({ code: 'auth-code', codeVerifier: 'verifier', redirectPort: 47_111 }),
    ).resolves.toMatchObject({ ok: false, error: { code: 'provider_error' } });
  });

  it('falls back to the token info scopes and leaves an unbounded token without an expiry', async () => {
    stub.tokenResponse = {
      status: 200,
      body: { access_token: 'access-token-value', refresh_token: 'refresh-token-value', token_type: 'Bearer' },
    };
    stub.tokenInfoResponse = { status: 200, body: tokenInfoResponse };

    await expect(
      adapter().exchangeCode({ code: 'auth-code', codeVerifier: 'verifier', redirectPort: 47_111 }),
    ).resolves.toMatchObject({
      ok: true,
      value: { grantedScopes: scopes, accessTokenExpiresAt: null },
    });
  });

  it('maps a malformed success body to provider_error without a status', async () => {
    stub.tokenResponse = { status: 200, body: { token_type: 'Bearer' } };

    const failed = await adapter().exchangeCode({
      code: 'auth-code',
      codeVerifier: 'verifier',
      redirectPort: 47_111,
    });

    expect(failed).toMatchObject({ ok: false, error: { code: 'provider_error' } });
    expect(failed).not.toMatchObject({ error: { details: { status: 400 } } });
  });

  it('maps a rejected code to provider_error without echoing the code or the client secret', async () => {
    stub.tokenResponse = { status: 400, body: { error: 'invalid_grant', error_description: 'Bad Request' } };

    const failed = await adapter().exchangeCode({
      code: 'auth-code',
      codeVerifier: 'verifier',
      redirectPort: 47_111,
    });

    expect(failed).toMatchObject({ ok: false, error: { code: 'provider_error', details: { status: 400 } } });
    expect(JSON.stringify(failed)).not.toContain('auth-code');
    expect(JSON.stringify(failed)).not.toContain(clientSecret);
  });
});

describe('refreshAccessToken', () => {
  it('rotates the access token', async () => {
    stub.tokenRequests = [];
    stub.tokenResponse = { status: 200, body: { access_token: 'rotated-access', expires_in: 3599 } };

    const refreshed = await adapter().refreshAccessToken({ refreshToken: 'refresh-token-value' });

    expect(refreshed).toMatchObject({ ok: true, value: { accessToken: 'rotated-access' } });
    expect(stub.tokenRequests[0]?.get('grant_type')).toBe('refresh_token');
  });

  it('maps invalid_grant to reauth_required so the connection can be flipped', async () => {
    stub.tokenResponse = { status: 400, body: { error: 'invalid_grant', error_description: 'Token has been revoked' } };

    const failed = await adapter().refreshAccessToken({ refreshToken: 'dead-refresh-token' });

    expect(failed).toMatchObject({ ok: false, error: { code: 'reauth_required' } });
    expect(JSON.stringify(failed)).not.toContain('dead-refresh-token');
  });

  it('maps a malformed refresh body to provider_error', async () => {
    stub.tokenResponse = { status: 200, body: { token_type: 'Bearer' } };

    await expect(adapter().refreshAccessToken({ refreshToken: 'refresh-token-value' })).resolves.toMatchObject({
      ok: false,
      error: { code: 'provider_error' },
    });
  });

  it('maps any other refusal to provider_error with the status', async () => {
    stub.tokenResponse = { status: 400, body: { error: 'invalid_client', error_description: 'Unauthorized' } };

    await expect(adapter().refreshAccessToken({ refreshToken: 'refresh-token-value' })).resolves.toMatchObject({
      ok: false,
      error: { code: 'provider_error', details: { status: 400 } },
    });
  });
});

describe('revokeRefreshToken', () => {
  it('revokes the refresh token without exposing it in the result', async () => {
    stub.revokeRequests = [];
    stub.revokeResponse = { status: 200, body: {} };

    const revoked = await adapter().revokeRefreshToken({ refreshToken: 'refresh-token-value' });

    expect(revoked).toEqual({ ok: true, value: undefined });
    expect(stub.revokeRequests[0]?.searchParams.get('token')).toBe('refresh-token-value');
    expect(JSON.stringify(revoked)).not.toContain('refresh-token-value');
  });

  it('maps a revoke refusal to provider_error without echoing the token', async () => {
    stub.revokeResponse = { status: 400, body: { error: 'invalid_token' } };

    const failed = await adapter().revokeRefreshToken({ refreshToken: 'dead-refresh-token' });

    expect(failed).toMatchObject({ ok: false, error: { code: 'provider_error', details: { status: 400 } } });
    expect(JSON.stringify(failed)).not.toContain('dead-refresh-token');
  });
});

describe('stalled Google endpoints', () => {
  const credentials = [clientSecret, 'auth-code', 'code-verifier-value', 'refresh-token-value', 'access-token-value'];
  const testTimeoutMs = 5000;
  let stalledServer: Server;
  let stalledOrigin: string;
  let stalledPaths: string[];

  beforeEach(async () => {
    stalledPaths = [];
    stalledServer = createServer((request) => {
      stalledPaths.push(new URL(request.url ?? '/', 'http://127.0.0.1').pathname);
      request.resume();
    });
    await new Promise<void>((resolve) => {
      stalledServer.listen(0, '127.0.0.1', resolve);
    });
    const address = stalledServer.address();
    const port = typeof address === 'object' && address !== null ? address.port : 0;
    stalledOrigin = `http://127.0.0.1:${String(port)}`;
  });

  afterEach(async () => {
    await new Promise<void>((resolve) => {
      stalledServer.close(() => {
        resolve();
      });
      stalledServer.closeAllConnections();
    });
  });

  const stalledAdapter = (tokenOrigin = stalledOrigin) =>
    createGoogleOAuthAdapter({
      clientId,
      clientSecret,
      reservedPorts: [],
      timeoutMs: 500,
      endpoints: {
        oauth2TokenUrl: `${tokenOrigin}/token`,
        tokenInfoUrl: `${stalledOrigin}/tokeninfo`,
        oauth2RevokeUrl: `${stalledOrigin}/revoke`,
      },
    });

  const expectTimedOut = (failed: unknown, message: string, path: string) => {
    expect(failed).toEqual({ ok: false, error: { code: 'provider_error', message } });
    expect(stalledPaths).toEqual([path]);
    for (const credential of credentials) expect(JSON.stringify(failed)).not.toContain(credential);
  };

  it('gives up on a token endpoint that never answers a refresh', { timeout: testTimeoutMs }, async () => {
    const failed = await stalledAdapter().refreshAccessToken({ refreshToken: 'refresh-token-value' });

    expectTimedOut(failed, 'Google refused to refresh the access token', '/token');
  });

  it('gives up on a token endpoint that never answers a code exchange', { timeout: testTimeoutMs }, async () => {
    const failed = await stalledAdapter().exchangeCode({
      code: 'auth-code',
      codeVerifier: 'code-verifier-value',
      redirectPort: 47_111,
    });

    expectTimedOut(failed, 'Google rejected the authorization code', '/token');
  });

  it('gives up on a token info endpoint that never answers', { timeout: testTimeoutMs }, async () => {
    stub.tokenResponse = { status: 200, body: grantedResponse };

    const failed = await stalledAdapter(origin).exchangeCode({
      code: 'auth-code',
      codeVerifier: 'code-verifier-value',
      redirectPort: 47_111,
    });

    expectTimedOut(failed, 'Google rejected the authorization code', '/tokeninfo');
  });

  it('gives up on a revoke endpoint that never answers', { timeout: testTimeoutMs }, async () => {
    const failed = await stalledAdapter().revokeRefreshToken({ refreshToken: 'refresh-token-value' });

    expectTimedOut(failed, 'Google refused to revoke the refresh token', '/revoke');
  });
});

describe('unconfiguredGoogleAuth', () => {
  it('fails every call with a configuration error', async () => {
    const auth = unconfiguredGoogleAuth();

    expect(auth.createAuthorization({ scopes })).toMatchObject({ ok: false, error: { code: 'internal' } });
    await expect(
      auth.exchangeCode({ code: 'auth-code', codeVerifier: 'verifier', redirectPort: 47_111 }),
    ).resolves.toMatchObject({ ok: false, error: { code: 'internal' } });
    await expect(auth.refreshAccessToken({ refreshToken: 'refresh-token-value' })).resolves.toMatchObject({
      ok: false,
      error: { code: 'internal' },
    });
    await expect(auth.revokeRefreshToken({ refreshToken: 'refresh-token-value' })).resolves.toMatchObject({
      ok: false,
      error: { code: 'internal' },
    });
  });
});
