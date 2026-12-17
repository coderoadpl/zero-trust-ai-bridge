import { randomBytes } from 'node:crypto';

import { CONNECT_REDIRECT_PATH, CONNECT_REDIRECT_PORT_RANGE } from '#core/contract/index.js';
import { err, ok, reauthRequired, type AppError, type Result } from '#core/domain/index.js';
import type {
  ConnectionAccessToken,
  ConnectionAuthorization,
  ConnectionGrant,
  GoogleAuthPort,
} from '#core/server/index.js';

export interface FakeGoogleAuthOptions {
  accountEmail?: string;
  redirectPort?: number;
  accessTokenLifetimeMs?: number;
}

export interface FakeGoogleAuthCall {
  kind: 'authorize' | 'exchange' | 'refresh' | 'revoke';
  scopes: readonly string[];
}

const IDENTITY_SCOPE = 'https://www.googleapis.com/auth/userinfo.email';

export class FakeGoogleAuth implements GoogleAuthPort {
  readonly calls: FakeGoogleAuthCall[] = [];
  private accountEmail: string;
  private readonly redirectPort: number;
  private readonly accessTokenLifetimeMs: number;
  private pendingVerifier: string | null = null;
  private grantedScopes: readonly string[] = [];
  private refreshFailure: AppError | null = null;

  constructor(options: FakeGoogleAuthOptions = {}) {
    this.accountEmail = options.accountEmail ?? 'owner@example.com';
    this.redirectPort = options.redirectPort ?? CONNECT_REDIRECT_PORT_RANGE.min;
    this.accessTokenLifetimeMs = options.accessTokenLifetimeMs ?? 3_600_000;
  }

  failNextRefresh(error: AppError): void {
    this.refreshFailure = error;
  }

  consentAs(accountEmail: string): void {
    this.accountEmail = accountEmail;
  }

  createAuthorization({ scopes }: { scopes: readonly string[] }): Result<ConnectionAuthorization, AppError> {
    this.calls.push({ kind: 'authorize', scopes });
    this.grantedScopes = [...scopes, IDENTITY_SCOPE];
    const state = randomBytes(16).toString('base64url');
    const codeVerifier = randomBytes(16).toString('base64url');
    this.pendingVerifier = codeVerifier;
    const authUrl = new URL('https://accounts.example.test/o/oauth2/v2/auth');
    authUrl.searchParams.set('state', state);
    authUrl.searchParams.set('scope', this.grantedScopes.join(' '));
    authUrl.searchParams.set('redirect_uri', `http://127.0.0.1:${String(this.redirectPort)}${CONNECT_REDIRECT_PATH}`);
    return ok({ authUrl: authUrl.toString(), state, codeVerifier, redirectPort: this.redirectPort });
  }

  exchangeCode({ code, codeVerifier }: { code: string; codeVerifier: string }): Promise<Result<ConnectionGrant, AppError>> {
    this.calls.push({ kind: 'exchange', scopes: this.grantedScopes });
    if (codeVerifier !== this.pendingVerifier) {
      return Promise.resolve(err(reauthRequired('Fake code verifier does not match')));
    }
    return Promise.resolve(
      ok({
        accountEmail: this.accountEmail,
        grantedScopes: this.grantedScopes,
        refreshToken: `fake-refresh-${code}`,
        accessToken: `fake-access-${code}`,
        accessTokenExpiresAt: new Date(Date.now() + this.accessTokenLifetimeMs).toISOString(),
      }),
    );
  }

  refreshAccessToken(): Promise<Result<ConnectionAccessToken, AppError>> {
    this.calls.push({ kind: 'refresh', scopes: this.grantedScopes });
    const failure = this.refreshFailure;
    if (failure !== null) return Promise.resolve(err(failure));
    return Promise.resolve(
      ok({
        accessToken: `fake-access-${String(this.calls.length)}`,
        accessTokenExpiresAt: new Date(Date.now() + this.accessTokenLifetimeMs).toISOString(),
      }),
    );
  }

  revokeRefreshToken(): Promise<Result<void, AppError>> {
    this.calls.push({ kind: 'revoke', scopes: this.grantedScopes });
    return Promise.resolve(ok(undefined));
  }
}

export const createFakeGoogleAuth = (options: FakeGoogleAuthOptions = {}): FakeGoogleAuth =>
  new FakeGoogleAuth(options);
