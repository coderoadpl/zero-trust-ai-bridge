import { createHash, randomBytes, randomInt } from 'node:crypto';

import { CodeChallengeMethod, OAuth2Client } from 'google-auth-library';
import { z } from 'zod';

import { CONNECT_REDIRECT_PATH, CONNECT_REDIRECT_PORT_RANGE } from '#core/contract/index.js';
import { err, internal, ok, providerError, reauthRequired, type AppError, type Result } from '#core/domain/index.js';
import type {
  ConnectionAccessToken,
  ConnectionAuthorization,
  ConnectionGrant,
  GoogleAuthPort,
} from '#core/server/index.js';

const IDENTITY_SCOPE = 'https://www.googleapis.com/auth/userinfo.email';

const NOT_CONFIGURED = 'Google OAuth is not configured: set GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET';

const DEFAULT_TIMEOUT_MS = 30_000;

export interface GoogleOAuthConfig {
  clientId: string;
  clientSecret: string;
  reservedPorts: readonly number[];
  timeoutMs?: number;
  endpoints?: { oauth2AuthBaseUrl?: string; oauth2TokenUrl?: string; oauth2RevokeUrl?: string; tokenInfoUrl?: string };
}

const tokenResponseSchema = z.object({
  access_token: z.string().min(1),
  refresh_token: z.string().min(1).nullish(),
  expiry_date: z.number().nullish(),
  scope: z.string().nullish(),
});

const tokenInfoSchema = z.object({
  email: z.email().optional(),
  scopes: z.string().array(),
});

const failureSchema = z.object({
  status: z.number().optional(),
  message: z.string().optional(),
  response: z
    .object({
      status: z.number().optional(),
      data: z.object({ error: z.string().optional() }).optional(),
    })
    .optional(),
});

const failureStatus = (cause: unknown): number | null => {
  const parsed = failureSchema.safeParse(cause);
  if (!parsed.success) return null;
  return parsed.data.status ?? parsed.data.response?.status ?? null;
};

const isInvalidGrant = (cause: unknown): boolean => {
  const parsed = failureSchema.safeParse(cause);
  if (!parsed.success) return false;
  return parsed.data.response?.data?.error === 'invalid_grant' || (parsed.data.message ?? '').includes('invalid_grant');
};

const providerFailure = (cause: unknown, message: string): AppError => {
  const status = failureStatus(cause);
  return providerError(message, status === null ? undefined : { status });
};

const scopeList = (granted: string | null | undefined, fallback: readonly string[]): readonly string[] => {
  const parsed = (granted ?? '').split(' ').filter((scope) => scope.length > 0);
  return parsed.length > 0 ? parsed : fallback;
};

const expiresAt = (expiryDate: number | null | undefined): string | null =>
  expiryDate === null || expiryDate === undefined ? null : new Date(expiryDate).toISOString();

const redirectUriFor = (port: number): string => `http://127.0.0.1:${String(port)}${CONNECT_REDIRECT_PATH}`;

const drawPort = (): number =>
  CONNECT_REDIRECT_PORT_RANGE.min + randomInt(CONNECT_REDIRECT_PORT_RANGE.max - CONNECT_REDIRECT_PORT_RANGE.min + 1);

const loopbackPort = (reserved: ReadonlySet<number>): number => {
  for (;;) {
    const port = drawPort();
    if (!reserved.has(port)) return port;
  }
};

export const createGoogleOAuthAdapter = (config: GoogleOAuthConfig): GoogleAuthPort => {
  const reserved = new Set(config.reservedPorts);
  const clientFor = (redirectPort: number | null): OAuth2Client =>
    new OAuth2Client({
      clientId: config.clientId,
      clientSecret: config.clientSecret,
      transporterOptions: { timeout: config.timeoutMs ?? DEFAULT_TIMEOUT_MS },
      ...(redirectPort === null ? {} : { redirectUri: redirectUriFor(redirectPort) }),
      ...(config.endpoints === undefined ? {} : { endpoints: config.endpoints }),
    });

  return {
    createAuthorization: ({ scopes }): Result<ConnectionAuthorization, AppError> => {
      const codeVerifier = randomBytes(48).toString('base64url');
      const codeChallenge = createHash('sha256').update(codeVerifier).digest('base64url');
      const state = randomBytes(32).toString('base64url');
      const redirectPort = loopbackPort(reserved);
      const authUrl = clientFor(redirectPort).generateAuthUrl({
        access_type: 'offline',
        prompt: 'consent',
        include_granted_scopes: false,
        scope: [...scopes, IDENTITY_SCOPE],
        state,
        code_challenge: codeChallenge,
        code_challenge_method: CodeChallengeMethod.S256,
      });
      return ok({ authUrl, state, codeVerifier, redirectPort });
    },

    exchangeCode: async ({ code, codeVerifier, redirectPort }): Promise<Result<ConnectionGrant, AppError>> => {
      const client = clientFor(redirectPort);
      try {
        const exchanged = await client.getToken({ code, codeVerifier });
        const tokens = tokenResponseSchema.parse(exchanged.tokens);
        if (tokens.refresh_token === null || tokens.refresh_token === undefined) {
          return err(providerError('Google did not return a refresh token; revoke the app and consent again'));
        }
        const info = tokenInfoSchema.parse(await client.getTokenInfo(tokens.access_token));
        if (info.email === undefined) {
          return err(providerError('Google did not return the account email'));
        }
        return ok({
          accountEmail: info.email,
          grantedScopes: scopeList(tokens.scope, info.scopes),
          refreshToken: tokens.refresh_token,
          accessToken: tokens.access_token,
          accessTokenExpiresAt: expiresAt(tokens.expiry_date),
        });
      } catch (cause) {
        return err(providerFailure(cause, 'Google rejected the authorization code'));
      }
    },

    refreshAccessToken: async ({ refreshToken }): Promise<Result<ConnectionAccessToken, AppError>> => {
      const client = clientFor(null);
      client.setCredentials({ refresh_token: refreshToken });
      try {
        await client.getAccessToken();
        const tokens = tokenResponseSchema.parse(client.credentials);
        return ok({ accessToken: tokens.access_token, accessTokenExpiresAt: expiresAt(tokens.expiry_date) });
      } catch (cause) {
        return err(
          isInvalidGrant(cause)
            ? reauthRequired('Google refused the refresh token; reconnect the account')
            : providerFailure(cause, 'Google refused to refresh the access token'),
        );
      }
    },

    revokeRefreshToken: async ({ refreshToken }): Promise<Result<void, AppError>> => {
      try {
        await clientFor(null).revokeToken(refreshToken);
        return ok(undefined);
      } catch (cause) {
        return err(providerFailure(cause, 'Google refused to revoke the refresh token'));
      }
    },
  };
};

export const unconfiguredGoogleAuth = (): GoogleAuthPort => ({
  createAuthorization: () => err(internal(NOT_CONFIGURED)),
  exchangeCode: () => Promise.resolve(err(internal(NOT_CONFIGURED))),
  refreshAccessToken: () => Promise.resolve(err(internal(NOT_CONFIGURED))),
  revokeRefreshToken: () => Promise.resolve(err(internal(NOT_CONFIGURED))),
});
