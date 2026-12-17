import { EncryptedBlobSchema } from '#core/domain/index.js';

const bearerTokenPattern =
  /Bearer\s+ztab_[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}_[A-Za-z0-9_-]{43}/giu;
const agentTokenPattern =
  /ztab_[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}_[A-Za-z0-9_-]{43}/giu;
const ownerTokenPattern =
  /ztabo_[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}_[A-Za-z0-9_-]{43}/giu;
const ownerSetupCodePattern = /ztabs_[A-Za-z0-9_-]{43}/gu;
const sessionCookiePattern = /(?:__Host-)?ztab_session=[^;\s]+/gu;
const googleAccessTokenPattern = /ya29\.[A-Za-z0-9._-]+/gu;
const googleRefreshTokenPattern = /1\/\/[A-Za-z0-9._-]+/gu;
const googleAuthorizationCodePattern = /4\/0[A-Za-z0-9_-]+/gu;
const base64MasterKeyPattern = /(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{43}=(?![A-Za-z0-9+/])/gu;
const sensitiveKeyPattern = /(?:^|_)(?:access|refresh|id)?token$|secret|authorization|ztab_master_key|cookie|set-cookie|session_?id|code_verifier/iu;

const redacted = '[REDACTED]';

const redactString = (value: string): string =>
  value
    .replace(bearerTokenPattern, `Bearer ${redacted}`)
    .replace(ownerTokenPattern, redacted)
    .replace(ownerSetupCodePattern, redacted)
    .replace(sessionCookiePattern, `ztab_session=${redacted}`)
    .replace(agentTokenPattern, redacted)
    .replace(googleAccessTokenPattern, redacted)
    .replace(googleRefreshTokenPattern, redacted)
    .replace(googleAuthorizationCodePattern, redacted)
    .replace(base64MasterKeyPattern, redacted);

const redactValue = (value: unknown): unknown => {
  if (typeof value === 'string') return redactString(value);
  if (value === null || typeof value !== 'object') return value;
  if (EncryptedBlobSchema.safeParse(value).success) return redacted;
  if (Array.isArray(value)) return value.map(redactValue);
  const next: Record<string, unknown> = {};
  for (const [key, entry] of Object.entries(value)) {
    next[key] = sensitiveKeyPattern.test(key) ? redacted : redactValue(entry);
  }
  return next;
};

const writeJsonLine = (stream: NodeJS.WriteStream, event: Record<string, unknown>): void => {
  stream.write(`${JSON.stringify(redactValue(event))}\n`);
};

export const logInfo = (event: Record<string, unknown>): void => {
  writeJsonLine(process.stdout, event);
};

export const logWarn = (event: Record<string, unknown>): void => {
  writeJsonLine(process.stderr, event);
};

export const logError = (event: Record<string, unknown>): void => {
  writeJsonLine(process.stderr, event);
};
