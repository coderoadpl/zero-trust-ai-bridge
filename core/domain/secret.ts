import { z } from 'zod';

import { EncryptedBlobSchema } from './encrypted-blob.ts';
import { validation, type AppError } from './errors.ts';
import { httpPathSchema } from './http-path.ts';
import { isoDateTimeSchema, nullableIsoDateTimeSchema, uuidSchema } from './primitives.ts';
import { err, ok, type Result } from './result.ts';

const SECRET_VALUE_MIN_BYTES = 16;
const SECRET_VALUE_MAX_BYTES = 8192;
const BASIC_USERNAME_MAX_CHARS = 256;

export const secretSlugSchema = z.string().regex(/^[a-z0-9][a-z0-9-]{0,62}$/u);

const ownerTextSchema = z.string().max(500);

const headerTokenSchema = z.string().min(1).max(128).regex(/^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/u);

const forbiddenPlacementHeaderNames: ReadonlySet<string> = new Set([
  'host',
  'cookie',
  'proxy-authorization',
  'connection',
  'keep-alive',
  'proxy-connection',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
  'content-length',
  'content-encoding',
  'expect',
  'forwarded',
  'via',
  'x-real-ip',
  'x-http-method-override',
  'x-http-method',
  'x-method-override',
  'range',
  'if-range',
  'accept-charset',
  'accept-encoding',
]);

const isForbiddenPlacementHeaderName = (name: string): boolean => {
  const lower = name.toLowerCase();
  return forbiddenPlacementHeaderNames.has(lower) || lower.startsWith('x-forwarded-');
};

const placementHeaderNameSchema = headerTokenSchema.refine((name) => !isForbiddenPlacementHeaderName(name), 'forbidden placement header');

const reservedJsonKeys: ReadonlySet<string> = new Set(['__proto__', 'constructor', 'prototype']);

const jsonBodyKeySchema = z.string().min(1).max(128).refine((key) => !reservedJsonKeys.has(key), 'reserved object key');

export const SecretPlacementSchema = z.union([
  z.strictObject({ kind: z.literal('header'), name: placementHeaderNameSchema, scheme: z.enum(['bearer', 'token', 'raw']) }),
  z.strictObject({
    kind: z.literal('header'),
    name: placementHeaderNameSchema,
    scheme: z.literal('prefix'),
    prefix: z.string().min(1).max(32).regex(/^[\x20-\x7e]+$/u),
  }),
  z.strictObject({ kind: z.literal('query'), name: z.string().min(1).max(128).regex(/^[A-Za-z0-9._~-]+$/u) }),
  z.strictObject({ kind: z.literal('basic') }),
  z.strictObject({ kind: z.literal('json_body'), path: jsonBodyKeySchema.array().min(1).max(4) }),
  z.strictObject({ kind: z.literal('cookie'), name: headerTokenSchema }),
]);

const dnsLabelPattern = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/u;

const isHostName = (host: string): boolean => {
  const labels = host.split('.');
  if (labels.length < 2) return false;
  if (/\.[0-9]+$/u.test(host)) return false;
  return labels.every((label) => dnsLabelPattern.test(label) && (label.slice(2, 4) !== '--' || label.startsWith('xn--')));
};

export const hostNameSchema = z.string().min(1).max(253).refine(isHostName, 'host must be a lowercase DNS name');

export const SecretHostRuleSchema = z.strictObject({
  host: hostNameSchema,
  port: z.number().int().min(1).max(65_535).optional(),
  scheme: z.enum(['https', 'http']),
  websocketPath: httpPathSchema.optional(),
});

export const SecretApprovalPolicySchema = z.enum(['batch', 'auto']);

export const SecretRateLimitSchema = z.strictObject({
  callsPerMinute: z.number().int().positive(),
  callsPerDay: z.number().int().positive(),
});

export const SecretReleaseModeSchema = z.enum(['off', 'approval', 'lease']);

export const ReleasableModeSchema = z.enum(['approval', 'lease']);

export const SecretPoolSchema = z.strictObject({
  id: uuidSchema,
  name: secretSlugSchema,
  description: ownerTextSchema,
  createdAt: isoDateTimeSchema,
  updatedAt: isoDateTimeSchema,
});

export const SecretSchema = z.strictObject({
  id: uuidSchema,
  poolId: uuidSchema,
  name: secretSlugSchema,
  description: ownerTextSchema,
  placement: SecretPlacementSchema,
  hosts: SecretHostRuleSchema.array().min(1).max(16),
  extraRequestHeaders: headerTokenSchema.array().max(8),
  approvalPolicy: SecretApprovalPolicySchema,
  rateLimit: SecretRateLimitSchema,
  graceSeconds: z.number().int().nonnegative(),
  configVersion: z.number().int().positive(),
  currentVersion: z.number().int().positive(),
  releaseMode: ReleasableModeSchema.optional(),
  createdAt: isoDateTimeSchema,
  updatedAt: isoDateTimeSchema,
  lastUsedAt: nullableIsoDateTimeSchema,
  revokedAt: nullableIsoDateTimeSchema,
});

export const SecretVersionSchema = z.strictObject({
  secretId: uuidSchema,
  version: z.number().int().positive(),
  valueCipher: EncryptedBlobSchema.nullable(),
  valueLength: z.number().int().nonnegative(),
  createdAt: isoDateTimeSchema,
  supersededAt: nullableIsoDateTimeSchema,
  usableUntil: nullableIsoDateTimeSchema,
  destroyedAt: nullableIsoDateTimeSchema,
});

const SecretValueSchema = z.discriminatedUnion('kind', [
  z.strictObject({ kind: z.literal('token'), value: z.string() }),
  z.strictObject({ kind: z.literal('basic'), username: z.string(), password: z.string() }),
]);

export type SecretPlacement = z.infer<typeof SecretPlacementSchema>;

export type SecretHostRule = z.infer<typeof SecretHostRuleSchema>;

export type SecretPool = z.infer<typeof SecretPoolSchema>;

export type Secret = z.infer<typeof SecretSchema>;

export type SecretVersion = z.infer<typeof SecretVersionSchema>;

export type SecretValue = z.infer<typeof SecretValueSchema>;

export type SecretReleaseMode = z.infer<typeof SecretReleaseModeSchema>;

export const secretReleaseMode = (secret: Pick<Secret, 'releaseMode'>): SecretReleaseMode => secret.releaseMode ?? 'off';

export const releaseModeField = (mode: SecretReleaseMode): Pick<Secret, 'releaseMode'> => (mode === 'off' ? {} : { releaseMode: mode });

const printableWithoutWhitespace = /^[\x21-\x7e]*$/u;
const printableAscii = /^[\x20-\x7e]*$/u;
const cookieOctets = /^[\x21\x23-\x2b\x2d-\x3a\x3c-\x5b\x5d-\x7e]*$/u;

const notEncodable = (message: string): AppError => validation(message, { reason: 'value_not_encodable' });

const checkSecretMaterial = (material: string): Result<void, AppError> => {
  if (!printableWithoutWhitespace.test(material)) return err(notEncodable('Secret value must be printable ASCII without whitespace'));
  if (material.length < SECRET_VALUE_MIN_BYTES) {
    return err(validation(`Secret value must be at least ${String(SECRET_VALUE_MIN_BYTES)} bytes`, { reason: 'secret_too_short' }));
  }
  if (material.length > SECRET_VALUE_MAX_BYTES) {
    return err(validation(`Secret value must be at most ${String(SECRET_VALUE_MAX_BYTES)} bytes`, { reason: 'secret_too_long' }));
  }
  return ok(undefined);
};

const checkBasicUsername = (username: string): Result<void, AppError> => {
  if (username.length === 0 || username.length > BASIC_USERNAME_MAX_CHARS || !printableAscii.test(username) || username.includes(':')) {
    return err(notEncodable(`Username must be 1..${String(BASIC_USERNAME_MAX_CHARS)} printable ASCII characters without ':'`));
  }
  return ok(undefined);
};

export const secretValueLength = (value: SecretValue): number =>
  new TextEncoder().encode(value.kind === 'token' ? value.value : value.password).byteLength;

export const validateSecretValue = (placement: SecretPlacement, value: SecretValue): Result<void, AppError> => {
  if (!SecretValueSchema.safeParse(value).success) return err(validation('Secret value is malformed'));
  if (placement.kind === 'basic') {
    if (value.kind !== 'basic') return err(notEncodable('Basic placement needs a username and password value'));
    const username = checkBasicUsername(value.username);
    if (!username.ok) return username;
    return checkSecretMaterial(value.password);
  }
  if (value.kind !== 'token') return err(notEncodable('Only basic placement carries a username and password value'));
  const material = checkSecretMaterial(value.value);
  if (!material.ok) return material;
  if (placement.kind === 'cookie' && !cookieOctets.test(value.value)) {
    return err(notEncodable('Secret value contains characters a cookie value cannot carry'));
  }
  return ok(undefined);
};

const neverAdmittedExtraHeaderNames: ReadonlySet<string> = new Set([
  ...forbiddenPlacementHeaderNames,
  'authorization',
  'x-original-url',
  'x-rewrite-url',
  'x-override-url',
]);

const fixedAgentHeaderNames: ReadonlySet<string> = new Set([
  'accept',
  'accept-language',
  'content-type',
  'if-match',
  'if-none-match',
  'user-agent',
]);

const forbiddenHeader = (name: string, message: string): AppError => validation(message, { reason: 'forbidden_header', header: name });

const placementHeaderName = (placement: SecretPlacement): string | null =>
  placement.kind === 'header' ? placement.name.toLowerCase() : null;

export const schemeDefaultPort = (scheme: SecretHostRule['scheme']): number => (scheme === 'http' ? 80 : 443);

export const hostRulePort = (rule: SecretHostRule): number => rule.port ?? schemeDefaultPort(rule.scheme);

type SecretBinding = Pick<Secret, 'placement' | 'hosts' | 'extraRequestHeaders'>;

const neverAdmittedAgentHeader = (binding: Pick<Secret, 'placement'>, lower: string): boolean =>
  neverAdmittedExtraHeaderNames.has(lower) || lower.startsWith('x-forwarded-') || lower === placementHeaderName(binding.placement);

export const isAdmittedAgentHeader = (binding: Pick<Secret, 'placement' | 'extraRequestHeaders'>, name: string): boolean => {
  const lower = name.toLowerCase();
  if (neverAdmittedAgentHeader(binding, lower)) return false;
  return fixedAgentHeaderNames.has(lower) || binding.extraRequestHeaders.some((extra) => extra.toLowerCase() === lower);
};

const validateExtraRequestHeaders = (binding: SecretBinding): Result<void, AppError> => {
  const seen = new Set<string>();
  const placementName = placementHeaderName(binding.placement);
  for (const name of binding.extraRequestHeaders) {
    const lower = name.toLowerCase();
    if (seen.has(lower)) return err(validation('Extra request headers repeat a name', { reason: 'duplicate_header', header: name }));
    seen.add(lower);
    if (neverAdmittedExtraHeaderNames.has(lower) || lower.startsWith('x-forwarded-')) {
      return err(forbiddenHeader(name, 'This header can never be admitted as an agent request header'));
    }
    if (lower === placementName) return err(forbiddenHeader(name, 'The placement header can never be admitted as an agent request header'));
    if (fixedAgentHeaderNames.has(lower)) return err(forbiddenHeader(name, 'This header is already governed by the fixed agent header allowlist'));
  }
  return ok(undefined);
};

const validateHostRules = (hosts: readonly SecretHostRule[]): Result<void, AppError> => {
  const seen = new Set<string>();
  for (const rule of hosts) {
    const key = `${rule.host}:${String(hostRulePort(rule))}`;
    if (seen.has(key)) return err(validation('Host rules repeat a host and port', { reason: 'duplicate_host', host: rule.host }));
    seen.add(key);
  }
  return ok(undefined);
};

export const validateSecretBinding = (binding: SecretBinding): Result<void, AppError> => {
  const hosts = validateHostRules(binding.hosts);
  if (!hosts.ok) return hosts;
  return validateExtraRequestHeaders(binding);
};

const insecureHostRules = (hosts: readonly SecretHostRule[]): readonly SecretHostRule[] => hosts.filter((rule) => rule.scheme === 'http');

type SecretBindingWarningReason = 'query_placement' | 'insecure_transport' | 'auto_policy';

export interface SecretBindingWarning {
  reason: SecretBindingWarningReason;
  message: string;
}

export const secretBindingWarnings = (
  binding: Pick<Secret, 'placement' | 'hosts' | 'approvalPolicy'>,
): readonly SecretBindingWarning[] => [
  ...(binding.placement.kind === 'query'
    ? [{ reason: 'query_placement' as const, message: "query placement: the value lands in the provider's URL logs" }]
    : []),
  ...insecureHostRules(binding.hosts).map((rule) => ({
    reason: 'insecure_transport' as const,
    message: `host ${rule.host}:${String(hostRulePort(rule))} uses http: the value travels without TLS`,
  })),
  ...(binding.approvalPolicy === 'auto'
    ? [
        {
          reason: 'auto_policy' as const,
          message: 'approval policy auto: an auto credential issued with allowHighRiskAuto runs calls without owner approval',
        },
      ]
    : []),
];

export interface SecretHealthCounts {
  insecureTransportRules: number;
  queryPlacements: number;
  overdueGraceVersions: number;
}

interface SecretHealthSubject {
  secret: Pick<Secret, 'placement' | 'hosts' | 'revokedAt'>;
  versions: readonly Pick<SecretVersion, 'supersededAt' | 'usableUntil' | 'destroyedAt'>[];
}

const graceOverdue = (version: SecretHealthSubject['versions'][number], nowMs: number): boolean =>
  version.supersededAt !== null && version.destroyedAt === null && version.usableUntil !== null && Date.parse(version.usableUntil) <= nowMs;

export const secretHealthCounts = (states: readonly SecretHealthSubject[], nowIso: string): SecretHealthCounts => {
  const live = states.filter((state) => state.secret.revokedAt === null);
  const nowMs = Date.parse(nowIso);
  return {
    insecureTransportRules: live.reduce((sum, state) => sum + insecureHostRules(state.secret.hosts).length, 0),
    queryPlacements: live.filter((state) => state.secret.placement.kind === 'query').length,
    overdueGraceVersions: states.reduce((sum, state) => sum + state.versions.filter((version) => graceOverdue(version, nowMs)).length, 0),
  };
};
