import { z } from 'zod';

import {
  DEFAULT_API_PORT,
  DEFAULT_DRIVE_MAX_CONTENT_BYTES,
  DEFAULT_DRIVE_PREVIEW_MAX_CHARS,
  OWNER_LISTENER_HOST,
  OWNER_LISTENER_PORT,
  publicBasePathSchema,
} from '#core/contract/index.js';
import type { EventStreamLimits, ReleaseLifecycleLimits, ReleaseLimits } from '#core/domain/index.js';

const emptyToUndefined = (value: unknown): unknown => (value === '' ? undefined : value);
const booleanString = z.enum(['true', 'false']).default('false').transform((value) => value === 'true');
const defaultOwnerPeerAllowlist = '127.0.0.0/8,::1/128';
const listFromCsv = (value: string): readonly string[] =>
  value.split(',').map((entry) => entry.trim()).filter((entry) => entry.length > 0);
const hasNonLoopbackCidr = (value: string): boolean =>
  listFromCsv(value).some((entry) => entry !== '127.0.0.0/8' && entry !== '::1/128');
const loopbackHostname = (hostname: string): boolean =>
  hostname === 'localhost' || hostname === '[::1]' || /^127(?:\.\d{1,3}){3}$/u.test(hostname);
const notificationUrlAllowed = (value: string): boolean => {
  const url = new URL(value);
  return url.protocol === 'https:' || (url.protocol === 'http:' && loopbackHostname(url.hostname));
};

const DEFAULT_MIGRATIONS_SCHEMA = 'drizzle';
const EVENTS_DEFAULT_HEARTBEAT_SECONDS = 15;
const EVENTS_DEFAULT_IDLE_SECONDS = 300;
const EVENTS_DEFAULT_MAX_PER_CREDENTIAL = 4;
const EVENTS_DEFAULT_MAX_STREAMS = 64;

type EventStreamEnvKeys = 'ZTAB_EVENTS_HEARTBEAT_SECONDS' | 'ZTAB_EVENTS_IDLE_SECONDS' | 'ZTAB_EVENTS_MAX_PER_CREDENTIAL' | 'ZTAB_EVENTS_MAX_STREAMS';

export const eventStreamLimitsFrom = (env: Partial<Record<EventStreamEnvKeys, number | undefined>>): EventStreamLimits => ({
  heartbeatSeconds: env.ZTAB_EVENTS_HEARTBEAT_SECONDS ?? EVENTS_DEFAULT_HEARTBEAT_SECONDS,
  idleSeconds: env.ZTAB_EVENTS_IDLE_SECONDS ?? EVENTS_DEFAULT_IDLE_SECONDS,
  maxPerCredential: env.ZTAB_EVENTS_MAX_PER_CREDENTIAL ?? EVENTS_DEFAULT_MAX_PER_CREDENTIAL,
  maxStreams: env.ZTAB_EVENTS_MAX_STREAMS ?? EVENTS_DEFAULT_MAX_STREAMS,
});

export const eventsSwitchOn = (env: Partial<Record<'ZTAB_EVENTS', 'true' | 'false' | undefined>>): boolean => env.ZTAB_EVENTS !== 'false';

const splitListenersSchema = z.tuple([
  z.strictObject({ name: z.literal('agent'), host: z.literal('0.0.0.0'), port: z.literal(DEFAULT_API_PORT), roles: z.tuple([z.literal('agent')]) }),
  z.strictObject({ name: z.literal('owner'), host: z.literal(OWNER_LISTENER_HOST), port: z.literal(OWNER_LISTENER_PORT), roles: z.tuple([z.literal('owner')]) }),
]);

const splitListenersEnvSchema = z.preprocess(emptyToUndefined, z.string().transform((value, ctx) => {
  try {
    const decoded: unknown = JSON.parse(value);
    return decoded;
  } catch {
    ctx.addIssue({ code: 'custom', message: 'ZTAB_LISTENERS must be valid JSON' });
    return z.NEVER;
  }
}).pipe(splitListenersSchema).optional());

const serverEnvObjectSchema = z
  .object({
    APP_COMMIT_SHA: z.preprocess(emptyToUndefined, z.string().min(1).default('local')),
    DATABASE_URL: z.preprocess(emptyToUndefined, z.url().optional()),
    ZTAB_DB_DRIVER: z.preprocess(emptyToUndefined, z.enum(['pglite', 'postgres']).default('pglite')),
    ZTAB_DB_MIGRATIONS_SCHEMA: z.preprocess(emptyToUndefined, z.string().regex(/^[a-z_][a-z0-9_]{0,62}$/u).default(DEFAULT_MIGRATIONS_SCHEMA)),
    ZTAB_DB_PATH: z.preprocess(emptyToUndefined, z.string().min(1).default('./data')),
    ZTAB_GMAIL_ADAPTER: z.preprocess(emptyToUndefined, z.enum(['real', 'fake']).default('real')),
    ZTAB_FAKE_GMAIL_CALL_LOG: z.preprocess(emptyToUndefined, z.string().min(1).optional()),
    ZTAB_DRIVE_ADAPTER: z.preprocess(emptyToUndefined, z.enum(['real', 'fake']).default('real')),
    ZTAB_DRIVE_ENABLE_DOC_REPLACE: z.preprocess(emptyToUndefined, booleanString),
    ZTAB_FAKE_DRIVE_CALL_LOG: z.preprocess(emptyToUndefined, z.string().min(1).optional()),
    ZTAB_FAKE_DRIVE_STATE_FILE: z.preprocess(emptyToUndefined, z.string().min(1).optional()),
    ZTAB_BROKER_URL: z.preprocess(emptyToUndefined, z.url().refine((value) => {
      const url = new URL(value);
      return (url.protocol === "http:" || url.protocol === "https:") && url.href === `${url.origin}/`;
    }, "ZTAB_BROKER_URL must be an HTTP origin").optional()),
    ZTAB_BROKER_TOKEN_FILE: z.preprocess(emptyToUndefined, z.string().min(1).optional()),
    ZTAB_HTTP_ADAPTER: z.preprocess(emptyToUndefined, z.enum(['real', 'fake']).default('real')),
    ZTAB_FAKE_HTTP_CALL_LOG: z.preprocess(emptyToUndefined, z.string().min(1).optional()),
    ZTAB_FAKE_HTTP_STATE_FILE: z.preprocess(emptyToUndefined, z.string().min(1).optional()),
    ZTAB_HTTP_CONNECT_TIMEOUT_MS: z.preprocess(emptyToUndefined, z.coerce.number().int().positive().default(5000)),
    ZTAB_HTTP_TIMEOUT_MS: z.preprocess(emptyToUndefined, z.coerce.number().int().positive().default(30_000)),
    ZTAB_HTTP_MAX_REQUEST_BYTES: z.preprocess(emptyToUndefined, z.coerce.number().int().positive().default(262_144)),
    ZTAB_HTTP_MAX_RESPONSE_BYTES: z.preprocess(emptyToUndefined, z.coerce.number().int().positive().default(2_097_152)),
    ZTAB_HTTP_PREVIEW_MAX_CHARS: z.preprocess(emptyToUndefined, z.coerce.number().int().positive().default(20_000)),
    ZTAB_HTTP_USER_AGENT: z.preprocess(emptyToUndefined, z.string().min(1).max(256).regex(/^[\x20-\x7e]+$/u).optional()),
    ZTAB_WS_AGENT_AUTH: z.preprocess(emptyToUndefined, z.enum(['device-proof', 'bearer']).default('device-proof')),
    ZTAB_WS_MAX_FRAME_BYTES: z.preprocess(emptyToUndefined, z.coerce.number().int().min(1).max(2_147_483_647).default(1_048_576)),
    ZTAB_WS_MAX_PER_CREDENTIAL: z.preprocess(emptyToUndefined, z.coerce.number().int().min(1).max(2_147_483_647).default(4)),
    ZTAB_WS_MAX_SESSIONS: z.preprocess(emptyToUndefined, z.coerce.number().int().min(1).max(2_147_483_647).default(32)),
    ZTAB_WS_IDLE_TIMEOUT_MS: z.preprocess(emptyToUndefined, z.coerce.number().int().min(1).max(2_147_483_647).default(600_000)),
    ZTAB_WS_MAX_SESSION_MS: z.preprocess(emptyToUndefined, z.coerce.number().int().min(1).max(2_147_483_647).default(43_200_000)),
    ZTAB_WS_HANDSHAKE_TIMEOUT_MS: z.preprocess(emptyToUndefined, z.coerce.number().int().min(1).max(2_147_483_647).default(10_000)),
    ZTAB_LISTENERS: splitListenersEnvSchema,
    ZTAB_HOST: z.preprocess(emptyToUndefined, z.string().min(1).default('127.0.0.1')),
    ZTAB_OWNER_ALLOW_REMOTE: z.preprocess(emptyToUndefined, booleanString),
    ZTAB_OWNER_PEER_ALLOWLIST: z.preprocess(emptyToUndefined, z.string().min(1).default(defaultOwnerPeerAllowlist)),
    ZTAB_OWNER_SETUP_CODE_FILE: z.preprocess(emptyToUndefined, z.string().min(1).optional()),
    ZTAB_SESSION_IDLE_MINUTES: z.preprocess(emptyToUndefined, z.coerce.number().int().positive().default(30)),
    ZTAB_SESSION_ABSOLUTE_HOURS: z.preprocess(emptyToUndefined, z.coerce.number().int().positive().default(12)),
    ZTAB_PUBLIC_ORIGIN: z.preprocess(emptyToUndefined, z.url().optional()),
    ZTAB_PUBLIC_BASE_PATH: publicBasePathSchema.default(''),
    ZTAB_KILL_SWITCH: z.preprocess(emptyToUndefined, z.enum(['off', 'agent-writes', 'all', 'true']).default('off')),
    ZTAB_MASTER_KEY: z.preprocess(emptyToUndefined, z.base64()),
    ZTAB_AUDIT_ANCHOR_FILE: z.preprocess(emptyToUndefined, z.string().min(1).optional()),
    ZTAB_BACKUP_DIR: z.preprocess(emptyToUndefined, z.string().min(1).optional()),
    ZTAB_BACKUP_INTERVAL_HOURS: z.preprocess(emptyToUndefined, z.coerce.number().int().min(1).max(596).default(6)),
    ZTAB_BACKUP_KEEP: z.preprocess(emptyToUndefined, z.coerce.number().int().positive().default(3)),
    ZTAB_OAUTH_APP_STATUS: z.preprocess(emptyToUndefined, z.enum(['testing', 'production']).default('testing')),
    ZTAB_NOTIFY_WEBHOOK_URL: z.preprocess(emptyToUndefined, z.url().optional()),
    ZTAB_NOTIFY_WEBHOOK_SECRET_FILE: z.preprocess(emptyToUndefined, z.string().min(1).optional()),
    ZTAB_APPROVAL_TTL_MINUTES: z.preprocess(emptyToUndefined, z.coerce.number().int().positive().default(60)),
    ZTAB_GOOGLE_RETRY_ATTEMPTS: z.preprocess(emptyToUndefined, z.coerce.number().int().positive().default(3)),
    ZTAB_LEDGER_RETENTION_DAYS: z.preprocess(emptyToUndefined, z.coerce.number().int().nonnegative().default(0)),
    ZTAB_GLOBAL_REQUESTS_PER_MINUTE: z.preprocess(emptyToUndefined, z.coerce.number().int().positive().default(3000)),
    ZTAB_GLOBAL_OWNER_REQUESTS_PER_MINUTE: z.preprocess(emptyToUndefined, z.coerce.number().int().positive().default(120)),
    ZTAB_FAILED_AUTH_PER_MINUTE: z.preprocess(emptyToUndefined, z.coerce.number().int().positive().default(20)),
    ZTAB_MAX_ATTEMPTS: z.preprocess(emptyToUndefined, z.coerce.number().int().positive().default(3)),
    ZTAB_MAX_BATCH_ITEMS: z.preprocess(emptyToUndefined, z.coerce.number().int().positive().default(1000)),
    ZTAB_MAX_BODY_BYTES: z.preprocess(emptyToUndefined, z.coerce.number().int().positive().default(1_048_576)),
    ZTAB_DRIVE_MAX_CONTENT_BYTES: z.preprocess(
      emptyToUndefined,
      z.coerce.number().int().positive().default(DEFAULT_DRIVE_MAX_CONTENT_BYTES),
    ),
    ZTAB_DRIVE_PREVIEW_MAX_CHARS: z.preprocess(
      emptyToUndefined,
      z.coerce.number().int().positive().default(DEFAULT_DRIVE_PREVIEW_MAX_CHARS),
    ),
    ZTAB_PREVIEW_TTL_MINUTES: z.preprocess(emptyToUndefined, z.coerce.number().int().positive().default(15)),
    ZTAB_PROJECT_TTL_HOURS: z.preprocess(emptyToUndefined, z.coerce.number().int().positive().default(72)),
    ZTAB_CONTAINMENT_MEMO_SECONDS: z.preprocess(emptyToUndefined, z.coerce.number().int().positive().default(30)),
    ZTAB_CONTAINMENT_MAX_DEPTH: z.preprocess(emptyToUndefined, z.coerce.number().int().positive().default(32)),
    ZTAB_SWEEP_INTERVAL_SECONDS: z.preprocess(emptyToUndefined, z.coerce.number().int().positive().default(3600)),
    ZTAB_SECRET_MAX_GRACE_HOURS: z.preprocess(emptyToUndefined, z.coerce.number().int().nonnegative().default(168)),
    ZTAB_SECRET_DEFAULT_CALLS_PER_MINUTE: z.preprocess(emptyToUndefined, z.coerce.number().int().positive().default(60)),
    ZTAB_SECRET_DEFAULT_CALLS_PER_DAY: z.preprocess(emptyToUndefined, z.coerce.number().int().positive().default(2000)),
    ZTAB_RELEASE_ENABLED: z.preprocess(emptyToUndefined, z.enum(['true', 'false']).optional()),
    ZTAB_RELEASE_MAX_LEASE_SECONDS: z.preprocess(emptyToUndefined, z.coerce.number().int().min(60).optional()),
    ZTAB_RELEASE_DEFAULT_PER_DAY: z.preprocess(emptyToUndefined, z.coerce.number().int().positive().optional()),
    ZTAB_RELEASE_PENDING_SECONDS: z.preprocess(emptyToUndefined, z.coerce.number().int().min(10).max(86_400).optional()),
    ZTAB_RELEASE_COLLECT_SECONDS: z.preprocess(emptyToUndefined, z.coerce.number().int().min(10).max(3600).optional()),
    ZTAB_RELEASE_MAX_PENDING: z.preprocess(emptyToUndefined, z.coerce.number().int().positive().max(1000).optional()),
    ZTAB_EVENTS: z.preprocess(emptyToUndefined, z.enum(['true', 'false']).optional()),
    ZTAB_EVENTS_HEARTBEAT_SECONDS: z.preprocess(emptyToUndefined, z.coerce.number().int().min(5).max(60).optional()),
    ZTAB_EVENTS_IDLE_SECONDS: z.preprocess(emptyToUndefined, z.coerce.number().int().min(30).max(3600).optional()),
    ZTAB_EVENTS_MAX_PER_CREDENTIAL: z.preprocess(emptyToUndefined, z.coerce.number().int().min(1).max(32).optional()),
    ZTAB_EVENTS_MAX_STREAMS: z.preprocess(emptyToUndefined, z.coerce.number().int().min(1).max(1024).optional()),
    ZTAB_PORT: z.preprocess(
      emptyToUndefined,
      z.coerce.number().int().min(1).max(65_535).default(DEFAULT_API_PORT),
    ),
    GOOGLE_CLIENT_ID: z.preprocess(emptyToUndefined, z.string().min(1).optional()),
    GOOGLE_CLIENT_SECRET: z.preprocess(emptyToUndefined, z.string().min(1).optional()),
    WEB_DIST_DIR: z.preprocess(emptyToUndefined, z.string().min(1).default('dist/web')),
    CLI_DIST_DIR: z.preprocess(emptyToUndefined, z.string().min(1).optional()),
  })
  .strip();

export const SERVER_ENV_KEYS: readonly string[] = Object.keys(serverEnvObjectSchema.shape);

export const serverEnvSchema = serverEnvObjectSchema
  .refine((env) => env.ZTAB_DB_DRIVER === 'pglite' || env.DATABASE_URL !== undefined, {
    message: 'DATABASE_URL is required when ZTAB_DB_DRIVER=postgres',
    path: ['DATABASE_URL'],
  })
  .refine((env) => env.ZTAB_DB_DRIVER === 'postgres' || env.ZTAB_DB_MIGRATIONS_SCHEMA === DEFAULT_MIGRATIONS_SCHEMA, {
    message: 'ZTAB_DB_MIGRATIONS_SCHEMA is accepted only when ZTAB_DB_DRIVER=postgres',
    path: ['ZTAB_DB_MIGRATIONS_SCHEMA'],
  })
  .refine((env) => env.ZTAB_LISTENERS !== undefined || env.ZTAB_OWNER_ALLOW_REMOTE || ['127.0.0.1', '::1', 'localhost'].includes(env.ZTAB_HOST), {
    message: 'ZTAB_OWNER_ALLOW_REMOTE=true is required when ZTAB_HOST is not loopback',
    path: ['ZTAB_OWNER_ALLOW_REMOTE'],
  })
  .refine((env) => env.ZTAB_LISTENERS === undefined || !env.ZTAB_OWNER_ALLOW_REMOTE, {
    message: 'ZTAB_OWNER_ALLOW_REMOTE is not allowed with split listeners',
    path: ['ZTAB_OWNER_ALLOW_REMOTE'],
  })
  .refine((env) => !env.ZTAB_OWNER_ALLOW_REMOTE || hasNonLoopbackCidr(env.ZTAB_OWNER_PEER_ALLOWLIST), {
    message: 'ZTAB_OWNER_ALLOW_REMOTE=true requires ZTAB_OWNER_PEER_ALLOWLIST to include a non-loopback CIDR',
    path: ['ZTAB_OWNER_PEER_ALLOWLIST'],
  })
  .refine((env) => env.ZTAB_FAKE_DRIVE_STATE_FILE === undefined || env.ZTAB_DRIVE_ADAPTER === 'fake', {
    message: 'ZTAB_FAKE_DRIVE_STATE_FILE is accepted only when ZTAB_DRIVE_ADAPTER=fake',
    path: ['ZTAB_FAKE_DRIVE_STATE_FILE'],
  })
  .refine((env) => env.ZTAB_FAKE_HTTP_STATE_FILE === undefined || env.ZTAB_HTTP_ADAPTER === 'fake', {
    message: 'ZTAB_FAKE_HTTP_STATE_FILE is accepted only when ZTAB_HTTP_ADAPTER=fake',
    path: ['ZTAB_FAKE_HTTP_STATE_FILE'],
  })
  .refine((env) => env.ZTAB_NOTIFY_WEBHOOK_URL === undefined || notificationUrlAllowed(env.ZTAB_NOTIFY_WEBHOOK_URL), {
    message: 'ZTAB_NOTIFY_WEBHOOK_URL must be https://, or http:// to a loopback host',
    path: ['ZTAB_NOTIFY_WEBHOOK_URL'],
  })
  .refine((env) => env.ZTAB_NOTIFY_WEBHOOK_URL === undefined || env.ZTAB_NOTIFY_WEBHOOK_SECRET_FILE !== undefined, {
    message: 'ZTAB_NOTIFY_WEBHOOK_SECRET_FILE is required when ZTAB_NOTIFY_WEBHOOK_URL is set',
    path: ['ZTAB_NOTIFY_WEBHOOK_SECRET_FILE'],
  })
  .refine((env) => env.ZTAB_BROKER_URL === undefined || env.ZTAB_BROKER_TOKEN_FILE !== undefined, {
    message: 'ZTAB_BROKER_TOKEN_FILE is required when ZTAB_BROKER_URL is set',
    path: ['ZTAB_BROKER_TOKEN_FILE'],
  })
  .refine((env) => eventStreamLimitsFrom(env).idleSeconds >= 2 * eventStreamLimitsFrom(env).heartbeatSeconds, {
    message: 'ZTAB_EVENTS_IDLE_SECONDS must be at least twice ZTAB_EVENTS_HEARTBEAT_SECONDS',
    path: ['ZTAB_EVENTS_IDLE_SECONDS'],
  })
  .transform((env) => ({
    ...env,
    ZTAB_OWNER_SETUP_CODE_FILE: env.ZTAB_OWNER_SETUP_CODE_FILE ?? `${env.ZTAB_DB_PATH}/owner-setup-code`,
  }));

export type ServerEnv = z.output<typeof serverEnvSchema>;

export const cliDistDirFrom = (env: Partial<Pick<ServerEnv, 'CLI_DIST_DIR'>>): string => env.CLI_DIST_DIR ?? 'dist/cli';

export const releaseSwitchOn = (env: Pick<ServerEnv, 'ZTAB_RELEASE_ENABLED'>): boolean => env.ZTAB_RELEASE_ENABLED === 'true';

const RELEASE_DEFAULT_MAX_LEASE_SECONDS = 28_800;
const RELEASE_DEFAULT_RELEASES_PER_DAY = 500;

export const releaseLimitsFrom = (env: Partial<Pick<ServerEnv, 'ZTAB_RELEASE_MAX_LEASE_SECONDS' | 'ZTAB_RELEASE_DEFAULT_PER_DAY'>>): ReleaseLimits => ({
  maxLeaseSeconds: env.ZTAB_RELEASE_MAX_LEASE_SECONDS ?? RELEASE_DEFAULT_MAX_LEASE_SECONDS,
  defaultPerDay: env.ZTAB_RELEASE_DEFAULT_PER_DAY ?? RELEASE_DEFAULT_RELEASES_PER_DAY,
});

const RELEASE_DEFAULT_PENDING_SECONDS = 600;
const RELEASE_DEFAULT_COLLECT_SECONDS = 120;
const RELEASE_DEFAULT_MAX_PENDING = 5;

export const releaseLifecycleLimitsFrom = (
  env: Partial<Pick<ServerEnv, 'ZTAB_RELEASE_PENDING_SECONDS' | 'ZTAB_RELEASE_COLLECT_SECONDS' | 'ZTAB_RELEASE_MAX_PENDING'>>,
): ReleaseLifecycleLimits => ({
  pendingSeconds: env.ZTAB_RELEASE_PENDING_SECONDS ?? RELEASE_DEFAULT_PENDING_SECONDS,
  collectSeconds: env.ZTAB_RELEASE_COLLECT_SECONDS ?? RELEASE_DEFAULT_COLLECT_SECONDS,
  maxPending: env.ZTAB_RELEASE_MAX_PENDING ?? RELEASE_DEFAULT_MAX_PENDING,
});
