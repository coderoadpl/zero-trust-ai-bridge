import { describe, expect, it } from 'vitest';

import { SERVER_ENV_KEYS, serverEnvSchema } from './config.js';

const masterKey = Buffer.alloc(32).toString('base64');

describe('serverEnvSchema', () => {
  it('defaults to a loopback server on the embedded database when key material is present', () => {
    expect(serverEnvSchema.parse({ ZTAB_MASTER_KEY: masterKey })).toMatchObject({
      APP_COMMIT_SHA: 'local',
      ZTAB_DB_PATH: './data',
      ZTAB_DB_DRIVER: 'pglite',
      ZTAB_DRIVE_ADAPTER: 'real',
      ZTAB_DRIVE_ENABLE_DOC_REPLACE: false,
      ZTAB_HOST: '127.0.0.1',
      ZTAB_GLOBAL_REQUESTS_PER_MINUTE: 3000,
      ZTAB_GLOBAL_OWNER_REQUESTS_PER_MINUTE: 120,
      ZTAB_KILL_SWITCH: 'off',
      ZTAB_MASTER_KEY: masterKey,
      ZTAB_PORT: 47_310,
      ZTAB_DRIVE_MAX_CONTENT_BYTES: 5_242_880,
      ZTAB_DRIVE_PREVIEW_MAX_CHARS: 20_000,
      ZTAB_PROJECT_TTL_HOURS: 72,
      ZTAB_CONTAINMENT_MEMO_SECONDS: 30,
      ZTAB_CONTAINMENT_MAX_DEPTH: 32,
      ZTAB_SESSION_IDLE_MINUTES: 30,
      ZTAB_SESSION_ABSOLUTE_HOURS: 12,
      WEB_DIST_DIR: 'dist/web',
    });
  });

  it('only enables bearer authentication for WebSocket upgrades by explicit opt-in', () => {
    const base = { ZTAB_MASTER_KEY: masterKey };
    expect(serverEnvSchema.parse(base).ZTAB_WS_AGENT_AUTH).toBe('device-proof');
    expect(serverEnvSchema.parse({ ...base, ZTAB_WS_AGENT_AUTH: '' }).ZTAB_WS_AGENT_AUTH).toBe('device-proof');
    expect(serverEnvSchema.parse({ ...base, ZTAB_WS_AGENT_AUTH: 'bearer' }).ZTAB_WS_AGENT_AUTH).toBe('bearer');
    expect(serverEnvSchema.safeParse({ ...base, ZTAB_WS_AGENT_AUTH: 'off' }).success).toBe(false);
  });

  const splitListeners = [
    { name: 'agent', host: '0.0.0.0', port: 47310, roles: ['agent'] },
    { name: 'owner', host: '127.0.0.1', port: 47311, roles: ['owner'] },
  ];

  it('selects the fixed split listeners only when configured', () => {
    expect(serverEnvSchema.parse({ ZTAB_MASTER_KEY: masterKey }).ZTAB_LISTENERS).toBeUndefined();
    expect(serverEnvSchema.parse({ ZTAB_MASTER_KEY: masterKey, ZTAB_LISTENERS: JSON.stringify(splitListeners) }).ZTAB_LISTENERS)
      .toEqual(splitListeners);
  });

  it.each(['0.0.0.0', '::', '192.0.2.1', 'localhost'])('refuses owner bind address %s in split mode', (host) => {
    const listeners = [splitListeners[0], { ...splitListeners[1], host }];
    expect(serverEnvSchema.safeParse({ ZTAB_MASTER_KEY: masterKey, ZTAB_LISTENERS: JSON.stringify(listeners) }).success).toBe(false);
  });

  it('refuses remote owner access and malformed listener configuration in split mode', () => {
    const base = { ZTAB_MASTER_KEY: masterKey, ZTAB_LISTENERS: JSON.stringify(splitListeners) };
    expect(serverEnvSchema.safeParse({ ...base, ZTAB_LISTENERS: '{' }).success).toBe(false);
    expect(serverEnvSchema.safeParse({ ...base, ZTAB_OWNER_ALLOW_REMOTE: 'true', ZTAB_OWNER_PEER_ALLOWLIST: '192.0.2.0/24' }).success).toBe(false);
  });

  it('defaults backup retention to three and the backup interval to six hours', () => {
    expect(serverEnvSchema.parse({ ZTAB_MASTER_KEY: masterKey })).toMatchObject({ ZTAB_BACKUP_INTERVAL_HOURS: 6, ZTAB_BACKUP_KEEP: 3 });
    expect(serverEnvSchema.parse({ ZTAB_MASTER_KEY: masterKey, ZTAB_BACKUP_INTERVAL_HOURS: '12', ZTAB_BACKUP_KEEP: '5' }))
      .toMatchObject({ ZTAB_BACKUP_INTERVAL_HOURS: 12, ZTAB_BACKUP_KEEP: 5 });
    expect(serverEnvSchema.safeParse({ ZTAB_MASTER_KEY: masterKey, ZTAB_BACKUP_INTERVAL_HOURS: '597' }).success).toBe(false);
    expect(serverEnvSchema.safeParse({ ZTAB_MASTER_KEY: masterKey, ZTAB_BACKUP_KEEP: '0' }).success).toBe(false);
  });

  it('serves at the origin root unless a public base path is set', () => {
    expect(serverEnvSchema.parse({ ZTAB_MASTER_KEY: masterKey }).ZTAB_PUBLIC_BASE_PATH).toBe('');
    expect(serverEnvSchema.parse({ ZTAB_MASTER_KEY: masterKey, ZTAB_PUBLIC_BASE_PATH: '' }).ZTAB_PUBLIC_BASE_PATH).toBe('');
    expect(serverEnvSchema.parse({ ZTAB_MASTER_KEY: masterKey, ZTAB_PUBLIC_BASE_PATH: '/ztab' }).ZTAB_PUBLIC_BASE_PATH).toBe('/ztab');
    expect(serverEnvSchema.parse({ ZTAB_MASTER_KEY: masterKey, ZTAB_PUBLIC_BASE_PATH: '/apps/ztab-2' }).ZTAB_PUBLIC_BASE_PATH).toBe(
      '/apps/ztab-2',
    );
  });

  it.each(['/', 'ztab', '/ztab/', '/Ztab', '/zt_ab', '//ztab'])('refuses ZTAB_PUBLIC_BASE_PATH=%j', (value) => {
    expect(serverEnvSchema.safeParse({ ZTAB_MASTER_KEY: masterKey, ZTAB_PUBLIC_BASE_PATH: value }).success).toBe(false);
  });

  it('requires encryption key material', () => {
    expect(serverEnvSchema.safeParse({}).success).toBe(false);
  });

  it('coerces ZTAB_PORT and accepts an explicit bind host with the remote owner override', () => {
    expect(
      serverEnvSchema.parse({
        ZTAB_MASTER_KEY: masterKey,
        ZTAB_PORT: '1234',
        ZTAB_HOST: '0.0.0.0',
        ZTAB_OWNER_ALLOW_REMOTE: 'true',
        ZTAB_OWNER_PEER_ALLOWLIST: '100.64.0.0/10',
      }),
    ).toMatchObject({
      ZTAB_PORT: 1234,
      ZTAB_HOST: '0.0.0.0',
      ZTAB_OWNER_ALLOW_REMOTE: true,
    });
  });

  it('refuses a non-loopback bind host without the remote owner override', () => {
    expect(serverEnvSchema.safeParse({ ZTAB_MASTER_KEY: masterKey, ZTAB_HOST: '0.0.0.0' }).success).toBe(false);
  });

  it.each(['false', '0', 'no', 'off'])('treats ZTAB_OWNER_ALLOW_REMOTE=%s as not an override', (value) => {
    expect(
      serverEnvSchema.safeParse({ ZTAB_MASTER_KEY: masterKey, ZTAB_HOST: '0.0.0.0', ZTAB_OWNER_ALLOW_REMOTE: value })
        .success,
    ).toBe(false);
  });

  it('accepts only the literal true as the remote owner override', () => {
    expect(
      serverEnvSchema.parse({ ZTAB_MASTER_KEY: masterKey, ZTAB_OWNER_ALLOW_REMOTE: 'false' }).ZTAB_OWNER_ALLOW_REMOTE,
    ).toBe(false);
    expect(
      serverEnvSchema.parse({
        ZTAB_MASTER_KEY: masterKey,
        ZTAB_HOST: '0.0.0.0',
        ZTAB_OWNER_ALLOW_REMOTE: 'true',
        ZTAB_OWNER_PEER_ALLOWLIST: '100.64.0.0/10',
      })
        .ZTAB_OWNER_ALLOW_REMOTE,
    ).toBe(true);
  });

  it('ignores unprefixed server variables', () => {
    expect(
      serverEnvSchema.parse({ ZTAB_MASTER_KEY: masterKey, PORT: '1234', HOST: '0.0.0.0', DATA_DIR: '/tmp/ztab' }),
    ).toMatchObject({
      ZTAB_PORT: 47_310,
      ZTAB_HOST: '127.0.0.1',
      ZTAB_DB_PATH: './data',
    });
  });

  it('moves the migration ledger only for the postgres driver', () => {
    const postgres = { ZTAB_MASTER_KEY: masterKey, ZTAB_DB_DRIVER: 'postgres', DATABASE_URL: 'postgres://127.0.0.1:5432/ztab' };
    expect(serverEnvSchema.parse(postgres).ZTAB_DB_MIGRATIONS_SCHEMA).toBe('drizzle');
    expect(serverEnvSchema.parse({ ...postgres, ZTAB_DB_MIGRATIONS_SCHEMA: 'public' }).ZTAB_DB_MIGRATIONS_SCHEMA).toBe('public');
    expect(serverEnvSchema.safeParse({ ...postgres, ZTAB_DB_MIGRATIONS_SCHEMA: 'public"; drop' }).success).toBe(false);
    expect(serverEnvSchema.safeParse({ ZTAB_MASTER_KEY: masterKey, ZTAB_DB_MIGRATIONS_SCHEMA: 'public' }).success).toBe(false);
  });

  it('treats a blank value as unset', () => {
    expect(serverEnvSchema.parse({ ZTAB_MASTER_KEY: masterKey, ZTAB_DB_PATH: '', ZTAB_DB_DRIVER: '' })).toMatchObject({
      ZTAB_DB_PATH: './data',
      ZTAB_DB_DRIVER: 'pglite',
    });
  });

  it('requires DATABASE_URL for the postgres driver', () => {
    expect(serverEnvSchema.safeParse({ ZTAB_MASTER_KEY: masterKey, ZTAB_DB_DRIVER: 'postgres' }).success).toBe(false);
    expect(
      serverEnvSchema.safeParse({
        ZTAB_MASTER_KEY: masterKey,
        ZTAB_DB_DRIVER: 'postgres',
        DATABASE_URL: 'postgres://ztab@localhost/ztab',
      }).success,
    ).toBe(true);
  });

  it('accepts the fake Drive state file only with the fake Drive adapter', () => {
    expect(
      serverEnvSchema.safeParse({ ZTAB_MASTER_KEY: masterKey, ZTAB_FAKE_DRIVE_STATE_FILE: '/tmp/drive-state.json' })
        .success,
    ).toBe(false);
    expect(
      serverEnvSchema.parse({
        ZTAB_MASTER_KEY: masterKey,
        ZTAB_DRIVE_ADAPTER: 'fake',
        ZTAB_FAKE_DRIVE_STATE_FILE: '/tmp/drive-state.json',
      }),
    ).toMatchObject({
      ZTAB_DRIVE_ADAPTER: 'fake',
      ZTAB_FAKE_DRIVE_STATE_FILE: '/tmp/drive-state.json',
    });
  });

  it('defaults the egress adapter settings and accepts the fake HTTP state file only with the fake adapter', () => {
    expect(serverEnvSchema.parse({ ZTAB_MASTER_KEY: masterKey })).toMatchObject({
      ZTAB_HTTP_ADAPTER: 'real',
      ZTAB_HTTP_CONNECT_TIMEOUT_MS: 5000,
      ZTAB_HTTP_TIMEOUT_MS: 30_000,
      ZTAB_HTTP_MAX_REQUEST_BYTES: 262_144,
      ZTAB_HTTP_MAX_RESPONSE_BYTES: 2_097_152,
      ZTAB_HTTP_PREVIEW_MAX_CHARS: 20_000,
    });
    expect(serverEnvSchema.parse({ ZTAB_MASTER_KEY: masterKey, ZTAB_HTTP_PREVIEW_MAX_CHARS: '64' }).ZTAB_HTTP_PREVIEW_MAX_CHARS).toBe(64);
    expect(serverEnvSchema.safeParse({ ZTAB_MASTER_KEY: masterKey, ZTAB_HTTP_PREVIEW_MAX_CHARS: '0' }).success).toBe(false);
    expect(serverEnvSchema.safeParse({ ZTAB_MASTER_KEY: masterKey, ZTAB_FAKE_HTTP_STATE_FILE: '/tmp/http-state.json' })).toMatchObject({
      success: false,
      error: { issues: [{ path: ['ZTAB_FAKE_HTTP_STATE_FILE'] }] },
    });
    expect(
      serverEnvSchema.parse({ ZTAB_MASTER_KEY: masterKey, ZTAB_HTTP_ADAPTER: 'fake', ZTAB_FAKE_HTTP_STATE_FILE: '/tmp/http-state.json' }),
    ).toMatchObject({ ZTAB_HTTP_ADAPTER: 'fake', ZTAB_FAKE_HTTP_STATE_FILE: '/tmp/http-state.json' });
    expect(serverEnvSchema.safeParse({ ZTAB_MASTER_KEY: masterKey, ZTAB_HTTP_USER_AGENT: 'agent\r\nX-Evil: 1' }).success).toBe(false);
  });

  it('has no key that could relax the egress address policy, TLS verification, redirects, proxies or wildcard hosts', () => {
    const egressKeys = SERVER_ENV_KEYS.filter((key) => /HTTP|EGRESS|SECRET/u.test(key));

    expect(egressKeys.sort()).toEqual([
      'GOOGLE_CLIENT_SECRET',
      'ZTAB_FAKE_HTTP_CALL_LOG',
      'ZTAB_FAKE_HTTP_STATE_FILE',
      'ZTAB_HTTP_ADAPTER',
      'ZTAB_HTTP_CONNECT_TIMEOUT_MS',
      'ZTAB_HTTP_MAX_REQUEST_BYTES',
      'ZTAB_HTTP_MAX_RESPONSE_BYTES',
      'ZTAB_HTTP_PREVIEW_MAX_CHARS',
      'ZTAB_HTTP_TIMEOUT_MS',
      'ZTAB_HTTP_USER_AGENT',
      'ZTAB_NOTIFY_WEBHOOK_SECRET_FILE',
      'ZTAB_SECRET_DEFAULT_CALLS_PER_DAY',
      'ZTAB_SECRET_DEFAULT_CALLS_PER_MINUTE',
      'ZTAB_SECRET_MAX_GRACE_HOURS',
    ]);
    expect(SERVER_ENV_KEYS.filter((key) => /PRIVATE|ADDRESS|CIDR_ALLOW|TLS|CA_|CERT|INSECURE|REDIRECT|PROXY|WILDCARD|RESOLVER|DNS/u.test(key))).toEqual([]);
  });

  it('defaults the sweep interval to an hour whenever it is unset, whatever the retention setting', () => {
    expect(serverEnvSchema.parse({ ZTAB_MASTER_KEY: masterKey }).ZTAB_SWEEP_INTERVAL_SECONDS).toBe(3600);
    expect(serverEnvSchema.parse({ ZTAB_MASTER_KEY: masterKey, ZTAB_SWEEP_INTERVAL_SECONDS: '' }).ZTAB_SWEEP_INTERVAL_SECONDS).toBe(3600);
    expect(serverEnvSchema.parse({ ZTAB_MASTER_KEY: masterKey, ZTAB_LEDGER_RETENTION_DAYS: '30' })).toMatchObject({
      ZTAB_LEDGER_RETENTION_DAYS: 30,
      ZTAB_SWEEP_INTERVAL_SECONDS: 3600,
    });
    expect(
      serverEnvSchema.parse({
        ZTAB_MASTER_KEY: masterKey,
        ZTAB_LEDGER_RETENTION_DAYS: '30',
        ZTAB_SWEEP_INTERVAL_SECONDS: '120',
      }).ZTAB_SWEEP_INTERVAL_SECONDS,
    ).toBe(120);
  });

  it('bounds secret grace windows and defaults secret call budgets', () => {
    expect(serverEnvSchema.parse({ ZTAB_MASTER_KEY: masterKey })).toMatchObject({
      ZTAB_SECRET_MAX_GRACE_HOURS: 168,
      ZTAB_SECRET_DEFAULT_CALLS_PER_MINUTE: 60,
      ZTAB_SECRET_DEFAULT_CALLS_PER_DAY: 2000,
    });
    expect(
      serverEnvSchema.parse({
        ZTAB_MASTER_KEY: masterKey,
        ZTAB_SECRET_MAX_GRACE_HOURS: '2',
        ZTAB_SECRET_DEFAULT_CALLS_PER_MINUTE: '5',
        ZTAB_SECRET_DEFAULT_CALLS_PER_DAY: '50',
      }),
    ).toMatchObject({ ZTAB_SECRET_MAX_GRACE_HOURS: 2, ZTAB_SECRET_DEFAULT_CALLS_PER_MINUTE: 5, ZTAB_SECRET_DEFAULT_CALLS_PER_DAY: 50 });
    expect(serverEnvSchema.safeParse({ ZTAB_MASTER_KEY: masterKey, ZTAB_SECRET_DEFAULT_CALLS_PER_MINUTE: '0' }).success).toBe(false);
  });

  it('keeps notifications off by default and accepts only https or loopback http webhook URLs with a secret file', () => {
    const env = serverEnvSchema.parse({ ZTAB_MASTER_KEY: masterKey });
    expect(env.ZTAB_NOTIFY_WEBHOOK_URL).toBeUndefined();
    expect(env.ZTAB_NOTIFY_WEBHOOK_SECRET_FILE).toBeUndefined();
    const withUrl = (url: string, secretFile: string | null = '/etc/ztab/webhook-secret') =>
      serverEnvSchema.safeParse({
        ZTAB_MASTER_KEY: masterKey,
        ZTAB_NOTIFY_WEBHOOK_URL: url,
        ...(secretFile === null ? {} : { ZTAB_NOTIFY_WEBHOOK_SECRET_FILE: secretFile }),
      });
    for (const url of [
      'https://hooks.example.com/ztab',
      'http://127.0.0.1:47555/hook',
      'http://127.10.0.3/hook',
      'http://localhost:9000/hook',
      'http://[::1]:47555/hook',
    ]) {
      expect(withUrl(url).success, url).toBe(true);
    }
    for (const url of ['http://hooks.example.com/ztab', 'http://192.168.1.10/hook', 'http://127.example.com/hook', 'ftp://127.0.0.1/hook']) {
      const parsed = withUrl(url);
      expect(parsed.success, url).toBe(false);
      if (parsed.success) throw new Error(`expected ${url} to be refused`);
      expect(parsed.error.issues.map((issue) => issue.path.join('.'))).toContain('ZTAB_NOTIFY_WEBHOOK_URL');
    }
    const missingSecret = withUrl('https://hooks.example.com/ztab', null);
    expect(missingSecret.success).toBe(false);
    if (missingSecret.success) throw new Error('expected a missing secret file to be refused');
    expect(missingSecret.error.issues.map((issue) => issue.path.join('.'))).toContain('ZTAB_NOTIFY_WEBHOOK_SECRET_FILE');
  });

  it('keeps the broker off by default and requires a caller token file when ZTAB_BROKER_URL is set', () => {
    const env = serverEnvSchema.parse({ ZTAB_MASTER_KEY: masterKey });
    expect(env.ZTAB_BROKER_URL).toBeUndefined();
    expect(env.ZTAB_BROKER_TOKEN_FILE).toBeUndefined();
    const withBroker = { ZTAB_MASTER_KEY: masterKey, ZTAB_BROKER_URL: 'http://127.0.0.1:47320' };
    expect(serverEnvSchema.parse({ ...withBroker, ZTAB_BROKER_TOKEN_FILE: '/run/ztab/broker-caller-token' })).toMatchObject({
      ZTAB_BROKER_TOKEN_FILE: '/run/ztab/broker-caller-token',
    });
    for (const missing of [withBroker, { ...withBroker, ZTAB_BROKER_TOKEN_FILE: '' }]) {
      const parsed = serverEnvSchema.safeParse(missing);
      expect(parsed.success).toBe(false);
      if (parsed.success) throw new Error('expected a missing broker token file to be refused');
      expect(parsed.error.issues.map((issue) => issue.path.join('.'))).toContain('ZTAB_BROKER_TOKEN_FILE');
    }
  });

  it('requires remote owner mode to name a non-loopback peer allowlist', () => {
    const parsed = serverEnvSchema.safeParse({
      ZTAB_MASTER_KEY: masterKey,
      ZTAB_HOST: '0.0.0.0',
      ZTAB_OWNER_ALLOW_REMOTE: 'true',
      ZTAB_OWNER_PEER_ALLOWLIST: '127.0.0.0/8,::1/128',
    });

    expect(parsed.success).toBe(false);
    if (parsed.success) throw new Error('expected remote owner allowlist validation to fail');
    expect(parsed.error.issues.map((issue) => issue.path.join('.'))).toContain('ZTAB_OWNER_PEER_ALLOWLIST');
  });
});
