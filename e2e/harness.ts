import { spawn, type ChildProcess } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';

import { serve, type ServerType } from '@hono/node-server';
import type { SQL } from 'drizzle-orm';
import { z } from 'zod';

import { createAesGcmEncryptor } from '#adapters/crypto/encryptor.js';
import { sha256Hasher } from '#adapters/crypto/hasher.js';
import { createDb } from '#adapters/db/client.js';
import { migrate } from '#adapters/db/migrate.js';
import { createFakeDriveProvider, type FakeDriveProvider } from '#adapters/google/fake/drive.js';
import { createFakeGmailProvider, type FakeGmailProvider } from '#adapters/google/fake/gmail.js';
import { createFakeGoogleAuth, type FakeGoogleAuth } from '#adapters/google/fake/oauth.js';
import { createApiClient } from '#core/client/index.js';
import { looseEnvelopeSchema, type Envelope } from '#core/contract/index.js';
import type { AppError, AuditAction, Result } from '#core/domain/index.js';
import { serverEnvSchema, type AuditEventPlaintext, type AuditVerifyHead, type ServerEnv } from '#core/server/index.js';

import { buildApp } from '../apps/server/src/app.js';
import { compose, type AppDeps } from '../apps/server/src/composition.js';
import { restore } from '../apps/server/src/restore.js';

export type ApiClient = ReturnType<typeof createApiClient>;

export interface CliOutput {
  code: number;
  stdout: string;
  stderr: string;
}

export interface CliRun extends CliOutput {
  envelope: Envelope<unknown>;
}

export interface CliSession {
  child: ChildProcess;
  waitForStderr: (pattern: RegExp) => Promise<RegExpMatchArray>;
  done: Promise<CliRun>;
}

export interface BridgeOptions {
  cliDistDir?: string;
  killSwitch?: ServerEnv['ZTAB_KILL_SWITCH'];
  previewTtlMinutes?: number;
  failedAuthPerMinute?: number;
  driveMaxContentBytes?: number;
  globalRequestsPerMinute?: number;
  ownerGlobalRequestsPerMinute?: number;
  notifyWebhookUrl?: string;
  notifyWebhookSecretFile?: string;
  backupDir?: string;
  auditAnchorFile?: string;
  fakeHttpStateFile?: string;
  releaseEnabled?: boolean;
}

const repoRoot = fileURLToPath(new URL('..', import.meta.url));
const cliEntry = fileURLToPath(new URL('../apps/cli/src/main.ts', import.meta.url));
const tsxBin = fileURLToPath(new URL('../node_modules/.bin/tsx', import.meta.url));
const ztabBin = fileURLToPath(new URL('../apps/cli/bin/ztab', import.meta.url));

const masterKey = Buffer.alloc(32, 7).toString('base64');

const gmailScopes = [
  'https://www.googleapis.com/auth/gmail.readonly',
  'https://www.googleapis.com/auth/gmail.modify',
  'https://www.googleapis.com/auth/gmail.send',
  'https://www.googleapis.com/auth/drive',
];

export const unwrap = <T>(result: Result<T, AppError>): T => {
  if (!result.ok) throw new Error(`Expected ok, got ${result.error.code}: ${result.error.message}`);
  return result.value;
};

export const failure = <T>(result: Result<T, AppError>): AppError => {
  if (result.ok) throw new Error('Expected an error result');
  return result.error;
};

export const envelopeError = (run: CliRun): AppError => {
  if (run.envelope.ok) throw new Error(`Expected an error envelope, got ${run.stdout}`);
  return run.envelope.error;
};

export const envelopeData = (run: CliRun): unknown => {
  if (!run.envelope.ok) throw new Error(`Expected an ok envelope, got ${run.envelope.error.code}`);
  return run.envelope.data;
};

const recordSchema = z.record(z.string(), z.unknown());

export const payloadOf = (event: AuditEventPlaintext): Record<string, unknown> => {
  const parsed = recordSchema.safeParse(event.payload);
  return parsed.success ? parsed.data : {};
};

const envFor = (dataDir: string, options: BridgeOptions, port: number): ServerEnv =>
  serverEnvSchema.parse({
    ZTAB_MASTER_KEY: masterKey,
    ZTAB_PORT: port,
    ZTAB_DB_PATH: dataDir,
    ZTAB_DB_DRIVER: 'pglite',
    APP_COMMIT_SHA: 'e2e',
    ...(options.cliDistDir === undefined ? {} : { CLI_DIST_DIR: options.cliDistDir }),
    ZTAB_DRIVE_ADAPTER: 'fake',
    ZTAB_HTTP_ADAPTER: 'fake',
    ...(options.fakeHttpStateFile === undefined ? {} : { ZTAB_FAKE_HTTP_STATE_FILE: options.fakeHttpStateFile }),
    ZTAB_KILL_SWITCH: options.killSwitch ?? 'off',
    ...(options.previewTtlMinutes === undefined ? {} : { ZTAB_PREVIEW_TTL_MINUTES: options.previewTtlMinutes }),
    ...(options.failedAuthPerMinute === undefined ? {} : { ZTAB_FAILED_AUTH_PER_MINUTE: options.failedAuthPerMinute }),
    ...(options.driveMaxContentBytes === undefined ? {} : { ZTAB_DRIVE_MAX_CONTENT_BYTES: options.driveMaxContentBytes }),
    ...(options.globalRequestsPerMinute === undefined ? {} : { ZTAB_GLOBAL_REQUESTS_PER_MINUTE: options.globalRequestsPerMinute }),
    ...(options.ownerGlobalRequestsPerMinute === undefined ? {} : { ZTAB_GLOBAL_OWNER_REQUESTS_PER_MINUTE: options.ownerGlobalRequestsPerMinute }),
    ...(options.notifyWebhookUrl === undefined ? {} : { ZTAB_NOTIFY_WEBHOOK_URL: options.notifyWebhookUrl }),
    ...(options.notifyWebhookSecretFile === undefined ? {} : { ZTAB_NOTIFY_WEBHOOK_SECRET_FILE: options.notifyWebhookSecretFile }),
    ...(options.backupDir === undefined ? {} : { ZTAB_BACKUP_DIR: options.backupDir }),
    ...(options.auditAnchorFile === undefined ? {} : { ZTAB_AUDIT_ANCHOR_FILE: options.auditAnchorFile }),
    ...(options.releaseEnabled === true ? { ZTAB_RELEASE_ENABLED: 'true' } : {}),
  });

const listenOn = (app: ReturnType<typeof buildApp>, port: number): Promise<{ server: ServerType; port: number }> =>
  new Promise((resolve) => {
    const server = serve({ fetch: app.fetch, hostname: '127.0.0.1', port }, (info) => {
      resolve({ server, port: info.port });
    });
  });

const closeServer = (server: ServerType): Promise<void> =>
  new Promise((resolve) => {
    server.close(() => {
      resolve();
    });
  });

const freePort = (): Promise<number> =>
  new Promise((resolve, reject) => {
    const probe = createServer();
    probe.once('error', reject);
    probe.listen(0, '127.0.0.1', () => {
      const address = probe.address();
      const port = typeof address === 'object' && address !== null ? address.port : 0;
      probe.close(() => {
        resolve(port);
      });
    });
  });

const cliEnv = (baseUrl: string, token: string | undefined, ownerTokenFile: string): NodeJS.ProcessEnv => {
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    ZTAB_SERVER: baseUrl,
    ZTAB_AUDIT_ANCHOR_FILE: '',
    ZTAB_OWNER_TOKEN_FILE: ownerTokenFile,
  };
  if (token === undefined) delete env.ZTAB_TOKEN;
  else env.ZTAB_TOKEN = token;
  return env;
};

const spawnCli = (
  baseUrl: string,
  args: readonly string[],
  token: string | undefined,
  ownerTokenFile: string,
  launch: { command: string; prefix: readonly string[]; cwd: string } = { command: tsxBin, prefix: [cliEntry], cwd: repoRoot },
) => {
  const env = cliEnv(baseUrl, token, ownerTokenFile);
  const child = spawn(launch.command, [...launch.prefix, ...args], { cwd: launch.cwd, env });
  let stdout = '';
  let stderr = '';
  child.stdout.setEncoding('utf8');
  child.stderr.setEncoding('utf8');
  child.stdout.on('data', (chunk: string) => {
    stdout += chunk;
  });
  child.stderr.on('data', (chunk: string) => {
    stderr += chunk;
  });
  const closed = new Promise<CliOutput>((resolve, reject) => {
    child.once('error', reject);
    child.once('close', (code) => {
      resolve({ code: code ?? -1, stdout, stderr });
    });
  });
  const waitForStderr = async (pattern: RegExp): Promise<RegExpMatchArray> => {
    for (let attempt = 0; attempt < 600; attempt += 1) {
      const match = pattern.exec(stderr);
      if (match !== null) return match;
      await new Promise<void>((resolve) => {
        setTimeout(resolve, 25);
      });
    }
    throw new Error(`CLI stderr never matched ${pattern.source}: ${stderr}`);
  };
  return { child, closed, waitForStderr };
};

const withEnvelope = (run: CliOutput): CliRun => {
  let parsed: unknown;
  try {
    parsed = JSON.parse(run.stdout);
  } catch {
    throw new Error(`CLI stdout was not JSON: ${run.stdout}${run.stderr}`);
  }
  const envelope = looseEnvelopeSchema.safeParse(parsed);
  if (!envelope.success) throw new Error(`CLI stdout did not match the envelope contract: ${run.stdout}`);
  return { ...run, envelope: envelope.data };
};

const startCliProcess = (baseUrl: string, args: readonly string[], token: string | undefined, ownerTokenFile: string): CliSession => {
  const { child, closed, waitForStderr } = spawnCli(baseUrl, ['--json', ...args], token, ownerTokenFile);
  return { child, waitForStderr, done: closed.then(withEnvelope) };
};

const runCliProcess = (baseUrl: string, args: readonly string[], token: string | undefined, ownerTokenFile: string): Promise<CliRun> =>
  startCliProcess(baseUrl, args, token, ownerTokenFile).done;

const runCliHumanProcess = (baseUrl: string, args: readonly string[], token: string | undefined, ownerTokenFile: string): Promise<CliOutput> =>
  spawnCli(baseUrl, args, token, ownerTokenFile).closed;

export interface ConnectionSeed {
  label: string;
  accountEmail: string;
  providers: readonly ('gmail' | 'drive')[];
}

export class Bridge {
  readonly auth: FakeGoogleAuth;
  private readonly gmailFakes = new Map<string, FakeGmailProvider>();
  private readonly driveFakes = new Map<string, FakeDriveProvider>();
  private readonly dataDir: string;
  private env: ServerEnv;
  private deps: AppDeps | null = null;
  private listener: { server: ServerType; port: number } | null = null;
  private connectionId = '';
  private ownerToken = '';
  private ownerTokenFile = '';

  private constructor(dataDir: string, env: ServerEnv, auth: FakeGoogleAuth) {
    this.dataDir = dataDir;
    this.env = env;
    this.auth = auth;
  }

  static async start(options: BridgeOptions = {}): Promise<Bridge> {
    const dataDir = await mkdtemp(`${tmpdir()}/ztab-e2e-`);
    const env = envFor(dataDir, options, await freePort());
    await migrate(env);
    const auth = createFakeGoogleAuth({ redirectPort: await freePort() });
    const bridge = new Bridge(dataDir, env, auth);
    await bridge.boot();
    await bridge.initialiseOwner();
    bridge.connectionId = await bridge.addConnection({
      label: 'personal',
      accountEmail: 'owner@example.com',
      providers: ['gmail', 'drive'],
    });
    return bridge;
  }

  async addConnection(seed: ConnectionSeed): Promise<string> {
    const now = new Date().toISOString();
    const connection = await this.app.connections.create({
      id: randomUUID(),
      label: seed.label,
      accountEmail: seed.accountEmail,
      providers: [...seed.providers],
      grantedScopes: gmailScopes,
      refreshToken: `refresh-token-${seed.label}`,
      accessToken: `access-token-${seed.label}`,
      accessTokenExpiresAt: null,
      status: 'active',
      createdAt: now,
      lastRefreshedAt: now,
      lastUsedAt: now,
    });
    return connection.id;
  }

  get gmail(): FakeGmailProvider {
    return this.gmailFor(this.connectionId);
  }

  get drive(): FakeDriveProvider {
    return this.driveFor(this.connectionId);
  }

  gmailFor(connectionId: string): FakeGmailProvider {
    const existing = this.gmailFakes.get(connectionId);
    if (existing !== undefined) return existing;
    const created = createFakeGmailProvider();
    this.gmailFakes.set(connectionId, created);
    return created;
  }

  driveFor(connectionId: string): FakeDriveProvider {
    const existing = this.driveFakes.get(connectionId);
    if (existing !== undefined) return existing;
    const created = createFakeDriveProvider();
    this.driveFakes.set(connectionId, created);
    return created;
  }

  fakeCallCount(connectionId: string): number {
    return this.gmailFor(connectionId).calls.length + this.driveFor(connectionId).calls.length;
  }

  get app(): AppDeps {
    if (this.deps === null) throw new Error('Bridge is not running');
    return this.deps;
  }

  get baseUrl(): string {
    if (this.listener === null) throw new Error('Bridge is not running');
    return `http://127.0.0.1:${String(this.listener.port)}`;
  }

  get connection(): string {
    return this.connectionId;
  }

  get owner(): ApiClient {
    return createApiClient({ baseUrl: this.baseUrl, headers: () => ({ authorization: `Bearer ${this.ownerToken}` }) });
  }

  agent(token: string): ApiClient {
    return createApiClient({ baseUrl: this.baseUrl, headers: () => ({ authorization: `Bearer ${token}` }) });
  }

  cli(args: readonly string[], token?: string): Promise<CliRun> {
    return runCliProcess(this.baseUrl, args, token, this.ownerTokenFile);
  }

  cliHuman(args: readonly string[], token?: string): Promise<CliOutput> {
    return runCliHumanProcess(this.baseUrl, args, token, this.ownerTokenFile);
  }

  installedCliIn(cwd: string, args: readonly string[], token?: string): Promise<CliRun> {
    return spawnCli(this.baseUrl, ['--json', ...args], token, this.ownerTokenFile, { command: ztabBin, prefix: [], cwd }).closed.then(withEnvelope);
  }

  cliEnv(token?: string): NodeJS.ProcessEnv {
    return cliEnv(this.baseUrl, token, this.ownerTokenFile);
  }

  cliSession(args: readonly string[], token?: string): CliSession {
    return startCliProcess(this.baseUrl, args, token, this.ownerTokenFile);
  }

  auditEvents(): Promise<readonly AuditEventPlaintext[]> {
    return this.app.auditEvents.list();
  }

  async auditActions(): Promise<readonly AuditAction[]> {
    const events = await this.auditEvents();
    return events.map((event) => event.action);
  }

  async boot(options?: BridgeOptions): Promise<void> {
    if (options !== undefined) this.env = envFor(this.dataDir, options, this.env.ZTAB_PORT);
    this.deps = await compose(this.env, {
      gmail: (connectionId) => this.gmailFor(connectionId),
      drive: (connectionId) => this.driveFor(connectionId),
      connectionAuth: this.auth,
    });
    this.listener = await listenOn(buildApp(this.deps), this.env.ZTAB_PORT);
  }

  async initialiseOwner(): Promise<void> {
    const setupCode = (await readFile(`${this.dataDir}/owner-setup-code`, 'utf8')).trim();
    const client = createApiClient({ baseUrl: this.baseUrl });
    const initialised = unwrap(await client.ownerInit({ setupCode }));
    this.ownerToken = initialised.ownerToken;
    this.ownerTokenFile = `${this.dataDir}/owner-token`;
    await writeFile(this.ownerTokenFile, `${this.ownerToken}\n`, { mode: 0o600, flag: 'wx' });
  }

  async stop(): Promise<void> {
    if (this.listener !== null) await closeServer(this.listener.server);
    if (this.deps !== null) await this.deps.close();
    this.listener = null;
    this.deps = null;
  }

  async reboot(options?: BridgeOptions): Promise<void> {
    await this.stop();
    await this.boot(options);
  }

  async execSql(query: SQL): Promise<void> {
    await this.stop();
    const db = await createDb(this.env, createAesGcmEncryptor(masterKey), sha256Hasher);
    try {
      await db.execute(query);
    } finally {
      await db.close();
    }
  }

  async verifyChainOffline(): Promise<Result<AuditVerifyHead, AppError>> {
    const db = await createDb(this.env, createAesGcmEncryptor(masterKey), sha256Hasher);
    try {
      return await db.repositories.auditEvents.verifyChain();
    } finally {
      await db.close();
    }
  }

  async restoreOffline(argv: readonly string[]): ReturnType<typeof restore> {
    await this.stop();
    return restore({
      env: {
        ZTAB_MASTER_KEY: masterKey,
        ZTAB_DB_PATH: this.dataDir,
        ZTAB_DB_DRIVER: 'pglite',
        ZTAB_DRIVE_ADAPTER: 'fake',
        APP_COMMIT_SHA: 'e2e',
        ZTAB_AUDIT_ANCHOR_FILE: this.env.ZTAB_AUDIT_ANCHOR_FILE ?? '',
      },
      argv,
    });
  }

  bootFails(): Promise<unknown> {
    return compose(this.env, { gmail: (connectionId) => this.gmailFor(connectionId), connectionAuth: this.auth });
  }

  async close(): Promise<void> {
    await this.stop();
    await rm(this.dataDir, { recursive: true, force: true });
  }

  async waitForOperation(recordId: string, statuses: readonly string[]): Promise<void> {
    for (let attempt = 0; attempt < 400; attempt += 1) {
      const record = await this.app.operationRecords.findById(recordId);
      if (record !== null && statuses.includes(record.status)) return;
      await new Promise<void>((resolve) => {
        setTimeout(resolve, 25);
      });
    }
    const record = await this.app.operationRecords.findById(recordId);
    throw new Error(`Operation ${recordId} never reached ${statuses.join('|')}; status=${String(record?.status)}`);
  }

  async waitForProject(projectId: string, statuses: readonly string[]): Promise<void> {
    for (let attempt = 0; attempt < 400; attempt += 1) {
      const project = await this.app.projects.findById(projectId);
      if (project !== null && statuses.includes(project.status)) return;
      await new Promise<void>((resolve) => {
        setTimeout(resolve, 25);
      });
    }
    const project = await this.app.projects.findById(projectId);
    throw new Error(`Project ${projectId} never reached ${statuses.join('|')}; status=${String(project?.status)}`);
  }
}
