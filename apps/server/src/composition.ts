import { createHash, createHmac, hkdfSync, randomUUID, timingSafeEqual } from 'node:crypto';
import { appendFileSync } from 'node:fs';
import { constants } from 'node:fs';
import { appendFile, chmod, copyFile, mkdir, mkdtemp, open, readdir, readFile, rename, rm, stat, unlink, writeFile } from 'node:fs/promises';
import { basename, dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { getConnInfo } from '@hono/node-server/conninfo';
import type { Context } from 'hono';
import { z } from 'zod';

import { createAesGcmEncryptor, createRotatingAesGcmEncryptor, keyIdForMasterKey } from '#adapters/crypto/encryptor.js';
import { sha256Hasher } from '#adapters/crypto/hasher.js';
import { scryptSecretHasher } from '#adapters/crypto/secret-hasher.js';
import { createDb } from '#adapters/db/client.js';
import { assertCurrentMigrations, assertNoLegacyCiphertext } from '#adapters/db/migrate.js';
import { re2PatternEngine } from '#adapters/regex/re2js.js';
import { publicAddressPolicy, type AddressPolicy } from '#adapters/http/address-policy.js';
import { createBrokerClient, loadBrokerCallerToken } from '#adapters/http/broker-client.js';
import { createWebsocketOperation, createWebsocketPermits } from '#adapters/http/operations/websocket.js';
import { createWebsocketEgress, type WebsocketLimits } from '#adapters/http/websocket-egress.js';

import { createBrokerOperation } from '#adapters/http/operations/broker-call.js';
import { createEgressClient, createSystemResolver, socketTransport, type EgressResolver } from '#adapters/http/egress-client.js';
import { createFakeEgress } from '#adapters/http/fake.js';
import { createHttpOperationDescriptors } from '#adapters/http/operations/request.js';
import { createSecretProbe } from '#adapters/http/probe.js';
import { createDriveClient } from '#adapters/google/drive-client.js';
import { createGmailClient, createRetryPolicy } from '#adapters/google/client.js';
import { createFakeDriveProvider } from '#adapters/google/fake/drive.js';
import { fakeDriveStateFileFor } from '#adapters/google/fake/drive-fixtures.js';
import { createFakeGmailProvider } from '#adapters/google/fake/gmail.js';
import type { DriveApiPort } from '#adapters/google/drive-api.js';
import type { GmailApiPort } from '#adapters/google/gmail-api.js';
import { googleProbePort } from '#adapters/google/probe.js';
import { createGoogleOAuthAdapter, unconfiguredGoogleAuth } from '#adapters/google/oauth.js';
import { createDriveContainmentResolver } from '#adapters/google/operations/drive/containment.js';
import { createDriveOperationDescriptors } from '#adapters/google/operations/drive/index.js';
import { gmailOperationDescriptors } from '#adapters/google/operations/gmail/index.js';
import { createInMemoryPendingConnections } from '#adapters/google/pending-connections.js';
import { createInProcessEventBus, intervalTimer } from '#adapters/events/in-process.js';
import {
  OWNER_LISTENER_URL,
  type BackupCreateOutput,
  anchorRegressionMessage,
  auditAnchorLine,
  backupManifestSchema,
  backupManifestV2UnsignedSchema,
  DEFAULT_WEB_PORT,
  parseLastAuditAnchor,
  type PublicBasePath,
} from '#core/contract/index.js';
import {
  canonicalize,
  conflict,
  err,
  forbidden,
  internal,
  notFound,
  ok,
  providerError,
  validation,
  type AppError,
  type ConstraintPatternEngine,
  type EventStreamLimits,
  type ReleaseLifecycleLimits,
  type ReleaseLimits,
  type Result,
} from '#core/domain/index.js';
import { DRIVE_SCOPE_COVERAGE } from '#core/domain/operations/drive/scopes.js';
import { GMAIL_SCOPE_COVERAGE } from '#core/domain/operations/gmail/scopes.js';
import { OPERATION_PROVIDER_IDS } from '#core/domain/operations/index.js';
import type {
  Attestation,
  BackupPort,
  RestoreDrillPort,
  BrokerPort,
  Clock,
  AuditVerifyHead,
  EncryptorPort,
  ExecutorQueuePort,
  GoogleAuthPort,
  LedgerRepositories,
  HasherPort,
  HealthPort,
  IdGenerator,
  KeyRotationPort,
  NotifierPort,
  ContainmentResolverPort,
  DoctorFilesystemPort,
  EgressPort,
  EventBusPort,
  OperationRegistryPort,
  PendingConnectionStorePort,
  ProviderProbePort,
  GlobalRateLimitPort,
  RateLimitPort,
  ScopeCoverage,
  SecretHasherPort,
  ReleaseHealthFacts,
  SecretHealthFacts,
  SecretProbePort,
  ServerEnv,
  TimerPort,
  TokenSupplierPort,
} from '#core/server/index.js';
import {
  cliDistDirFrom,
  createOperationRegistry,
  ensureConnectionAccess,
  eventsSwitchOn,
  eventStreamLimitsFrom,
  executeProject,
  ownerSetupCode,
  reconcileAwaitingApprovalNotifications,
  recoverInterruptedExecutions,
  releaseLifecycleLimitsFrom,
  releaseLimitsFrom,
  releaseHealthFacts,
  releaseSwitchOn,
  secretHealthFacts,
  validateRegistry,
} from '#core/server/index.js';

import { assertAuditAnchorHolds } from './anchor.js';
import { loadCliBundle, type CliBundle } from './cli-bundle.js';
import { logError, logWarn } from './logger.js';
import { createWebhookNotifier, disabledNotifier, loadNotificationSecret, type NotificationDispatcher } from './notifier.js';
import { APP_VERSION } from './version.js';
import { createWebsocketSessions } from './websocket.js';

type PeerAddressPort = (c: Context) => string | null;

const runtimeCodeRoot = fileURLToPath(new URL('../../../', import.meta.url));

const nodePeerAddress: PeerAddressPort = (c) => {
  try {
    return getConnInfo(c).remote.address ?? null;
  } catch {
    return null;
  }
};

export interface AppDeps {
  health: HealthPort;
  brokerHealth?: Pick<BrokerPort, 'health'> | null;
  migrationsHead?: string | null;
  auditEvents: LedgerRepositories['auditEvents'];
  ownerAuth: LedgerRepositories['ownerAuth'];
  connections: LedgerRepositories['googleConnections'];
  credentials: LedgerRepositories['credentials'];
  projects: LedgerRepositories['projects'];
  operationRecords: LedgerRepositories['operationRecords'];
  approvals: LedgerRepositories['approvals'];
  secrets: LedgerRepositories['secrets'];
  releases?: LedgerRepositories['releases'] | undefined;
  releaseEnabled?: boolean | undefined;
  releaseLimits?: ReleaseLimits | undefined;
  releaseLifecycle?: ReleaseLifecycleLimits | undefined;
  cliBundle?: CliBundle | null | undefined;
  eventBus: EventBusPort;
  eventsEnabled: boolean;
  eventStreamLimits: EventStreamLimits;
  timer: TimerPort;
  egress: EgressPort;
  agentRequestProof?: (request: { credentialId: string; canonical: string; headers: Headers }) => Promise<Result<void, AppError>>;
  websocket?: ReturnType<typeof createWebsocketSessions>;
  websocketLimits?: WebsocketLimits;
  secretProbe: SecretProbePort;
  maintenance: LedgerRepositories['maintenance'];
  keyRotation: KeyRotationPort;
  registry: OperationRegistryPort;
  patternEngine: ConstraintPatternEngine;
  connectionAuth: GoogleAuthPort;
  pendingConnections: PendingConnectionStorePort;
  providerProbe: ProviderProbePort;
  scopeCoverage: ScopeCoverage;
  hasher: HasherPort;
  secretHasher: SecretHasherPort;
  rateLimits: RateLimitPort;
  globalRateLimits: GlobalRateLimitPort;
  tokenSupplier: TokenSupplierPort;
  ids: IdGenerator;
  clock: Clock;
  attestation: Attestation;
  auditHead: AuditVerifyHead;
  backups: BackupPort;
  restoreDrill?: RestoreDrillPort;
  scheduledBackup?: ((nowIso: string) => ReturnType<BackupPort['create']>) | undefined;
  lastVerifiedBackupAt?: () => string | null;
  executorQueue: ExecutorQueuePort;
  killSwitch: ServerEnv['ZTAB_KILL_SWITCH'];
  auditAnchorFile: string | undefined;
  auditAnchorParentDir: string | undefined;
  backupDir: string | undefined;
  codeRoot: string;
  currentMasterKeyKid: () => string;
  dbPath: string;
  doctorFs: DoctorFilesystemPort;
  oauthClientConfigured: boolean;
  notificationSecretFile: string | undefined;
  notificationWebhookUrl: string | undefined;
  notifier: NotifierPort;
  oauthAppStatus: ServerEnv['ZTAB_OAUTH_APP_STATUS'];
  approvalTtlMinutes: number;
  ledgerRetentionDays: number;
  sweepIntervalSeconds: number | undefined;
  secretMaxGraceSeconds: number;
  secretDefaultRateLimit: { callsPerMinute: number; callsPerDay: number };
  maxAttempts: number;
  previewTtlMinutes: number;
  projectTtlHours: number;
  containmentResolver?: ContainmentResolverPort | undefined;
  containmentMemoSeconds?: number | undefined;
  globalRequestsPerMinute: number;
  globalOwnerRequestsPerMinute: number;
  close: () => Promise<void>;
  allowedHosts: readonly string[];
  allowedOrigins: readonly string[];
  maxBatchItems: number;
  maxBodyBytes: number;
  ownerAllowRemote: boolean;
  ownerPeerAllowlist: readonly string[];
  failedAuthPerMinute: number;
  sessionIdleMinutes: number;
  sessionAbsoluteHours: number;
  publicOrigin: string | undefined;
  publicBasePath: PublicBasePath;
  providerAdapters: { gmail: 'real' | 'fake'; drive: 'real' | 'fake'; http: 'real' | 'fake' };
  ownerAuthStatus: 'not_initialised' | 'initialised';
  ownerSetupCodeFile: string;
  serverUid: number | null;
  peerAddress: PeerAddressPort;
  secretHealth: () => Promise<SecretHealthFacts>;
  releaseHealth?: (() => Promise<ReleaseHealthFacts>) | undefined;
  tlsEnvironment: TlsEnvironmentFlags;
}

interface TlsEnvironmentFlags {
  rejectUnauthorizedDisabled: boolean;
  extraCaCertsSet: boolean;
}

export const tlsEnvironmentFlags = (source: NodeJS.ProcessEnv): TlsEnvironmentFlags => ({
  rejectUnauthorizedDisabled: source.NODE_TLS_REJECT_UNAUTHORIZED === '0',
  extraCaCertsSet: (source.NODE_EXTRA_CA_CERTS ?? '') !== '',
});

type ClientForConnection<Client> = (connectionId: string) => Client;

export interface CompositionOverrides {
  websocketNetwork?: { resolver: EgressResolver; addressPolicy: AddressPolicy };
  gmail?: ClientForConnection<GmailApiPort>;
  drive?: ClientForConnection<DriveApiPort>;
  connectionAuth?: GoogleAuthPort;
}

const googleAuthFor = (env: ServerEnv): GoogleAuthPort =>
  env.GOOGLE_CLIENT_ID === undefined || env.GOOGLE_CLIENT_SECRET === undefined
    ? unconfiguredGoogleAuth()
    : createGoogleOAuthAdapter({
        clientId: env.GOOGLE_CLIENT_ID,
        clientSecret: env.GOOGLE_CLIENT_SECRET,
        reservedPorts: [env.ZTAB_PORT, DEFAULT_WEB_PORT],
      });

const fakeCallSink = (path: string | undefined, connectionId: string): ((call: { kind: string; args: unknown }) => void) | undefined =>
  path === undefined
    ? undefined
    : (call) => {
        appendFileSync(path, `${JSON.stringify({ connectionId, ...call })}\n`);
      };

const fakeHttpCallSink = (path: string | undefined): ((entry: object) => void) | undefined =>
  path === undefined
    ? undefined
    : (entry) => {
        appendFileSync(path, `${JSON.stringify(entry)}\n`);
      };

const egressFor = (env: ServerEnv, material: Awaited<ReturnType<typeof createDb>>['secretMaterial']): EgressPort => {
  const limits = {
    material,
    connectTimeoutMs: env.ZTAB_HTTP_CONNECT_TIMEOUT_MS,
    timeoutMs: env.ZTAB_HTTP_TIMEOUT_MS,
    maxRequestBytes: env.ZTAB_HTTP_MAX_REQUEST_BYTES,
    maxResponseBytes: env.ZTAB_HTTP_MAX_RESPONSE_BYTES,
    userAgent: env.ZTAB_HTTP_USER_AGENT ?? `zero-trust-ai-bridge/${APP_VERSION}`,
  };
  return env.ZTAB_HTTP_ADAPTER === 'fake'
    ? createFakeEgress({ ...limits, stateFile: env.ZTAB_FAKE_HTTP_STATE_FILE, onCall: fakeHttpCallSink(env.ZTAB_FAKE_HTTP_CALL_LOG) })
    : createEgressClient({
        ...limits,
        resolver: createSystemResolver({ timeoutMs: env.ZTAB_HTTP_CONNECT_TIMEOUT_MS }),
        addressPolicy: publicAddressPolicy,
        transport: socketTransport(),
      });
};

const memoizedPerConnection = <Client>(create: ClientForConnection<Client>): ClientForConnection<Client> => {
  const clients = new Map<string, Client>();
  return (connectionId) => {
    const existing = clients.get(connectionId);
    if (existing !== undefined) return existing;
    const created = create(connectionId);
    clients.set(connectionId, created);
    return created;
  };
};

const privateDirectoryMode = 0o700;
const privateFileMode = 0o600;

const backupManifestFactsSchema = z.object({
  createdAt: z.iso.datetime(),
}).loose();

const backupDirectoryBase = (root: string, createdAt: string): string =>
  join(root, `ztab-backup-${createdAt.replaceAll(':', '-').replaceAll('.', '-')}`);

const uniqueBackupDirectory = (base: string, occupied: ReadonlySet<string>): string => {
  let candidate = base;
  for (let suffix = 2; occupied.has(basename(candidate)); suffix += 1) candidate = `${base}-${String(suffix)}`;
  return candidate;
};

const sha256Hex = (input: Buffer | string): string => createHash('sha256').update(input).digest('hex');

const backupManifestMacKey = (masterKey: string): Buffer =>
  Buffer.from(hkdfSync('sha256', Buffer.from(masterKey, 'base64'), Buffer.alloc(0), 'ztab-backup-manifest/1', 32));

const backupManifestMac = (masterKey: string, manifest: z.output<typeof backupManifestV2UnsignedSchema>): string =>
  createHmac('sha256', backupManifestMacKey(masterKey)).update(canonicalize(manifest)).digest('hex');

const blobBuffer = async (blob: Blob): Promise<Buffer> => Buffer.from(await blob.arrayBuffer());

const blobFromBuffer = (input: Buffer): Blob => {
  const copy = new Uint8Array(input.byteLength);
  copy.set(input);
  return new Blob([copy]);
};

export type ArchiveHeadReader = (archive: Buffer, scratchParent: string) => Promise<Result<AuditVerifyHead, AppError>>;

const backupScratchPrefix = '.ztab-backup-';
const backupWritePrefix = `${backupScratchPrefix}write-`;
const backupVerifyPrefix = `${backupScratchPrefix}verify-`;

export const pgliteArchiveHead =
  (env: ServerEnv, encryptor: EncryptorPort): ArchiveHeadReader =>
  async (archive, scratchParent) => {
    const scratch = await mkdtemp(join(scratchParent, backupVerifyPrefix));
    try {
      const archived = await createDb({ ...env, ZTAB_DB_DRIVER: 'pglite', ZTAB_DB_PATH: scratch }, encryptor, sha256Hasher, {
        pgliteLoadDataDir: blobFromBuffer(archive),
      });
      try {
        return await archived.repositories.auditEvents.verifyChain();
      } finally {
        await archived.close();
      }
    } finally {
      await rm(scratch, { recursive: true, force: true });
    }
  };

interface BackupDb {
  dumpDataDirGzip?: () => Promise<Blob | File>;
  migrationsHead: () => Promise<string | null>;
  repositories: {
    auditEvents: LedgerRepositories['auditEvents'];
  };
}

const appendBackupAnchor = async (
  auditEvents: LedgerRepositories['auditEvents'],
  auditHead: AuditVerifyHead,
  anchorFile: string,
): Promise<Result<string, AppError>> => {
  let previous = '';
  try {
    previous = await readFile(anchorFile, 'utf8');
  } catch {
    previous = '';
  }
  const anchor = parseLastAuditAnchor(previous);
  if (anchor !== null && anchor.seq > 0) {
    const anchored = await auditEvents.findBySeq(anchor.seq);
    if (anchored?.hash !== anchor.hash) return err(internal(anchorRegressionMessage(anchor)));
  }
  try {
    await appendFile(anchorFile, auditAnchorLine(auditHead), { mode: privateFileMode });
    return ok(anchorFile);
  } catch {
    return err(internal('Could not append audit anchor'));
  }
};

const backupArchiveFile = 'pgdata.tar.gz';

const readBackup = async (directory: string): Promise<BackupCreateOutput | null> => {
  try {
    const manifest = backupManifestSchema.parse(JSON.parse(await readFile(join(directory, 'manifest.json'), 'utf8')));
    return { directory, manifest };
  } catch {
    return null;
  }
};

const verifiedBackup = async (backup: BackupCreateOutput, key: string): Promise<boolean> => {
  try {
    const { manifest, directory } = backup;
    if (manifest.format !== 'ztab-backup/2' || manifest.archiveFile !== backupArchiveFile || manifest.anchorSha256 === null ||
        manifest.anchorFile !== basename(manifest.anchorFile)) return false;
    const { manifestMac, ...unsigned } = manifest;
    if (!/^[0-9a-f]{64}$/u.test(manifestMac)) return false;
    const actual = Buffer.from(manifestMac, 'utf8');
    const expected = Buffer.from(backupManifestMac(key, unsigned), 'utf8');
    if (actual.length !== expected.length || !timingSafeEqual(actual, expected)) return false;
    const archive = await readFile(join(directory, backupArchiveFile));
    if (archive.byteLength !== manifest.archiveBytes || sha256Hex(archive) !== manifest.archiveSha256) return false;
    const anchor = await readFile(join(directory, manifest.anchorFile));
    if (sha256Hex(anchor) !== manifest.anchorSha256) return false;
    const head = parseLastAuditAnchor(anchor.toString('utf8'));
    return head?.seq === manifest.auditHead.seq && head.hash === manifest.auditHead.hash;
  } catch {
    return false;
  }
};

const readBackupList = async (root: string): Promise<BackupCreateOutput[]> => {
  try {
    const entries = await readdir(root, { withFileTypes: true });
    const backups = await Promise.all(entries
      .filter((entry) => entry.isDirectory() && !entry.name.startsWith(backupScratchPrefix))
      .map((entry) => readBackup(join(root, entry.name))));
    return backups.filter((backup) => backup !== null)
      .sort((left, right) => Date.parse(right.manifest.createdAt) - Date.parse(left.manifest.createdAt));
  } catch {
    return [];
  }
};

const cleanAbandonedBackupScratch = async (root: string): Promise<void> => {
  const entries = await readdir(root, { withFileTypes: true }).catch((cause: unknown) => {
    if (cause instanceof Error && 'code' in cause && cause.code === 'ENOENT') return [];
    throw cause;
  });
  for (const entry of entries) {
    if (!entry.isDirectory() || !(entry.name.startsWith(backupWritePrefix) || entry.name.startsWith(backupVerifyPrefix))) continue;
    await rm(join(root, entry.name), { recursive: true, force: true }).catch(() => {
      logError({ level: 'error', event: 'backup.cleanup_failed' });
    });
  }
};

const managedBackup = (root: string, backup: BackupCreateOutput): boolean => {
  const base = backupDirectoryBase(root, backup.manifest.createdAt);
  return backup.directory === base || (backup.directory.startsWith(`${base}-`) && /^[1-9][0-9]*$/u.test(backup.directory.slice(base.length + 1)));
};

const pruneVerifiedBackups = async (root: string, keep: number, replacement: string, key: string): Promise<void> => {
  let retained = 1;
  for (const backup of await readBackupList(root)) {
    if (backup.directory === replacement || !managedBackup(root, backup) || !(await verifiedBackup(backup, key))) continue;
    if (retained < keep) retained += 1;
    else await rm(backup.directory, { recursive: true });
  }
};

interface RuntimeBackups extends BackupPort, Pick<RestoreDrillPort, 'readVerifiedBackup'> {
  lastVerifiedBackupAt: () => string | null;
  restoreLastVerifiedBackupAt: () => Promise<void>;
  createScheduled: (nowIso: string, keep: number) => ReturnType<BackupPort['create']>;
}

export const backupPort = (input: {
  backupDir: string | undefined;
  auditAnchorFile: string | undefined;
  dbDriver: ServerEnv['ZTAB_DB_DRIVER'];
  db: BackupDb;
  currentMasterKeyKid: () => string;
  masterKey: () => string;
  attestation: Attestation;
  archiveHead: ArchiveHeadReader;
}): RuntimeBackups => {
  let lastVerifiedBackupAt: string | null = null;
  let writing = false;
  const create = async (
    { actor, nowIso }: Parameters<BackupPort['create']>[0],
    keep?: number,
  ): ReturnType<BackupPort['create']> => {
    if (input.dbDriver !== 'pglite') return err(validation('Backups are supported only with ZTAB_DB_DRIVER=pglite'));
    if (input.backupDir === undefined) return err(validation('ZTAB_BACKUP_DIR is unset'));
    if (input.auditAnchorFile === undefined) return err(validation('ZTAB_AUDIT_ANCHOR_FILE is unset'));
    if (input.db.dumpDataDirGzip === undefined) return err(validation('PGlite backup support is unavailable'));
    if (writing) return err(conflict('A backup is already in progress'));
    const root = resolve(input.backupDir);
    const anchorFile = basename(input.auditAnchorFile);
    const key = input.masterKey();
    const masterKeyKid = input.currentMasterKeyKid();
    let staged: string | undefined;
    writing = true;
    try {
      await mkdir(root, { recursive: true, mode: privateDirectoryMode });
      await chmod(root, privateDirectoryMode);
      const directory = uniqueBackupDirectory(backupDirectoryBase(root, nowIso), new Set(await readdir(root)));
      staged = await mkdtemp(join(root, backupWritePrefix));
      await input.db.repositories.auditEvents.append({
        id: randomUUID(),
        at: nowIso,
        actor,
        action: 'backup.created',
        subject: {},
        callKind: null,
        payload: { directory, dbDriver: 'pglite' },
      });
      const archive = await blobBuffer(await input.db.dumpDataDirGzip());
      const auditHead = await input.archiveHead(archive, root);
      if (!auditHead.ok) return auditHead;
      const anchored = await appendBackupAnchor(input.db.repositories.auditEvents, auditHead.value, input.auditAnchorFile);
      if (!anchored.ok) return anchored;
      const archivePath = join(staged, backupArchiveFile);
      await writeFile(archivePath, archive, { mode: privateFileMode, flag: 'wx' });
      await chmod(archivePath, privateFileMode);
      const anchorPath = join(staged, anchorFile);
      await copyFile(input.auditAnchorFile, anchorPath);
      await chmod(anchorPath, privateFileMode);
      const anchorCopy = await readFile(anchorPath);
      const manifestWithoutMac = backupManifestV2UnsignedSchema.parse({
        format: 'ztab-backup/2',
        createdAt: nowIso,
        appVersion: input.attestation.version,
        commit: input.attestation.sha,
        dbDriver: 'pglite',
        archiveFile: backupArchiveFile,
        archiveSha256: sha256Hex(archive),
        archiveBytes: archive.byteLength,
        auditHead: auditHead.value,
        migrationsHead: await input.db.migrationsHead(),
        masterKeyKid,
        anchorFile,
        anchorSha256: sha256Hex(anchorCopy),
      });
      const manifest = backupManifestSchema.parse({
        ...manifestWithoutMac,
        manifestMac: backupManifestMac(key, manifestWithoutMac),
      });
      const manifestPath = join(staged, 'manifest.json');
      await writeFile(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`, { mode: privateFileMode, flag: 'wx' });
      await chmod(manifestPath, privateFileMode);
      const persisted = await readBackup(staged);
      if (persisted === null || !(await verifiedBackup(persisted, key)) || input.masterKey() !== key) {
        return err(internal('Backup verification failed'));
      }
      await rename(staged, directory);
      staged = undefined;
      if (lastVerifiedBackupAt === null || Date.parse(nowIso) > Date.parse(lastVerifiedBackupAt)) lastVerifiedBackupAt = nowIso;
      if (keep !== undefined) await pruneVerifiedBackups(root, keep, directory, key).catch(() => {
        logError({ level: 'error', event: 'backup.prune_failed' });
      });
      return ok({ directory, manifest });
    } catch {
      return err(internal('Backup creation failed'));
    } finally {
      if (staged !== undefined) await rm(staged, { force: true, recursive: true }).catch(() => {
        logError({ level: 'error', event: 'backup.cleanup_failed' });
      });
      writing = false;
    }
  };
  return {
    create: (request) => create(request),
    createScheduled: (nowIso, keep) => create({ actor: { kind: 'system' }, nowIso }, keep),
    list: async () => {
      if (input.dbDriver !== 'pglite') return err(validation('Backups are supported only with ZTAB_DB_DRIVER=pglite'));
      if (input.backupDir === undefined) return err(validation('ZTAB_BACKUP_DIR is unset'));
      return ok({ backups: await readBackupList(resolve(input.backupDir)) });
    },
    readVerifiedBackup: async (directory) => {
      if (input.dbDriver !== 'pglite' || input.backupDir === undefined) return err(validation('Backup storage is not configured'));
      const root = resolve(input.backupDir);
      const backup = (await readBackupList(root)).find((candidate) => candidate.directory === directory);
      const key = input.masterKey();
      if (backup === undefined || !managedBackup(root, backup) || !(await verifiedBackup(backup, key)) || key !== input.masterKey()) {
        return err(notFound('Verified backup not found'));
      }
      return ok(backup);
    },
    lastVerifiedBackupAt: () => lastVerifiedBackupAt,
    restoreLastVerifiedBackupAt: async () => {
      if (input.dbDriver !== 'pglite' || input.backupDir === undefined) return;
      const root = resolve(input.backupDir);
      await cleanAbandonedBackupScratch(root);
      const key = input.masterKey();
      for (const backup of await readBackupList(root)) {
        if (!managedBackup(root, backup) || !(await verifiedBackup(backup, key))) continue;
        lastVerifiedBackupAt = backup.manifest.createdAt;
        return;
      }
    },
  };
};

const normalizedHost = (host: string): string => host.startsWith('[') && host.endsWith(']') ? host.slice(1, -1) : host;

const allowedHosts = (env: ServerEnv): readonly string[] => {
  const publicHost = env.ZTAB_PUBLIC_ORIGIN === undefined ? [] : [normalizedHost(new URL(env.ZTAB_PUBLIC_ORIGIN).hostname)];
  return ['127.0.0.1', 'localhost', '::1', normalizedHost(env.ZTAB_HOST), ...publicHost];
};

const httpOrigin = (host: string, port: number): string =>
  new URL(`http://${host.includes(':') ? `[${host}]` : host}:${String(port)}`).origin;

const allowedOrigins = (env: ServerEnv): readonly string[] => {
  const publicOrigin = env.ZTAB_PUBLIC_ORIGIN === undefined ? [] : [new URL(env.ZTAB_PUBLIC_ORIGIN).origin];
  const splitOrigins = env.ZTAB_LISTENERS === undefined ? [] : [OWNER_LISTENER_URL];
  return [...new Set([...allowedHosts(env).map((host) => httpOrigin(host, env.ZTAB_PORT)), ...publicOrigin, ...splitOrigins])];
};

const assertPrivateOwnerSetupParent = async (file: string): Promise<void> => {
  const parent = dirname(file);
  await mkdir(parent, { recursive: true, mode: privateDirectoryMode });
  const info = await stat(parent);
  const mode = info.mode & 0o777;
  if (mode !== privateDirectoryMode) {
    throw new Error(`ZTAB_OWNER_SETUP_CODE_FILE parent must have mode 0700; found ${mode.toString(8)}`);
  }
  const uid = process.getuid?.();
  if (uid !== undefined && info.uid !== uid) {
    throw new Error('ZTAB_OWNER_SETUP_CODE_FILE parent must be owned by the server uid');
  }
};

const writeOwnerSetupCodeFile = async (file: string, setupCode: string): Promise<void> => {
  await assertPrivateOwnerSetupParent(file);
  await unlink(file).catch((error: unknown) => {
    if (error instanceof Error && 'code' in error && error.code === 'ENOENT') return;
    throw error;
  });
  const handle = await open(file, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, privateFileMode);
  try {
    await handle.writeFile(`${setupCode}\n`);
  } finally {
    await handle.close();
  }
};

const bootstrapOwnerSetup = async (input: {
  ownerAuth: LedgerRepositories['ownerAuth'];
  hasher: HasherPort;
  secretHasher: SecretHasherPort;
  clock: Clock;
  setupCodeFile: string;
}): Promise<'not_initialised' | 'initialised'> => {
  if (await input.ownerAuth.hasActiveToken()) return 'initialised';
  const setupCode = ownerSetupCode(input.secretHasher.generateSecret());
  await input.ownerAuth.replaceSetupCode({
    codeHash: input.hasher.sha256Hex(setupCode),
    createdAt: input.clock.nowIso(),
  });
  await writeOwnerSetupCodeFile(input.setupCodeFile, setupCode);
  logWarn({
    level: 'warn',
    event: 'owner.setup_code',
    message: `Owner authentication is not initialised. Run ztab owner init with setup code file ${input.setupCodeFile}`,
  });
  return 'not_initialised';
};

const nodeDoctorFilesystem = (): DoctorFilesystemPort => ({
  pathFacts: async (path) => {
    try {
      const info = await stat(path);
      return {
        exists: true,
        mode: info.mode & 0o777,
        uid: info.uid,
        stDev: info.dev,
        mtimeIso: info.mtime.toISOString(),
        kind: info.isFile() ? 'file' : info.isDirectory() ? 'directory' : 'other',
      };
    } catch {
      return { exists: false, mode: null, uid: null, stDev: null, mtimeIso: null, kind: null };
    }
  },
  readText: async (path) => {
    try {
      return await readFile(path, 'utf8');
    } catch {
      return null;
    }
  },
  newestBackupManifest: async (path) => {
    try {
      const entries = await readdir(path, { withFileTypes: true });
      const manifests = await Promise.all(
        entries
          .filter((entry) => entry.isDirectory())
          .map(async (entry) => {
            try {
              const parsed = backupManifestFactsSchema.safeParse(
                JSON.parse(await readFile(`${path}/${entry.name}/manifest.json`, 'utf8')),
              );
              return parsed.success ? { createdAt: parsed.data.createdAt } : null;
            } catch {
              return null;
            }
          }),
      );
      return manifests
        .filter((manifest) => manifest !== null)
        .sort((left, right) => Date.parse(right.createdAt) - Date.parse(left.createdAt))
        .at(0) ?? null;
    } catch {
      return null;
    }
  },
});

const notificationsFor = (
  env: ServerEnv,
  secret: string | null,
  input: Omit<Parameters<typeof createWebhookNotifier>[0], 'url' | 'secret'>,
): { notifier: NotifierPort; dispatcher: NotificationDispatcher | null } =>
  env.ZTAB_NOTIFY_WEBHOOK_URL === undefined || secret === null
    ? { notifier: disabledNotifier, dispatcher: null }
    : createWebhookNotifier({ ...input, url: env.ZTAB_NOTIFY_WEBHOOK_URL, secret });

const bearerParityProof = (): Promise<Result<void, AppError>> => Promise.resolve(ok(undefined));

export const compose = async (env: ServerEnv, overrides: CompositionOverrides = {}): Promise<AppDeps> => {
  const encryptor = createRotatingAesGcmEncryptor(env.ZTAB_MASTER_KEY);
  let currentMasterKey = env.ZTAB_MASTER_KEY;
  let currentMasterKeyKid = keyIdForMasterKey(currentMasterKey);
  const notificationSecret =
    env.ZTAB_NOTIFY_WEBHOOK_URL === undefined || env.ZTAB_NOTIFY_WEBHOOK_SECRET_FILE === undefined
      ? null
      : await loadNotificationSecret(env.ZTAB_NOTIFY_WEBHOOK_SECRET_FILE);
  const brokerCallerToken =
    env.ZTAB_BROKER_URL === undefined || env.ZTAB_BROKER_TOKEN_FILE === undefined
      ? null
      : await loadBrokerCallerToken(env.ZTAB_BROKER_TOKEN_FILE);
  const eventBus = createInProcessEventBus();
  const db = await createDb(env, encryptor, sha256Hasher, {
    events: eventBus,
    onIdleError: () => {
      logError({ level: 'error', event: 'postgres.pool_idle_error' });
    },
  });
  const migrationsHead = await assertCurrentMigrations(db).catch(async (cause: unknown) => {
    await db.close();
    throw cause;
  });
  await assertNoLegacyCiphertext(db).catch(async (cause: unknown) => {
    await db.close();
    throw cause;
  });
  const ledgerKeyIds = await db.repositories.maintenance.encryptedBlobKeyIds?.() ?? [];
  if (ledgerKeyIds.length > 0 && !ledgerKeyIds.includes(currentMasterKeyKid)) {
    await db.close();
    throw new Error(`ZTAB_MASTER_KEY (key id ${currentMasterKeyKid}) does not match any encrypted ledger payload (found: ${ledgerKeyIds.join(', ')}); start with the key that wrote the ledger`);
  }
  const auditHead = await db.repositories.auditEvents.verifyChain();
  if (!auditHead.ok) throw new Error(auditHead.error.message);
  await assertAuditAnchorHolds({ auditEvents: db.repositories.auditEvents, auditHead: auditHead.value }, env.ZTAB_AUDIT_ANCHOR_FILE).catch(
    async (cause: unknown) => {
      await db.close();
      throw cause;
    },
  );
  const driveOperationDescriptors = createDriveOperationDescriptors({
    maxContentBytes: env.ZTAB_DRIVE_MAX_CONTENT_BYTES,
    maxPreviewChars: env.ZTAB_DRIVE_PREVIEW_MAX_CHARS,
  });
  const enabledDriveDescriptors = env.ZTAB_DRIVE_ADAPTER === 'fake' || env.ZTAB_DRIVE_ENABLE_DOC_REPLACE
    ? driveOperationDescriptors
    : driveOperationDescriptors.filter((descriptor) => descriptor.meta.id !== 'drive.files.replaceDocContent');
  const httpOperationDescriptors = createHttpOperationDescriptors({
    maxRequestBytes: env.ZTAB_HTTP_MAX_REQUEST_BYTES,
    maxPreviewChars: env.ZTAB_HTTP_PREVIEW_MAX_CHARS,
  });
  const broker =
    env.ZTAB_BROKER_URL === undefined || brokerCallerToken === null ? null : createBrokerClient(env.ZTAB_BROKER_URL, brokerCallerToken);
  const websocketPermits = createWebsocketPermits();
  const websocketLimits = {
    maxFrameBytes: env.ZTAB_WS_MAX_FRAME_BYTES, handshakeMs: env.ZTAB_WS_HANDSHAKE_TIMEOUT_MS,
    idleMs: env.ZTAB_WS_IDLE_TIMEOUT_MS, lifetimeMs: env.ZTAB_WS_MAX_SESSION_MS,
  };
  const operationDescriptors = [...gmailOperationDescriptors, ...enabledDriveDescriptors, ...httpOperationDescriptors, createWebsocketOperation(websocketPermits), ...(broker === null ? [] : [createBrokerOperation(broker)])];
  validateRegistry(operationDescriptors, OPERATION_PROVIDER_IDS);
  const registry = createOperationRegistry(operationDescriptors);
  const retry = createRetryPolicy(env.ZTAB_GOOGLE_RETRY_ATTEMPTS);
  const clock = { nowIso: () => new Date().toISOString() };
  const ids = { nextId: () => randomUUID() };
  const notifications = notificationsFor(env, notificationSecret, {
    outbox: db.notificationOutbox,
    auditEvents: db.repositories.auditEvents,
    clock,
    ids,
  });
  const cliBundle = await loadCliBundle(cliDistDirFrom(env), env.APP_COMMIT_SHA);
  if (!cliBundle.ok) logWarn({ level: 'warn', event: 'cli_bundle.unavailable' });
  const ownerAuthStatus = await bootstrapOwnerSetup({
    ownerAuth: db.repositories.ownerAuth,
    hasher: sha256Hasher,
    secretHasher: scryptSecretHasher,
    clock,
    setupCodeFile: env.ZTAB_OWNER_SETUP_CODE_FILE,
  });
  const fakeGmailFor =
    overrides.gmail ??
    (env.ZTAB_GMAIL_ADAPTER === 'fake'
      ? memoizedPerConnection((connectionId) =>
          createFakeGmailProvider(retry, fakeCallSink(env.ZTAB_FAKE_GMAIL_CALL_LOG, connectionId)),
        )
      : null);
  const fakeDriveStateFile = env.ZTAB_FAKE_DRIVE_STATE_FILE;
  const fakeDriveFor =
    overrides.drive ??
    (env.ZTAB_DRIVE_ADAPTER === 'fake'
      ? memoizedPerConnection((connectionId) =>
          createFakeDriveProvider({
            onCall: fakeCallSink(env.ZTAB_FAKE_DRIVE_CALL_LOG, connectionId),
            stateFile: fakeDriveStateFile === undefined ? undefined : fakeDriveStateFileFor(fakeDriveStateFile, connectionId),
          }),
        )
      : null);
  if (env.ZTAB_GMAIL_ADAPTER === 'fake') {
    logWarn({
      level: 'warn',
      event: 'server.warning',
      message: 'ZTAB_GMAIL_ADAPTER=fake: operations run against an in-memory mailbox, no Google account is touched',
    });
  }
  if (env.ZTAB_DRIVE_ADAPTER === 'fake') {
    logWarn({
      level: 'warn',
      event: 'server.warning',
      message: 'ZTAB_DRIVE_ADAPTER=fake: Drive operations run against an in-memory tree, no Google account is touched',
    });
  }
  if (env.ZTAB_HTTP_ADAPTER === 'fake') {
    logWarn({
      level: 'warn',
      event: 'server.warning',
      message: 'ZTAB_HTTP_ADAPTER=fake: outbound secret calls run against scripted hosts, no third party is contacted',
    });
  }
  const egress = egressFor(env, db.secretMaterial);
  const websocket = createWebsocketSessions({
    permits: websocketPermits,
    perCredential: env.ZTAB_WS_MAX_PER_CREDENTIAL,
    total: env.ZTAB_WS_MAX_SESSIONS,
    connect: env.ZTAB_HTTP_ADAPTER === 'fake'
      ? () => Promise.resolve(err(forbidden('WebSocket sessions require real HTTP egress')))
      : createWebsocketEgress({
          ...websocketLimits,
          material: db.secretMaterial,
          resolver: createSystemResolver({ timeoutMs: env.ZTAB_HTTP_CONNECT_TIMEOUT_MS }),
          addressPolicy: publicAddressPolicy,
          ...overrides.websocketNetwork,
        }),
  });
  const backups = backupPort({
    backupDir: env.ZTAB_BACKUP_DIR,
    auditAnchorFile: env.ZTAB_AUDIT_ANCHOR_FILE,
    dbDriver: env.ZTAB_DB_DRIVER,
    db,
    currentMasterKeyKid: () => currentMasterKeyKid,
    masterKey: () => currentMasterKey,
    attestation: { version: APP_VERSION, sha: env.APP_COMMIT_SHA },
    archiveHead: pgliteArchiveHead(env, encryptor),
  });
  await backups.restoreLastVerifiedBackupAt().catch(() => {
    logError({ level: 'error', event: 'backup.restore_failed' });
  });
  const deps: AppDeps = {
    health: db.health,
    brokerHealth: broker,
    migrationsHead,
    auditEvents: db.repositories.auditEvents,
    ownerAuth: db.repositories.ownerAuth,
    connections: db.repositories.googleConnections,
    credentials: db.repositories.credentials,
    projects: db.repositories.projects,
    operationRecords: db.repositories.operationRecords,
    approvals: db.repositories.approvals,
    secrets: db.repositories.secrets,
    releases: db.repositories.releases,
    releaseEnabled: releaseSwitchOn(env),
    releaseLimits: releaseLimitsFrom(env),
    releaseLifecycle: releaseLifecycleLimitsFrom(env),
    cliBundle: cliBundle.ok ? cliBundle.value : null,
    eventBus,
    eventsEnabled: eventsSwitchOn(env),
    eventStreamLimits: eventStreamLimitsFrom(env),
    timer: intervalTimer,
    egress,
    websocket,
    ...(env.ZTAB_WS_AGENT_AUTH === 'bearer' ? { agentRequestProof: bearerParityProof } : {}),
    websocketLimits,
    secretProbe: createSecretProbe({
      egress,
      auditEvents: db.repositories.auditEvents,
      clock,
      ids,
      maxRequestBytes: env.ZTAB_HTTP_MAX_REQUEST_BYTES,
      secretUse: db.repositories.secrets,
    }),
    maintenance: db.repositories.maintenance,
    keyRotation: {
      rotate: async (input) => {
        let kid: string;
        try {
          kid = keyIdForMasterKey(input.newMasterKeyBase64);
        } catch {
          return err(validation('New master key must be a 32-byte base64 value'));
        }
        if (input.dryRun) {
          return ok({ dryRun: true, kid, counts: await db.repositories.maintenance.countEncryptedBlobs() });
        }
        try {
          const oldKid = currentMasterKeyKid;
          const target = createAesGcmEncryptor(input.newMasterKeyBase64, kid);
          const counts = await db.repositories.maintenance.rotateEncryptedBlobs(target);
          encryptor.acceptMasterKey(input.newMasterKeyBase64, kid);
          currentMasterKey = input.newMasterKeyBase64;
          currentMasterKeyKid = kid;
          await db.repositories.auditEvents.append({
            id: randomUUID(),
            at: new Date().toISOString(),
            actor: input.actor,
            action: 'keys.rotated',
            subject: {},
            callKind: null,
            payload: { oldKid, newKid: kid, counts: { ...counts } },
          });
          return ok({ dryRun: false, kid, counts });
        } catch {
          return err(internal('Key rotation failed'));
        }
      },
    },
    registry,
    connectionAuth: overrides.connectionAuth ?? googleAuthFor(env),
    pendingConnections: createInMemoryPendingConnections(),
    providerProbe: googleProbePort,
    scopeCoverage: { ...GMAIL_SCOPE_COVERAGE, ...DRIVE_SCOPE_COVERAGE },
    patternEngine: re2PatternEngine,
    hasher: sha256Hasher,
    secretHasher: scryptSecretHasher,
    rateLimits: db.rateLimits,
    globalRateLimits: db.globalRateLimits,
    tokenSupplier: {
      withProviderClient: async (provider, connectionId, useClient) => {
        const connection = await deps.connections.findById(connectionId);
        if (connection === null) return err(notFound('Connection not found'));
        if (!connection.providers.includes(provider)) {
          return err(forbidden('Provider is not in the connection provider set', { reason: 'provider_not_in_connection', provider }));
        }
        const access = await ensureConnectionAccess(deps, connectionId);
        if (!access.ok) return access;
        const client =
          provider === 'gmail'
            ? fakeGmailFor?.(connectionId) ?? (await createGmailClient({ accessToken: access.value.accessToken, retry }))
            : provider === 'drive'
              ? fakeDriveFor?.(connectionId) ?? createDriveClient({ accessToken: access.value.accessToken, retry })
              : null;
        if (client === null) return err(providerError('Provider client is not connected'));
        return useClient(client);
      },
    },
    ids,
    clock,
    attestation: { version: APP_VERSION, sha: env.APP_COMMIT_SHA },
    backups,
    restoreDrill: {
      readVerifiedBackup: backups.readVerifiedBackup,
      masterKeyKid: () => currentMasterKeyKid,
      matchesControl: async (sha256) => {
        const pool = await db.repositories.secrets.findPoolByName('owner');
        const state = pool === null ? null : await db.repositories.secrets.findByName({ poolId: pool.id, name: 'drill-canary' });
        if (state === null) return false;
        const material = await db.secretMaterial.read(state.secret.id);
        if (!material.ok || material.value.value.kind !== 'token') return false;
        return timingSafeEqual(Buffer.from(sha256, 'hex'), createHash('sha256').update(material.value.value.value).digest());
      },
    },
    lastVerifiedBackupAt: backups.lastVerifiedBackupAt,
    scheduledBackup: env.ZTAB_DB_DRIVER === 'pglite' && env.ZTAB_BACKUP_DIR !== undefined && env.ZTAB_AUDIT_ANCHOR_FILE !== undefined
      ? (nowIso) => backups.createScheduled(nowIso, env.ZTAB_BACKUP_KEEP)
      : undefined,
    auditHead: auditHead.value,
    executorQueue: {
      enqueueProject: (projectId) => {
        void executeProject(deps, projectId)
          .then(async (result) => {
            if (!result.ok) {
              logError({
                level: 'error',
                event: 'executor.failed',
                projectId,
                code: result.error.code,
                message: result.error.message,
              });
              if (result.error.code !== 'conflict') await notifications.notifier.enqueue({ event: 'executor.crashed', projectId });
            }
          })
          .catch(async () => {
            logError({ level: 'error', event: 'executor.crashed', projectId });
            await notifications.notifier.enqueue({ event: 'executor.crashed', projectId });
          });
        return Promise.resolve(ok(undefined));
      },
    },
    killSwitch: env.ZTAB_KILL_SWITCH,
    auditAnchorFile: env.ZTAB_AUDIT_ANCHOR_FILE,
    auditAnchorParentDir: env.ZTAB_AUDIT_ANCHOR_FILE === undefined ? undefined : dirname(env.ZTAB_AUDIT_ANCHOR_FILE),
    backupDir: env.ZTAB_BACKUP_DIR,
    codeRoot: runtimeCodeRoot,
    currentMasterKeyKid: () => currentMasterKeyKid,
    dbPath: env.ZTAB_DB_PATH,
    doctorFs: nodeDoctorFilesystem(),
    oauthClientConfigured: env.GOOGLE_CLIENT_ID !== undefined && env.GOOGLE_CLIENT_SECRET !== undefined,
    notificationSecretFile: env.ZTAB_NOTIFY_WEBHOOK_SECRET_FILE,
    notificationWebhookUrl: env.ZTAB_NOTIFY_WEBHOOK_URL,
    notifier: notifications.notifier,
    oauthAppStatus: env.ZTAB_OAUTH_APP_STATUS,
    approvalTtlMinutes: env.ZTAB_APPROVAL_TTL_MINUTES,
    ledgerRetentionDays: env.ZTAB_LEDGER_RETENTION_DAYS,
    sweepIntervalSeconds: env.ZTAB_SWEEP_INTERVAL_SECONDS,
    secretMaxGraceSeconds: env.ZTAB_SECRET_MAX_GRACE_HOURS * 3600,
    secretDefaultRateLimit: {
      callsPerMinute: env.ZTAB_SECRET_DEFAULT_CALLS_PER_MINUTE,
      callsPerDay: env.ZTAB_SECRET_DEFAULT_CALLS_PER_DAY,
    },
    maxAttempts: env.ZTAB_MAX_ATTEMPTS,
    previewTtlMinutes: env.ZTAB_PREVIEW_TTL_MINUTES,
    projectTtlHours: env.ZTAB_PROJECT_TTL_HOURS,
    containmentResolver: createDriveContainmentResolver({ maxDepth: env.ZTAB_CONTAINMENT_MAX_DEPTH }),
    containmentMemoSeconds: env.ZTAB_CONTAINMENT_MEMO_SECONDS,
    globalRequestsPerMinute: env.ZTAB_GLOBAL_REQUESTS_PER_MINUTE,
    globalOwnerRequestsPerMinute: env.ZTAB_GLOBAL_OWNER_REQUESTS_PER_MINUTE,
    allowedHosts: allowedHosts(env),
    allowedOrigins: allowedOrigins(env),
    maxBatchItems: env.ZTAB_MAX_BATCH_ITEMS,
    maxBodyBytes: env.ZTAB_MAX_BODY_BYTES,
    ownerAllowRemote: env.ZTAB_OWNER_ALLOW_REMOTE,
    ownerPeerAllowlist: env.ZTAB_OWNER_PEER_ALLOWLIST.split(',').map((entry) => entry.trim()).filter((entry) => entry.length > 0),
    failedAuthPerMinute: env.ZTAB_FAILED_AUTH_PER_MINUTE,
    sessionIdleMinutes: env.ZTAB_SESSION_IDLE_MINUTES,
    sessionAbsoluteHours: env.ZTAB_SESSION_ABSOLUTE_HOURS,
    publicOrigin: env.ZTAB_PUBLIC_ORIGIN,
    publicBasePath: env.ZTAB_PUBLIC_BASE_PATH,
    providerAdapters: {
      gmail: fakeGmailFor === null ? 'real' : 'fake',
      drive: fakeDriveFor === null ? 'real' : 'fake',
      http: env.ZTAB_HTTP_ADAPTER,
    },
    ownerAuthStatus,
    ownerSetupCodeFile: env.ZTAB_OWNER_SETUP_CODE_FILE,
    serverUid: process.getuid?.() ?? null,
    peerAddress: nodePeerAddress,
    secretHealth: () => secretHealthFacts(deps),
    releaseHealth: () => releaseHealthFacts({ releases: db.repositories.releases, clock: deps.clock, releaseLimits: releaseLimitsFrom(env) }),
    tlsEnvironment: tlsEnvironmentFlags(process.env),
    close: async () => {
      eventBus.shutdown();
      await websocket.close();
      await notifications.dispatcher?.close();
      await db.close();
    },
  };
  const recovered = await recoverInterruptedExecutions(deps);
  if (!recovered.ok) throw new Error(recovered.error.message);
  await reconcileAwaitingApprovalNotifications(deps);
  notifications.dispatcher?.start();
  return deps;
};
