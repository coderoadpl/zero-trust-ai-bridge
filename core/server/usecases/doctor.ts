import {
  anchorContradicted,
  anchorRegressionMessage,
  parseAuditAnchorHistory,
  parseLastAuditAnchor,
  type DoctorCheck,
  type DoctorCheckStatus,
  type DoctorOutput,
} from '#core/contract/index.js';
import { compileGrantConstraints, ok, type AppError, type ConstraintPatternEngine, type Result } from '#core/domain/index.js';

import { normalizedKillSwitch, type KillSwitch } from '../kill-switch.js';
import type { AuditVerifyHead, Clock, ConnectionRepository, DoctorFilesystemPort, LedgerRepositories, NotifierPort, OperationRegistryPort } from '../ports.js';
import { authorizeOwner, type UseCaseContext } from '../authorize.js';

import type { ReleaseHealthFacts } from './releases.js';
import type { SecretHealthFacts } from './secrets.js';

type PublishingStatus = 'testing' | 'production';

interface TlsEnvironmentFlags {
  rejectUnauthorizedDisabled: boolean;
  extraCaCertsSet: boolean;
}

interface DoctorDeps {
  auditAnchorFile: string | undefined;
  auditAnchorParentDir: string | undefined;
  auditEvents: Pick<LedgerRepositories['auditEvents'], 'findBySeq'>;
  auditHead: AuditVerifyHead;
  backupDir: string | undefined;
  clock: Clock;
  connections: Pick<ConnectionRepository, 'list'>;
  credentials: Pick<LedgerRepositories['credentials'], 'list'>;
  codeRoot: string;
  currentMasterKeyKid: () => string;
  dbPath: string;
  doctorFs: DoctorFilesystemPort;
  oauthClientConfigured: boolean;
  patternEngine: ConstraintPatternEngine;
  registry: Pick<OperationRegistryPort, 'get'>;
  killSwitch: KillSwitch;
  ledgerRetentionDays: number;
  maintenance: Pick<LedgerRepositories['maintenance'], 'encryptedBlobKeyIds'>;
  notificationSecretFile: string | undefined;
  notificationWebhookUrl: string | undefined;
  notifier?: Pick<NotifierPort, 'lastDeliveryFailed'> | undefined;
  oauthAppStatus: PublishingStatus;
  ownerAuthStatus: 'not_initialised' | 'initialised';
  serverUid: number | null;
  attestation: { version: string; sha: string };
  secretHealth: () => Promise<SecretHealthFacts>;
  tlsEnvironment: TlsEnvironmentFlags;
  releaseEnabled?: boolean | undefined;
  releaseHealth?: (() => Promise<ReleaseHealthFacts>) | undefined;
}

interface DoctorInput {
  includeServerUid: boolean;
}

type DoctorServerOutput = DoctorOutput & { serverUid?: number | null };

const sevenDaysMs = 7 * 24 * 60 * 60 * 1000;
const fiveDaysMs = 5 * 24 * 60 * 60 * 1000;

const check = (id: string, status: DoctorCheckStatus, message: string, remedy?: string): DoctorCheck => ({
  id,
  status,
  message,
  ...(remedy === undefined ? {} : { remedy }),
});

const privateMode = (mode: number | null): boolean => mode !== null && (mode & 0o077) === 0;

const writableByGroupOrOther = (mode: number | null): boolean => mode !== null && (mode & 0o022) !== 0;

const nonPrivatePath = async (fs: DoctorFilesystemPort, path: string): Promise<boolean> => {
  const facts = await fs.pathFacts(path);
  return facts.exists && !privateMode(facts.mode);
};

const pathModeCheck = async (deps: DoctorDeps): Promise<DoctorCheck> => {
  const paths = [
    ...(deps.backupDir === undefined ? [] : [deps.backupDir]),
    ...(deps.auditAnchorParentDir === undefined ? [] : [deps.auditAnchorParentDir]),
  ];
  for (const path of paths) {
    if (await nonPrivatePath(deps.doctorFs, path)) {
      return check('paths.mode', 'warn', `${path} is group/other-accessible`, 'chmod 700 the directory');
    }
  }
  return check('paths.mode', 'ok', 'configured paths are private');
};

const codeWritableCheck = async (deps: DoctorDeps): Promise<DoctorCheck> => {
  const paths = [deps.codeRoot, `${deps.codeRoot}/apps`, `${deps.codeRoot}/core`, `${deps.codeRoot}/adapters`, `${deps.codeRoot}/node_modules`];
  for (const path of paths) {
    const facts = await deps.doctorFs.pathFacts(path);
    if (!facts.exists) continue;
    if (writableByGroupOrOther(facts.mode)) {
      return check('code.writable', 'warn', `${path} is group/other-writable`, 'install SR-23 runtime code from a service-owned copy not writable by agent uids');
    }
    if (deps.serverUid !== null && facts.uid !== null && facts.uid !== deps.serverUid) {
      return check('code.writable', 'warn', `${path} is owned by a different uid`, 'install SR-23 runtime code from a service-owned copy not writable by agent uids');
    }
  }
  return check('code.writable', 'ok', 'runtime code paths are not writable by other local uids');
};

const anchorCheck = async (deps: DoctorDeps): Promise<DoctorCheck> => {
  if (deps.auditAnchorFile === undefined) {
    return check('anchor', 'warn', 'ZTAB_AUDIT_ANCHOR_FILE is unset', 'store the audit anchor outside the data directory');
  }
  const contents = await deps.doctorFs.readText(deps.auditAnchorFile);
  const history = contents === null ? { hasRestoreMarker: false } : parseAuditAnchorHistory(contents);
  const anchor = contents === null ? null : parseLastAuditAnchor(contents);
  if (anchor !== null && anchor.seq > 0) {
    const anchored = await deps.auditEvents.findBySeq(anchor.seq);
    if (anchorContradicted(anchor, { ...deps.auditHead, hashAtSeq: anchored?.hash ?? null })) {
      return check('anchor', 'fail', anchorRegressionMessage(anchor), 'restore from a verified backup or investigate ledger tampering');
    }
    if (history.hasRestoreMarker) {
      return check('anchor', 'warn', 'audit anchor history includes a forced restore marker', 'review the restore record');
    }
  }
  const anchorFacts = await deps.doctorFs.pathFacts(deps.auditAnchorFile);
  const dbFacts = await deps.doctorFs.pathFacts(deps.dbPath);
  if (anchorFacts.exists && anchorFacts.stDev !== null && dbFacts.exists && dbFacts.stDev !== null && anchorFacts.stDev === dbFacts.stDev) {
    return check('anchor', 'warn', 'audit anchor is on the same device as ZTAB_DB_PATH', 'put ZTAB_AUDIT_ANCHOR_FILE on separate storage');
  }
  return check('anchor', 'ok', 'audit anchor agrees with the live chain');
};

const masterKeyCheck = async (deps: DoctorDeps): Promise<DoctorCheck> => {
  const kids = await (deps.maintenance.encryptedBlobKeyIds?.() ?? Promise.resolve([]));
  const stale = kids.filter((kid) => kid !== deps.currentMasterKeyKid());
  if (kids.length > 0 && stale.length === kids.length) {
    return check('master_key', 'fail', 'master key does not match any encrypted ledger payload', 'start with the key that wrote the ledger');
  }
  return stale.length === 0
    ? check('master_key', 'ok', 'master key is current for encrypted ledger payloads')
    : check('master_key', 'warn', 'ledger contains payloads encrypted with an older key id', 'run ztab keys rotate');
};

const connectionCheck = async (deps: Pick<DoctorDeps, 'connections'>): Promise<DoctorCheck> => {
  const connections = await deps.connections.list();
  const reconnecting = connections.filter((connection) => connection.status === 'needs_reconnect');
  return reconnecting.length === 0
    ? check('connections', 'ok', 'all connections are active or revoked')
    : check('connections', 'warn', `${String(reconnecting.length)} connection(s) need reconnect`, 'reconnect the affected account');
};

const grantPatternsCheck = async (deps: Pick<DoctorDeps, 'credentials' | 'patternEngine' | 'registry'>): Promise<DoctorCheck> => {
  const failures: string[] = [];
  for (const credential of await deps.credentials.list()) {
    if (credential.revokedAt !== null) continue;
    for (const grant of credential.grants) {
      const descriptor = deps.registry.get(grant.operationId);
      if (descriptor === null) {
        failures.push(`${credential.id}:${grant.operationId}:*`);
        continue;
      }
      const compiled = compileGrantConstraints(grant, { constrainable: [...descriptor.meta.constrainable] }, deps.patternEngine);
      if (compiled.ok) continue;
      const failedPaths = Object.entries(grant.constraints).flatMap(([path, constraint]) => {
        const constrainable = descriptor.meta.constrainable.filter((item) => item.path === path);
        if (constrainable.length === 0) return [];
        const isolated = compileGrantConstraints(
          { ...grant, constraints: { [path]: constraint } },
          { constrainable: [...constrainable] },
          deps.patternEngine,
        );
        return isolated.ok ? [] : [path];
      });
      for (const path of failedPaths.length > 0 ? failedPaths : ['*']) {
        failures.push(`${credential.id}:${grant.operationId}:${path}`);
      }
    }
  }
  return failures.length === 0
    ? check('grants.patterns', 'ok', 'stored grant constraints compile')
    : check('grants.patterns', 'warn', `${String(failures.length)} stored grant constraint(s) no longer compile: ${failures.join(', ')}`, 'revoke and reissue the listed credentials with RE2 patterns');
};

const refreshTokenAgeCheck = async (deps: Pick<DoctorDeps, 'connections' | 'clock' | 'oauthAppStatus'>): Promise<DoctorCheck> => {
  if (deps.oauthAppStatus !== 'testing') return check('refresh_token.age', 'ok', 'OAuth app status is production');
  const now = Date.parse(deps.clock.nowIso());
  const active = (await deps.connections.list()).filter((connection) => connection.status === 'active');
  let worst: DoctorCheck | null = null;
  for (const connection of active) {
    const issued = Date.parse(connection.refreshTokenIssuedAt ?? connection.createdAt);
    const age = now - issued;
    const expiry = new Date(issued + sevenDaysMs).toISOString();
    const message = `Testing-status refresh tokens expire 7 days after consent: reconnect before ${expiry} or publish the app`;
    const remedy = `reconnect ${connection.id} before ${expiry}, or publish the OAuth app`;
    if (age >= sevenDaysMs) return check('refresh_token.age', 'fail', message, remedy);
    if (age >= fiveDaysMs) worst = check('refresh_token.age', 'warn', message, remedy);
  }
  return worst ?? check('refresh_token.age', 'ok', 'testing refresh tokens are younger than 5 days');
};

const notificationCheck = async (
  deps: Pick<DoctorDeps, 'doctorFs' | 'notificationSecretFile' | 'notificationWebhookUrl' | 'notifier'>,
): Promise<DoctorCheck> => {
  if (deps.notificationWebhookUrl === undefined) return check('notifications', 'ok', 'notifications are off');
  if (deps.notificationSecretFile === undefined) {
    return check('notifications', 'fail', 'notification webhook is set without a secret file', 'set ZTAB_NOTIFY_WEBHOOK_SECRET_FILE to a 0600 file');
  }
  const facts = await deps.doctorFs.pathFacts(deps.notificationSecretFile);
  if (!facts.exists || facts.kind !== 'file' || !privateMode(facts.mode)) {
    return check('notifications', 'fail', 'notification secret file is missing or not 0600', 'create a 0600 webhook secret file');
  }
  if ((await deps.notifier?.lastDeliveryFailed()) === true) {
    return check('notifications', 'warn', 'the last notification delivery attempt failed', 'check the webhook receiver and the notification.failed audit events');
  }
  return check('notifications', 'ok', 'notification webhook secret file is private');
};

const backupCheck = async (deps: Pick<DoctorDeps, 'backupDir' | 'clock' | 'doctorFs'>): Promise<DoctorCheck> => {
  if (deps.backupDir === undefined) {
    return check('backups', 'warn', 'ZTAB_BACKUP_DIR is unset', 'set ZTAB_BACKUP_DIR and run ztab backup create');
  }
  const newest = await deps.doctorFs.newestBackupManifest(deps.backupDir);
  if (newest === null) return check('backups', 'warn', 'no backup manifest was found', 'run ztab backup create');
  const age = Date.parse(deps.clock.nowIso()) - Date.parse(newest.createdAt);
  return age > sevenDaysMs
    ? check('backups', 'warn', 'newest backup is older than 7 days', 'run ztab backup create')
    : check('backups', 'ok', 'newest backup is recent');
};

const tlsEnvironmentCheck = (flags: TlsEnvironmentFlags): DoctorCheck => {
  if (flags.rejectUnauthorizedDisabled) {
    return check('secrets.tls_env', 'fail', 'NODE_TLS_REJECT_UNAUTHORIZED=0 is set', 'unset NODE_TLS_REJECT_UNAUTHORIZED in the server environment');
  }
  return flags.extraCaCertsSet
    ? check('secrets.tls_env', 'warn', 'NODE_EXTRA_CA_CERTS is set: secret calls ignore it, other outbound calls may trust it', 'unset NODE_EXTRA_CA_CERTS in the server environment')
    : check('secrets.tls_env', 'ok', 'the TLS environment keeps certificate verification on');
};

const secretChecks = async (deps: Pick<DoctorDeps, 'secretHealth' | 'tlsEnvironment'>): Promise<readonly DoctorCheck[]> => {
  const facts = await deps.secretHealth();
  const remedy = 'change the binding with ztab secret set <pool>/<name>';
  return [
    facts.insecureTransportRules === 0
      ? check('secrets.transport', 'ok', 'every secret host rule uses TLS')
      : check('secrets.transport', 'warn', `${String(facts.insecureTransportRules)} secret host rule(s) send the value without TLS`, remedy),
    facts.queryPlacements === 0
      ? check('secrets.query_placement', 'ok', 'no secret is placed in the URL query')
      : check('secrets.query_placement', 'warn', `${String(facts.queryPlacements)} secret(s) use query placement: the value lands in the provider's URL logs`, remedy),
    facts.autoPolicyUsable.length === 0
      ? check('secrets.auto', 'ok', 'no auto credential can run a secret call without owner approval')
      : check('secrets.auto', 'warn', `auto credentials can call without owner approval through: ${facts.autoPolicyUsable.join(', ')}`, 'set the approval policy back to batch or revoke the auto credential'),
    facts.overdueGraceVersions === 0
      ? check('secrets.grace_overdue', 'ok', 'no superseded secret version outlived its grace window')
      : check('secrets.grace_overdue', 'warn', `${String(facts.overdueGraceVersions)} superseded secret version(s) past their grace window still hold ciphertext`, 'check that the sweeper runs'),
    tlsEnvironmentCheck(deps.tlsEnvironment),
  ];
};

const releaseEnabledCheck = (enabled: boolean): DoctorCheck =>
  enabled
    ? check(
        'release.enabled',
        'warn',
        'ZTAB_RELEASE_ENABLED=true: devices granted a releasable secret can obtain its value',
        'set ZTAB_RELEASE_ENABLED=false unless this instance is meant to release values',
      )
    : check('release.enabled', 'ok', 'secret release is off (ZTAB_RELEASE_ENABLED=false)');

const noReleaseFacts: ReleaseHealthFacts = { leaseGrants: [], leaseGrantsOverBound: [], maxLeaseSeconds: 0, argvProfiles: [], stdoutProfiles: [], collectOverdue: 0 };

const leaseOverBoundText = (facts: ReleaseHealthFacts): string =>
  facts.leaseGrantsOverBound.length === 0
    ? ''
    : `; above ZTAB_RELEASE_MAX_LEASE_SECONDS=${String(facts.maxLeaseSeconds)}, so an approval opens only ${String(facts.maxLeaseSeconds)} s: ${facts.leaseGrantsOverBound.join(', ')}`;

const leaseCheck = (facts: ReleaseHealthFacts): DoctorCheck =>
  facts.leaseGrants.length === 0
    ? check('release.lease', 'ok', 'no release grant is in lease mode')
    : check(
        'release.lease',
        'warn',
        `lease grants release values without an owner act while a lease runs: ${facts.leaseGrants.join(', ')}${leaseOverBoundText(facts)}`,
        facts.leaseGrantsOverBound.length === 0
          ? 'change the grant to --mode approval or remove it with ztab release ungrant'
          : 'grant the lease again with a --lease within the bound, change it to --mode approval or remove it with ztab release ungrant',
      );

const releaseChecks = async (deps: Pick<DoctorDeps, 'releaseEnabled' | 'releaseHealth'>): Promise<readonly DoctorCheck[]> => {
  const facts = (await deps.releaseHealth?.()) ?? noReleaseFacts;
  return [
    releaseEnabledCheck(deps.releaseEnabled === true),
    leaseCheck(facts),
    facts.argvProfiles.length === 0
      ? check('release.argv', 'ok', 'no release profile puts the value into an argument')
      : check(
          'release.argv',
          'warn',
          `arg profiles put the value into the process list, readable by every local user: ${facts.argvProfiles.join(', ')}`,
          'move the profile to an env, stdin or file target',
        ),
    facts.stdoutProfiles.length === 0
      ? check('release.stdout', 'ok', 'no release profile prints the value')
      : check(
          'release.stdout',
          'warn',
          `stdout profiles print the value for the device agent to read: ${facts.stdoutProfiles.join(', ')}`,
          'move the profile to a child or helper target, or delete it',
        ),
    facts.collectOverdue === 0
      ? check('release.overdue', 'ok', 'no approved release is past its collect window')
      : check(
          'release.overdue',
          'warn',
          `${String(facts.collectOverdue)} approved release(s) past their collect window were not swept`,
          'check that the sweeper runs',
        ),
  ];
};

const worstStatus = (checks: readonly DoctorCheck[]): DoctorCheckStatus => {
  if (checks.some((entry) => entry.status === 'fail')) return 'fail';
  if (checks.some((entry) => entry.status === 'warn')) return 'warn';
  return 'ok';
};

export const doctor = async (
  deps: DoctorDeps,
  ctx: UseCaseContext,
  input: DoctorInput,
): Promise<Result<DoctorServerOutput, AppError>> => {
  const owner = authorizeOwner(ctx, 'ops:manage');
  if (!owner.ok) return owner;
  const checks = [
    check(
      'owner.initialised',
      deps.ownerAuthStatus === 'initialised' ? 'ok' : 'fail',
      deps.ownerAuthStatus === 'initialised' ? 'owner token is initialised' : 'owner token is not initialised',
      deps.ownerAuthStatus === 'initialised' ? undefined : 'run ztab owner init',
    ),
    await masterKeyCheck(deps),
    await codeWritableCheck(deps),
    await pathModeCheck(deps),
    await anchorCheck(deps),
    check(
      'oauth.client',
      deps.oauthClientConfigured ? 'ok' : 'warn',
      deps.oauthClientConfigured ? 'OAuth client is configured' : 'OAuth client id or secret is unset',
      deps.oauthClientConfigured ? undefined : 'configure OAuth credentials before live use',
    ),
    await connectionCheck(deps),
    await grantPatternsCheck(deps),
    await refreshTokenAgeCheck(deps),
    check(
      'kill_switch',
      normalizedKillSwitch(deps.killSwitch) === 'off' ? 'ok' : 'warn',
      `ZTAB_KILL_SWITCH=${normalizedKillSwitch(deps.killSwitch)}`,
      normalizedKillSwitch(deps.killSwitch) === 'off' ? undefined : 'set ZTAB_KILL_SWITCH=off to allow normal operation',
    ),
    check(
      'retention',
      deps.ledgerRetentionDays === 0 ? 'warn' : 'ok',
      deps.ledgerRetentionDays === 0 ? 'ZTAB_LEDGER_RETENTION_DAYS=0' : `retention is ${String(deps.ledgerRetentionDays)} day(s)`,
      deps.ledgerRetentionDays === 0 ? 'choose a retention window when undo history may be purged' : undefined,
    ),
    await notificationCheck(deps),
    await backupCheck(deps),
    ...(await secretChecks(deps)),
    ...(await releaseChecks(deps)),
    check('version', 'ok', `version ${deps.attestation.version} commit ${deps.attestation.sha}`),
  ];
  return ok({
    checks,
    worst: worstStatus(checks),
    ...(input.includeServerUid ? { serverUid: deps.serverUid } : {}),
  });
};
