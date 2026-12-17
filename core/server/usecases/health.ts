import { commitAttestationSchema, type HealthOutput } from '#core/contract/index.js';
import { err, internal, ok, type AppError, type Result } from '#core/domain/index.js';

import { normalizedKillSwitch, type KillSwitch } from '../kill-switch.js';
import type { BrokerPort, HealthPort } from '../ports.js';

export interface Attestation {
  version: string;
  sha: string;
}

type ProviderAdapters = Readonly<Record<string, 'real' | 'fake'>>;

export interface HealthDeps {
  health: HealthPort;
  brokerHealth?: Pick<BrokerPort, 'health'> | null;
  migrationsHead?: string | null;
  attestation: Attestation;
  ownerAllowRemote: boolean;
  ownerPeerAllowlist: readonly string[];
  auditAnchorFile: string | undefined;
  killSwitch: KillSwitch;
  ledgerRetentionDays: number;
  sweepIntervalSeconds: number | undefined;
  providerAdapters: ProviderAdapters;
  ownerAuthStatus: 'not_initialised' | 'initialised';
  lastVerifiedBackupAt?: () => string | null;
  cliBundle?: { sha256: string } | null | undefined;
}

const healthWarnings = (deps: HealthDeps): string[] => [
  ...(deps.ownerAllowRemote
    ? [`ZTAB_OWNER_ALLOW_REMOTE=true: owner routes are reachable from peers in ${deps.ownerPeerAllowlist.join(',')}`]
    : []),
  ...(deps.auditAnchorFile === undefined
    ? ['ZTAB_AUDIT_ANCHOR_FILE is off: the chain head lives only among the rows it protects']
    : []),
  ...(normalizedKillSwitch(deps.killSwitch) === 'off'
    ? []
    : [`ZTAB_KILL_SWITCH=${normalizedKillSwitch(deps.killSwitch)} is engaged`]),
  ...(deps.ledgerRetentionDays > 0 && deps.sweepIntervalSeconds === undefined
    ? ['ZTAB_LEDGER_RETENTION_DAYS is set but ZTAB_SWEEP_INTERVAL_SECONDS is off']
    : []),
];

export const liveness = (deps: HealthDeps): Result<Attestation & { status: 'ok' }, AppError> =>
  ok({ status: 'ok', ...deps.attestation });

export const readiness = async (
  deps: HealthDeps,
): Promise<Result<Attestation & { status: 'ok'; database: 'up' }, AppError>> =>
  (await deps.health.pingDatabase())
    ? ok({ status: 'ok', database: 'up', ...deps.attestation })
    : err(internal('Database is not reachable'));

export const ownerHealthReport = async (
  deps: HealthDeps,
): Promise<
  Result<
    Attestation & {
      status: 'ok';
      database: 'up' | 'down';
      ownerAllowRemote: boolean;
      ownerPeerAllowlist: string[];
      auditAnchor: 'configured' | 'off';
      killSwitch: 'off' | 'agent-writes' | 'all';
      retentionDays: number;
      sweepIntervalSeconds: number | null;
      warnings: string[];
      providerAdapter: 'real' | 'fake';
      providerAdapters: Record<string, 'real' | 'fake'>;
      ownerAuth: 'not_initialised' | 'initialised';
      globalLimiter: 'shared';
      lastVerifiedBackupAt?: string | null;
      cliBundleSha256?: string | null;
    },
    AppError
  >
> =>
  ok({
    status: 'ok',
    database: (await deps.health.pingDatabase()) ? 'up' : 'down',
    ownerAllowRemote: deps.ownerAllowRemote,
    ownerPeerAllowlist: [...deps.ownerPeerAllowlist],
    auditAnchor: deps.auditAnchorFile === undefined ? 'off' : 'configured',
    killSwitch: normalizedKillSwitch(deps.killSwitch),
    retentionDays: deps.ledgerRetentionDays,
    sweepIntervalSeconds: deps.sweepIntervalSeconds ?? null,
    warnings: healthWarnings(deps),
    providerAdapter: Object.values(deps.providerAdapters).includes('fake') ? 'fake' : 'real',
    providerAdapters: { ...deps.providerAdapters },
    ownerAuth: deps.ownerAuthStatus,
    globalLimiter: 'shared',
    ...(deps.lastVerifiedBackupAt === undefined ? {} : { lastVerifiedBackupAt: deps.lastVerifiedBackupAt() }),
    ...(deps.cliBundle === undefined ? {} : { cliBundleSha256: deps.cliBundle?.sha256 ?? null }),
    ...deps.attestation,
  });

export const healthReport = async (deps: HealthDeps): Promise<Result<HealthOutput, AppError>> => {
  const [database, broker] = await Promise.all([deps.health.pingDatabase(), deps.brokerHealth?.health()]);
  return ok({
    sha: commitAttestationSchema.safeParse(deps.attestation.sha).data ?? null,
    brokerSha: broker?.ok === true ? broker.value.commit : null,
    migrationsHead: deps.migrationsHead ?? null,
    database: database ? 'up' : 'down',
    broker: broker?.ok === true ? 'up' : 'down',
    lastVerifiedBackupAt: deps.lastVerifiedBackupAt?.() ?? null,
  });
};
