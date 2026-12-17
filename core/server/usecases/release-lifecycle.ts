import type {
  ReleaseApproveInput,
  ReleaseCollectOutput,
  ReleaseDetailOutput,
  ReleaseGetOutput,
  ReleaseProfileAgent,
  ReleasePublic,
  ReleaseReportInput,
  ReleaseRequestInput,
  ReleasesListInput,
} from '#core/contract/index.js';
import {
  appError,
  approvalInvalid,
  canonicalize,
  conflict,
  credentialExpired,
  err,
  forbidden,
  internal,
  isoPlusSeconds,
  jsonValueSchema,
  notFound,
  ok,
  rateLimited,
  releaseBindingOf,
  releaseBindingText,
  releaseClaimRefusal,
  releaseEffectiveMode,
  releaseLeaseLength,
  releaseLeaseLive,
  validation,
  type AppError,
  type ReleaseClaim,
  type ReleaseGrant,
  type ReleaseLifecycleLimits,
  type ReleaseLimits,
  type Result,
  type SecretRelease,
} from '#core/domain/index.js';

import { authorize, authorizeAgent, authorizeOwner, type UseCaseContext } from '../authorize.js';
import { stopsAgentWrites, type KillSwitch } from '../kill-switch.js';
import type {
  Clock,
  HasherPort,
  IdGenerator,
  LedgerRepositories,
  NotifierPort,
  ReleaseCollectFacts,
  ReleaseCollectVerdict,
  ReleaseRequestFacts,
  ReleaseRequestPlan,
  ReleaseView,
} from '../ports.js';

import { releaseAudit } from './releases.js';

interface ReleaseLifecycleDeps {
  releases: Pick<LedgerRepositories['releases'], 'listReleases' | 'findRelease' | 'grantedProfiles' | 'request' | 'approve' | 'close' | 'collect' | 'report'>;
  ids: IdGenerator;
  clock: Clock;
  hasher: HasherPort;
  killSwitch: KillSwitch;
  releaseEnabled: boolean;
  releaseLifecycle: ReleaseLifecycleLimits;
  releaseLimits: Pick<ReleaseLimits, 'maxLeaseSeconds'>;
  notifier: Pick<NotifierPort, 'enqueue'>;
}

const RELEASE_LIST_LIMIT = 200;

const releaseNotFound = (): AppError => notFound('Release not found');

const hashMismatch = (): AppError =>
  approvalInvalid('The release no longer matches what was rendered; render it again', { reason: 'release_hash_mismatch' });

const notGranted = (): AppError => forbidden('Release profile is not granted to this credential', { reason: 'release_not_granted' });

const modeNotAdmitted = (): AppError =>
  forbidden('The release was decided under a lease that no longer admits it', { reason: 'release_mode_not_admitted' });

const systemAudit = (deps: Pick<ReleaseLifecycleDeps, 'ids'>, at: string) => releaseAudit(deps, { kind: 'system' }, at);

const releasePublic = (view: ReleaseView): ReleasePublic => {
  const { credentialId, profileId, secretId, ...release } = view.release;
  return {
    ...release,
    credential: { id: credentialId, name: view.credentialName },
    profile: { id: profileId, name: view.profile.name },
    secret: { id: secretId, pool: view.secret.pool, name: view.secret.name },
  };
};

type BindingDeps = Pick<ReleaseLifecycleDeps, 'hasher' | 'releaseLimits'>;

const releaseBindingHash = (deps: BindingDeps, view: Pick<ReleaseRequestFacts, 'profile' | 'secret' | 'grant'>, credentialId: string, claim: ReleaseClaim): string =>
  deps.hasher.sha256Hex(
    releaseBindingText(
      releaseBindingOf(
        {
          credentialId,
          profileId: view.profile.id,
          profileConfigVersion: view.profile.configVersion,
          secretId: view.secret.id,
          releaseMode: view.secret.releaseMode,
          grant: view.grant,
          claim,
        },
        deps.releaseLimits,
      ),
    ),
  );

const boundGrant = (deps: BindingDeps, view: ReleaseView): ReleaseGrant | null => {
  const { release, grant, profile, secret } = view;
  if (grant === null || profile.deletedAt !== null || release.claim === null) return null;
  return releaseBindingHash(deps, { profile, secret, grant }, release.credentialId, release.claim) === release.bindingHash ? grant : null;
};

const leaseWouldOpen = (view: ReleaseView, grant: ReleaseGrant | null, limits: BindingDeps['releaseLimits']): ReleaseDetailOutput['leaseWouldOpen'] => {
  if (grant === null || view.release.status !== 'pending' || releaseEffectiveMode(view.secret.releaseMode, grant.mode) !== 'lease') return null;
  const seconds = releaseLeaseLength(grant, limits);
  return seconds === null ? null : { seconds };
};

const releaseDetail = (deps: BindingDeps, view: ReleaseView, nowIso: string): ReleaseDetailOutput => {
  const effectiveMode = view.grant === null ? null : releaseEffectiveMode(view.secret.releaseMode, view.grant.mode);
  const current = boundGrant(deps, view);
  return {
    release: releasePublic(view),
    profile: {
      description: view.profile.description,
      target: view.profile.target,
      command: view.profile.command,
      configVersion: view.profile.configVersion,
      deletedAt: view.profile.deletedAt,
    },
    secret: { releaseMode: view.secret.releaseMode, currentVersion: view.secret.currentVersion, revoked: view.secret.revokedAt !== null },
    grant:
      view.grant === null
        ? null
        : {
            mode: view.grant.mode,
            leaseSeconds: view.grant.leaseSeconds,
            leaseUntil: view.grant.leaseUntil,
            leaseLive: releaseLeaseLive(view.grant, view.profile.configVersion, nowIso, deps.releaseLimits),
          },
    effectiveMode,
    leaseWouldOpen: leaseWouldOpen(view, current, deps.releaseLimits),
    bindingCurrent: current !== null,
  };
};

const serverSwitchOff = (): AppError => forbidden('Secret release is off on this server (ZTAB_RELEASE_ENABLED=false)', { reason: 'release_disabled_server' });

const agentSwitchRefusal = (deps: Pick<ReleaseLifecycleDeps, 'releaseEnabled'>, ctx: UseCaseContext): Result<void, AppError> =>
  ctx.actor.kind === 'agent' && !deps.releaseEnabled ? err(serverSwitchOff()) : ok(undefined);

const ownedBy = (ctx: UseCaseContext, view: ReleaseView): boolean => ctx.actor.kind === 'owner' || (ctx.actor.kind === 'agent' && ctx.actor.credential.id === view.release.credentialId);

export const listReleases = async (deps: Pick<ReleaseLifecycleDeps, 'releases' | 'releaseEnabled'>, ctx: UseCaseContext, input: ReleasesListInput): Promise<Result<ReleasePublic[], AppError>> => {
  const allowed = authorize(ctx, 'release:read');
  if (!allowed.ok) return allowed;
  const switched = agentSwitchRefusal(deps, ctx);
  if (!switched.ok) return switched;
  const credentialId = ctx.actor.kind === 'agent' ? ctx.actor.credential.id : input.credential;
  const views = await deps.releases.listReleases({ credentialId, profileId: input.profile, status: input.status, limit: RELEASE_LIST_LIMIT });
  return ok(views.map(releasePublic));
};

type RegistryDeps = Pick<ReleaseLifecycleDeps, 'releases' | 'clock' | 'releaseLimits'>;

const registryOf = async (deps: RegistryDeps, credentialId: string): Promise<ReleaseProfileAgent[]> => {
  const nowIso = deps.clock.nowIso();
  return (await deps.releases.grantedProfiles(credentialId)).map(({ profile, secret, grant }) => ({
    id: profile.id,
    name: profile.name,
    description: profile.description,
    secret,
    target: profile.target,
    command: profile.command,
    grantMode: grant.mode,
    leaseUntil: releaseLeaseLive(grant, profile.configVersion, nowIso, deps.releaseLimits) ? grant.leaseUntil : null,
  }));
};

export const getRelease = async (
  deps: RegistryDeps & Pick<ReleaseLifecycleDeps, 'releaseEnabled' | 'hasher'>,
  ctx: UseCaseContext,
  releaseId: string,
): Promise<Result<ReleaseGetOutput, AppError>> => {
  const allowed = authorize(ctx, 'release:read');
  if (!allowed.ok) return allowed;
  const switched = agentSwitchRefusal(deps, ctx);
  if (!switched.ok) return switched;
  const view = await deps.releases.findRelease(releaseId);
  if (view === null || !ownedBy(ctx, view)) return err(releaseNotFound());
  if (ctx.actor.kind !== 'agent') return ok(releaseDetail(deps, view, deps.clock.nowIso()));
  const registry = await registryOf(deps, ctx.actor.credential.id);
  return ok({ release: releasePublic(view), profile: registry.find((profile) => profile.id === view.release.profileId) ?? null });
};

export const approveRelease = async (
  deps: Pick<ReleaseLifecycleDeps, 'releases' | 'clock' | 'ids' | 'hasher' | 'releaseLifecycle' | 'releaseLimits'>,
  ctx: UseCaseContext,
  releaseId: string,
  input: ReleaseApproveInput,
): Promise<Result<ReleaseDetailOutput, AppError>> => {
  const owner = authorizeOwner(ctx, 'release:approve');
  if (!owner.ok) return owner;
  const approved = await deps.releases.approve({
    releaseId,
    clock: deps.clock,
    collectSeconds: deps.releaseLifecycle.collectSeconds,
    plan: (view) => {
      const { release } = view;
      if (release.status !== 'pending') return err(conflict('Release is not pending', { reason: 'release_not_pending', status: release.status }));
      if (input.expectedReleaseHash !== release.bindingHash) return err(hashMismatch());
      const grant = boundGrant(deps, view);
      if (grant === null) return err(hashMismatch());
      const leaseAdmitted = releaseEffectiveMode(view.secret.releaseMode, grant.mode) === 'lease';
      const openLease = input.openLease ?? leaseAdmitted;
      if (openLease && !leaseAdmitted) return err(validation('Only a lease grant of a secret in lease mode opens a lease', { reason: 'lease_not_admitted' }));
      return ok({ leaseSeconds: openLease ? releaseLeaseLength(grant, deps.releaseLimits) : null });
    },
    audit: (at) => releaseAudit(deps, owner.value, at),
    systemAudit: (at) => systemAudit(deps, at),
  });
  return approved.ok ? ok(releaseDetail(deps, approved.value.view, approved.value.nowIso)) : approved;
};

export const rejectRelease = async (
  deps: Pick<ReleaseLifecycleDeps, 'releases' | 'clock' | 'ids'>,
  ctx: UseCaseContext,
  releaseId: string,
): Promise<Result<ReleasePublic, AppError>> => {
  const owner = authorizeOwner(ctx, 'release:approve');
  if (!owner.ok) return owner;
  const nowIso = deps.clock.nowIso();
  const rejected = await deps.releases.close({
    releaseId,
    nowIso,
    to: 'rejected',
    credentialId: null,
    audit: releaseAudit(deps, owner.value, nowIso),
    systemAudit: systemAudit(deps, nowIso),
  });
  return rejected.ok ? ok(releasePublic(rejected.value)) : rejected;
};

const auditActorOf = (ctx: UseCaseContext) => (ctx.actor.kind === 'agent' ? { kind: 'agent' as const, credentialId: ctx.actor.credential.id } : ctx.actor);

export const cancelRelease = async (
  deps: Pick<ReleaseLifecycleDeps, 'releases' | 'clock' | 'ids' | 'releaseEnabled'>,
  ctx: UseCaseContext,
  releaseId: string,
): Promise<Result<ReleasePublic, AppError>> => {
  const allowed = authorize(ctx, 'release:read');
  if (!allowed.ok) return allowed;
  const switched = agentSwitchRefusal(deps, ctx);
  if (!switched.ok) return switched;
  const nowIso = deps.clock.nowIso();
  const cancelled = await deps.releases.close({
    releaseId,
    nowIso,
    to: 'cancelled',
    credentialId: ctx.actor.kind === 'agent' ? ctx.actor.credential.id : null,
    audit: releaseAudit(deps, auditActorOf(ctx), nowIso),
    systemAudit: systemAudit(deps, nowIso),
  });
  return cancelled.ok ? ok(releasePublic(cancelled.value)) : cancelled;
};

export const grantedReleaseProfiles = async (deps: RegistryDeps & Pick<ReleaseLifecycleDeps, 'releaseEnabled'>, ctx: UseCaseContext): Promise<Result<ReleaseProfileAgent[], AppError>> => {
  const agent = authorizeAgent(ctx, 'release:request');
  if (!agent.ok) return agent;
  const switched = agentSwitchRefusal(deps, ctx);
  if (!switched.ok) return switched;
  return ok(await registryOf(deps, agent.value.credential.id));
};

const releaseSwitchRefusal = (deps: Pick<ReleaseLifecycleDeps, 'killSwitch' | 'releaseEnabled'>): AppError | null => {
  if (stopsAgentWrites(deps.killSwitch)) return forbidden('Release is disabled by ZTAB_KILL_SWITCH', { reason: 'kill_switch' });
  return deps.releaseEnabled ? null : serverSwitchOff();
};

const claimText = (claim: ReleaseClaim | null): string => (claim === null ? '' : canonicalize(jsonValueSchema.parse(JSON.parse(JSON.stringify(claim)))));

const requestPlan =
  (deps: Pick<ReleaseLifecycleDeps, 'ids' | 'hasher' | 'releaseLifecycle' | 'releaseLimits'>, input: { credentialId: string; claim: ReleaseClaim; clientRef: string | null; peer: string }) =>
  (facts: ReleaseRequestFacts, nowIso: string): Result<ReleaseRequestPlan, AppError> => {
    const { profile, secret, grant, existing } = facts;
    if (existing !== null) {
      return existing.profileId === profile.id && claimText(existing.claim) === claimText(input.claim)
        ? ok({ kind: 'replay', release: existing })
        : err(conflict('clientRef already names another release of this credential', { reason: 'client_ref_reused' }));
    }
    if (secret.releaseMode === 'off') return err(forbidden('The secret is not releasable', { reason: 'release_disabled' }));
    if (secret.revokedAt !== null) return err(forbidden('Secret is revoked', { reason: 'secret_revoked' }));
    if (!secret.currentVersionUsable) return err(forbidden('Secret has no usable version', { reason: 'secret_no_usable_version' }));
    const claimRefused = releaseClaimRefusal(input.claim, profile.command);
    if (claimRefused !== null) return err(claimRefused);
    if (facts.pendingCount >= deps.releaseLifecycle.maxPending) {
      return err(rateLimited('Too many pending releases for this credential', { reason: 'release_pending_cap', limit: deps.releaseLifecycle.maxPending }));
    }
    if (facts.usedToday >= grant.releasesPerDay) return err(rateLimited('The daily release bucket of this grant is empty', { reason: 'release_daily_bucket', limit: grant.releasesPerDay }));
    const leased = releaseEffectiveMode(secret.releaseMode, grant.mode) === 'lease' && releaseLeaseLive(grant, profile.configVersion, nowIso, deps.releaseLimits);
    const release: SecretRelease = {
      id: deps.ids.nextId(),
      credentialId: input.credentialId,
      profileId: profile.id,
      secretId: secret.id,
      profileConfigVersion: profile.configVersion,
      status: leased ? 'approved' : 'pending',
      clientRef: input.clientRef,
      claim: input.claim,
      peer: input.peer,
      bindingHash: releaseBindingHash(deps, facts, input.credentialId, input.claim),
      decidedBy: leased ? 'lease' : null,
      openedLease: false,
      createdAt: nowIso,
      decidedAt: leased ? nowIso : null,
      collectableUntil: leased ? isoPlusSeconds(nowIso, deps.releaseLifecycle.collectSeconds) : null,
      collectedAt: null,
      expiresAt: leased ? null : isoPlusSeconds(nowIso, deps.releaseLifecycle.pendingSeconds),
      secretVersion: null,
      refusal: null,
      report: null,
    };
    return ok({ kind: 'create', release });
  };

export const requestRelease = async (
  deps: ReleaseLifecycleDeps,
  ctx: UseCaseContext,
  input: ReleaseRequestInput,
  peer: string,
): Promise<Result<ReleasePublic, AppError>> => {
  const agent = authorizeAgent(ctx, 'release:request');
  if (!agent.ok) return agent;
  const switched = releaseSwitchRefusal(deps);
  if (switched !== null) return err(switched);
  const credentialId = agent.value.credential.id;
  const requested = await deps.releases.request({
    credentialId,
    profileName: input.profile,
    clientRef: input.clientRef ?? null,
    clock: deps.clock,
    plan: requestPlan(deps, { credentialId, claim: input.claim, clientRef: input.clientRef ?? null, peer: peer.slice(0, 256) }),
    audit: (at) => releaseAudit(deps, { kind: 'agent', credentialId }, at),
  });
  if (!requested.ok) return requested;
  const { view, created } = requested.value;
  if (created && view.release.status === 'pending') {
    await deps.notifier.enqueue({ event: 'release.awaiting_approval', releaseId: view.release.id, profileId: view.release.profileId, credentialId });
  }
  return ok(releasePublic(view));
};

const deny = (error: AppError): ReleaseCollectVerdict => ({ kind: 'deny', error });

const refuse = (error: AppError): ReleaseCollectVerdict => ({ kind: 'refuse', error });

const statusDenial = (release: SecretRelease): AppError | null => {
  switch (release.status) {
    case 'approved':
      return null;
    case 'collected':
      return conflict('The release was already collected', { reason: 'already_collected' });
    case 'collect_expired':
      return conflict('The collect window of the release has passed', { reason: 'collect_expired' });
    case 'rejected':
      return forbidden('The owner rejected the release', { reason: 'release_rejected' });
    case 'refused':
      return release.refusal === null
        ? conflict('The release is not approved', { reason: 'release_not_approved', status: release.status })
        : appError(release.refusal.code, 'The release was refused', { reason: release.refusal.reason });
    default:
      return conflict('The release is not approved', { reason: 'release_not_approved', status: release.status });
  }
};

const credentialLapsed = (credential: ReleaseCollectFacts['credential'], nowIso: string): boolean =>
  credential.revokedAt !== null || (credential.expiresAt !== null && Date.parse(credential.expiresAt) <= Date.parse(nowIso));

const collectVerdict =
  (deps: Pick<ReleaseLifecycleDeps, 'killSwitch' | 'releaseEnabled' | 'releaseLimits'>) =>
  (facts: ReleaseCollectFacts, nowIso: string): ReleaseCollectVerdict => {
    const { release, grant, profile, secret } = facts;
    const switched = releaseSwitchRefusal(deps);
    const denial = statusDenial(release);
    if (denial !== null) return deny(switched ?? denial);
    if (switched !== null) return refuse(switched);
    if (credentialLapsed(facts.credential, nowIso)) return refuse(credentialExpired('Credential expired or revoked', { reason: 'credential_expired' }));
    if (grant === null) return refuse(notGranted());
    if (release.decidedBy === 'lease' && !releaseLeaseLive(grant, release.profileConfigVersion, nowIso, deps.releaseLimits)) return refuse(modeNotAdmitted());
    if (profile.deletedAt !== null || profile.configVersion !== release.profileConfigVersion) {
      return refuse(conflict('The profile changed after the request', { reason: 'release_profile_changed' }));
    }
    if (secret.revokedAt !== null) return refuse(forbidden('Secret is revoked', { reason: 'secret_revoked' }));
    if (secret.releaseMode === 'off') return refuse(forbidden('The secret is not releasable', { reason: 'release_disabled' }));
    if (release.decidedBy === 'lease' && secret.releaseMode !== 'lease') return refuse(modeNotAdmitted());
    if (!secret.currentVersionUsable) return refuse(forbidden('Secret has no usable version', { reason: 'secret_no_usable_version' }));
    if (facts.usedToday >= grant.releasesPerDay) return refuse(rateLimited('The daily release bucket of this grant is empty', { reason: 'release_daily_bucket', limit: grant.releasesPerDay }));
    return { kind: 'collect' };
  };

export const collectRelease = async (
  deps: Pick<ReleaseLifecycleDeps, 'releases' | 'clock' | 'ids' | 'killSwitch' | 'releaseEnabled' | 'releaseLimits'>,
  ctx: UseCaseContext,
  releaseId: string,
): Promise<Result<ReleaseCollectOutput, AppError>> => {
  const agent = authorizeAgent(ctx, 'release:request');
  if (!agent.ok) return agent;
  const credentialId = agent.value.credential.id;
  const collected = await deps.releases.collect({
    releaseId,
    credentialId,
    clock: deps.clock,
    verdict: collectVerdict(deps),
    audit: (at) => releaseAudit(deps, { kind: 'agent', credentialId }, at),
    systemAudit: (at) => systemAudit(deps, at),
  });
  if (!collected.ok) return collected;
  const { view, value, nowIso } = collected.value;
  const version = view.release.secretVersion;
  if (version === null) return err(internal('The collected release names no secret version'));
  const leaseUntil = view.grant !== null && releaseLeaseLive(view.grant, view.profile.configVersion, nowIso, deps.releaseLimits) ? view.grant.leaseUntil : null;
  return ok({
    release: releasePublic(view),
    profile: {
      id: view.profile.id,
      name: view.profile.name,
      description: view.profile.description,
      secret: { pool: view.secret.pool, name: view.secret.name },
      target: view.profile.target,
      command: view.profile.command,
      grantMode: view.grant?.mode ?? 'approval',
      leaseUntil,
    },
    secret: { pool: view.secret.pool, name: view.secret.name, version },
    value,
    leaseUntil,
  });
};

export const reportRelease = async (
  deps: Pick<ReleaseLifecycleDeps, 'releases' | 'clock' | 'ids' | 'releaseEnabled'>,
  ctx: UseCaseContext,
  releaseId: string,
  input: ReleaseReportInput,
): Promise<Result<ReleasePublic, AppError>> => {
  const agent = authorizeAgent(ctx, 'release:request');
  if (!agent.ok) return agent;
  const switched = agentSwitchRefusal(deps, ctx);
  if (!switched.ok) return switched;
  const credentialId = agent.value.credential.id;
  const reported = await deps.releases.report({
    releaseId,
    credentialId,
    report: input,
    audit: releaseAudit(deps, { kind: 'agent', credentialId }, deps.clock.nowIso()),
  });
  return reported.ok ? ok(releasePublic(reported.value)) : reported;
};

export const sweepReleaseLifecycle = async (
  deps: { releases: Pick<LedgerRepositories['releases'], 'sweepReleases'>; ids: IdGenerator },
  nowIso: string,
): Promise<{ expired: number; collectExpired: number; leasesEnded: number }> => deps.releases.sweepReleases({ nowIso, systemAudit: systemAudit(deps, nowIso) });
