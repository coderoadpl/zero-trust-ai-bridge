import type {
  ReleaseGrantOutput,
  ReleaseGrantPublic,
  ReleaseGrantPutInput,
  ReleaseProfileChangeOutput,
  ReleaseProfileCreateInput,
  ReleaseProfileGetOutput,
  ReleaseProfilePublic,
  ReleaseProfileUpdateInput,
  ReleaseSummary,
  SecretCreateOutput,
} from '#core/contract/index.js';
import {
  canonicalize,
  conflict,
  err,
  jsonValueSchema,
  notFound,
  ok,
  releaseLeaseLive,
  releaseValueKind,
  secretReleaseMode,
  validateReleaseGrantInput,
  validateReleaseProfileConfig,
  type AppError,
  type ReleaseLimits,
  type ReleaseProfileConfig,
  type ReleaseProfileWarning,
  type Result,
  type SecretRelease,
  type SecretReleaseMode,
} from '#core/domain/index.js';

import { authorizeOwner, type UseCaseContext } from '../authorize.js';
import type {
  AuditAppendInput,
  Clock,
  IdGenerator,
  LedgerRepositories,
  ReleaseAuditFactory,
  ReleaseGrantChange,
  ReleaseGrantView,
  ReleaseProfileView,
} from '../ports.js';

import { secretPublicWithReleaseMode } from './secrets.js';

interface ReleaseModeDeps {
  secrets: Pick<LedgerRepositories['secrets'], 'findById' | 'findPoolById'>;
  releases: Pick<LedgerRepositories['releases'], 'setReleaseMode'>;
  ids: IdGenerator;
  clock: Clock;
}

interface ReleaseModeInput {
  releaseMode: SecretReleaseMode;
  dryRun?: true | undefined;
}

const secretNotFound = (): AppError => notFound('Secret not found');

export const setSecretReleaseMode = async (
  deps: ReleaseModeDeps,
  ctx: UseCaseContext,
  secretId: string,
  input: ReleaseModeInput,
): Promise<Result<SecretCreateOutput, AppError>> => {
  const owner = authorizeOwner(ctx, 'secret:manage');
  if (!owner.ok) return owner;
  const current = await deps.secrets.findById(secretId);
  if (current === null) return err(secretNotFound());
  if (current.secret.revokedAt !== null) return err(conflict('Secret is revoked', { reason: 'secret_revoked' }));
  if (input.dryRun === true) return ok({ secret: await secretPublicWithReleaseMode(deps, current, input.releaseMode), warnings: [] });
  const now = deps.clock.nowIso();
  const changed = await deps.releases.setReleaseMode({
    secretId,
    releaseMode: input.releaseMode,
    updatedAt: now,
    auditEvent: (facts) => ({
      id: deps.ids.nextId(),
      at: now,
      actor: owner.value,
      action: 'secret.release_mode_changed',
      subject: { secretId },
      callKind: null,
      payload: { secretId: facts.secretId, before: facts.before, after: facts.after },
    }),
    audit: releaseAudit(deps, owner.value, now),
  });
  if (!changed.ok) return changed;
  const updated = await deps.secrets.findById(secretId);
  if (updated === null) return err(secretNotFound());
  return ok({ secret: await secretPublicWithReleaseMode(deps, updated, secretReleaseMode(updated.secret)), warnings: [] });
};

interface ReleaseProfileDeps {
  releases: Pick<
    LedgerRepositories['releases'],
    'listProfiles' | 'findProfile' | 'recentReleases' | 'credentialGrants' | 'createProfile' | 'changeProfile' | 'deleteProfile' | 'putGrant' | 'removeGrant' | 'endLease'
  >;
  ids: IdGenerator;
  clock: Clock;
  releaseLimits: ReleaseLimits;
}

const RECENT_RELEASES_LIMIT = 20;

export const releaseAudit =
  (deps: { ids: IdGenerator }, actor: AuditAppendInput['actor'], at: string): ReleaseAuditFactory =>
  (event) => ({ id: deps.ids.nextId(), at, actor, callKind: null, ...event });

const grantPublic = (grant: ReleaseGrantView, profileConfigVersion: number, nowIso: string, limits: ReleaseLimits): ReleaseGrantPublic => ({
  credentialId: grant.credentialId,
  credential: grant.credentialName,
  mode: grant.mode,
  leaseSeconds: grant.leaseSeconds,
  releasesPerDay: grant.releasesPerDay,
  leaseUntil: grant.leaseUntil,
  leaseConfigVersion: grant.leaseConfigVersion,
  leaseLive: releaseLeaseLive(grant, profileConfigVersion, nowIso, limits),
  createdAt: grant.createdAt,
  removedAt: grant.removedAt,
});

const profilePublic = (view: ReleaseProfileView, nowIso: string, limits: ReleaseLimits): ReleaseProfilePublic => ({
  id: view.profile.id,
  name: view.profile.name,
  description: view.profile.description,
  secret: view.secret,
  target: view.profile.target,
  command: view.profile.command,
  argvAcknowledged: view.profile.argvAcknowledged,
  configVersion: view.profile.configVersion,
  createdAt: view.profile.createdAt,
  updatedAt: view.profile.updatedAt,
  deletedAt: view.profile.deletedAt,
  grants: view.grants.map((grant) => grantPublic(grant, view.profile.configVersion, nowIso, limits)),
});

const releaseSummary = (release: SecretRelease): ReleaseSummary => ({
  id: release.id,
  credentialId: release.credentialId,
  status: release.status,
  profileConfigVersion: release.profileConfigVersion,
  decidedBy: release.decidedBy,
  openedLease: release.openedLease,
  secretVersion: release.secretVersion,
  createdAt: release.createdAt,
  decidedAt: release.decidedAt,
  collectedAt: release.collectedAt,
});

const profileNotFound = (): AppError => notFound('Release profile not found');

export const listReleaseProfiles = async (deps: ReleaseProfileDeps, ctx: UseCaseContext): Promise<Result<ReleaseProfilePublic[], AppError>> => {
  const owner = authorizeOwner(ctx, 'release:read');
  if (!owner.ok) return owner;
  const nowIso = deps.clock.nowIso();
  return ok((await deps.releases.listProfiles()).map((view) => profilePublic(view, nowIso, deps.releaseLimits)));
};

export const getReleaseProfile = async (deps: ReleaseProfileDeps, ctx: UseCaseContext, profileId: string): Promise<Result<ReleaseProfileGetOutput, AppError>> => {
  const owner = authorizeOwner(ctx, 'release:read');
  if (!owner.ok) return owner;
  const view = await deps.releases.findProfile(profileId);
  if (view === null) return err(profileNotFound());
  const releases = await deps.releases.recentReleases({ profileId, limit: RECENT_RELEASES_LIMIT });
  return ok({ profile: profilePublic(view, deps.clock.nowIso(), deps.releaseLimits), releases: releases.map(releaseSummary) });
};

export const createReleaseProfile = async (
  deps: ReleaseProfileDeps,
  ctx: UseCaseContext,
  input: ReleaseProfileCreateInput,
): Promise<Result<ReleaseProfileChangeOutput, AppError>> => {
  const owner = authorizeOwner(ctx, 'release:manage');
  if (!owner.ok) return owner;
  const nowIso = deps.clock.nowIso();
  let warnings: ReleaseProfileWarning[] = [];
  const created = await deps.releases.createProfile({
    secretId: input.secretId,
    build: (secret) => {
      const validated = validateReleaseProfileConfig(
        { target: input.target, command: input.command ?? null, argvAcknowledged: input.argvAcknowledged ?? false },
        releaseValueKind(secret.placement),
      );
      if (!validated.ok) return validated;
      warnings = validated.value.warnings;
      return ok({
        id: deps.ids.nextId(),
        name: input.name,
        description: input.description ?? '',
        secretId: secret.id,
        ...validated.value.config,
        configVersion: 1,
        createdAt: nowIso,
        updatedAt: nowIso,
        deletedAt: null,
      });
    },
    audit: releaseAudit(deps, owner.value, nowIso),
  });
  return created.ok ? ok({ profile: profilePublic(created.value, nowIso, deps.releaseLimits), warnings }) : created;
};

const mergedConfig = (current: ReleaseProfileView['profile'], input: ReleaseProfileUpdateInput) => ({
  target: input.target ?? current.target,
  command: input.command === undefined ? current.command : input.command,
  argvAcknowledged: input.argvAcknowledged ?? current.argvAcknowledged,
});

const configText = (config: ReleaseProfileConfig): string => canonicalize(jsonValueSchema.parse(JSON.parse(JSON.stringify(config))));

const affectedWarning = (grants: readonly ReleaseGrantView[]): ReleaseProfileWarning[] =>
  grants.length === 0
    ? []
    : [
        {
          reason: 'grants_affected',
          message: 'the change ends the leases of these credentials and fails their approved, uncollected releases',
          credentials: grants.map((grant) => grant.credentialName),
        },
      ];

export const updateReleaseProfile = async (
  deps: ReleaseProfileDeps,
  ctx: UseCaseContext,
  profileId: string,
  input: ReleaseProfileUpdateInput,
): Promise<Result<ReleaseProfileChangeOutput, AppError>> => {
  const owner = authorizeOwner(ctx, 'release:manage');
  if (!owner.ok) return owner;
  const nowIso = deps.clock.nowIso();
  let warnings: ReleaseProfileWarning[] = [];
  const changed = await deps.releases.changeProfile({
    profileId,
    nowIso,
    change: (current, secret) => {
      const validated = validateReleaseProfileConfig(mergedConfig(current.profile, input), releaseValueKind(secret.placement));
      if (!validated.ok) return validated;
      const configChanged = configText(validated.value.config) !== configText(mergedConfig(current.profile, {}));
      warnings = [...validated.value.warnings, ...(configChanged ? affectedWarning(current.grants) : [])];
      return ok({ description: input.description ?? current.profile.description, config: validated.value.config });
    },
    audit: releaseAudit(deps, owner.value, nowIso),
  });
  return changed.ok ? ok({ profile: profilePublic(changed.value, nowIso, deps.releaseLimits), warnings }) : changed;
};

export const deleteReleaseProfile = async (
  deps: ReleaseProfileDeps,
  ctx: UseCaseContext,
  profileId: string,
): Promise<Result<ReleaseProfileChangeOutput, AppError>> => {
  const owner = authorizeOwner(ctx, 'release:manage');
  if (!owner.ok) return owner;
  const nowIso = deps.clock.nowIso();
  const deleted = await deps.releases.deleteProfile({ profileId, nowIso, audit: releaseAudit(deps, owner.value, nowIso) });
  return deleted.ok ? ok({ profile: profilePublic(deleted.value.view, nowIso, deps.releaseLimits), warnings: affectedWarning(deleted.value.removed) }) : deleted;
};

const grantOutput = (change: ReleaseGrantChange, nowIso: string, limits: ReleaseLimits): ReleaseGrantOutput => ({
  profile: profilePublic(change.view, nowIso, limits),
  grant: grantPublic(change.grant, change.view.profile.configVersion, nowIso, limits),
});

export const putReleaseGrant = async (
  deps: ReleaseProfileDeps,
  ctx: UseCaseContext,
  target: { profileId: string; credentialId: string },
  input: ReleaseGrantPutInput,
): Promise<Result<ReleaseGrantOutput, AppError>> => {
  const owner = authorizeOwner(ctx, 'release:manage');
  if (!owner.ok) return owner;
  const grant = validateReleaseGrantInput(input, deps.releaseLimits);
  if (!grant.ok) return grant;
  const nowIso = deps.clock.nowIso();
  const put = await deps.releases.putGrant({ ...target, nowIso, grant: grant.value, audit: releaseAudit(deps, owner.value, nowIso) });
  return put.ok ? ok(grantOutput(put.value, nowIso, deps.releaseLimits)) : put;
};

export const removeReleaseGrant = async (
  deps: ReleaseProfileDeps,
  ctx: UseCaseContext,
  target: { profileId: string; credentialId: string },
): Promise<Result<ReleaseGrantOutput, AppError>> => {
  const owner = authorizeOwner(ctx, 'release:manage');
  if (!owner.ok) return owner;
  const nowIso = deps.clock.nowIso();
  const removed = await deps.releases.removeGrant({ ...target, nowIso, audit: releaseAudit(deps, owner.value, nowIso) });
  return removed.ok ? ok(grantOutput(removed.value, nowIso, deps.releaseLimits)) : removed;
};

export const endReleaseLease = async (
  deps: ReleaseProfileDeps,
  ctx: UseCaseContext,
  target: { profileId: string; credentialId: string },
): Promise<Result<ReleaseGrantOutput, AppError>> => {
  const owner = authorizeOwner(ctx, 'release:manage');
  if (!owner.ok) return owner;
  const nowIso = deps.clock.nowIso();
  const ended = await deps.releases.endLease({ ...target, nowIso, audit: releaseAudit(deps, owner.value, nowIso) });
  return ended.ok ? ok(grantOutput(ended.value, nowIso, deps.releaseLimits)) : ended;
};

export interface ReleaseHealthFacts {
  leaseGrants: readonly string[];
  leaseGrantsOverBound: readonly string[];
  maxLeaseSeconds: number;
  argvProfiles: readonly string[];
  stdoutProfiles: readonly string[];
  collectOverdue: number;
}

export const releaseHealthFacts = async (deps: {
  releases: Pick<LedgerRepositories['releases'], 'listProfiles' | 'countCollectOverdue'>;
  clock: Clock;
  releaseLimits: Pick<ReleaseLimits, 'maxLeaseSeconds'>;
}): Promise<ReleaseHealthFacts> => {
  const [views, collectOverdue] = await Promise.all([deps.releases.listProfiles(), deps.releases.countCollectOverdue(deps.clock.nowIso())]);
  const profilesOf = (kind: 'arg' | 'stdout'): string[] => views.filter((view) => view.profile.target.kind === kind).map((view) => view.profile.name);
  const leased = views.flatMap((view) => view.grants.filter((grant) => grant.mode === 'lease').map((grant) => ({ label: `${view.profile.name}/${grant.credentialName}`, grant })));
  const { maxLeaseSeconds } = deps.releaseLimits;
  return {
    leaseGrants: leased.map((entry) => entry.label).sort(),
    leaseGrantsOverBound: leased
      .filter((entry) => (entry.grant.leaseSeconds ?? 0) > maxLeaseSeconds)
      .map((entry) => `${entry.label} (${String(entry.grant.leaseSeconds)} s)`)
      .sort(),
    maxLeaseSeconds,
    argvProfiles: profilesOf('arg').sort(),
    stdoutProfiles: profilesOf('stdout').sort(),
    collectOverdue,
  };
};
