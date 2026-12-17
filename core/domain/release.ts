import { z } from 'zod';

import { canonicalize } from './canonical-json.js';
import { ERROR_CODES, validation, type AppError } from './errors.js';
import { hashSchema, isoDateTimeSchema, nullableIsoDateTimeSchema, uuidSchema } from './primitives.js';
import { err, ok, type Result } from './result.js';
import { hostNameSchema, secretSlugSchema, type SecretPlacement, type SecretReleaseMode } from './secret.js';

const RELEASE_FIXED_ARGS_MAX = 32;
const RELEASE_ARG_MAX_BYTES = 4096;
const RELEASE_EXECUTABLE_MAX_BYTES = 4096;
const RELEASE_CLAIM_FREE_ARGS_MAX = 64;
const RELEASE_CLAIM_MAX_BYTES = 8192;

const utf8Bytes = (text: string): number => new TextEncoder().encode(text).byteLength;

const withoutNul = (text: string): boolean => !text.includes('\u0000');

const boundedText = (maxBytes: number) =>
  z
    .string()
    .refine((text) => utf8Bytes(text) <= maxBytes, `at most ${String(maxBytes)} bytes`)
    .refine(withoutNul, 'no NUL character');

const forbiddenEnvNames: ReadonlySet<string> = new Set(['PATH', 'HOME', 'NODE_OPTIONS']);

const forbiddenEnvPrefixes = ['ZTAB_', 'LD_', 'DYLD_'] as const;

const EnvNameSchema = z
  .string()
  .regex(/^[A-Z_][A-Z0-9_]{0,127}$/u)
  .refine((name) => !forbiddenEnvNames.has(name) && !forbiddenEnvPrefixes.some((prefix) => name.startsWith(prefix)), 'reserved environment name');

const gitUsernameSchema = z.string().min(1).max(256).regex(/^[\x21-\x7e]+$/u);

const nameFreeTargetSchemas = [
  z.strictObject({ kind: z.literal('stdin'), trailingNewline: z.boolean() }),
  z.strictObject({ kind: z.literal('arg') }),
  z.strictObject({ kind: z.literal('kubectl_exec_credential'), expirySeconds: z.number().int().min(60).max(3600) }),
  z.strictObject({ kind: z.literal('git_credential'), host: hostNameSchema, username: gitUsernameSchema.optional() }),
  z.strictObject({ kind: z.literal('stdout') }),
] as const;

const targetSchemasWithNames = <Name extends z.ZodType<string>>(name: Name) =>
  [z.strictObject({ kind: z.literal('env'), name }), z.strictObject({ kind: z.literal('file'), pathEnv: name }), ...nameFreeTargetSchemas] as const;

export const ReleaseTargetSchema = z.discriminatedUnion('kind', targetSchemasWithNames(EnvNameSchema));

export const ReleaseCommandSchema = z.strictObject({
  executable: boundedText(RELEASE_EXECUTABLE_MAX_BYTES).refine((path) => path.startsWith('/'), 'absolute path'),
  sha256: z.string().regex(/^[0-9a-f]{64}$/u).nullable(),
  fixedArgs: boundedText(RELEASE_ARG_MAX_BYTES).array().max(RELEASE_FIXED_ARGS_MAX).readonly(),
  freeArgs: z.enum(['none', 'any']),
  maxRunSeconds: z.number().int().min(1).max(86_400).nullable(),
});

export const ReleaseProfileSchema = z.strictObject({
  id: uuidSchema,
  name: secretSlugSchema,
  description: z.string().max(500),
  secretId: uuidSchema,
  target: ReleaseTargetSchema,
  command: ReleaseCommandSchema.nullable(),
  argvAcknowledged: z.boolean(),
  configVersion: z.number().int().positive(),
  createdAt: isoDateTimeSchema,
  updatedAt: isoDateTimeSchema,
  deletedAt: nullableIsoDateTimeSchema,
});

const ReleaseGrantModeSchema = z.enum(['approval', 'lease']);

export const ReleaseGrantSchema = z
  .strictObject({
    profileId: uuidSchema,
    credentialId: uuidSchema,
    mode: ReleaseGrantModeSchema,
    leaseSeconds: z.number().int().min(60).nullable(),
    releasesPerDay: z.number().int().positive(),
    leaseUntil: nullableIsoDateTimeSchema,
    leaseConfigVersion: z.number().int().positive().nullable(),
    leaseOpenedAt: nullableIsoDateTimeSchema,
    createdAt: isoDateTimeSchema,
    removedAt: nullableIsoDateTimeSchema,
  })
  .refine((grant) => (grant.mode === 'lease') === (grant.leaseSeconds !== null), {
    path: ['leaseSeconds'],
    message: 'a lease grant needs leaseSeconds and an approval grant has none',
  })
  .refine((grant) => (grant.leaseUntil === null) === (grant.leaseConfigVersion === null) && (grant.leaseUntil === null) === (grant.leaseOpenedAt === null), {
    path: ['leaseConfigVersion'],
    message: 'a lease carries its end, its opening and its profile configVersion',
  })
  .refine((grant) => grant.mode === 'lease' || grant.leaseUntil === null, {
    path: ['leaseUntil'],
    message: 'only a lease grant holds a lease',
  });

export const ReleaseStatusSchema = z.enum(['pending', 'approved', 'collected', 'rejected', 'cancelled', 'expired', 'refused', 'collect_expired']);

export const ReleaseSubcommandSchema = z.enum(['run', 'exec-credential', 'git-credential', 'print']);

export const ReleaseClaimSchema = z
  .strictObject({
    freeArgs: boundedText(RELEASE_ARG_MAX_BYTES).array().max(RELEASE_CLAIM_FREE_ARGS_MAX).readonly(),
    hostname: boundedText(253),
    cwd: boundedText(RELEASE_EXECUTABLE_MAX_BYTES),
    cliVersion: boundedText(64),
    subcommand: ReleaseSubcommandSchema,
  })
  .refine((claim) => utf8Bytes(JSON.stringify(claim)) <= RELEASE_CLAIM_MAX_BYTES, `at most ${String(RELEASE_CLAIM_MAX_BYTES)} bytes in total`);

const ReleaseRefusalSchema = z.strictObject({
  code: z.enum(ERROR_CODES),
  reason: z.string().min(1).max(64),
});

export const ReleaseReportSchema = z.strictObject({
  exitCode: z.number().int().min(0).max(255).nullable(),
  signal: z.string().min(1).max(32).nullable(),
  durationMs: z.number().int().nonnegative(),
});

const ReleaseDecidedBySchema = z.enum(['owner', 'lease']);

export const SecretReleaseSchema = z.strictObject({
  id: uuidSchema,
  credentialId: uuidSchema,
  profileId: uuidSchema,
  secretId: uuidSchema,
  profileConfigVersion: z.number().int().positive(),
  status: ReleaseStatusSchema,
  clientRef: z.string().min(1).max(64).nullable(),
  claim: ReleaseClaimSchema.nullable(),
  peer: z.string().max(256),
  bindingHash: hashSchema,
  decidedBy: ReleaseDecidedBySchema.nullable(),
  openedLease: z.boolean(),
  createdAt: isoDateTimeSchema,
  decidedAt: nullableIsoDateTimeSchema,
  collectableUntil: nullableIsoDateTimeSchema,
  collectedAt: nullableIsoDateTimeSchema,
  expiresAt: nullableIsoDateTimeSchema,
  secretVersion: z.number().int().positive().nullable(),
  refusal: ReleaseRefusalSchema.nullable(),
  report: ReleaseReportSchema.nullable(),
});

export type ReleaseTarget = z.infer<typeof ReleaseTargetSchema>;

export type ReleaseCommand = z.infer<typeof ReleaseCommandSchema>;

export type ReleaseProfile = z.infer<typeof ReleaseProfileSchema>;

export type ReleaseGrant = z.infer<typeof ReleaseGrantSchema>;

export type ReleaseStatus = z.infer<typeof ReleaseStatusSchema>;

export type ReleaseClaim = z.infer<typeof ReleaseClaimSchema>;

export type SecretRelease = z.infer<typeof SecretReleaseSchema>;

export const RELEASE_VALUE_PLACEHOLDER = '{{ztab:value}}';

export const ReleaseTargetInputSchema = z.discriminatedUnion('kind', targetSchemasWithNames(z.string().max(256)));

export const ReleaseCommandInputSchema = ReleaseCommandSchema.extend({ executable: boundedText(RELEASE_EXECUTABLE_MAX_BYTES) });

export type ReleaseTargetInput = z.infer<typeof ReleaseTargetInputSchema>;

export type ReleaseCommandInput = z.infer<typeof ReleaseCommandInputSchema>;

export type ReleaseValueKind = 'token' | 'basic';

export const releaseValueKind = (placement: Pick<SecretPlacement, 'kind'>): ReleaseValueKind => (placement.kind === 'basic' ? 'basic' : 'token');

export const RELEASE_PROFILE_WARNING_REASONS = ['argv_visible', 'stdout_read', 'free_args_any', 'grants_affected'] as const;

export interface ReleaseProfileWarning {
  reason: (typeof RELEASE_PROFILE_WARNING_REASONS)[number];
  message: string;
  credentials?: string[];
}

export interface ReleaseProfileConfig {
  target: ReleaseTarget;
  command: ReleaseCommand | null;
  argvAcknowledged: boolean;
}

interface ReleaseProfileConfigInput {
  target: ReleaseTargetInput;
  command: ReleaseCommandInput | null;
  argvAcknowledged: boolean;
}

const childTargetKinds: ReadonlySet<ReleaseTarget['kind']> = new Set(['env', 'stdin', 'file', 'arg']);

export const releaseTargetStartsChild = (target: Pick<ReleaseTarget, 'kind'>): boolean => childTargetKinds.has(target.kind);

const targetCarries = (target: ReleaseTargetInput, valueKind: ReleaseValueKind): boolean => {
  if (target.kind === 'file' || target.kind === 'stdout') return true;
  if (target.kind === 'git_credential') return valueKind === 'basic' || target.username !== undefined;
  return valueKind === 'token';
};

const profileRefused = (reason: string, message: string): AppError => validation(message, { reason });

const targetEnvName = (target: ReleaseTargetInput): string | null => {
  if (target.kind === 'env') return target.name;
  if (target.kind === 'file') return target.pathEnv;
  return null;
};

const placeholderCount = (args: readonly string[]): number => args.reduce((count, arg) => count + arg.split(RELEASE_VALUE_PLACEHOLDER).length - 1, 0);

const profileWarnings = (config: ReleaseProfileConfig): ReleaseProfileWarning[] => [
  ...(config.target.kind === 'arg'
    ? [{ reason: 'argv_visible' as const, message: 'the value is placed in an argument, visible to every local user of the device through the process list' }]
    : []),
  ...(config.target.kind === 'stdout'
    ? [{ reason: 'stdout_read' as const, message: 'the profile prints the value: every agent of a granted device can read it directly' }]
    : []),
  ...(config.command?.freeArgs === 'any'
    ? [{ reason: 'free_args_any' as const, message: 'the device may append any arguments after the fixed ones; they reach the owner as untrusted text' }]
    : []),
];

export const validateReleaseProfileConfig = (
  input: ReleaseProfileConfigInput,
  valueKind: ReleaseValueKind,
): Result<{ config: ReleaseProfileConfig; warnings: ReleaseProfileWarning[] }, AppError> => {
  const { target, command, argvAcknowledged } = input;
  if (releaseTargetStartsChild(target) !== (command !== null)) {
    return err(profileRefused('command_mismatch', 'A target that starts a process needs a command, and a helper target takes none'));
  }
  const envName = targetEnvName(target);
  if (envName !== null && !EnvNameSchema.safeParse(envName).success) {
    return err(profileRefused('env_name_refused', 'The environment name must match ^[A-Z_][A-Z0-9_]{0,127}$ and not be PATH, HOME, NODE_OPTIONS or start with ZTAB_, LD_ or DYLD_'));
  }
  if (!targetCarries(target, valueKind)) {
    return err(profileRefused('target_value_kind', `The ${target.kind} target cannot carry a ${valueKind} value`));
  }
  if (command !== null) {
    if (!command.executable.startsWith('/')) return err(profileRefused('executable_not_absolute', 'The executable must be an absolute path'));
    if (target.kind === 'arg' && (placeholderCount(command.fixedArgs) !== 1 || !argvAcknowledged)) {
      return err(profileRefused('argv_unacknowledged', `The arg target needs ${RELEASE_VALUE_PLACEHOLDER} exactly once in one fixed argument and argvAcknowledged`));
    }
  }
  const config: ReleaseProfileConfig = { target, command, argvAcknowledged };
  return ok({ config, warnings: profileWarnings(config) });
};

export interface ReleaseGrantInput {
  mode: ReleaseGrant['mode'];
  leaseSeconds?: number | undefined;
  releasesPerDay?: number | undefined;
}

export interface ReleaseLimits {
  maxLeaseSeconds: number;
  defaultPerDay: number;
}

const RELEASE_LEASE_MIN_SECONDS = 60;

export const validateReleaseGrantInput = (
  input: ReleaseGrantInput,
  limits: ReleaseLimits,
): Result<Pick<ReleaseGrant, 'mode' | 'leaseSeconds' | 'releasesPerDay'>, AppError> => {
  const releasesPerDay = input.releasesPerDay ?? limits.defaultPerDay;
  if (input.mode === 'approval') {
    return input.leaseSeconds === undefined
      ? ok({ mode: 'approval', leaseSeconds: null, releasesPerDay })
      : err(profileRefused('lease_seconds_refused', 'An approval grant takes no lease length'));
  }
  if (input.leaseSeconds === undefined) return err(profileRefused('lease_seconds_required', 'A lease grant needs a lease length'));
  if (input.leaseSeconds < RELEASE_LEASE_MIN_SECONDS || input.leaseSeconds > limits.maxLeaseSeconds) {
    return err(
      validation(`The lease length must be ${String(RELEASE_LEASE_MIN_SECONDS)}..${String(limits.maxLeaseSeconds)} seconds`, {
        reason: 'lease_seconds_out_of_range',
        maxLeaseSeconds: limits.maxLeaseSeconds,
      }),
    );
  }
  return ok({ mode: 'lease', leaseSeconds: input.leaseSeconds, releasesPerDay });
};

export const releaseLeaseLength = (grant: Pick<ReleaseGrant, 'leaseSeconds'>, limits: Pick<ReleaseLimits, 'maxLeaseSeconds'>): number | null =>
  grant.leaseSeconds === null ? null : Math.min(grant.leaseSeconds, limits.maxLeaseSeconds);

export const releaseLeaseLive = (
  grant: Pick<ReleaseGrant, 'mode' | 'leaseUntil' | 'leaseConfigVersion' | 'leaseOpenedAt'>,
  profileConfigVersion: number,
  nowIso: string,
  limits: Pick<ReleaseLimits, 'maxLeaseSeconds'>,
): boolean =>
  grant.mode === 'lease' &&
  grant.leaseUntil !== null &&
  grant.leaseOpenedAt !== null &&
  grant.leaseConfigVersion === profileConfigVersion &&
  Date.parse(grant.leaseUntil) > Date.parse(nowIso) &&
  Date.parse(grant.leaseOpenedAt) + limits.maxLeaseSeconds * 1000 > Date.parse(nowIso);

export type ReleaseEffectiveMode = ReleaseGrant['mode'];

export const releaseEffectiveMode = (secretMode: SecretReleaseMode, grantMode: ReleaseGrant['mode']): ReleaseEffectiveMode | null => {
  if (secretMode === 'off') return null;
  return secretMode === 'lease' && grantMode === 'lease' ? 'lease' : 'approval';
};

export interface ReleaseBinding {
  credentialId: string;
  profileId: string;
  profileConfigVersion: number;
  secretId: string;
  releaseMode: SecretReleaseMode;
  grantMode: ReleaseGrant['mode'];
  grantLeaseSeconds: number | null;
  claim: ReleaseClaim;
}

export const releaseBindingOf = (
  { grant, ...parts }: Omit<ReleaseBinding, 'grantMode' | 'grantLeaseSeconds'> & { grant: Pick<ReleaseGrant, 'mode' | 'leaseSeconds'> },
  limits: Pick<ReleaseLimits, 'maxLeaseSeconds'>,
): ReleaseBinding => ({ ...parts, grantMode: grant.mode, grantLeaseSeconds: releaseLeaseLength(grant, limits) });

export const releaseBindingText = (binding: ReleaseBinding): string =>
  canonicalize({
    credentialId: binding.credentialId,
    profileId: binding.profileId,
    profileConfigVersion: binding.profileConfigVersion,
    secretId: binding.secretId,
    releaseMode: binding.releaseMode,
    grantMode: binding.grantMode,
    grantLeaseSeconds: binding.grantLeaseSeconds,
    claim: {
      freeArgs: [...binding.claim.freeArgs],
      hostname: binding.claim.hostname,
      cwd: binding.claim.cwd,
      cliVersion: binding.claim.cliVersion,
      subcommand: binding.claim.subcommand,
    },
  });

export const releaseClaimRefusal = (claim: ReleaseClaim, command: Pick<ReleaseCommand, 'freeArgs'> | null): AppError | null => {
  if (!ReleaseClaimSchema.safeParse(claim).success) {
    return validation(`The claim must hold at most ${String(RELEASE_CLAIM_FREE_ARGS_MAX)} free arguments of ${String(RELEASE_ARG_MAX_BYTES)} bytes and ${String(RELEASE_CLAIM_MAX_BYTES)} bytes in total`, {
      reason: 'claim_too_large',
    });
  }
  if (claim.freeArgs.length > 0 && command?.freeArgs !== 'any') {
    return validation('The profile admits no free arguments', { reason: 'free_args_refused' });
  }
  if (claim.freeArgs.some((arg) => arg.includes(RELEASE_VALUE_PLACEHOLDER))) {
    return validation(`Free arguments may not contain ${RELEASE_VALUE_PLACEHOLDER}`, { reason: 'free_args_refused' });
  }
  return null;
};

export interface ReleaseLifecycleLimits {
  pendingSeconds: number;
  collectSeconds: number;
  maxPending: number;
}

export const isoPlusSeconds = (iso: string, seconds: number): string => new Date(Date.parse(iso) + seconds * 1000).toISOString();
