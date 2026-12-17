import { z } from 'zod';

import type {
  ReleaseApproveInput,
  ReleaseDetailOutput,
  ReleaseGrantOutput,
  ReleaseGrantPutInput,
  ReleaseProfileChangeOutput,
  ReleaseProfileCreateInput,
  ReleaseProfilePublic,
  ReleaseProfileUpdateInput,
  ReleasePublic,
  ReleasesListInput,
} from '#core/contract/index.js';
import {
  ReleaseCommandInputSchema,
  ReleaseTargetInputSchema,
  releaseTargetStartsChild,
  validateReleaseProfileConfig,
  type AppError,
  type ReleaseCommandInput,
  type ReleaseProfileWarning,
  type ReleaseTargetInput,
  type ReleaseValueKind,
  type Result,
} from '#core/domain/index.js';

import type { Parsed } from './secret-form.js';

export type ReleaseApi = {
  releaseProfilesList: (signal?: AbortSignal) => Promise<Result<ReleaseProfilePublic[], AppError>>;
  releaseProfileCreate: (input: ReleaseProfileCreateInput, signal?: AbortSignal) => Promise<Result<ReleaseProfileChangeOutput, AppError>>;
  releaseProfileUpdate: (id: string, input: ReleaseProfileUpdateInput, signal?: AbortSignal) => Promise<Result<ReleaseProfileChangeOutput, AppError>>;
  releaseGrantEndLease: (profileId: string, credentialId: string, signal?: AbortSignal) => Promise<Result<ReleaseGrantOutput, AppError>>;
  releaseGrantPut: (profileId: string, credentialId: string, input: ReleaseGrantPutInput, signal?: AbortSignal) => Promise<Result<ReleaseGrantOutput, AppError>>;
  releasesList: (input?: Partial<ReleasesListInput>, signal?: AbortSignal) => Promise<Result<ReleasePublic[], AppError>>;
  releaseGet: (id: string, signal?: AbortSignal) => Promise<Result<ReleaseDetailOutput, AppError>>;
  releaseApprove: (id: string, input: ReleaseApproveInput, signal?: AbortSignal) => Promise<Result<ReleaseDetailOutput, AppError>>;
  releaseReject: (id: string, signal?: AbortSignal) => Promise<Result<ReleasePublic, AppError>>;
};

export const releaseTargetKinds = ['env', 'stdin', 'file', 'arg', 'kubectl_exec_credential', 'git_credential', 'stdout'] as const;

type TargetKind = (typeof releaseTargetKinds)[number];

export const releaseTargetKindLabels: Readonly<Record<TargetKind, string>> = {
  env: 'Environment variable',
  stdin: 'Standard input',
  file: 'Private file',
  arg: 'Command argument',
  kubectl_exec_credential: 'kubectl credential',
  git_credential: 'git credential helper',
  stdout: 'Printed output',
};

export const releaseTargetKindHelp: Readonly<Record<TargetKind, string>> = {
  env: 'The command starts with the value in an environment variable you name.',
  stdin: 'The command reads the value from its standard input.',
  file: 'The value is written to a private file; a variable you name holds its path.',
  arg: 'The value replaces {{ztab:value}} in one argument. Every local user of the device can see it in the process list.',
  kubectl_exec_credential: 'kubectl receives the value as an exec credential that expires after the time you set.',
  git_credential: 'git receives the value through its credential helper for one host.',
  stdout: 'The value is printed, so every agent on the device can read it directly.',
};

export interface ProfileDraft {
  targetKind: TargetKind;
  envName: string;
  pathEnv: string;
  trailingNewline: boolean;
  expiry: string;
  gitHost: string;
  gitUsername: string;
  executable: string;
  sha256: string;
  fixedArgs: string;
  fixedArgsAsJson: boolean;
  freeArgs: 'none' | 'any';
  maxRun: string;
  argvAcknowledged: boolean;
  description: string;
}

export const emptyProfileDraft: ProfileDraft = {
  targetKind: 'env',
  envName: '',
  pathEnv: '',
  trailingNewline: true,
  expiry: '5m',
  gitHost: '',
  gitUsername: '',
  executable: '',
  sha256: '',
  fixedArgs: '',
  fixedArgsAsJson: false,
  freeArgs: 'none',
  maxRun: '',
  argvAcknowledged: false,
  description: '',
};

const durationUnits: Readonly<Record<string, number>> = { s: 1, m: 60, h: 3600, d: 86_400 };

export const durationText = (seconds: number): string => {
  if (seconds % 3600 === 0) return `${String(seconds / 3600)}h`;
  if (seconds % 60 === 0) return `${String(seconds / 60)}m`;
  return `${String(seconds)}s`;
};

export const durationWords = (seconds: number): string => {
  if (seconds === 86_400) return '1\u00a0day';
  if (seconds % 3600 === 0) return `${String(seconds / 3600)}\u00a0h`;
  if (seconds % 60 === 0) return `${String(seconds / 60)}\u00a0min`;
  return `${String(seconds)}\u00a0s`;
};

export const parseDuration = (label: string, text: string): Parsed<number> => {
  const match = /^(\d{1,9})([smhd]?)$/u.exec(text.trim());
  if (match?.[1] === undefined) return { ok: false, message: `${label} must be a whole number followed by s, m, h or d (seconds when no unit).` };
  return { ok: true, value: Number(match[1]) * (durationUnits[String(match[2])] ?? 1) };
};

export const releaseTargetText = (target: ReleaseTargetInput): string => {
  switch (target.kind) {
    case 'env':
      return `env:${target.name}`;
    case 'file':
      return `file:${target.pathEnv}`;
    case 'stdin':
      return target.trailingNewline ? 'stdin' : 'stdin:no-newline';
    case 'kubectl_exec_credential':
      return `kubectl-exec-credential:${durationText(target.expirySeconds)}`;
    case 'git_credential':
      return `git-credential:${target.host}${target.username === undefined ? '' : `:${target.username}`}`;
    default:
      return target.kind;
  }
};

const targetDraftFields = (target: ReleaseTargetInput): Partial<ProfileDraft> => {
  switch (target.kind) {
    case 'env':
      return { targetKind: 'env', envName: target.name };
    case 'file':
      return { targetKind: 'file', pathEnv: target.pathEnv };
    case 'stdin':
      return { targetKind: 'stdin', trailingNewline: target.trailingNewline };
    case 'kubectl_exec_credential':
      return { targetKind: 'kubectl_exec_credential', expiry: durationText(target.expirySeconds) };
    case 'git_credential':
      return { targetKind: 'git_credential', gitHost: target.host, gitUsername: target.username ?? '' };
    default:
      return { targetKind: target.kind };
  }
};

const lineCannotHold = (arg: string): boolean => arg.trim().length === 0 || /[\r\n]/u.test(arg);

const fixedArgsDraft = (fixedArgs: readonly string[]): Pick<ProfileDraft, 'fixedArgs' | 'fixedArgsAsJson'> =>
  fixedArgs.some(lineCannotHold) ? { fixedArgs: JSON.stringify(fixedArgs), fixedArgsAsJson: true } : { fixedArgs: fixedArgs.join('\n'), fixedArgsAsJson: false };

export const profileDraftFrom = (profile: ReleaseProfilePublic): ProfileDraft => ({
  ...emptyProfileDraft,
  ...targetDraftFields(profile.target),
  ...(profile.command === null
    ? {}
    : {
        executable: profile.command.executable,
        sha256: profile.command.sha256 ?? '',
        ...fixedArgsDraft(profile.command.fixedArgs),
        freeArgs: profile.command.freeArgs,
        maxRun: profile.command.maxRunSeconds === null ? '' : durationText(profile.command.maxRunSeconds),
      }),
  argvAcknowledged: profile.argvAcknowledged,
  description: profile.description,
});

const parsedWith = <T>(schema: z.ZodType<T>, candidate: unknown, message: string): Parsed<T> => {
  const parsed = schema.safeParse(candidate);
  return parsed.success ? { ok: true, value: parsed.data } : { ok: false, message };
};

const targetCandidate = (draft: ProfileDraft, expirySeconds: number): unknown => {
  switch (draft.targetKind) {
    case 'env':
      return { kind: 'env', name: draft.envName.trim() };
    case 'file':
      return { kind: 'file', pathEnv: draft.pathEnv.trim() };
    case 'stdin':
      return { kind: 'stdin', trailingNewline: draft.trailingNewline };
    case 'kubectl_exec_credential':
      return { kind: 'kubectl_exec_credential', expirySeconds };
    case 'git_credential':
      return { kind: 'git_credential', host: draft.gitHost.trim(), ...(draft.gitUsername.trim().length === 0 ? {} : { username: draft.gitUsername.trim() }) };
    default:
      return { kind: draft.targetKind };
  }
};

const targetField: Readonly<Record<TargetKind, string | undefined>> = {
  env: 'envName',
  file: 'pathEnv',
  stdin: undefined,
  arg: undefined,
  kubectl_exec_credential: 'expiry',
  git_credential: 'gitHost',
  stdout: undefined,
};

const withField = <T>(parsed: Parsed<T>, field: string | undefined): Parsed<T> => (parsed.ok || field === undefined ? parsed : { ...parsed, field });

const targetFromDraft = (draft: ProfileDraft): Parsed<ReleaseTargetInput> => {
  const expiry = draft.targetKind === 'kubectl_exec_credential' ? parseDuration('Credential expiry', draft.expiry) : { ok: true as const, value: 0 };
  if (!expiry.ok) return { ...expiry, field: 'expiry' };
  return withField(
    parsedWith(
      ReleaseTargetInputSchema,
      targetCandidate(draft, expiry.value),
      'The target is out of bounds: a credential expiry of 1m to 1h, a git host name without a port, a git username without spaces.',
    ),
    targetField[draft.targetKind],
  );
};

const fixedArgsJsonSchema = z.array(z.string());

const parsedJson = (text: string): unknown => {
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
};

const fixedArgsFrom = (draft: ProfileDraft): Parsed<string[]> => {
  if (draft.fixedArgsAsJson) {
    const parsed = fixedArgsJsonSchema.safeParse(parsedJson(draft.fixedArgs));
    return parsed.success ? { ok: true, value: parsed.data } : { ok: false, message: 'Enter the fixed arguments as a JSON array of strings, e.g. ["api", ""].', field: 'fixedArgs' };
  }
  const lines = draft.fixedArgs.split(/\r?\n/u);
  while (lines.length > 0 && lines.at(-1)?.trim().length === 0) lines.pop();
  return { ok: true, value: lines };
};

const commandFromDraft = (draft: ProfileDraft): Parsed<ReleaseCommandInput | null> => {
  if (!releaseTargetStartsChild({ kind: draft.targetKind })) return { ok: true, value: null };
  if (draft.executable.trim().length === 0) return { ok: false, message: 'Enter the full path of the program to run, e.g. /usr/bin/gh.', field: 'executable' };
  const maxRun = draft.maxRun.trim().length === 0 ? { ok: true as const, value: null } : parseDuration('Run limit', draft.maxRun);
  if (!maxRun.ok) return { ...maxRun, field: 'maxRun' };
  const fixedArgs = fixedArgsFrom(draft);
  if (!fixedArgs.ok) return fixedArgs;
  return parsedWith(
    ReleaseCommandInputSchema,
    {
      executable: draft.executable.trim(),
      sha256: draft.sha256.trim().length === 0 ? null : draft.sha256.trim(),
      fixedArgs: fixedArgs.value,
      freeArgs: draft.freeArgs,
      maxRunSeconds: maxRun.value,
    },
    'The command is out of bounds: a SHA-256 pin of 64 lowercase hex characters, at most 32 fixed arguments, a run limit of 1s to 1d.',
  );
};

export interface ProfileConfig {
  target: ReleaseTargetInput;
  command: ReleaseCommandInput | null;
  argvAcknowledged: boolean;
  warnings: ReleaseProfileWarning[];
}

const reasonOf = (details: unknown): string | null => z.looseObject({ reason: z.string() }).safeParse(details).data?.reason ?? null;

export const profileConfigFromDraft = (draft: ProfileDraft, valueKind: ReleaseValueKind): Parsed<ProfileConfig> => {
  const target = targetFromDraft(draft);
  if (!target.ok) return target;
  const command = commandFromDraft(draft);
  if (!command.ok) return command;
  const argvAcknowledged = draft.targetKind === 'arg' && draft.argvAcknowledged;
  const checked = validateReleaseProfileConfig({ target: target.value, command: command.value, argvAcknowledged }, valueKind);
  if (!checked.ok) {
    const reason = reasonOf(checked.error.details);
    return { ok: false, message: reason === null ? checked.error.message : `${checked.error.message} (${reason}).` };
  }
  return { ok: true, value: { target: target.value, command: command.value, argvAcknowledged, warnings: checked.value.warnings } };
};

const sameCommand = (left: ReleaseCommandInput | null, right: ReleaseCommandInput | null): boolean =>
  left === null || right === null
    ? left === right
    : left.executable === right.executable &&
      left.sha256 === right.sha256 &&
      JSON.stringify(left.fixedArgs) === JSON.stringify(right.fixedArgs) &&
      left.freeArgs === right.freeArgs &&
      left.maxRunSeconds === right.maxRunSeconds;

export const profilePatch = (profile: ReleaseProfilePublic, config: ProfileConfig, description: string): Parsed<ReleaseProfileUpdateInput> => {
  const patch: ReleaseProfileUpdateInput = {
    ...(description.trim() === profile.description ? {} : { description: description.trim() }),
    ...(releaseTargetText(config.target) === releaseTargetText(profile.target) ? {} : { target: config.target }),
    ...(sameCommand(config.command, profile.command) ? {} : { command: config.command }),
    ...(config.argvAcknowledged === profile.argvAcknowledged ? {} : { argvAcknowledged: config.argvAcknowledged }),
  };
  return Object.keys(patch).length === 0 ? { ok: false, message: 'Nothing changed.' } : { ok: true, value: patch };
};

const requiredFields: readonly { field: string; missing: (draft: ProfileDraft) => boolean; message: string }[] = [
  { field: 'envName', missing: (draft) => draft.targetKind === 'env' && draft.envName.trim().length === 0, message: 'Enter the variable name, e.g. GH_TOKEN.' },
  { field: 'pathEnv', missing: (draft) => draft.targetKind === 'file' && draft.pathEnv.trim().length === 0, message: 'Enter the name of the variable that holds the file path.' },
  {
    field: 'expiry',
    missing: (draft) => draft.targetKind === 'kubectl_exec_credential' && draft.expiry.trim().length === 0,
    message: 'Enter how long the credential stays valid, e.g. 5m.',
  },
  { field: 'gitHost', missing: (draft) => draft.targetKind === 'git_credential' && draft.gitHost.trim().length === 0, message: 'Enter the git host, e.g. git.example.com.' },
  {
    field: 'executable',
    missing: (draft) => releaseTargetStartsChild({ kind: draft.targetKind }) && draft.executable.trim().length === 0,
    message: 'Enter the full path of the program to run, e.g. /usr/bin/gh.',
  },
];

export const missingProfileFields = (draft: ProfileDraft): readonly (readonly [string, string])[] =>
  requiredFields.filter((rule) => rule.missing(draft)).map((rule) => [rule.field, rule.message] as const);

export const secretLabel = (secret: { pool: string; name: string }): string => `${secret.pool}/${secret.name}`;

export const activeGrants = (profile: ReleaseProfilePublic): ReleaseProfilePublic['grants'] => profile.grants.filter((grant) => grant.removedAt === null);

export const grantsAffected = (profile: ReleaseProfilePublic, patch: ReleaseProfileUpdateInput): ReleaseProfileWarning[] => {
  const credentials = activeGrants(profile).map((grant) => grant.credential);
  const configChanged = patch.target !== undefined || patch.command !== undefined || patch.argvAcknowledged !== undefined;
  return configChanged && credentials.length > 0
    ? [{ reason: 'grants_affected', message: 'the change ends the leases of these grants and refuses their approved, uncollected releases', credentials }]
    : [];
};

const grantedStatuses: ReadonlySet<ReleasePublic['status']> = new Set(['approved', 'collected', 'collect_expired']);

export const decidedByText = (release: Pick<ReleasePublic, 'decidedBy' | 'openedLease' | 'status'>): string => {
  if (release.decidedBy === null) return '';
  if (release.status === 'rejected') return 'You rejected it';
  if (!grantedStatuses.has(release.status)) return '';
  if (release.decidedBy === 'lease') return 'Allowed by your lease';
  return release.openedLease ? 'You allowed it and started a lease' : 'You allowed it';
};

export const releaseStatusText: Readonly<Record<ReleasePublic['status'], string>> = {
  pending: 'Waiting for you',
  approved: 'Approved, not fetched yet',
  collected: 'Delivered',
  rejected: 'Rejected',
  cancelled: 'Cancelled',
  expired: 'Expired',
  refused: 'Refused',
  collect_expired: 'Approved, not fetched in time',
};

export const targetWords = (target: ReleaseTargetInput): string => {
  switch (target.kind) {
    case 'env':
      return `the environment variable ${target.name}`;
    case 'file':
      return `a private file whose path is in ${target.pathEnv}`;
    case 'stdin':
      return 'its standard input';
    case 'arg':
      return 'a command argument';
    case 'kubectl_exec_credential':
      return `a kubectl credential valid for ${durationText(target.expirySeconds)}`;
    case 'git_credential':
      return `a git credential for ${target.host}`;
    default:
      return 'its printed output';
  }
};

export const grantModeText = (grant: { mode: 'approval' | 'lease'; leaseSeconds: number | null }): string =>
  grant.mode === 'lease' && grant.leaseSeconds !== null ? `lease of ${durationWords(grant.leaseSeconds)}` : 'asks you every time';
