import { z } from 'zod';

import type {
  ReleaseAgentDetailOutput,
  ReleaseDetailOutput,
  ReleaseGetOutput,
  ReleaseProfileAgent,
  ReleaseProfileCreateInput,
  ReleaseProfilePublic,
  ReleaseProfileUpdateInput,
  ReleasePublic,
} from '#core/contract/index.js';
import { err, ok, validation, type AppError, type ReleaseCommandInput, type ReleaseTargetInput, type Result } from '#core/domain/index.js';

const DEFAULT_EXEC_CREDENTIAL_SECONDS = 300;

const durationUnits: Readonly<Record<string, number>> = { s: 1, m: 60, h: 3600, d: 86_400 };

export const parseDuration = (flag: string, spec: string): Result<number, AppError> => {
  const match = /^(\d{1,9})([smhd]?)$/u.exec(spec);
  if (match?.[1] === undefined) {
    return err(validation(`${flag} must be a whole number followed by s, m, h or d (seconds when no unit)`, { reason: 'duration_invalid' }));
  }
  return ok(Number(match[1]) * (durationUnits[String(match[2])] ?? 1));
};

const targetInvalid = (): AppError =>
  validation(
    'Target must be env:<NAME>, stdin, stdin:no-newline, file:<NAME>, arg, kubectl-exec-credential[:<duration>], git-credential:<host>[:<username>] or stdout',
    { reason: 'target_invalid' },
  );

const splitOnce = (spec: string): readonly [string, string | null] => {
  const separator = spec.indexOf(':');
  return separator < 0 ? [spec, null] : [spec.slice(0, separator), spec.slice(separator + 1)];
};

export const parseReleaseTarget = (spec: string): Result<ReleaseTargetInput, AppError> => {
  const [kind, rest] = splitOnce(spec);
  if (rest === null) {
    if (kind === 'stdin') return ok({ kind: 'stdin', trailingNewline: true });
    if (kind === 'arg') return ok({ kind: 'arg' });
    if (kind === 'stdout') return ok({ kind: 'stdout' });
    if (kind === 'kubectl-exec-credential') return ok({ kind: 'kubectl_exec_credential', expirySeconds: DEFAULT_EXEC_CREDENTIAL_SECONDS });
    return err(targetInvalid());
  }
  if (rest.length === 0) return err(targetInvalid());
  if (kind === 'env') return ok({ kind: 'env', name: rest });
  if (kind === 'file') return ok({ kind: 'file', pathEnv: rest });
  if (kind === 'stdin' && rest === 'no-newline') return ok({ kind: 'stdin', trailingNewline: false });
  if (kind === 'kubectl-exec-credential') {
    const expiry = parseDuration('kubectl-exec-credential', rest);
    return expiry.ok ? ok({ kind: 'kubectl_exec_credential', expirySeconds: expiry.value }) : expiry;
  }
  if (kind === 'git-credential') {
    const [host, username] = splitOnce(rest);
    if (host.length === 0 || username === '') return err(targetInvalid());
    return ok({ kind: 'git_credential', host, ...(username === null ? {} : { username }) });
  }
  return err(targetInvalid());
};

export const durationText = (seconds: number): string => {
  if (seconds % 3600 === 0) return `${String(seconds / 3600)}h`;
  if (seconds % 60 === 0) return `${String(seconds / 60)}m`;
  return `${String(seconds)}s`;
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

interface ReleaseCommandOptions {
  exec?: string | undefined;
  sha256?: string | undefined;
  argsJson?: string | undefined;
  freeArgs?: 'none' | 'any' | undefined;
  maxRun?: string | undefined;
}

const argsInvalid = (): AppError => validation('--args-json must be a JSON array of strings', { reason: 'args_json_invalid' });

const parseArgsJson = (text: string): Result<string[], AppError> => {
  try {
    const parsed = z.string().array().safeParse(JSON.parse(text));
    return parsed.success ? ok(parsed.data) : err(argsInvalid());
  } catch {
    return err(argsInvalid());
  }
};

const commandFlagsGiven = (options: ReleaseCommandOptions): boolean =>
  [options.exec, options.sha256, options.argsJson, options.freeArgs, options.maxRun].some((value) => value !== undefined);

const optionalNone = <Value>(spec: string | undefined, parse: (text: string) => Result<Value, AppError>): Result<Value | null | undefined, AppError> => {
  if (spec === undefined) return ok(undefined);
  if (spec === 'none') return ok(null);
  return parse(spec);
};

const mergedCommand = (base: ReleaseCommandInput | null, options: ReleaseCommandOptions): Result<ReleaseCommandInput, AppError> => {
  const executable = options.exec ?? base?.executable;
  if (executable === undefined) return err(validation('A command profile needs --exec <path>', { reason: 'exec_required' }));
  const fixedArgs = options.argsJson === undefined ? ok(base?.fixedArgs ?? []) : parseArgsJson(options.argsJson);
  if (!fixedArgs.ok) return fixedArgs;
  const maxRun = optionalNone(options.maxRun, (text) => parseDuration('--max-run', text));
  if (!maxRun.ok) return maxRun;
  return ok({
    executable,
    sha256: options.sha256 === undefined ? (base?.sha256 ?? null) : options.sha256 === 'none' ? null : options.sha256,
    fixedArgs: fixedArgs.value,
    freeArgs: options.freeArgs ?? base?.freeArgs ?? 'none',
    maxRunSeconds: maxRun.value === undefined ? (base?.maxRunSeconds ?? null) : maxRun.value,
  });
};

export interface ReleaseProfileCreateOptions extends ReleaseCommandOptions {
  target: string;
  acknowledgeArgv: boolean;
  description?: string | undefined;
}

export const releaseProfileCreateRequest = (
  name: string,
  secretId: string,
  options: ReleaseProfileCreateOptions,
): Result<ReleaseProfileCreateInput, AppError> => {
  const target = parseReleaseTarget(options.target);
  if (!target.ok) return target;
  const command = commandFlagsGiven(options) ? mergedCommand(null, options) : ok(null);
  if (!command.ok) return command;
  return ok({
    name,
    secretId,
    target: target.value,
    command: command.value,
    ...(options.acknowledgeArgv ? { argvAcknowledged: true } : {}),
    ...(options.description === undefined ? {} : { description: options.description }),
  });
};

export interface ReleaseProfileSetOptions extends ReleaseCommandOptions {
  target?: string | undefined;
  acknowledgeArgv?: boolean | undefined;
  description?: string | undefined;
}

const childKinds: ReadonlySet<string> = new Set(['env', 'stdin', 'file', 'arg']);

export const releaseProfilePatch = (current: ReleaseProfilePublic, options: ReleaseProfileSetOptions): Result<ReleaseProfileUpdateInput, AppError> => {
  const target = options.target === undefined ? ok(undefined) : parseReleaseTarget(options.target);
  if (!target.ok) return target;
  const nextTarget = target.value ?? current.target;
  const kindChanged = childKinds.has(nextTarget.kind) !== childKinds.has(current.target.kind);
  const helperWithoutFlags = !childKinds.has(nextTarget.kind) && !commandFlagsGiven(options);
  const command = helperWithoutFlags ? ok(null) : mergedCommand(current.command, options);
  if (!command.ok) return command;
  const patch: ReleaseProfileUpdateInput = {
    ...(target.value === undefined ? {} : { target: target.value }),
    ...(commandFlagsGiven(options) || kindChanged ? { command: command.value } : {}),
    ...(options.acknowledgeArgv === true ? { argvAcknowledged: true } : {}),
    ...(options.description === undefined ? {} : { description: options.description }),
  };
  return Object.keys(patch).length === 0 ? err(validation('release profile set needs at least one change', { reason: 'no_change' })) : ok(patch);
};

const commandRows = (profile: ReleaseProfilePublic): Array<readonly [string, string]> =>
  profile.command === null
    ? [['command', '— (the CLI answers a helper protocol)']]
    : [
        ['executable', profile.command.executable],
        ['sha256', profile.command.sha256 ?? '—'],
        ['fixedArgs', JSON.stringify(profile.command.fixedArgs)],
        ['freeArgs', profile.command.freeArgs],
        ['maxRun', profile.command.maxRunSeconds === null ? '—' : durationText(profile.command.maxRunSeconds)],
      ];

const grantText = (grant: ReleaseProfilePublic['grants'][number]): string =>
  `${grant.credential} ${grant.mode}${grant.leaseSeconds === null ? '' : ` ${durationText(grant.leaseSeconds)}`} ${String(grant.releasesPerDay)}/day${
    grant.leaseLive && grant.leaseUntil !== null ? ` lease until ${grant.leaseUntil}` : ''
  }`;

export const releaseProfileRows = (profile: ReleaseProfilePublic): Array<readonly [string, string]> => [
  ['id', profile.id],
  ['profile', profile.name],
  ['secret', `${profile.secret.pool}/${profile.secret.name}`],
  ['target', releaseTargetText(profile.target)],
  ...commandRows(profile),
  ['argvAcknowledged', String(profile.argvAcknowledged)],
  ['configVersion', String(profile.configVersion)],
  ['description', profile.description.length === 0 ? '—' : profile.description],
  ['grants', profile.grants.length === 0 ? '—' : profile.grants.map(grantText).join(', ')],
  ['status', profile.deletedAt === null ? 'active' : `deleted ${profile.deletedAt}`],
];

export const releaseProfileSummary = (profile: ReleaseProfilePublic): string =>
  `${profile.name}  ${profile.secret.pool}/${profile.secret.name} ${releaseTargetText(profile.target)}${
    profile.command === null ? '' : ` ${profile.command.executable}`
  }  grants: ${profile.grants.length === 0 ? '—' : profile.grants.map((grant) => `${grant.credential}(${grant.mode})`).join(' ')}`;

export const releaseAgentSummary = (profile: ReleaseProfileAgent): string =>
  `${profile.name}  ${profile.secret.pool}/${profile.secret.name} ${releaseTargetText(profile.target)}${profile.command === null ? '' : ` ${profile.command.executable}`}  grant: ${
    profile.grantMode
  }${profile.leaseUntil === null ? '' : ` lease until ${profile.leaseUntil}`}`;

const decisionText = (release: ReleasePublic): string => {
  if (release.decidedBy === null) return '—';
  return [release.decidedBy, release.openedLease ? '(opened a lease)' : null, release.decidedAt].filter((part) => part !== null).join(' ');
};

export const releaseSummary = (release: ReleasePublic): string =>
  `${release.id}  ${release.status}  ${release.credential.name}  ${release.profile.name}  ${release.secret.pool}/${release.secret.name}${
    release.secretVersion === null ? '' : ` v${String(release.secretVersion)}`
  }  ${release.createdAt}  decided: ${decisionText(release)}`;

const untrustedRows = (claim: ReleasePublic['claim']): Array<readonly [string, string]> =>
  claim === null
    ? [['claim', '— (purged)']]
    : [
        ['untrusted freeArgs', claim.freeArgs.length === 0 ? '—' : JSON.stringify(claim.freeArgs)],
        ['untrusted host', claim.hostname],
        ['untrusted cwd', claim.cwd],
        ['untrusted cli', `${claim.cliVersion} ${claim.subcommand}`],
      ];

const executableRows = (command: ReleaseProfileAgent['command']): Array<readonly [string, string]> =>
  command === null ? [] : [['executable', command.executable], ['fixedArgs', JSON.stringify(command.fixedArgs)]];

const leaseText = (detail: ReleaseDetailOutput): string => {
  if (detail.bindingCurrent && detail.leaseWouldOpen !== null) return `approval opens ${durationText(detail.leaseWouldOpen.seconds)} from the approval`;
  return detail.grant?.leaseLive === true && detail.grant.leaseUntil !== null ? `live until ${detail.grant.leaseUntil}` : '—';
};

export const RELEASE_INFORMATION_PREFIX = 'not approved:';

const releaseInformationRows = (detail: ReleaseDetailOutput): Array<readonly [string, string]> => [
  [`${RELEASE_INFORMATION_PREFIX} pool`, detail.release.secret.pool],
  [`${RELEASE_INFORMATION_PREFIX} version`, `v${String(detail.secret.currentVersion)} now; the device receives the version current at its collect`],
];

export const releaseBindingMoved = (detail: ReleaseDetailOutput): boolean => detail.release.status === 'pending' && !detail.bindingCurrent;

const bindingMovedRows = (detail: ReleaseDetailOutput): Array<readonly [string, string]> =>
  releaseBindingMoved(detail)
    ? [['binding', 'changed after the request: the grant, the release mode or the lease bound moved; approving is refused, the device has to request again']]
    : [];

export const releaseDetailRows = (detail: ReleaseDetailOutput): Array<readonly [string, string]> => [
  ['id', detail.release.id],
  ['status', detail.release.status],
  ...bindingMovedRows(detail),
  ['device', `${detail.release.credential.name} (${detail.release.credential.id})`],
  ['profile', detail.release.profile.name],
  ['secret', detail.release.secret.name],
  ['target', releaseTargetText(detail.profile.target)],
  ...executableRows(detail.profile.command),
  ['mode', detail.effectiveMode ?? '—'],
  ['lease', leaseText(detail)],
  ['decided', decisionText(detail.release)],
  ['bindingHash', detail.release.bindingHash],
  ...releaseInformationRows(detail),
  ...untrustedRows(detail.release.claim),
  ...(detail.release.refusal === null ? [] : [['refusal', `${detail.release.refusal.code} ${detail.release.refusal.reason}`] as const]),
];

const grantedProfileRows = (profile: ReleaseProfileAgent | null): Array<readonly [string, string]> =>
  profile === null
    ? [['granted', 'no: this credential holds no grant of the profile now']]
    : [
        ['target', releaseTargetText(profile.target)],
        ...executableRows(profile.command),
        ['grant', profile.grantMode],
        ['lease', profile.leaseUntil === null ? '—' : `live until ${profile.leaseUntil}`],
      ];

const releaseAgentDetailRows = (detail: ReleaseAgentDetailOutput): Array<readonly [string, string]> => [
  ['id', detail.release.id],
  ['status', detail.release.status],
  ['device', `${detail.release.credential.name} (${detail.release.credential.id})`],
  ['profile', detail.release.profile.name],
  ['secret', `${detail.release.secret.pool}/${detail.release.secret.name}`],
  ...grantedProfileRows(detail.profile),
  ['decided', decisionText(detail.release)],
  ['bindingHash', detail.release.bindingHash],
  ...untrustedRows(detail.release.claim),
  ...(detail.release.refusal === null ? [] : [['refusal', `${detail.release.refusal.code} ${detail.release.refusal.reason}`] as const]),
];

export const releaseStatusRows = (detail: ReleaseGetOutput): Array<readonly [string, string]> => ('grant' in detail ? releaseDetailRows(detail) : releaseAgentDetailRows(detail));
