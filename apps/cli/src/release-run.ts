import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { access, chmod, constants as fsConstants, mkdtemp, open, readFile, rm, stat } from 'node:fs/promises';
import { constants as osConstants, hostname, tmpdir } from 'node:os';
import { join } from 'node:path';
import { isDeepStrictEqual } from 'node:util';

import { isTransientReadError, liveWait, type createApiClient } from '#core/client/index.js';
import type { ReleaseCollectOutput, ReleaseProfileAgent } from '#core/contract/index.js';
import {
  RELEASE_VALUE_PLACEHOLDER,
  appError,
  conflict,
  err,
  forbidden,
  interrupted,
  ok,
  releaseClaimRefusal,
  validation,
  type AppError,
  type ReleaseClaim,
  type ReleaseCommand,
  type ReleaseTarget,
  type Result,
} from '#core/domain/index.js';

import { eventsOf, ownerWaitLine } from './live-waits.js';
import { CLI_VERSION } from './version.js';

type ApiClient = ReturnType<typeof createApiClient>;

interface SignalSource {
  on: (signal: NodeJS.Signals, listener: () => void) => unknown;
  off: (signal: NodeJS.Signals, listener: () => void) => unknown;
}

export interface ReleaseWaitIo {
  signals: SignalSource;
  pollMs: number;
  msPerSecond?: number | undefined;
  notice: (line: string) => void;
}

export interface ReleaseRunIo extends ReleaseWaitIo {
  killGraceMs: number;
  env: NodeJS.ProcessEnv;
}

export interface ReleaseRunInput {
  server: string;
  profile: string;
  freeArgs: readonly string[];
  waitTimeoutSeconds: number;
}

type ChildTarget = Extract<ReleaseTarget, { kind: 'env' | 'stdin' | 'file' | 'arg' }>;

interface ChildSpec {
  target: ChildTarget;
  command: ReleaseCommand;
}

type ReleaseValue = ReleaseCollectOutput['value'];

const RELAYED_SIGNALS: readonly NodeJS.Signals[] = ['SIGINT', 'SIGTERM', 'SIGHUP', 'SIGQUIT'];

const BRIDGE_TOKEN_VARIABLES = ['ZTAB_TOKEN', 'ZTAB_TOKEN_FILE', 'ZTAB_OWNER_TOKEN_FILE'] as const;

export type ReleaseSubcommand = ReleaseClaim['subcommand'];

const SUBCOMMAND_OF_TARGET: Readonly<Record<ReleaseTarget['kind'], ReleaseSubcommand>> = {
  env: 'run',
  stdin: 'run',
  file: 'run',
  arg: 'run',
  kubectl_exec_credential: 'exec-credential',
  git_credential: 'git-credential',
  stdout: 'print',
};

const loopbackHost = (host: string): boolean => host === 'localhost' || host === '[::1]' || /^127(?:\.\d{1,3}){3}$/u.test(host);

export const insecureServerRefusal = (server: string): AppError | null => {
  const url = new URL(server);
  return url.protocol === 'http:' && !loopbackHost(url.hostname)
    ? validation('Release commands refuse a plain http server that is not on loopback; use https', { reason: 'insecure_server' })
    : null;
};

export const grantedProfile = async (api: ApiClient, name: string): Promise<Result<ReleaseProfileAgent, AppError>> => {
  const profiles = await api.registryReleases();
  if (!profiles.ok) return profiles;
  const profile = profiles.value.find((entry) => entry.name === name);
  return profile === undefined ? err(forbidden('Release profile is not granted to this credential', { reason: 'release_not_granted' })) : ok(profile);
};

export const targetMismatch = (target: ReleaseTarget, subcommand: ReleaseSubcommand): AppError =>
  validation(`The profile target ${target.kind} belongs to ztab release ${SUBCOMMAND_OF_TARGET[target.kind]}, not to ztab release ${subcommand}`, {
    reason: 'target_mismatch',
    target: target.kind,
  });

const childSpecOf = (profile: ReleaseProfileAgent): Result<ChildSpec, AppError> => {
  const { target, command } = profile;
  if (command !== null && (target.kind === 'env' || target.kind === 'stdin' || target.kind === 'file' || target.kind === 'arg')) return ok({ target, command });
  return err(targetMismatch(target, 'run'));
};

export const releaseClaimOf = (subcommand: ReleaseSubcommand, freeArgs: readonly string[]): ReleaseClaim => ({
  freeArgs: [...freeArgs],
  hostname: hostname(),
  cwd: process.cwd(),
  cliVersion: CLI_VERSION,
  subcommand,
});

const executableMissing = (command: ReleaseCommand): AppError =>
  validation('The profile executable is missing, not a regular file or not executable', { reason: 'executable_missing', executable: command.executable });

const checkExecutable = async (command: ReleaseCommand): Promise<Result<void, AppError>> => {
  let content: Buffer | null = null;
  try {
    if (!(await stat(command.executable)).isFile()) return err(executableMissing(command));
    await access(command.executable, fsConstants.X_OK);
    if (command.sha256 !== null) content = await readFile(command.executable);
  } catch {
    return err(executableMissing(command));
  }
  if (content === null || createHash('sha256').update(content).digest('hex') === command.sha256) return ok(undefined);
  return err(validation('The executable does not match the sha256 the profile pins', { reason: 'executable_digest_mismatch', executable: command.executable }));
};

const cancelAfterInterrupt = async (api: ApiClient, releaseId: string): Promise<Result<never, AppError>> => {
  const cancelled = await api.releaseCancel(releaseId);
  return err(
    interrupted(cancelled.ok ? 'Interrupted while waiting; the release was cancelled' : 'Interrupted while waiting; the release could not be cancelled', {
      reason: 'release_cancelled',
      releaseId,
      cancelled: cancelled.ok,
    }),
  );
};

const waitForDecision = async (api: ApiClient, releaseId: string, waitTimeoutSeconds: number, io: ReleaseWaitIo, signal: AbortSignal): Promise<Result<void, AppError>> => {
  io.notice(ownerWaitLine('release', releaseId));
  const timedOut = err(conflict('Timed out waiting for the owner approval', { reason: 'release_pending', releaseId }));
  if (waitTimeoutSeconds === 0) return timedOut;
  const outcome = await liveWait({
    open: eventsOf(api, 'agent'),
    read: () => api.releaseStatus(releaseId, signal),
    settled: (read) => (read.ok ? read.value.release.status !== 'pending' : !isTransientReadError(read.error)),
    concerns: (event) => event.name === 'release.status' && event.data.releaseId === releaseId,
    timeoutMs: waitTimeoutSeconds * 1000,
    pollDelayMs: () => io.pollMs,
    signal,
    msPerSecond: io.msPerSecond,
  });
  if (outcome.kind === 'aborted') return ok(undefined);
  if (outcome.kind === 'settled') return outcome.read.ok ? ok(undefined) : err(outcome.read.error);
  return timedOut;
};

const childEnvironment = (env: NodeJS.ProcessEnv, extra: Readonly<Record<string, string>>): NodeJS.ProcessEnv => {
  const next: NodeJS.ProcessEnv = { ...env };
  for (const name of BRIDGE_TOKEN_VARIABLES) Reflect.deleteProperty(next, name);
  return { ...next, ...extra };
};

interface ChildPlan {
  args: string[];
  env: NodeJS.ProcessEnv;
  stdinText: string | null;
  cleanup: () => Promise<void>;
}

const noCleanup = (): Promise<void> => Promise.resolve();

const tokenOf = (target: ChildTarget, value: ReleaseValue): Result<string, AppError> =>
  value.kind === 'token' ? ok(value.value) : err(validation(`The ${target.kind} target cannot carry a basic value`, { reason: 'target_value_kind' }));

const privateValueFile = async (env: NodeJS.ProcessEnv, content: string): Promise<Result<{ path: string; cleanup: () => Promise<void> }, AppError>> => {
  const runtimeDir = env.XDG_RUNTIME_DIR;
  const base = runtimeDir === undefined || runtimeDir.length === 0 ? tmpdir() : runtimeDir;
  let directory: string | null = null;
  const cleanup = async (): Promise<void> => {
    const removing = directory;
    directory = null;
    if (removing !== null) await rm(removing, { recursive: true, force: true });
  };
  try {
    directory = await mkdtemp(join(base, 'ztab-release-'));
    await chmod(directory, 0o700);
    const path = join(directory, 'value');
    const file = await open(path, 'wx', 0o600);
    try {
      await file.writeFile(content);
    } finally {
      await file.close();
    }
    return ok({ path, cleanup });
  } catch {
    await cleanup();
    return err(appError('internal', 'Could not write the private temporary file for the value', { reason: 'release_file_failed' }));
  }
};

const planChild = async (spec: ChildSpec, value: ReleaseValue, input: ReleaseRunInput, env: NodeJS.ProcessEnv): Promise<Result<ChildPlan, AppError>> => {
  const { target, command } = spec;
  const trailing = [...command.fixedArgs, ...input.freeArgs];
  if (target.kind === 'file') {
    const file = await privateValueFile(env, value.kind === 'token' ? value.value : JSON.stringify({ username: value.username, password: value.password }));
    if (!file.ok) return file;
    return ok({ args: trailing, env: childEnvironment(env, { [target.pathEnv]: file.value.path }), stdinText: null, cleanup: file.value.cleanup });
  }
  const token = tokenOf(target, value);
  if (!token.ok) return token;
  if (target.kind === 'env') return ok({ args: trailing, env: childEnvironment(env, { [target.name]: token.value }), stdinText: null, cleanup: noCleanup });
  if (target.kind === 'stdin') {
    return ok({ args: trailing, env: childEnvironment(env, {}), stdinText: target.trailingNewline ? `${token.value}\n` : token.value, cleanup: noCleanup });
  }
  const placed = command.fixedArgs.map((arg) => arg.split(RELEASE_VALUE_PLACEHOLDER).join(token.value));
  return ok({ args: [...placed, ...input.freeArgs], env: childEnvironment(env, {}), stdinText: null, cleanup: noCleanup });
};

interface ChildOutcome {
  exitCode: number;
  report: { exitCode: number | null; signal: string | null; durationMs: number };
}

type ChildEnd = { kind: 'exit'; code: number | null; signal: NodeJS.Signals | null } | { kind: 'error' };

interface SignalRelay {
  route: (handler: (signal: NodeJS.Signals) => void) => void;
  close: () => void;
}

const relaySignals = (signals: SignalSource, initial: (signal: NodeJS.Signals) => void): SignalRelay => {
  let handler = initial;
  const listeners = RELAYED_SIGNALS.map((signal) => ({
    signal,
    listener: () => {
      handler(signal);
    },
  }));
  for (const { signal, listener } of listeners) signals.on(signal, listener);
  return {
    route: (next) => {
      handler = next;
    },
    close: () => {
      for (const { signal, listener } of listeners) signals.off(signal, listener);
    },
  };
};

const runChild = async (command: ReleaseCommand, plan: ChildPlan, cwd: string, io: ReleaseRunIo, relay: SignalRelay): Promise<Result<ChildOutcome, AppError>> => {
  const started = Date.now();
  const child = spawn(command.executable, plan.args, {
    shell: false,
    cwd,
    env: plan.env,
    stdio: [plan.stdinText === null ? 'inherit' : 'pipe', 'inherit', 'inherit'],
  });
  const ended = new Promise<ChildEnd>((resolve) => {
    child.once('error', () => {
      resolve({ kind: 'error' });
    });
    child.once('exit', (code, signal) => {
      resolve({ kind: 'exit', code, signal });
    });
  });
  relay.route((signal) => {
    void plan.cleanup();
    child.kill(signal);
  });
  if (plan.stdinText !== null && child.stdin !== null) {
    child.stdin.on('error', () => {});
    child.stdin.end(plan.stdinText);
  }
  const timers: NodeJS.Timeout[] = [];
  const { maxRunSeconds } = command;
  if (maxRunSeconds !== null) {
    timers.push(
      setTimeout(() => {
        io.notice(`ztab: stopping the command after its run limit of ${String(maxRunSeconds)}s`);
        child.kill('SIGTERM');
        timers.push(setTimeout(() => child.kill('SIGKILL'), io.killGraceMs));
      }, maxRunSeconds * 1000),
    );
  }
  const end = await ended;
  for (const timer of timers) clearTimeout(timer);
  await plan.cleanup();
  if (end.kind === 'error') return err(validation('The profile executable could not be started', { reason: 'executable_missing', executable: command.executable }));
  const exitCode = end.signal === null ? Number(end.code) : 128 + osConstants.signals[end.signal];
  return ok({ exitCode, report: { exitCode: end.code, signal: end.signal, durationMs: Date.now() - started } });
};

const sameProfile = (checked: ReleaseProfileAgent, collected: ReleaseProfileAgent): boolean =>
  isDeepStrictEqual({ target: checked.target, command: checked.command }, { target: collected.target, command: collected.command });

interface CollectedRelease {
  collected: ReleaseCollectOutput;
  releaseId: string;
  relay: SignalRelay;
  aborted: AbortSignal;
}

export interface ReleaseFlow<T> {
  api: ApiClient;
  profile: ReleaseProfileAgent;
  claim: ReleaseClaim;
  waitTimeoutSeconds: number;
  io: ReleaseWaitIo;
  afterCollect: (release: CollectedRelease) => Promise<Result<T, AppError>>;
}

export const interruptedAfterCollect = (releaseId: string): AppError =>
  interrupted('Interrupted before the value was used; the value was discarded', { reason: 'release_interrupted', releaseId });

export const requestAndCollect = async <T>(flow: ReleaseFlow<T>): Promise<Result<T, AppError>> => {
  const { api, profile, claim, io } = flow;
  const abort = new AbortController();
  const relay = relaySignals(io.signals, () => {
    abort.abort();
  });
  try {
    const requested = await api.releaseRequest({ profile: profile.name, claim: { ...claim, freeArgs: [...claim.freeArgs] } });
    if (!requested.ok) return requested;
    const releaseId = requested.value.id;
    if (requested.value.status === 'pending') {
      const decided = await waitForDecision(api, releaseId, flow.waitTimeoutSeconds, io, abort.signal);
      if (!decided.ok) return decided;
    }
    if (abort.signal.aborted) return await cancelAfterInterrupt(api, releaseId);
    const collected = await api.releaseCollect(releaseId);
    if (!collected.ok) return collected;
    if (!sameProfile(profile, collected.value.profile)) {
      return err(conflict('The profile changed while the release was waiting; the value was discarded', { reason: 'release_profile_changed', releaseId }));
    }
    return await flow.afterCollect({ collected: collected.value, releaseId, relay, aborted: abort.signal });
  } finally {
    relay.close();
  }
};

const runCollected = async (spec: ChildSpec, input: ReleaseRunInput, cwd: string, io: ReleaseRunIo, release: CollectedRelease): Promise<Result<ChildOutcome, AppError>> => {
  const executable = await checkExecutable(spec.command);
  if (!executable.ok) return executable;
  const plan = await planChild(spec, release.collected.value, input, io.env);
  if (!plan.ok) return plan;
  if (release.aborted.aborted) {
    await plan.value.cleanup();
    return err(interrupted('Interrupted before the command started; the value was discarded', { reason: 'release_interrupted', releaseId: release.releaseId }));
  }
  return runChild(spec.command, plan.value, cwd, io, release.relay);
};

export const runRelease = async (api: ApiClient, input: ReleaseRunInput, io: ReleaseRunIo): Promise<Result<number, AppError>> => {
  const insecure = insecureServerRefusal(input.server);
  if (insecure !== null) return err(insecure);
  const profile = await grantedProfile(api, input.profile);
  if (!profile.ok) return profile;
  const spec = childSpecOf(profile.value);
  if (!spec.ok) return spec;
  const claim = releaseClaimOf('run', input.freeArgs);
  const refusal = releaseClaimRefusal(claim, spec.value.command);
  if (refusal !== null) return err(refusal);
  const executable = await checkExecutable(spec.value.command);
  if (!executable.ok) return executable;
  const outcome = await requestAndCollect({
    api,
    profile: profile.value,
    claim,
    waitTimeoutSeconds: input.waitTimeoutSeconds,
    io,
    afterCollect: async (release) => {
      const ran = await runCollected(spec.value, input, claim.cwd, io, release);
      if (ran.ok) {
        const reported = await api.releaseReport(release.releaseId, ran.value.report);
        if (!reported.ok) io.notice(`ztab: could not report the outcome of release ${release.releaseId} (${reported.error.code})`);
      }
      return ran;
    },
  });
  return outcome.ok ? ok(outcome.value.exitCode) : outcome;
};
