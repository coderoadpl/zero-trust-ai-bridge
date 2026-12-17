import { z } from 'zod';

import type { createApiClient } from '#core/client/index.js';
import type { ReleaseCollectOutput } from '#core/contract/index.js';
import { err, ok, validation, type AppError, type ReleaseTarget, type Result } from '#core/domain/index.js';

import {
  grantedProfile,
  insecureServerRefusal,
  interruptedAfterCollect,
  releaseClaimOf,
  requestAndCollect,
  targetMismatch,
  type ReleaseSubcommand,
  type ReleaseWaitIo,
} from './release-run.js';

type ApiClient = ReturnType<typeof createApiClient>;

export interface ReleaseHelperIo extends ReleaseWaitIo {
  env: NodeJS.ProcessEnv;
  now: () => number;
  write: (text: string) => void;
  stdin: NodeJS.ReadableStream;
}

export interface ReleaseHelperInput {
  server: string;
  profile: string;
  waitTimeoutSeconds: number;
}

type HelperTarget<K extends ReleaseTarget['kind']> = Extract<ReleaseTarget, { kind: K }>;

type ReleaseValue = ReleaseCollectOutput['value'];

interface HelperSpec<T extends ReleaseTarget> {
  subcommand: ReleaseSubcommand;
  pick: (target: ReleaseTarget) => T | null;
  check: (target: T) => Result<void, AppError>;
  render: (target: T, collected: ReleaseCollectOutput) => Result<string, AppError>;
}

export const EXEC_CREDENTIAL_API_VERSION = 'client.authentication.k8s.io/v1';

const admitted: Result<void, AppError> = ok(undefined);

const releaseThroughHelper = async <T extends ReleaseTarget>(api: ApiClient, input: ReleaseHelperInput, io: ReleaseHelperIo, spec: HelperSpec<T>): Promise<Result<void, AppError>> => {
  const profile = await grantedProfile(api, input.profile);
  if (!profile.ok) return profile;
  const target = spec.pick(profile.value.target);
  if (target === null) return err(targetMismatch(profile.value.target, spec.subcommand));
  const checked = spec.check(target);
  if (!checked.ok) return checked;
  return requestAndCollect({
    api,
    profile: profile.value,
    claim: releaseClaimOf(spec.subcommand, []),
    waitTimeoutSeconds: input.waitTimeoutSeconds,
    io,
    afterCollect: (release) => {
      const text = spec.render(target, release.collected);
      if (!text.ok) return Promise.resolve(text);
      if (release.aborted.aborted) return Promise.resolve(err(interruptedAfterCollect(release.releaseId)));
      io.write(text.value);
      return Promise.resolve(admitted);
    },
  });
};

const tokenFor = (target: ReleaseTarget, value: ReleaseValue): Result<string, AppError> =>
  value.kind === 'token' ? ok(value.value) : err(validation(`The ${target.kind} target cannot carry a basic value`, { reason: 'target_value_kind' }));

const execInfoSchema = z.looseObject({ apiVersion: z.string() });

const execInfoRefusal = (raw: string | undefined): AppError | null => {
  if (raw === undefined || raw.length === 0) return null;
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    parsed = null;
  }
  const info = execInfoSchema.safeParse(parsed);
  if (!info.success) return validation('KUBERNETES_EXEC_INFO is not an ExecCredential', { reason: 'exec_info_invalid' });
  return info.data.apiVersion === EXEC_CREDENTIAL_API_VERSION
    ? null
    : validation(`kubectl asked for ${info.data.apiVersion}; this plugin answers ${EXEC_CREDENTIAL_API_VERSION} only`, {
        reason: 'exec_info_api_version',
        apiVersion: info.data.apiVersion,
      });
};

const rfc3339Seconds = (ms: number): string => new Date(Math.floor(ms / 1000) * 1000).toISOString().replace('.000Z', 'Z');

export const execCredentialExpiry = (nowMs: number, expirySeconds: number, leaseUntil: string | null): string => {
  const own = nowMs + expirySeconds * 1000;
  return rfc3339Seconds(leaseUntil === null ? own : Math.min(own, Date.parse(leaseUntil)));
};

export const releaseExecCredential = async (api: ApiClient, input: ReleaseHelperInput, io: ReleaseHelperIo): Promise<Result<void, AppError>> => {
  const insecure = insecureServerRefusal(input.server) ?? execInfoRefusal(io.env.KUBERNETES_EXEC_INFO);
  if (insecure !== null) return err(insecure);
  return releaseThroughHelper<HelperTarget<'kubectl_exec_credential'>>(api, input, io, {
    subcommand: 'exec-credential',
    pick: (target) => (target.kind === 'kubectl_exec_credential' ? target : null),
    check: () => admitted,
    render: (target, collected) => {
      const token = tokenFor(target, collected.value);
      if (!token.ok) return token;
      const credential = {
        apiVersion: EXEC_CREDENTIAL_API_VERSION,
        kind: 'ExecCredential',
        status: { token: token.value, expirationTimestamp: execCredentialExpiry(io.now(), target.expirySeconds, collected.leaseUntil) },
      };
      return ok(`${JSON.stringify(credential)}\n`);
    },
  });
};

export const readAllStdin = async (stream: NodeJS.ReadableStream): Promise<string> => {
  stream.setEncoding('utf8');
  let text = '';
  for await (const chunk of stream) text += String(chunk);
  return text;
};

export const gitCredentialAttributes = (text: string): ReadonlyMap<string, string> => {
  const attributes = new Map<string, string>();
  for (const line of text.split('\n')) {
    if (line === '') break;
    const separator = line.indexOf('=');
    if (separator > 0) attributes.set(line.slice(0, separator), line.slice(separator + 1));
  }
  return attributes;
};

const protocolUnsafe = /[\n\r\0]/u;

const gitCredentialText = (target: HelperTarget<'git_credential'>, value: ReleaseValue): Result<string, AppError> => {
  const pair = value.kind === 'basic' ? { username: value.username, password: value.password } : target.username === undefined ? null : { username: target.username, password: value.value };
  if (pair === null) return err(validation('A token reaches git only with the username the profile names', { reason: 'target_value_kind' }));
  if (protocolUnsafe.test(pair.username) || protocolUnsafe.test(pair.password)) {
    return err(validation('The value holds a line break or NUL, which the git credential protocol cannot carry', { reason: 'git_value_invalid' }));
  }
  return ok(`username=${pair.username}\npassword=${pair.password}\n`);
};

export const releaseGitCredential = async (api: ApiClient, input: ReleaseHelperInput, io: ReleaseHelperIo): Promise<Result<void, AppError>> => {
  const insecure = insecureServerRefusal(input.server);
  if (insecure !== null) return err(insecure);
  const attributes = gitCredentialAttributes(await readAllStdin(io.stdin));
  return releaseThroughHelper<HelperTarget<'git_credential'>>(api, input, io, {
    subcommand: 'git-credential',
    pick: (target) => (target.kind === 'git_credential' ? target : null),
    check: (target) =>
      attributes.get('protocol') === 'https' && attributes.get('host') === target.host
        ? admitted
        : err(validation(`git asked for a credential of another host; this profile answers https://${target.host} only`, { reason: 'git_host_mismatch' })),
    render: (target, collected) => gitCredentialText(target, collected.value),
  });
};

export const releasePrint = async (api: ApiClient, input: ReleaseHelperInput, io: ReleaseHelperIo): Promise<Result<void, AppError>> => {
  const insecure = insecureServerRefusal(input.server);
  if (insecure !== null) return err(insecure);
  return releaseThroughHelper<HelperTarget<'stdout'>>(api, input, io, {
    subcommand: 'print',
    pick: (target) => (target.kind === 'stdout' ? target : null),
    check: () => admitted,
    render: (_target, collected) => {
      const { value } = collected;
      return ok(value.kind === 'token' ? value.value : JSON.stringify({ username: value.username, password: value.password }));
    },
  });
};

