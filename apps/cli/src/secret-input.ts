import { constants } from 'node:fs';
import { open, type FileHandle } from 'node:fs/promises';
import { text as readStreamText } from 'node:stream/consumers';

import { z } from 'zod';

import type { SecretCreateInput, SecretPublic, SecretsAvailableOutput } from '#core/contract/index.js';
import { err, hostRulePort, ok, validation, type AppError, type Result, type SecretHostRule, type SecretPlacement } from '#core/domain/index.js';

type SecretValueInput = SecretCreateInput['value'];

const durationUnits: Readonly<Record<string, number>> = { s: 1, m: 60, h: 3600, d: 86_400 };

export const parseSecretRef = (ref: string): Result<{ pool: string; name: string }, AppError> => {
  const match = /^([^/]+)\/([^/]+)$/u.exec(ref);
  if (match?.[1] === undefined || match[2] === undefined) {
    return err(validation('Secret must be named <pool>/<name>', { reason: 'secret_ref_invalid' }));
  }
  return ok({ pool: match[1], name: match[2] });
};

const invalidPlacement = (): AppError =>
  validation('Placement must be header:<Name>:bearer|token|raw|prefix=<text>, query:<name>, basic, json:<key>[.<key>]… or cookie:<name>', {
    reason: 'placement_invalid',
  });

const headerPlacement = (name: string, scheme: string): SecretPlacement | null => {
  if (scheme === 'bearer' || scheme === 'token' || scheme === 'raw') return { kind: 'header', name, scheme };
  if (scheme.startsWith('prefix=')) return { kind: 'header', name, scheme: 'prefix', prefix: scheme.slice('prefix='.length) };
  return null;
};

export const parsePlacement = (spec: string): Result<SecretPlacement, AppError> => {
  if (spec === 'basic') return ok({ kind: 'basic' });
  const separator = spec.indexOf(':');
  if (separator <= 0) return err(invalidPlacement());
  const kind = spec.slice(0, separator);
  const rest = spec.slice(separator + 1);
  if (kind === 'query' && rest.length > 0) return ok({ kind: 'query', name: rest });
  if (kind === 'cookie' && rest.length > 0) return ok({ kind: 'cookie', name: rest });
  if (kind === 'json' && rest.length > 0) return ok({ kind: 'json_body', path: rest.split('.') });
  if (kind === 'header') {
    const nameEnd = rest.indexOf(':');
    const placement = nameEnd <= 0 ? null : headerPlacement(rest.slice(0, nameEnd), rest.slice(nameEnd + 1));
    if (placement !== null) return ok(placement);
  }
  return err(invalidPlacement());
};

const parseHostSpec = (spec: string): Result<{ host: string; port?: number }, AppError> => {
  const match = /^([^:]+)(?::(\d{1,5}))?$/u.exec(spec);
  const host = match?.[1];
  if (host === undefined) return err(validation('Host must be <host>[:<port>]', { reason: 'host_invalid', host: spec }));
  if (match?.[2] === undefined) return ok({ host });
  const port = Number(match[2]);
  return port >= 1 && port <= 65_535 ? ok({ host, port }) : err(validation('Port must be 1..65535', { reason: 'host_invalid', host: spec }));
};

export const hostRulesFrom = (hosts: readonly string[], allowHttp: readonly string[]): Result<SecretHostRule[], AppError> => {
  const rules: SecretHostRule[] = [];
  for (const spec of hosts) {
    const parsed = parseHostSpec(spec);
    if (!parsed.ok) return parsed;
    rules.push({ ...parsed.value, scheme: allowHttp.includes(parsed.value.host) ? 'http' : 'https' });
  }
  const unmatched = allowHttp.filter((host) => !rules.some((rule) => rule.host === host));
  if (unmatched.length > 0) {
    return err(validation('--allow-http names a host that no --host gives', { reason: 'allow_http_without_host', hosts: unmatched }));
  }
  return ok(rules);
};

export const withoutHosts = (rules: readonly SecretHostRule[], removed: readonly string[]): Result<SecretHostRule[], AppError> => {
  let remaining = [...rules];
  for (const spec of removed) {
    const parsed = parseHostSpec(spec);
    if (!parsed.ok) return parsed;
    const kept = remaining.filter(
      (rule) => !(rule.host === parsed.value.host && (parsed.value.port === undefined || hostRulePort(rule) === parsed.value.port)),
    );
    if (kept.length === remaining.length) {
      return err(validation('--remove-host names a host the secret does not allow', { reason: 'host_not_listed', host: spec }));
    }
    remaining = kept;
  }
  return ok(remaining);
};

export const withoutHeaders = (headers: readonly string[], removed: readonly string[]): string[] => {
  const lowered = new Set(removed.map((name) => name.toLowerCase()));
  return headers.filter((name) => !lowered.has(name.toLowerCase()));
};

export const parseGrace = (spec: string): Result<number, AppError> => {
  const match = /^(\d{1,9})([smhd]?)$/u.exec(spec);
  if (match?.[1] === undefined) {
    return err(validation('Grace must be a whole number followed by s, m, h or d (seconds when no unit)', { reason: 'grace_invalid' }));
  }
  return ok(Number(match[1]) * (durationUnits[match[2] ?? ''] ?? 1));
};

export const parseCount = (flag: string, spec: string): Result<number, AppError> =>
  /^[1-9]\d{0,8}$/u.test(spec) ? ok(Number(spec)) : err(validation(`${flag} must be a positive whole number`, { reason: 'count_invalid' }));

const fileErrorCode = (cause: unknown): string =>
  cause instanceof Error && 'code' in cause && typeof cause.code === 'string' ? cause.code : 'unknown';

const valueFileRefused = (path: string, reason: string, remedy: string): AppError =>
  validation('Secret value file refused', { path, reason, remedy });

const readOpenedFile = async (handle: FileHandle, path: string, currentUid: number | null): Promise<Result<string, AppError>> => {
  const info = await handle.stat();
  if (!info.isFile()) return err(valueFileRefused(path, 'not_regular_file', 'pass a regular file or - for stdin'));
  if ((info.mode & 0o077) !== 0) return err(valueFileRefused(path, 'mode_too_open', `chmod 600 ${path}`));
  if (currentUid !== null && info.uid !== currentUid) {
    return err(valueFileRefused(path, 'owned_by_another_uid', 'write the value file as the user running ztab'));
  }
  return ok(await handle.readFile('utf8'));
};

const readPrivateFile = async (path: string, currentUid: number | null): Promise<Result<string, AppError>> => {
  try {
    // why: O_NONBLOCK keeps a FIFO from blocking the open until a writer appears, so fstat can refuse it
    const handle = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    return await readOpenedFile(handle, path, currentUid).finally(() => handle.close());
  } catch (cause) {
    if (fileErrorCode(cause) === 'ELOOP') return err(valueFileRefused(path, 'not_regular_file', 'pass a regular file or - for stdin'));
    // why: the path never opened, so it may be a secret pasted in place of a file name
    return err(validation('Could not read secret value file', { reason: fileErrorCode(cause) }));
  }
};

const basicValueSchema = z.object({ username: z.string(), password: z.string() }).strict();

const parsedJson = (content: string): unknown => {
  try {
    return JSON.parse(content);
  } catch {
    return null;
  }
};

const valueFromText = (text: string, basic: boolean): Result<SecretValueInput, AppError> => {
  const content = text.replace(/\r?\n$/u, '');
  if (!basic) return ok(content);
  const parsed = basicValueSchema.safeParse(parsedJson(content));
  return parsed.success
    ? ok(parsed.data)
    : err(validation('A basic value file must hold {"username": "…", "password": "…"}', { reason: 'value_file_invalid' }));
};

export const readSecretValue = async (
  path: string,
  placement: Pick<SecretPlacement, 'kind'>,
  currentUid: number | null,
): Promise<Result<SecretValueInput, AppError>> => {
  if (path === '-') {
    try {
      return valueFromText(await readStreamText(process.stdin), placement.kind === 'basic');
    } catch (cause) {
      return err(validation('Could not read the secret value from stdin', { reason: fileErrorCode(cause) }));
    }
  }
  const text = await readPrivateFile(path, currentUid);
  return text.ok ? valueFromText(text.value, placement.kind === 'basic') : text;
};

const placementText = (placement: SecretPlacement): string => {
  switch (placement.kind) {
    case 'header':
      return placement.scheme === 'prefix' ? `header:${placement.name}:prefix=${placement.prefix}` : `header:${placement.name}:${placement.scheme}`;
    case 'json_body':
      return `json:${placement.path.join('.')}`;
    case 'basic':
      return 'basic';
    default:
      return `${placement.kind}:${placement.name}`;
  }
};

const hostText = (rule: SecretHostRule): string => `${rule.scheme}://${rule.host}${rule.port === undefined ? '' : `:${String(rule.port)}`}`;

type AvailableSecret = SecretsAvailableOutput[number];

type EffectiveApprovalShown = NonNullable<AvailableSecret['effectiveApproval']> | 'unknown';

type AvailableSecretShown = Omit<AvailableSecret, 'effectiveApproval'> & { effectiveApproval: EffectiveApprovalShown };

export const withEffectiveApproval = (secret: AvailableSecret): AvailableSecretShown => ({ ...secret, effectiveApproval: secret.effectiveApproval ?? 'unknown' });

const EFFECTIVE_APPROVAL_TEXT: Readonly<Record<EffectiveApprovalShown, string>> = {
  auto: 'runs by itself',
  owner: 'waits for the owner',
  refused: 'refused',
  unknown: 'unknown',
};

export const availableSecretSummary = (secret: AvailableSecretShown): string =>
  `${secret.pool}/${secret.name}  ${secret.approvalPolicy} ${placementText(secret.placement)} ${secret.hosts.map(hostText).join(',')}${
    secret.releaseMode === undefined ? '' : `  release: ${secret.releaseMode}`
  }  call: ${EFFECTIVE_APPROVAL_TEXT[secret.effectiveApproval]}`;

export const secretSummary = (secret: SecretPublic): string =>
  `${secret.pool}/${secret.name}  v${String(secret.currentVersion)} ${secret.approvalPolicy} ${placementText(secret.placement)} ${secret.hosts
    .map(hostText)
    .join(',')}${secret.revokedAt === null ? '' : '  revoked'}`;

export const secretDetailRows = (secret: SecretPublic): Array<readonly [string, string]> => [
  ['id', secret.id],
  ['secret', `${secret.pool}/${secret.name}`],
  ['placement', placementText(secret.placement)],
  ['hosts', secret.hosts.map(hostText).join(' ')],
  ['extraRequestHeaders', secret.extraRequestHeaders.length === 0 ? '—' : secret.extraRequestHeaders.join(' ')],
  ['approval', secret.approvalPolicy],
  ['release', secret.releaseMode ?? 'off'],
  ['rateLimit', `${String(secret.rateLimit.callsPerMinute)}/min ${String(secret.rateLimit.callsPerDay)}/day`],
  ['grace', `${String(secret.graceSeconds)}s`],
  ['configVersion', String(secret.configVersion)],
  ['currentVersion', String(secret.currentVersion)],
  ...secret.versions.map(
    (version) =>
      [
        `v${String(version.version)}`,
        `${String(version.valueLength)} bytes created ${version.createdAt}${version.usableUntil === null ? '' : ` usable until ${version.usableUntil}`}${
          version.destroyedAt === null ? '' : ` destroyed ${version.destroyedAt}`
        }`,
      ] as const,
  ),
  ['status', secret.revokedAt === null ? 'active' : `revoked ${secret.revokedAt}`],
];
