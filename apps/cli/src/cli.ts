import { createHash } from 'node:crypto';
import { appendFile, lstat, mkdir, open, readFile, rename, stat, unlink, writeFile } from 'node:fs/promises';
import { dirname } from 'node:path';
import { buffer as readStreamBuffer, text as readStreamText } from 'node:stream/consumers';

import { Command, CommanderError } from 'commander';
import { z } from 'zod';

import { createApiClient } from '#core/client/index.js';
import {
  ERROR_CODES,
  approvalInvalid,
  appError,
  CONTAINMENT_WAIVER_KEY,
  err,
  internal,
  jsonObjectSchema,
  ok,
  preflightFailed,
  projectStatusSchema,
  validation,
  type AppError,
  type Constraint,
  type Grant,
  type JsonObject,
  type Result,
} from '#core/domain/index.js';
import {
  OWNER_LISTENER_URL,
  anchorRegressionMessage,
  anchorContradicted,
  checkpointSchema,
  auditAnchorLine,
  parseLastAuditAnchor,
  projectCreateInputSchema,
  type AuditVerifyOutput,
  type AuditListOutput,
  type BackupCreateOutput,
  type BackupListOutput,
  type ConnectionStartOutput,
  type CredentialIssueInput,
  type CredentialsListOutput,
  type DoctorCheck,
  type DoctorCheckStatus,
  type DoctorOutput,
  type OperationsCatalogOutput,
  type ProjectGetOutput,
  type ProjectOperationProposeOutput,
  type ReleaseDetailOutput,
  type ReleaseGrantOutput,
  type ReleaseProfileChangeOutput,
  type ReleaseProfilePublic,
  type ReleasePublic,
  type SecretCreateInput,
  type SecretPoolPublic,
  type SecretProbeOutput,
  type SecretPublic,
  type SecretUpdateInput,
} from '#core/contract/index.js';

import { agentTokenFileOf, cliEnvSchema, resolveCliConfig, type CliEnv, type ResolvedCliConfig } from './config.js';
import { awaitOAuthCallback } from './loopback.js';
import { emit as emitEnvelope, exitCodeFor, providerTextLines, table, type CliActor } from './output.js';
import {
  previewHidesContent,
  projectDetailHuman,
  projectListName,
  projectOperationRows,
  projectPreviewHuman,
  projectUndoHuman,
  projectWaitHuman,
} from './project-render.js';
import { proxyWebsocket, sendWebsocket, websocketBridgeRefusal } from './websocket-command.js';
import { callHuman, runCall, type CallDestination } from './call-command.js';
import { eventsOf, followEvents, ownerWaitLine, waitForProject, type StreamPrincipal } from './live-waits.js';
import { buildCallInput, jsonCallBody, parseCallMethod, parseCallUrl, parseFormFields, parseHeaderOptions } from './call-input.js';
import {
  availableSecretSummary,
  hostRulesFrom,
  parseCount,
  parseGrace,
  parsePlacement,
  parseSecretRef,
  readSecretValue,
  secretDetailRows,
  secretSummary,
  withEffectiveApproval,
  withoutHeaders,
  withoutHosts,
} from './secret-input.js';
import {
  durationText,
  parseDuration,
  releaseAgentSummary,
  releaseBindingMoved,
  releaseDetailRows,
  releaseStatusRows,
  releaseProfileCreateRequest,
  releaseProfilePatch,
  releaseProfileRows,
  releaseProfileSummary,
  releaseSummary,
} from './release-input.js';
import { approveReleaseFromCli, releaseApprovalText, terminalApprovalIo, type ReleaseApprovalIo } from './release-approve.js';
import { releaseExecCredential, releaseGitCredential, releasePrint, type ReleaseHelperInput, type ReleaseHelperIo } from './release-helpers.js';
import { insecureServerRefusal, runRelease, type ReleaseRunIo } from './release-run.js';
import { abandonTokenFile, reserveTokenFile, writeTokenFile } from './token-out.js';
import { CLI_VERSION } from './version.js';

export interface RunCliOptions {
  ownerListener?: boolean;
  env?: NodeJS.ProcessEnv;
  fetchImpl?: typeof fetch;
  signAgentRequest?: Parameters<typeof createApiClient>[0]['signAgentRequest'];
  release?: Partial<Pick<ReleaseRunIo, 'signals' | 'pollMs' | 'killGraceMs'> & Pick<ReleaseHelperIo, 'now' | 'stdin'>>;
  approval?: ReleaseApprovalIo;
  liveWait?: { msPerSecond: number };
}

type ApiClient = ReturnType<typeof createApiClient>;
type CommandCaller = 'agent' | 'owner' | 'any' | 'anonymous';

const COMMAND_CALLERS = {
  health: 'any',
  websocket: 'agent',
  doctor: 'any',
  ownerInit: 'anonymous',
  ownerStatus: 'any',
  ownerHealth: 'owner',
  drillCheck: 'owner',
  backupCheckpoint: 'owner',
  ownerRotate: 'owner',
  ownerSessionsList: 'owner',
  ownerSessionsRevokeAll: 'owner',
  opsCatalog: 'any',
  credCreate: 'owner',
  credList: 'owner',
  credRevoke: 'owner',
  googleList: 'owner',
  googleConnect: 'owner',
  googleDisconnect: 'owner',
  googleReconnect: 'owner',
  googleProbe: 'owner',
  read: 'agent',
  gmailLabelsList: 'agent',
  gmailLabelsCreate: 'agent',
  gmailMessagesList: 'agent',
  gmailMessagesGet: 'agent',
  gmailThreadsGet: 'agent',
  driveFilesList: 'agent',
  driveFilesGet: 'agent',
  driveFilesRead: 'agent',
  driveFilesCreate: 'agent',
  driveFilesCopy: 'agent',
  driveFilesRename: 'agent',
  driveFilesMove: 'agent',
  driveFilesTrash: 'agent',
  driveFilesUntrash: 'agent',
  driveFilesUpdateContent: 'agent',
  driveFilesReplaceDocContent: 'agent',
  projectCreate: 'agent',
  projectList: 'any',
  projectShow: 'any',
  projectSubmit: 'agent',
  projectPreview: 'owner',
  projectApprove: 'owner',
  projectUndo: 'owner',
  projectReject: 'owner',
  projectCancel: 'any',
  opPropose: 'agent',
  opShow: 'any',
  opUndo: 'owner',
  opRetry: 'owner',
  auditList: 'owner',
  auditExport: 'owner',
  auditVerify: 'owner',
  backupCreate: 'owner',
  backupList: 'owner',
  notifyTest: 'owner',
  keysRotate: 'owner',
  poolCreate: 'owner',
  poolList: 'owner',
  poolDelete: 'owner',
  secretCreate: 'owner',
  secretList: 'owner',
  secretShow: 'owner',
  secretSet: 'owner',
  secretRotate: 'owner',
  secretRollback: 'owner',
  secretRevoke: 'owner',
  secretProbe: 'owner',
  secretsAvailable: 'agent',
  call: 'agent',
  events: 'any',
  releaseProfileCreate: 'owner',
  releaseProfileList: 'owner',
  releaseProfileShow: 'owner',
  releaseProfileSet: 'owner',
  releaseProfileDelete: 'owner',
  releaseGrant: 'owner',
  releaseUngrant: 'owner',
  releasePending: 'owner',
  releaseHistory: 'owner',
  releaseApprove: 'owner',
  releaseReject: 'owner',
  releaseLeaseEnd: 'owner',
  releaseList: 'agent',
  releaseRun: 'agent',
  releaseExecCredential: 'agent',
  releaseGitCredential: 'agent',
  releasePrint: 'agent',
  releaseStatus: 'any',
} satisfies Record<string, CommandCaller>;

type CommandKey = keyof typeof COMMAND_CALLERS;

let currentActor: CliActor = 'anonymous';

let envelopeStream: 'stdout' | 'stderr' = 'stdout';

let asOwnerAvailable = false;

const ownerAuthRequiredSchema = z.looseObject({ reason: z.literal('owner_auth_required') });

const withAsOwnerRemedy = (error: AppError): AppError => {
  const details = ownerAuthRequiredSchema.safeParse(error.details);
  return asOwnerAvailable && error.code === 'unauthorized' && details.success
    ? { ...error, details: { ...details.data, remedy: 'pass --as-owner to use the configured owner token file' } }
    : error;
};

const emit = <T>(result: Result<T, AppError>, json: boolean, human: (value: T) => string): void => {
  emitEnvelope(result.ok ? result : err(withAsOwnerRemedy(result.error)), json, human, currentActor, envelopeStream);
};

const authHeaders = (token: string | null) => (): Record<string, string> =>
  token === null ? {} : { authorization: `Bearer ${token}` };

const isHelpOrVersion = (error: CommanderError): boolean =>
  error.code === 'commander.helpDisplayed' ||
  error.code === 'commander.help' ||
  error.code === 'commander.version';

const collect = (value: string, previous: string[]): string[] => [...previous, value];
const defaultProviders = (providers: readonly string[] | undefined): string[] =>
  providers === undefined || providers.length === 0 ? ['gmail'] : [...new Set(providers)];

const constraintFromExpression = (operator: string, value: string, required: boolean): Constraint => {
  const base = required ? { required } : {};
  if (operator === ':within=' || operator === ':within+shared=') {
    return { ...base, kind: 'within', roots: value.split('|'), allowShared: operator === ':within+shared=' };
  }
  if (operator === '~=') return { ...base, kind: 'pattern', regex: value };
  if (operator === ':in=') {
    const [min, max] = value.split('..');
    return {
      ...base,
      kind: 'range',
      ...(min === undefined || min === '' ? {} : { min: Number(min) }),
      ...(max === undefined || max === '' ? {} : { max: Number(max) }),
    };
  }
  if (value.includes('|')) return { ...base, kind: 'one_of', values: value.split('|') };
  return { ...base, kind: 'exact', value };
};

const parseConstraintExpression = (
  expression: string,
): Result<{ operationId: string; path: string; constraint: Constraint }, AppError> => {
  const separator = expression.indexOf(':');
  if (separator <= 0) return err(validation('Constraint must start with <operationId>:'));
  const operationId = expression.slice(0, separator);
  const body = expression.slice(separator + 1);
  const operator = body.includes(':within+shared=')
    ? ':within+shared='
    : body.includes(':within=')
      ? ':within='
      : body.includes(':in=')
        ? ':in='
        : body.includes('~=')
          ? '~='
          : '=';
  const operatorIndex = body.indexOf(operator);
  if (operatorIndex <= 0) return err(validation('Constraint is missing an operator'));
  const rawPath = body.slice(0, operatorIndex);
  const path = rawPath.endsWith('!') ? rawPath.slice(0, -1) : rawPath;
  const required = rawPath.endsWith('!');
  const value = body.slice(operatorIndex + operator.length);
  return ok({ operationId, path, constraint: constraintFromExpression(operator, value, required) });
};

const issueInputFromOptions = (options: {
  name: string;
  connection?: string;
  mode: 'auto' | 'approval';
  allow: string[];
  constrain: string[];
  allowHighRiskAuto?: boolean;
  expires?: string;
  requestsPerMinute?: string;
  googleCallsPerMinute?: string;
  googleCallsPerDay?: string;
  wholeDrive?: boolean;
  wholeDriveAllowShared?: boolean;
}): Result<CredentialIssueInput, AppError> => {
  if (options.wholeDriveAllowShared === true && options.wholeDrive !== true) {
    return err(validation('--whole-drive-allow-shared requires --whole-drive', { reason: 'allow_shared_without_waiver' }));
  }
  const grants = new Map<string, Grant>();
  for (const operationId of options.allow) {
    grants.set(operationId, {
      operationId,
      constraints: {},
    });
  }
  for (const expression of options.constrain) {
    const parsed = parseConstraintExpression(expression);
    if (!parsed.ok) return parsed;
    const grant = grants.get(parsed.value.operationId);
    if (grant === undefined) {
      return err(validation('Constraint references an operation that was not allowed', { operationId: parsed.value.operationId }));
    }
    grant.constraints[parsed.value.path] = parsed.value.constraint;
  }
  if (options.wholeDrive === true) {
    for (const grant of grants.values()) {
      if (grant.operationId.startsWith('drive.')) {
        grant[CONTAINMENT_WAIVER_KEY] = true;
        if (options.wholeDriveAllowShared === true) grant.allowShared = true;
      }
    }
  }
  const optionalRateLimit = {
    ...(options.requestsPerMinute === undefined ? {} : { requestsPerMinute: Number(options.requestsPerMinute) }),
    ...(options.googleCallsPerMinute === undefined
      ? {}
      : { googleCallsPerMinute: Number(options.googleCallsPerMinute) }),
    ...(options.googleCallsPerDay === undefined ? {} : { googleCallsPerDay: Number(options.googleCallsPerDay) }),
  };
  const input: CredentialIssueInput = {
    name: options.name,
    ...(options.connection === undefined ? {} : { connectionId: options.connection }),
    executionMode: options.mode,
    grants: [...grants.values()],
    ...(options.expires === undefined ? {} : { expiresAt: options.expires }),
    ...(options.allowHighRiskAuto === true ? { allowHighRiskAuto: true } : {}),
    ...(Object.keys(optionalRateLimit).length === 0 ? {} : { rateLimit: optionalRateLimit }),
  };
  return ok(input);
};

const credentialHuman = (value: { credential: { id: string }; token: string; warnings: readonly { message: string }[] }): string => {
  const rows: Array<readonly [string, string]> = [
    ['id', value.credential.id],
    ['token', value.token],
  ];
  return [table(rows), ...value.warnings.map((warning) => `warning  ${warning.message}`)].join('\n');
};

const credentialFileHuman = (value: { credential: { id: string }; tokenFile: string; warnings: readonly { message: string }[] }): string =>
  [table([['id', value.credential.id], ['token file', value.tokenFile]]), ...value.warnings.map((warning) => `warning  ${warning.message}`)].join('\n');

const anchorAudit = async (path: string, head: AuditVerifyOutput): Promise<Result<void, AppError>> => {
  let previous = '';
  try {
    previous = await readFile(path, 'utf8');
  } catch {
    previous = '';
  }
  const anchor = parseLastAuditAnchor(previous);
  if (anchor !== null && anchorContradicted(anchor, head)) {
    return err(internal(anchorRegressionMessage(anchor)));
  }
  try {
    await appendFile(path, auditAnchorLine(head));
  } catch {
    return err(internal('Could not append audit anchor'));
  }
  return ok(undefined);
};

const jsonObjectInput = (text: string): Result<JsonObject, AppError> => {
  try {
    const value = jsonObjectSchema.parse(JSON.parse(text));
    return ok(value);
  } catch (cause) {
    return err(validation('Input must be a JSON object', cause instanceof z.ZodError ? cause.issues : undefined));
  }
};

const outputFilePayload = (value: unknown): string | Buffer => {
  const parsed = z.looseObject({
    content: z.string().optional(),
    contentBase64: z.string().optional(),
  }).safeParse(value);
  if (parsed.success && parsed.data.content !== undefined) return parsed.data.content;
  if (parsed.success && parsed.data.contentBase64 !== undefined) return Buffer.from(parsed.data.contentBase64, 'base64');
  return `${JSON.stringify(value, null, 2)}\n`;
};

const writeOutputFile = async (path: string, value: unknown): Promise<Result<number, AppError>> => {
  let file: Awaited<ReturnType<typeof open>>;
  try {
    await mkdir(dirname(path), { recursive: true, mode: 0o700 });
    file = await open(path, 'wx', 0o600);
  } catch (cause) {
    const code = cause instanceof Error && 'code' in cause ? cause.code : null;
    return err(validation(code === 'EEXIST' ? 'Output file already exists' : 'Could not create output file'));
  }
  try {
    const payload = outputFilePayload(value);
    await file.writeFile(payload);
    await file.close();
    return ok(typeof payload === 'string' ? Buffer.byteLength(payload, 'utf8') : payload.byteLength);
  } catch {
    await file.close().catch(() => {});
    await unlink(path).catch(() => {});
    return err(internal('Could not write output file'));
  }
};

const inputFileError = (path: string, cause: unknown): AppError =>
  validation('Could not read input file', { path, reason: fileErrorCode(cause) });

const readInputText = async (path: string): Promise<Result<string, AppError>> => {
  try {
    return ok(path === '-' ? await readStreamText(process.stdin) : await readFile(path, 'utf8'));
  } catch (cause) {
    return err(inputFileError(path, cause));
  }
};

const readInputBytes = async (path: string): Promise<Result<Buffer, AppError>> => {
  try {
    return ok(path === '-' ? await readStreamBuffer(process.stdin) : await readFile(path));
  } catch (cause) {
    return err(inputFileError(path, cause));
  }
};

const setupCodeReadError = (error: AppError): AppError =>
  z.looseObject({ reason: z.literal('ENOENT') }).safeParse(error.details).success
    ? {
        ...error,
        details: {
          ...z.looseObject({}).parse(error.details),
          remedy:
            'the bridge deletes the setup-code file after a successful owner init; use the owner token file, or restart the bridge to write a new setup code if no owner token exists',
        },
      }
    : error;

const ownerTokenMissing = (): AppError =>
  appError('unauthorized', 'Owner token file is required', {
    reason: 'owner_token_missing',
    remedy: 'set ZTAB_OWNER_TOKEN_FILE or pass --owner-token-file',
  });

const invalidOwnerTokenFile = (path: string): AppError =>
  validation('Owner token file permissions are too open', {
    remedy: `chmod 600 ${path}`,
  });

const fileErrorCode = (cause: unknown): string =>
  cause instanceof Error && 'code' in cause && typeof cause.code === 'string' ? cause.code : 'unknown';

const readTokenFile = async (path: string): Promise<Result<string, AppError>> => {
  try {
    return ok((await readFile(path, 'utf8')).trim());
  } catch (cause) {
    return err(validation('Could not read token file', { path, reason: fileErrorCode(cause) }));
  }
};

const bearerTokenSchema = z.string().regex(/^[A-Za-z0-9._~+/-]+=*$/u);

const rereadTokenFile = async (path: string): Promise<Result<string, AppError>> => {
  const content = await readTokenFile(path);
  if (!content.ok) return content;
  const token = bearerTokenSchema.safeParse(content.value);
  return token.success ? ok(token.data) : err(validation('Token file does not contain a valid bearer token'));
};

const tokenShaped = /\bztabo?_[A-Za-z0-9_-]+/gu;

const unknownOptionPrefix = "error: unknown option '";
const commanderSuggestion = /\n\(Did you mean [A-Za-z0-9 ,-]+\?\)$/u;

const suggestionIn = (message: string): string => commanderSuggestion.exec(message)?.[0] ?? '';

const declaredLongFlags = (command: Command): readonly string[] => [
  ...command.options.flatMap((option) => (option.long === undefined ? [] : [option.long])),
  ...command.commands.flatMap(declaredLongFlags),
];

// why: --value is refused by design, and naming it points the owner at --value-file
const echoableLongFlags = (program: Command): ReadonlySet<string> => new Set(['--value', ...declaredLongFlags(program)]);

const unknownOptionMessage = (message: string, echoable: ReadonlySet<string>): string => {
  const suggestion = suggestionIn(message);
  const flag = message.slice(unknownOptionPrefix.length, message.length - suggestion.length - 1);
  const long = flag.startsWith('--');
  const typed = long ? flag.replace(/=[\s\S]*$/u, '') : flag.slice(0, 2);
  // why: a long flag with no suggestion and no declaration anywhere may be a secret value that starts with "--"
  const name = long && suggestion === '' && !echoable.has(typed) ? '--[redacted]' : typed;
  const attached = typed === flag ? '' : `${long ? '=' : ''}[redacted]`;
  return `${unknownOptionPrefix}${name}${attached}'${suggestion}`;
};

const commanderMessage = (error: CommanderError, echoable: ReadonlySet<string>): string => {
  if (error.code === 'commander.unknownOption') return unknownOptionMessage(error.message, echoable);
  if (error.code === 'commander.unknownCommand') return `error: unknown command '[redacted]'${suggestionIn(error.message)}`;
  return error.message.replace(tokenShaped, '[redacted]');
};

const commanderInvocationError = (error: CommanderError, program: Command): AppError =>
  validation('Invalid command invocation', {
    commanderCode: error.code,
    message: commanderMessage(error, echoableLongFlags(program)),
  });

const readOwnerTokenFile = async (path: string): Promise<Result<string, AppError>> => {
  try {
    const details = await stat(path);
    const currentUid = typeof process.getuid === 'function' ? process.getuid() : details.uid;
    if ((details.mode & 0o077) !== 0 || details.uid !== currentUid) return err(invalidOwnerTokenFile(path));
    return ok((await readFile(path, 'utf8')).trim());
  } catch (cause) {
    if (cause instanceof Error && 'code' in cause && cause.code === 'ENOENT') {
      return err(validation('Owner token file does not exist', { remedy: `run ztab owner init --owner-token-file ${path} or set ZTAB_OWNER_TOKEN_FILE to the correct path` }));
    }
    return err(validation('Could not read owner token file', { remedy: `chmod 600 ${path}` }));
  }
};

export const ownerTokenDirectoryCheck = (parent: { mode: number; uid: number }, currentUid: number, directory: string): DoctorCheck | null => {
  if ((parent.mode & 0o022) !== 0) return {
    id: 'owner.token_file', status: 'warn',
    message: 'owner token file directory is writable by other uids',
    remedy: `chmod 700 ${directory}`,
  };
  if (parent.uid !== currentUid && parent.uid !== 0) return {
    id: 'owner.token_file', status: 'warn',
    message: 'owner token file directory is owned by another uid',
    remedy: 'move the token file into a directory you own (chmod 700)',
  };
  return null;
};

const ownerTokenFileCheck = async (
  path: string | null,
): Promise<{ check: DoctorCheck; uid: number | null; usable: boolean }> => {
  if (path === null) {
    return {
      check: {
        id: 'owner.token_file',
        status: 'warn',
        message: 'ZTAB_OWNER_TOKEN_FILE is unset; owner server checks skipped',
        remedy: 'set ZTAB_OWNER_TOKEN_FILE or pass --owner-token-file',
      },
      uid: null,
      usable: false,
    };
  }
  try {
    const details = await stat(path);
    const currentUid = typeof process.getuid === 'function' ? process.getuid() : details.uid;
    if ((details.mode & 0o077) !== 0) {
      return {
        check: { id: 'owner.token_file', status: 'fail', message: 'owner token file is group/other-accessible', remedy: `chmod 600 ${path}` },
        uid: details.uid,
        usable: false,
      };
    }
    if (details.uid !== currentUid) {
      return {
        check: { id: 'owner.token_file', status: 'fail', message: 'owner token file belongs to another uid', remedy: 'run ztab owner init as this user or move the token to the owner host' },
        uid: details.uid,
        usable: false,
      };
    }
    const directory = dirname(path);
    const parent = await stat(directory);
    const parentCheck = ownerTokenDirectoryCheck(parent, currentUid, directory);
    if (parentCheck !== null) {
      return {
        check: parentCheck,
        uid: details.uid,
        usable: true,
      };
    }
    return {
      check: { id: 'owner.token_file', status: 'ok', message: 'owner token file is private and owned by this uid' },
      uid: details.uid,
      usable: true,
    };
  } catch {
    return {
      check: {
        id: 'owner.token_file',
        status: 'fail',
        message: 'owner token file does not exist',
        remedy: `run ztab owner init --owner-token-file ${path}`,
      },
      uid: null,
      usable: false,
    };
  }
};

const worstDoctorStatus = (checks: readonly DoctorCheck[]): DoctorCheckStatus => {
  if (checks.some((check) => check.status === 'fail')) return 'fail';
  if (checks.some((check) => check.status === 'warn')) return 'warn';
  return 'ok';
};

const doctorResult = (output: DoctorOutput, strict: boolean): Result<DoctorOutput, AppError> =>
  output.worst === 'fail' || (strict && output.worst === 'warn')
    ? err(preflightFailed('Preflight checks failed', output))
    : ok(output);

const serverChecksFailure = (error: AppError): DoctorCheck => ({
  id: 'server.checks',
  status: 'fail',
  message: `owner server checks unavailable: ${error.code}: ${error.message}`,
  remedy: 'check the owner token file and that the bridge answers /api/owner/doctor',
});

const doctorHuman = (value: DoctorOutput): string =>
  table(value.checks.map((check) => [check.id, `${check.status}  ${check.message}${check.remedy === undefined ? '' : `  remedy: ${check.remedy}`}`]));

const ownerTokenIsolationCheck = (input: {
  tokenFileUid: number | null;
  serverUid: number | null | undefined;
  agentTokenConfigured: boolean;
}): DoctorCheck => {
  const remedy = 'agents running as this uid can read the owner token; keep it off agent hosts (SR-23)';
  if (input.agentTokenConfigured) {
    return { id: 'owner.token_isolation', status: 'warn', message: 'agent token configured in the same environment as the owner token', remedy };
  }
  if (input.tokenFileUid !== null && input.serverUid !== undefined && input.serverUid !== null && input.tokenFileUid === input.serverUid) {
    return { id: 'owner.token_isolation', status: 'warn', message: 'owner token file is owned by the server uid', remedy };
  }
  return { id: 'owner.token_isolation', status: 'ok', message: 'owner token file is isolated from detectable agent/server uid overlap' };
};

const createOwnerTokenFile = async (path: string) => {
  try {
    await mkdir(dirname(path), { recursive: true, mode: 0o700 });
    return ok(await open(path, 'wx', 0o600));
  } catch (cause) {
    if (cause instanceof Error && 'code' in cause && cause.code === 'EEXIST') {
      return err(
        appError('conflict', 'Owner token file already exists', {
          remedy: 'choose a new --owner-token-file path or remove the existing file',
        }),
      );
    }
    return err(internal('Could not create owner token file'));
  }
};

const abandonOwnerTokenFile = async (path: string, file: Awaited<ReturnType<typeof open>>): Promise<void> => {
  await file.close();
  await unlink(path).catch(() => {});
};

const removeEmptyOwnerTokenPlaceholder = async (path: string, file: Awaited<ReturnType<typeof open>>): Promise<void> => {
  await file.close().catch(() => {});
  const info = await lstat(path).catch(() => null);
  if (info?.isFile() === true && info.size === 0) await unlink(path).catch(() => {});
};

const reserveOwnerTokenReplacement = async (path: string): Promise<Result<{ path: string; file: Awaited<ReturnType<typeof open>> }, AppError>> => {
  const tempPath = `${path}.tmp-${String(process.pid)}-${String(Date.now())}`;
  try {
    return ok({ path: tempPath, file: await open(tempPath, 'wx', 0o600) });
  } catch {
    await unlink(tempPath).catch(() => {});
    return err(internal('Could not replace owner token file'));
  }
};

const persistIssuedOwnerToken = async (
  tokenPath: string,
  replacement: { path: string; file: Awaited<ReturnType<typeof open>> },
  token: string,
): Promise<Result<void, AppError>> => {
  try {
    await replacement.file.writeFile(`${token}\n`);
    await replacement.file.close();
  } catch {
    await replacement.file.close().catch(() => {});
    await unlink(replacement.path).catch(() => {});
    return err(
      appError('internal', 'Owner token was issued but could not be saved', {
        reason: 'owner_token_not_saved',
        remedy: 'stop the bridge and run pnpm run owner:reset',
      }),
    );
  }
  try {
    await rename(replacement.path, tokenPath);
    return ok(undefined);
  } catch {
    return err(
      appError('internal', 'Owner token was issued but could not be moved into place', {
        reason: 'owner_token_not_moved',
        recoveryPath: replacement.path,
        remedy: `mv ${replacement.path} ${tokenPath}`,
      }),
    );
  }
};

const abandonOwnerTokenReplacement = async (replacement: { path: string; file: Awaited<ReturnType<typeof open>> }): Promise<void> => {
  await replacement.file.close().catch(() => {});
  await unlink(replacement.path).catch(() => {});
};

const jsonObjectFromFile = async (path: string): Promise<Result<JsonObject, AppError>> => {
  const text = await readInputText(path);
  return text.ok ? jsonObjectInput(text.value) : text;
};

const batchWrapperSchema = z
  .object({
    input: jsonObjectSchema,
    clientRef: z.string().min(1).max(64).optional(),
  })
  .strict();

const jsonObjectRecordSchema = z.record(z.string(), z.unknown());

const ownsBatchEnvelopeKey = (value: unknown): boolean => {
  const parsed = jsonObjectRecordSchema.safeParse(value);
  return parsed.success && ('input' in parsed.data || 'clientRef' in parsed.data);
};

const batchLine = (
  operationId: string,
  value: unknown,
  line: number,
): Result<{ operationId: string; input: JsonObject; clientRef?: string }, AppError> => {
  const wrapped = batchWrapperSchema.safeParse(value);
  if (wrapped.success) {
    return ok({
      operationId,
      input: wrapped.data.input,
      ...(wrapped.data.clientRef === undefined ? {} : { clientRef: wrapped.data.clientRef }),
    });
  }
  if (ownsBatchEnvelopeKey(value)) {
    return err(validation('Batch line must contain input and optional clientRef', { line }));
  }
  const input = jsonObjectSchema.safeParse(value);
  return input.success ? ok({ operationId, input: input.data }) : err(validation('Batch line must be a JSON object', { line }));
};

const batchInput = async (
  operationId: string,
  path: string,
): Promise<Result<{ items: { operationId: string; input: JsonObject; clientRef?: string }[]; lines: number[] }, AppError>> => {
  const text = await readInputText(path);
  if (!text.ok) return text;
  const items = [];
  const lines: number[] = [];
  for (const [offset, rawLine] of text.value.split(/\r?\n/u).entries()) {
    if (rawLine.trim().length === 0) continue;
    let parsed: unknown;
    try {
      parsed = JSON.parse(rawLine);
    } catch {
      return err(validation('Batch line must be JSON', { line: offset + 1 }));
    }
    const line = batchLine(operationId, parsed, offset + 1);
    if (!line.ok) return line;
    items.push(line.value);
    lines.push(offset + 1);
  }
  return items.length === 0 ? err(validation('Batch file must contain at least one item')) : ok({ items, lines });
};

const errorCodeSchema = z.enum(ERROR_CODES);

const batchErrorDetailsSchema = z.looseObject({
  items: z
    .looseObject({
      index: z.number().int().nonnegative(),
      clientRef: z.string().min(1).max(64).nullable(),
      ok: z.boolean(),
      error: z
        .looseObject({
          code: errorCodeSchema,
          message: z.string().min(1),
        })
        .optional(),
    })
    .array(),
});

const withBatchLines = (error: AppError, lines: readonly number[]): AppError => {
  const parsed = batchErrorDetailsSchema.safeParse(error.details);
  if (!parsed.success) return error;
  return { ...error, details: { ...parsed.data, items: parsed.data.items.map((item) => ({ ...item, line: lines[item.index] ?? null })) } };
};

const batchItemExitCodes = (error: AppError): readonly number[] => {
  const parsed = batchErrorDetailsSchema.safeParse(error.details);
  if (!parsed.success) return [];
  return parsed.data.items.flatMap((item) => (item.error === undefined ? [] : [exitCodeFor(item.error)]));
};

const emitBatch = (result: Result<ProjectOperationProposeOutput, AppError>, json: boolean): void => {
  emit(
    result,
    json,
    (value) =>
      table([
        ['records', String(value.records.length)],
        ['created', String(value.created)],
        ['items', String(value.records.length)],
      ]),
  );
  if (!result.ok) {
    const codes = batchItemExitCodes(result.error);
    process.exitCode = codes.length === 0 ? exitCodeFor(result.error) : Math.max(exitCodeFor(result.error), ...codes);
  }
};

type ProjectOperationError = NonNullable<ProjectGetOutput['operations'][number]['error']>;

const hasOperationError = (error: ProjectGetOutput['operations'][number]['error']): error is ProjectOperationError =>
  error !== null;

const projectOperationExitCodes = (value: ProjectGetOutput): readonly number[] =>
  value.operations
    .map((operation) => operation.error)
    .filter(hasOperationError)
    .map((error) => exitCodeFor({ code: error.code, message: error.message }));

const applyWorstProjectExitCode = (value: ProjectGetOutput): void => {
  const codes = projectOperationExitCodes(value);
  const current = Number(process.exitCode ?? 0);
  process.exitCode = Math.max(current, ...codes);
};

const activeApprovalOperation = (operation: ProjectGetOutput['operations'][number]): boolean =>
  operation.kind !== 'read' && (operation.status === 'proposed' || operation.status === 'approved');

const expectedItemsFromPreviewEvidence = (value: ProjectGetOutput) =>
  value.operations
    .filter(activeApprovalOperation)
    .filter((operation) => operation.preview != null)
    .map((operation) => ({ operationRecordId: operation.id, preStateHash: operation.preStateHash }));

const hasApprovalPreviewEvidence = (value: ProjectGetOutput): boolean =>
  value.operations.filter(activeApprovalOperation).every((operation) => operation.preview != null);

const approvalEvidenceFromProject = (
  value: ProjectGetOutput,
  expected: string | undefined,
): Result<{ expectedProjectHash: string; expectedItems: { operationRecordId: string; preStateHash: string | null }[] }, AppError> => {
  if (value.project.projectHash === null) return err(approvalInvalid('Project has no project hash'));
  if (expected !== undefined && value.project.projectHash !== expected) {
    return err(approvalInvalid('Project changed since preview'));
  }
  if (!hasApprovalPreviewEvidence(value)) return err(approvalInvalid('Preview required'));
  return ok({ expectedProjectHash: expected ?? value.project.projectHash, expectedItems: expectedItemsFromPreviewEvidence(value) });
};

const previewTruncated = (id: string): AppError =>
  approvalInvalid('Preview has hidden items', {
    reason: 'preview_truncated',
    remedy: `review ztab project preview ${id} --all, then re-run ztab project approve ${id} --all`,
  });

const approvalHashEvidence = async (
  api: ApiClient,
  id: string,
  expected: string | undefined,
  reviewedAll: boolean,
): Promise<Result<{ expectedProjectHash: string; expectedItems: { operationRecordId: string; preStateHash: string | null }[] }, AppError>> => {
  const current = await api.projectGet(id);
  if (!current.ok) return current;
  const evidence = approvalEvidenceFromProject(current.value, expected);
  if (evidence.ok && !reviewedAll && previewHidesContent(current.value)) return err(previewTruncated(id));
  return evidence;
};

const refreshPreviewForReissue = async (api: ApiClient, id: string, json: boolean): Promise<void> => {
  const refreshed = await api.projectPreview(id);
  if (refreshed.ok && !json) console.log(projectPreviewHuman(refreshed.value, true));
  emit(
    refreshed.ok ? err(approvalInvalid('Preview refreshed; review it and re-run approve')) : refreshed,
    json,
    () => '',
  );
};

const constrainablePaths = (item: OperationsCatalogOutput[number]): string =>
  item.constrainable.length === 0
    ? 'none'
    : item.constrainable.map((path) => `${path.path}${path.containment === undefined ? '' : ' (within)'}`).join(', ');

const readDrillFile = async (path: string, privateOnly: boolean): Promise<Result<string, AppError>> => {
  try {
    const file = await lstat(path);
    if (!file.isFile() || file.size === 0 || file.size > 16 * 1024 || (privateOnly && (file.mode & 0o077) !== 0)) {
      return err(validation('Expected a small regular drill file; a control value file must be private'));
    }
    return ok((await readFile(path, 'utf8')).trim());
  } catch {
    return err(validation('Could not read the drill file'));
  }
};

const fakeAdapterWarnings = (adapters: Readonly<Record<string, string>>): Array<readonly [string, string]> =>
  Object.entries(adapters)
    .filter(([, adapter]) => adapter === 'fake')
    .map(([provider]) => ['WARNING', `${provider} runs against the in-memory fake; no Google account is touched`] as const);

const filteredCatalog = (
  result: Result<OperationsCatalogOutput, AppError>,
  provider: string | undefined,
): Result<OperationsCatalogOutput, AppError> =>
  result.ok && provider !== undefined ? ok(result.value.filter((item) => item.provider === provider)) : result;

const auditSubject = (subject: AuditListOutput['events'][number]['subject']): string => JSON.stringify(subject);

const backupCreateHuman = (value: BackupCreateOutput): string =>
  table([
    ['directory', value.directory],
    ['archive', value.manifest.archiveFile],
    ['archiveSha256', value.manifest.archiveSha256],
    ['auditHead', `${String(value.manifest.auditHead.seq)} ${value.manifest.auditHead.hash}`],
  ]);

const backupListHuman = (value: BackupListOutput): string =>
  value.backups.length === 0
    ? 'No backups.'
    : table(
        value.backups.map((backup) => [
          backup.manifest.createdAt,
          `${backup.directory} seq=${String(backup.manifest.auditHead.seq)} sha=${backup.manifest.archiveSha256}`,
        ]),
      );

const currentUid = (): number | null => (typeof process.getuid === 'function' ? process.getuid() : null);

const resolvePool = async (api: ApiClient, name: string): Promise<Result<SecretPoolPublic, AppError>> => {
  const pools = await api.secretPoolsList();
  if (!pools.ok) return pools;
  const pool = pools.value.find((entry) => entry.name === name);
  return pool === undefined ? err(appError('not_found', 'Secret pool not found', { pool: name })) : ok(pool);
};

const resolveSecret = async (api: ApiClient, ref: string): Promise<Result<SecretPublic, AppError>> => {
  const parsed = parseSecretRef(ref);
  if (!parsed.ok) return parsed;
  const secrets = await api.secretsList();
  if (!secrets.ok) return secrets;
  const secret = secrets.value.find((entry) => entry.pool === parsed.value.pool && entry.name === parsed.value.name);
  return secret === undefined ? err(appError('not_found', 'Secret not found', { secret: ref })) : ok(secret);
};

const optionalResult = <Value, Output>(spec: string | undefined, parse: (value: string) => Result<Value, AppError>, wrap: (value: Value) => Output): Result<Output | Record<string, never>, AppError> => {
  if (spec === undefined) return ok({});
  const parsed = parse(spec);
  return parsed.ok ? ok(wrap(parsed.value)) : parsed;
};

const secretRateLimitOptions = (options: { callsPerMinute?: string | undefined; callsPerDay?: string | undefined }, fallback: SecretPublic['rateLimit'] | null): Result<{ rateLimit?: SecretPublic['rateLimit'] }, AppError> => {
  if (options.callsPerMinute === undefined && options.callsPerDay === undefined) return ok({});
  const minute = options.callsPerMinute === undefined ? ok(fallback?.callsPerMinute) : parseCount('--calls-per-minute', options.callsPerMinute);
  if (!minute.ok) return minute;
  const day = options.callsPerDay === undefined ? ok(fallback?.callsPerDay) : parseCount('--calls-per-day', options.callsPerDay);
  if (!day.ok) return day;
  if (minute.value === undefined || day.value === undefined) {
    return err(validation('A new secret takes --calls-per-minute and --calls-per-day together', { reason: 'rate_limit_incomplete' }));
  }
  return ok({ rateLimit: { callsPerMinute: minute.value, callsPerDay: day.value } });
};

interface SecretCreateOptions {
  placement: string;
  host: string[];
  allowHttp: string[];
  allowHeader: string[];
  approval?: 'batch' | 'auto' | undefined;
  callsPerMinute?: string | undefined;
  callsPerDay?: string | undefined;
  grace?: string | undefined;
  description?: string | undefined;
}

type SecretCreateBinding = Omit<SecretCreateInput, 'poolId' | 'name' | 'value'>;

const secretCreateRequest = (
  ref: string,
  options: SecretCreateOptions,
): Result<{ pool: string; name: string; binding: SecretCreateBinding }, AppError> => {
  const target = parseSecretRef(ref);
  if (!target.ok) return target;
  const placement = parsePlacement(options.placement);
  if (!placement.ok) return placement;
  const hosts = hostRulesFrom(options.host, options.allowHttp);
  if (!hosts.ok) return hosts;
  const rateLimit = secretRateLimitOptions(options, null);
  if (!rateLimit.ok) return rateLimit;
  const grace = optionalResult(options.grace, parseGrace, (graceSeconds) => ({ graceSeconds }));
  if (!grace.ok) return grace;
  return ok({
    ...target.value,
    binding: {
      placement: placement.value,
      hosts: hosts.value,
      ...(options.allowHeader.length === 0 ? {} : { extraRequestHeaders: options.allowHeader }),
      ...(options.approval === undefined ? {} : { approvalPolicy: options.approval }),
      ...rateLimit.value,
      ...grace.value,
      ...(options.description === undefined ? {} : { description: options.description }),
    },
  });
};

interface SecretSetOptions {
  addHost: string[];
  removeHost: string[];
  allowHeader: string[];
  disallowHeader: string[];
  placement?: string | undefined;
  approval?: 'batch' | 'auto' | undefined;
  callsPerMinute?: string | undefined;
  callsPerDay?: string | undefined;
  grace?: string | undefined;
  moveTo?: string | undefined;
  release?: 'off' | 'approval' | 'lease' | undefined;
}

const hostsPatch = (secret: SecretPublic, options: SecretSetOptions): Result<Pick<SecretUpdateInput, 'hosts'>, AppError> => {
  if (options.addHost.length === 0 && options.removeHost.length === 0) return ok({});
  const added = hostRulesFrom(options.addHost, []);
  if (!added.ok) return added;
  const kept = withoutHosts(secret.hosts, options.removeHost);
  return kept.ok ? ok({ hosts: [...kept.value, ...added.value] }) : kept;
};

const headersPatch = (secret: SecretPublic, options: SecretSetOptions): Pick<SecretUpdateInput, 'extraRequestHeaders'> =>
  options.allowHeader.length === 0 && options.disallowHeader.length === 0
    ? {}
    : { extraRequestHeaders: [...withoutHeaders(secret.extraRequestHeaders, [...options.disallowHeader, ...options.allowHeader]), ...options.allowHeader] };

const secretPatchFrom = async (api: ApiClient, secret: SecretPublic, options: SecretSetOptions): Promise<Result<SecretUpdateInput, AppError>> => {
  const hosts = hostsPatch(secret, options);
  if (!hosts.ok) return hosts;
  const placement = optionalResult(options.placement, parsePlacement, (value) => ({ placement: value }));
  if (!placement.ok) return placement;
  const rateLimit = secretRateLimitOptions(options, secret.rateLimit);
  if (!rateLimit.ok) return rateLimit;
  const grace = optionalResult(options.grace, parseGrace, (graceSeconds) => ({ graceSeconds }));
  if (!grace.ok) return grace;
  const pool = options.moveTo === undefined ? null : await resolvePool(api, options.moveTo);
  if (pool !== null && !pool.ok) return pool;
  const patch: SecretUpdateInput = {
    ...hosts.value,
    ...headersPatch(secret, options),
    ...placement.value,
    ...(options.approval === undefined ? {} : { approvalPolicy: options.approval }),
    ...rateLimit.value,
    ...grace.value,
    ...(pool === null ? {} : { poolId: pool.value.id }),
  };
  if (options.release === undefined) {
    return Object.keys(patch).length === 0 ? err(validation('secret set needs at least one change', { reason: 'no_change' })) : ok(patch);
  }
  return Object.keys(patch).length === 0
    ? ok({ releaseMode: options.release })
    : err(validation('--release is set on its own, without binding changes', { reason: 'release_mode_alone' }));
};

const probeBodyLines = (response: SecretProbeOutput['response']): readonly string[] => {
  if (response.body !== null) {
    const text = response.body.encoding === 'json' ? JSON.stringify(response.body.value, null, 2) : response.body.value;
    return ['UNTRUSTED RESPONSE BODY, lines start with !', ...providerTextLines(text)];
  }
  return [response.bodyOmitted === null ? '(no body)' : `(body omitted: ${response.bodyOmitted.reason}, ${String(response.bodyOmitted.bytesRead)} bytes read)`];
};

const secretProbeHuman = (output: SecretProbeOutput): string =>
  [
    table([
      ['status', String(output.response.status)],
      ['request', `${output.request.method} ${output.request.url}`],
      ['version', String(output.secret.version)],
      ['scrubbed', String(output.response.scrubbed)],
    ]),
    ...probeBodyLines(output.response),
  ].join('\n');

const callOptionsSchema = z.object({
  header: z.string().array(),
  jsonBody: z.string().min(1).optional(),
  textBody: z.string().min(1).optional(),
  contentType: z.string().min(1).optional(),
  form: z.string().array(),
  project: z.string().min(1).optional(),
  clientRef: z.string().min(1).optional(),
  note: projectCreateInputSchema.shape.note.unwrap().unwrap().optional(),
  wait: z.boolean(),
  waitTimeout: z.coerce.number().int().positive(),
  failHttp: z.boolean(),
});

type CallCommandOptions = z.output<typeof callOptionsSchema>;

const callBody = async (options: CallCommandOptions): Promise<Result<Parameters<typeof buildCallInput>[0]['body'], AppError>> => {
  const sources = [options.jsonBody, options.textBody, options.form.length === 0 ? undefined : 'form'].filter((source) => source !== undefined);
  if (sources.length > 1) return err(validation('Provide at most one of --json-body, --text-body or --form', { reason: 'body_conflict' }));
  if (options.contentType !== undefined && options.textBody === undefined) {
    return err(validation('--content-type goes with --text-body only', { reason: 'content_type_without_text_body' }));
  }
  if (options.jsonBody !== undefined) {
    const text = await readInputText(options.jsonBody);
    return text.ok ? jsonCallBody(text.value) : text;
  }
  if (options.textBody !== undefined) {
    if (options.contentType === undefined) return err(validation('--text-body needs --content-type', { reason: 'content_type_required' }));
    const text = await readInputText(options.textBody);
    return text.ok ? ok({ kind: 'text', value: text.value, contentType: options.contentType }) : text;
  }
  if (options.form.length === 0) return ok(null);
  const fields = parseFormFields(options.form);
  return fields.ok ? ok({ kind: 'form', fields: fields.value }) : fields;
};

const callRequestInput = async (
  ref: string,
  method: string,
  url: string,
  options: CallCommandOptions,
): Promise<Result<{ input: JsonObject; destination: CallDestination }, AppError>> => {
  if (options.project !== undefined && (options.wait || options.failHttp)) {
    return err(validation('--wait and --fail-http apply only without --project', { reason: 'options_conflict' }));
  }
  if (options.project !== undefined && options.note !== undefined) {
    return err(validation('--note belongs to the project ztab call creates; it applies only without --project', { reason: 'options_conflict' }));
  }
  const secret = parseSecretRef(ref);
  if (!secret.ok) return secret;
  const verb = parseCallMethod(method);
  if (!verb.ok) return verb;
  const target = parseCallUrl(url);
  if (!target.ok) return target;
  const headers = parseHeaderOptions(options.header);
  if (!headers.ok) return headers;
  const body = await callBody(options);
  if (!body.ok) return body;
  const input = buildCallInput({ pool: secret.value.pool, secret: secret.value.name, method: verb.value, target: target.value, headers: headers.value, body: body.value });
  if (!input.ok) return input;
  const { scheme, host, port } = target.value;
  return ok({
    input: input.value,
    destination: { pool: secret.value.pool, secret: secret.value.name, scheme, host, ...(port === undefined ? {} : { port }) },
  });
};

const resolveReleaseProfile = async (api: ApiClient, name: string): Promise<Result<ReleaseProfilePublic, AppError>> => {
  const profiles = await api.releaseProfilesList();
  if (!profiles.ok) return profiles;
  const profile = profiles.value.find((entry) => entry.name === name);
  return profile === undefined ? err(appError('not_found', 'Release profile not found', { profile: name })) : ok(profile);
};

const resolveActiveCredential = async (api: ApiClient, ref: string): Promise<Result<CredentialsListOutput[number], AppError>> => {
  const credentials = await api.credentialsList();
  if (!credentials.ok) return credentials;
  const matches = credentials.value.filter((credential) => credential.revokedAt === null && (credential.name === ref || credential.id === ref));
  const [only, ...others] = matches;
  if (only === undefined) return err(appError('not_found', 'No unrevoked credential has this name or id', { credential: ref }));
  return others.length === 0
    ? ok(only)
    : err(validation('Several unrevoked credentials have this name; pass the credential id', { reason: 'credential_ambiguous', ids: matches.map((credential) => credential.id) }));
};

const releaseProfileHuman = (value: ReleaseProfileChangeOutput): string =>
  [table(releaseProfileRows(value.profile)), ...value.warnings.map((warning) => `warning  ${warning.message}${warning.credentials === undefined ? '' : `: ${warning.credentials.join(' ')}`}`)].join(
    '\n',
  );

const releaseGrantHuman = (value: ReleaseGrantOutput): string =>
  table([
    ['profile', value.profile.name],
    ['credential', value.grant.credential],
    ['mode', value.grant.mode],
    ['lease', value.grant.leaseSeconds === null ? '—' : durationText(value.grant.leaseSeconds)],
    ['perDay', String(value.grant.releasesPerDay)],
    ['status', value.grant.removedAt === null ? 'granted' : `removed ${value.grant.removedAt}`],
  ]);

const credentialReleaseText = (credential: CredentialsListOutput[number]): string =>
  credential.releaseGrants === undefined
    ? ''
    : `  release: ${credential.releaseGrants
        .map((grant) => `${grant.profile}(${grant.mode}${grant.leaseUntil === null ? '' : ` lease until ${grant.leaseUntil}`})`)
        .join(' ')}`;

const grantedCredentialOf = (profile: ReleaseProfilePublic, ref: string): Result<ReleaseProfilePublic['grants'][number], AppError> => {
  const [grant, ...others] = profile.grants.filter((entry) => entry.credential === ref || entry.credentialId === ref);
  if (grant === undefined) return err(appError('not_found', 'Release grant not found', { profile: profile.name, credential: ref }));
  return others.length === 0 ? ok(grant) : err(validation('Several granted credentials have this name; pass the credential id', { reason: 'credential_ambiguous' }));
};

const releaseDetailHuman = (value: ReleaseDetailOutput): string => table(releaseDetailRows(value));

const pendingReleasesHuman = (details: readonly ReleaseDetailOutput[]): string =>
  details.length === 0
    ? 'No releases.'
    : details
        .map((detail) => (releaseBindingMoved(detail) ? releaseDetailHuman(detail) : `${releaseDetailHuman(detail)}\napprove with: ztab release approve ${detail.release.id} --hash ${detail.release.bindingHash}`))
        .join('\n\n');

const releaseListHuman = (value: readonly ReleasePublic[]): string => (value.length === 0 ? 'No releases.' : value.map(releaseSummary).join('\n'));

const releaseCommandOptionsSchema = z.object({
  exec: z.string().min(1).optional(),
  sha256: z.string().min(1).optional(),
  argsJson: z.string().optional(),
  freeArgs: z.enum(['none', 'any']).optional(),
  maxRun: z.string().min(1).optional(),
  description: z.string().optional(),
});

const secretWithWarningsHuman = (value: { secret: SecretPublic; warnings: readonly { message: string }[] }): string =>
  [table(secretDetailRows(value.secret)), ...value.warnings.map((warning) => `warning  ${warning.message}`)].join('\n');

const buildProgram = (options: RunCliOptions): Command => {
  const program = new Command('ztab')
    .description('Client for the zero-trust-ai-bridge API')
    .option('--json', 'machine-readable JSON output', false)
    .option('--server <url>', 'bridge server URL (overrides ZTAB_SERVER)')
    .option('--token <token>', 'bearer token (overrides ZTAB_TOKEN)')
    .option('--token-file <path>', 'file containing a bearer token')
    .option('--owner-token-file <path>', 'file containing an owner bearer token')
    .option('--as-owner', 'use the owner token for commands that admit either principal', false)
    .version(CLI_VERSION, '-V, --version', 'print the CLI version');
  program.exitOverride().configureOutput({ writeErr: () => {} });

  const globals = () =>
    program.opts<{
      json: boolean;
      server?: string;
      token?: string;
      tokenFile?: string;
      ownerTokenFile?: string;
      asOwner?: boolean;
    }>();

  const cliEnv = () => {
    const env = options.env ?? process.env;
    return cliEnvSchema.safeParse(options.ownerListener === true ? { ...env, ZTAB_SERVER: undefined } : env);
  };
  const serverOverride = () => options.ownerListener === true ? OWNER_LISTENER_URL : globals().server;
  const transport = {
    ...(options.fetchImpl === undefined ? {} : { fetchImpl: options.fetchImpl }),
    ...(options.ownerListener === true ? { redirect: 'error' as const } : {}),
  };

  const config = async (env: CliEnv): Promise<Result<ResolvedCliConfig, AppError>> => {
    try {
      const globalOptions = globals();
      if (globalOptions.token !== undefined) {
        console.error('warning: --token exposes the bearer in the process list; use ZTAB_TOKEN or --token-file');
      }
      const tokenFile = agentTokenFileOf({ env, tokenFile: globalOptions.tokenFile, token: globalOptions.token });
      const fileToken = tokenFile === undefined ? null : await readTokenFile(tokenFile);
      if (fileToken !== null && !fileToken.ok) return fileToken;
      const token = fileToken === null ? globalOptions.token : fileToken.value;
      const configEnv = tokenFile === undefined ? env : { ...env, ZTAB_TOKEN: undefined };
      return ok({ ...resolveCliConfig({ env: configEnv, server: serverOverride(), token }), tokenFile });
    } catch (cause) {
      return err(validation('Invalid CLI configuration', cause instanceof z.ZodError ? cause.issues : undefined));
    }
  };

  const client = (resolved: ResolvedCliConfig, token: string | null) =>
    createApiClient({
      baseUrl: resolved.server,
      headers: authHeaders(token),
      signAgentRequest: options.signAgentRequest,
      ...transport,
    });

  const selectedOwnerTokenFile = (resolved: ResolvedCliConfig): string | null => globals().ownerTokenFile ?? resolved.ownerTokenFile;

  const tokenForCaller = async (
    caller: CommandCaller,
    resolved: ResolvedCliConfig,
  ): Promise<Result<{ token: string | null; actor: CliActor }, AppError>> => {
    if (caller === 'anonymous') return ok({ token: null, actor: 'anonymous' });
    if (caller === 'agent') return ok({ token: resolved.token, actor: resolved.token === null ? 'anonymous' : 'agent' });
    if (caller === 'any' && globals().asOwner !== true) {
      return ok({ token: resolved.token, actor: resolved.token === null ? 'anonymous' : 'agent' });
    }
    const tokenPath = selectedOwnerTokenFile(resolved);
    if (tokenPath === null) return err(ownerTokenMissing());
    const ownerToken = await readOwnerTokenFile(tokenPath);
    return ownerToken.ok ? ok({ token: ownerToken.value, actor: 'owner' }) : ownerToken;
  };

  const withClient = async (
    json: boolean,
    command: CommandKey,
    action: (api: ApiClient, resolved: ResolvedCliConfig) => Promise<void>,
  ): Promise<void> => {
    currentActor = 'anonymous';
    asOwnerAvailable = false;
    const env = cliEnv();
    if (!env.success) {
      emit(err(validation('Invalid CLI environment', env.error.issues)), json, () => '');
      return;
    }
    const resolved = await config(env.data);
    if (!resolved.ok) {
      emit(resolved, json, () => '');
      return;
    }
    const insecure = command === 'websocket'
      ? websocketBridgeRefusal(resolved.value.server)
      : command.startsWith('release') ? insecureServerRefusal(resolved.value.server) : null;
    if (insecure !== null) {
      emit(err(insecure), json, () => '');
      return;
    }
    const token = await tokenForCaller(COMMAND_CALLERS[command], resolved.value);
    if (!token.ok) {
      emit(token, json, () => '');
      return;
    }
    currentActor = token.value.actor;
    asOwnerAvailable =
      COMMAND_CALLERS[command] === 'any' && token.value.actor === 'anonymous' && selectedOwnerTokenFile(resolved.value) !== null;
    await action(client(resolved.value, token.value.token), resolved.value);
  };

  const withAnonymousClient = async (
    json: boolean,
    action: (api: ApiClient, resolved: ResolvedCliConfig) => Promise<void>,
  ): Promise<void> => {
    currentActor = 'anonymous';
    const env = cliEnv();
    if (!env.success) {
      emit(err(validation('Invalid CLI environment', env.error.issues)), json, () => '');
      return;
    }
    try {
      const resolved = resolveCliConfig({ env: env.data, server: serverOverride(), token: undefined });
      await action(
        createApiClient({
          baseUrl: resolved.server,
          ...transport,
        }),
        resolved,
      );
    } catch (cause) {
      emit(err(validation('Invalid CLI configuration', cause instanceof z.ZodError ? cause.issues : undefined)), json, () => '');
    }
  };

  const projectWait =
    (principal: StreamPrincipal) =>
    (api: ApiClient, id: string, timeoutSeconds: number, signal?: AbortSignal): Promise<Result<ProjectGetOutput, AppError>> =>
      waitForProject(api, id, timeoutSeconds, { principal, msPerSecond: options.liveWait?.msPerSecond, signal });

  program.action(() => {
    if (globals().json) {
      emit(err(validation('No command given; try `health`')), true, () => '');
      return;
    }
    program.help();
  });

  program
    .command('health')
    .description('report API and database health')
    .action(async () => {
      const json = globals().json;
      await withClient(json, 'health', async (api) => {
        const result = await api.health();
        emit(
          result,
          json,
          (value) =>
            table([
              ['database', value.database],
              ['broker', value.broker],
              ['sha', value.sha ?? 'unknown'],
              ['brokerSha', value.brokerSha ?? 'unknown'],
              ['migrationsHead', value.migrationsHead ?? 'unknown'],
              ['lastVerifiedBackupAt', value.lastVerifiedBackupAt ?? 'none'],
            ]),
        );
      });
    });

  program
    .command('doctor')
    .description('run bridge preflight checks')
    .option('--strict', 'treat warnings as failures', false)
    .action(async (opts: unknown) => {
      const json = globals().json;
      const parsed = z.object({ strict: z.boolean().optional() }).safeParse(opts);
      if (!parsed.success) {
        emit(err(validation('Invalid doctor options', parsed.error.issues)), json, () => '');
        return;
      }
      currentActor = 'anonymous';
      const env = cliEnv();
      if (!env.success) {
        emit(err(validation('Invalid CLI environment', env.error.issues)), json, () => '');
        return;
      }
      const resolved = await config(env.data);
      if (!resolved.ok) {
        emit(resolved, json, () => '');
        return;
      }
      const anonymousApi = client(resolved.value, null);
      const health = await anonymousApi.healthLive();
      const ownerCheck = async (): Promise<DoctorCheck> => {
        const whoami = await anonymousApi.ownerWhoami();
        const id = 'owner.initialised';
        if (!whoami.ok) return { id, status: 'warn', message: 'owner state is visible only on the owner listener' };
        if (whoami.value.ownerAuth === 'initialised') return { id, status: 'ok', message: 'owner authentication is initialised' };
        return {
          id, status: 'fail', message: 'owner authentication is not initialised',
          remedy: 'ztab owner init --setup-code-file <path>',
        };
      };
      const tokenPath = selectedOwnerTokenFile(resolved.value);
      const tokenFile = await ownerTokenFileCheck(tokenPath);
      const localChecks: DoctorCheck[] = [
        health.ok
          ? { id: 'server.reachable', status: 'ok', message: 'server health endpoint is reachable' }
          : { id: 'server.reachable', status: 'fail', message: health.error.message, remedy: 'start the bridge server' },
        ...(health.ok
          ? [
              await ownerCheck(),
              {
                id: 'version.match',
                status: health.value.version === CLI_VERSION ? 'ok' : 'warn',
                message:
                  health.value.version === CLI_VERSION
                    ? 'CLI and server versions match'
                    : `CLI ${CLI_VERSION} differs from server ${health.value.version}`,
                ...(health.value.version === CLI_VERSION ? {} : { remedy: 'run matching CLI and server builds' }),
              } satisfies DoctorCheck,
            ]
          : []),
        tokenFile.check,
      ];
      const isolation = (serverUid: number | null | undefined): DoctorCheck =>
        ownerTokenIsolationCheck({ tokenFileUid: tokenFile.uid, serverUid, agentTokenConfigured: resolved.value.token !== null });
      const report = (checks: readonly DoctorCheck[]): void => {
        const output: DoctorOutput = { checks: [...checks], worst: worstDoctorStatus(checks) };
        const result = doctorResult(output, parsed.data.strict === true);
        if (!json && !result.ok) console.log(doctorHuman(output));
        emit(result, json, doctorHuman);
      };
      if (!health.ok || !tokenFile.usable || tokenPath === null) {
        report([...localChecks, isolation(null)]);
        return;
      }
      const ownerToken = await readOwnerTokenFile(tokenPath);
      if (!ownerToken.ok) {
        report([...localChecks, isolation(null), serverChecksFailure(ownerToken.error)]);
        return;
      }
      currentActor = 'owner';
      const server = await client(resolved.value, ownerToken.value).ownerDoctor();
      if (!server.ok) {
        report([...localChecks, isolation(null), serverChecksFailure(server.error)]);
        return;
      }
      const localIds = new Set(localChecks.map((check) => check.id));
      report([...localChecks, isolation(server.value.serverUid), ...server.value.checks.filter((check) => !localIds.has(check.id))]);
    });

  const ownerCommand = program.command('owner').description('owner authentication and diagnostics');
  ownerCommand.command('drill-check')
    .description('verify that the restored owner/drill-canary decrypts to the expected control')
    .requiredOption('--expected-file <path>', 'private file containing the expected control value')
    .action(async (opts: unknown) => {
      const json = globals().json;
      await withClient(json, 'drillCheck', async (api) => {
        const parsed = z.object({ expectedFile: z.string().min(1) }).safeParse(opts);
        if (!parsed.success) { emit(err(validation('An expected control file is required')), json, () => ''); return; }
        const control = await readDrillFile(parsed.data.expectedFile, true);
        if (!control.ok) { emit(control, json, () => ''); return; }
        emit(await api.checkDrillControl({ sha256: createHash('sha256').update(control.value).digest('hex') }), json, () => 'Restore control matched');
      });
    });
  ownerCommand.command('health').description('report detailed owner runtime diagnostics').action(async () => {
    const json = globals().json;
    await withClient(json, 'ownerHealth', async (api) => {
      emit(await api.ownerHealth(), json, (value) => table([
        ['status', value.status],
        ['database', value.database],
        ['ownerAuth', value.ownerAuth],
        ...value.warnings.map((warning) => ['WARNING', warning] satisfies readonly [string, string]),
        ...fakeAdapterWarnings(value.providerAdapters),
        ...Object.entries(value.providerAdapters).map(([provider, adapter]) => [`${provider}Adapter`, adapter] as const),
        ['version', value.version],
        ['sha', value.sha],
      ]));
    });
  });

  ownerCommand
    .command('init')
    .description('exchange a setup code for an owner token file')
    .requiredOption('--setup-code-file <path>', 'setup-code file path, or - for stdin')
    .option('--owner-token-file <path>', 'owner token file path')
    .action(async (opts: unknown) => {
      const json = globals().json;
      const parsed = z.object({ setupCodeFile: z.string().min(1), ownerTokenFile: z.string().min(1).optional() }).safeParse(opts);
      if (!parsed.success) {
        emit(err(validation('Invalid owner init options', parsed.error.issues)), json, () => '');
        return;
      }
      await withAnonymousClient(json, async (api, resolved) => {
        const tokenPath = parsed.data.ownerTokenFile ?? selectedOwnerTokenFile(resolved);
        if (tokenPath === null) {
          emit(err(ownerTokenMissing()), json, () => '');
          return;
        }
        const tokenFile = await createOwnerTokenFile(tokenPath);
        if (!tokenFile.ok) {
          emit(tokenFile, json, () => '');
          return;
        }
        const replacement = await reserveOwnerTokenReplacement(tokenPath);
        if (!replacement.ok) {
          await abandonOwnerTokenFile(tokenPath, tokenFile.value);
          emit(replacement, json, () => '');
          return;
        }
        const setupCode = await readInputText(parsed.data.setupCodeFile);
        if (!setupCode.ok) {
          await abandonOwnerTokenReplacement(replacement.value);
          await abandonOwnerTokenFile(tokenPath, tokenFile.value);
          emit(err(setupCodeReadError(setupCode.error)), json, () => '');
          return;
        }
        const result = await api.ownerInit({ setupCode: setupCode.value.trim() });
        if (!result.ok) {
          await abandonOwnerTokenReplacement(replacement.value);
          await abandonOwnerTokenFile(tokenPath, tokenFile.value);
          emit(result, json, () => '');
          return;
        }
        await removeEmptyOwnerTokenPlaceholder(tokenPath, tokenFile.value);
        const persisted = await persistIssuedOwnerToken(tokenPath, replacement.value, result.value.ownerToken);
        emit(persisted.ok ? ok({ path: tokenPath }) : persisted, json, (value) => value.path);
      });
    });

  ownerCommand
    .command('status')
    .description('show owner authentication status')
    .action(async () => {
      const json = globals().json;
      await withClient(json, 'ownerStatus', async (api, resolved) => {
        const tokenPath = selectedOwnerTokenFile(resolved);
        const tokenFile =
          tokenPath === null
            ? ok({ path: null, status: 'warn', message: 'ZTAB_OWNER_TOKEN_FILE unset' })
            : (await readOwnerTokenFile(tokenPath)).ok
              ? ok({ path: tokenPath, status: 'ok', message: 'owner token file readable' })
              : ok({ path: tokenPath, status: 'fail', message: 'owner token file is not usable' });
        const result = await api.ownerWhoami();
        const combined = result.ok
          ? ok({ ...result.value, tokenFile: tokenFile.value })
          : result;
        emit(
          combined,
          json,
          (value) =>
            table([
              ['actor', value.actor],
              ['ownerAuth', value.ownerAuth],
              ['tokenFile', value.tokenFile.path ?? 'unset'],
              ['tokenFileStatus', value.tokenFile.status],
              ['tokenFileMessage', value.tokenFile.message],
            ]),
        );
      });
    });

  ownerCommand
    .command('rotate')
    .description('rotate the owner token and sign out every browser session')
    .action(async () => {
      const json = globals().json;
      await withClient(json, 'ownerRotate', async (api, resolved) => {
        const tokenPath = selectedOwnerTokenFile(resolved);
        if (tokenPath === null) {
          emit(err(ownerTokenMissing()), json, () => '');
          return;
        }
        const replacement = await reserveOwnerTokenReplacement(tokenPath);
        if (!replacement.ok) {
          emit(replacement, json, () => '');
          return;
        }
        const result = await api.ownerTokenRotate();
        if (!result.ok) {
          await abandonOwnerTokenReplacement(replacement.value);
          emit(result, json, () => '');
          return;
        }
        const replaced = await persistIssuedOwnerToken(tokenPath, replacement.value, result.value.ownerToken);
        emit(replaced.ok ? ok({ path: tokenPath }) : replaced, json, (value) => value.path);
      });
    });

  const ownerSessionsCommand = ownerCommand.command('sessions').description('owner browser session commands');

  ownerSessionsCommand
    .command('list')
    .description('list active browser sessions')
    .action(async () => {
      const json = globals().json;
      await withClient(json, 'ownerSessionsList', async (api) => {
        const result = await api.ownerSessionsList();
        emit(
          result,
          json,
          (value) =>
            value.sessions.length === 0
              ? 'No active owner sessions.'
              : table(
                  value.sessions.map((session) => [
                    session.idPrefix,
                    `${session.current ? 'current ' : ''}${session.peer} last seen ${session.lastSeenAt}`,
                  ]),
                ),
        );
      });
    });

  ownerSessionsCommand
    .command('revoke-all')
    .description('sign out every browser session')
    .action(async () => {
      const json = globals().json;
      await withClient(json, 'ownerSessionsRevokeAll', async (api) => {
        const result = await api.ownerSessionsRevokeAll();
        emit(result, json, (value) => table([['revoked', String(value.revoked)]]));
      });
    });

  program
    .command('ops')
    .description('operation registry commands')
    .command('catalog')
    .description('list operation descriptors')
    .option('--provider <provider>', 'filter by provider')
    .action(async (opts: unknown) => {
      const json = globals().json;
      await withClient(json, 'opsCatalog', async (api) => {
        const parsed = z.object({ provider: z.string().min(1).optional() }).safeParse(opts);
        if (!parsed.success) {
          emit(err(validation('Invalid catalog options', parsed.error.issues)), json, () => '');
          return;
        }
        const result = filteredCatalog(await api.operationsCatalog(), parsed.data.provider);
        emit(
          result,
          json,
          (value) =>
            value.length === 0
              ? 'No operations.'
              : table(value.map((item) => [item.id, `${item.provider} ${item.kind} ${item.riskClass}  constrainable: ${constrainablePaths(item)}`])),
        );
      });
    });

  const credentialCommand = program.command('cred').description('credential commands');

  credentialCommand
    .command('create')
    .description('issue an agent credential')
    .requiredOption('--name <name>', 'credential name')
    .option('--connection <id>', 'connection id; omit it when every grant is a secret-pool operation')
    .requiredOption('--mode <mode>', 'execution mode')
    .requiredOption('--allow <operationId>', 'allowed operation', collect, [])
    .option('--constrain <expr>', 'constraint expression; ~= uses whole-string RE2 syntax', collect, [])
    .option('--allow-high-risk-auto', 'allow high-risk operations in auto mode', false)
    .option('--expires <iso>', 'credential expiry')
    .option('--requests-per-minute <n>', 'inbound request limit')
    .option('--google-calls-per-minute <n>', 'outbound Google minute limit')
    .option('--google-calls-per-day <n>', 'outbound Google day limit')
    .option('--whole-drive', 'acknowledge an unscoped Drive grant', false)
    .option('--whole-drive-allow-shared', 'with --whole-drive: let auto writes reach shared folders', false)
    .option('--token-out <path>', 'write the new token to this new 0600 file and print no token')
    .action(async (opts: unknown) => {
      const json = globals().json;
      await withClient(json, 'credCreate', async (api) => {
        const parsed = z
          .object({
            name: z.string().min(1),
            connection: z.string().min(1).optional(),
            mode: z.enum(['auto', 'approval']),
            allow: z.string().array(),
            constrain: z.string().array(),
            allowHighRiskAuto: z.boolean().optional(),
            expires: z.string().optional(),
            requestsPerMinute: z.string().optional(),
            googleCallsPerMinute: z.string().optional(),
            googleCallsPerDay: z.string().optional(),
            wholeDrive: z.boolean().optional(),
            wholeDriveAllowShared: z.boolean().optional(),
            tokenOut: z.string().min(1).optional(),
          })
          .safeParse(opts);
        if (!parsed.success) {
          emit(err(validation('Invalid credential options', parsed.error.issues)), json, () => '');
          return;
        }
        const input = issueInputFromOptions({
          name: parsed.data.name,
          ...(parsed.data.connection === undefined ? {} : { connection: parsed.data.connection }),
          mode: parsed.data.mode,
          allow: parsed.data.allow,
          constrain: parsed.data.constrain,
          ...(parsed.data.allowHighRiskAuto === undefined ? {} : { allowHighRiskAuto: parsed.data.allowHighRiskAuto }),
          ...(parsed.data.expires === undefined ? {} : { expires: parsed.data.expires }),
          ...(parsed.data.requestsPerMinute === undefined ? {} : { requestsPerMinute: parsed.data.requestsPerMinute }),
          ...(parsed.data.googleCallsPerMinute === undefined
            ? {}
            : { googleCallsPerMinute: parsed.data.googleCallsPerMinute }),
          ...(parsed.data.googleCallsPerDay === undefined ? {} : { googleCallsPerDay: parsed.data.googleCallsPerDay }),
          ...(parsed.data.wholeDrive === undefined ? {} : { wholeDrive: parsed.data.wholeDrive }),
          ...(parsed.data.wholeDriveAllowShared === undefined ? {} : { wholeDriveAllowShared: parsed.data.wholeDriveAllowShared }),
        });
        if (!input.ok) {
          emit(input, json, () => '');
          return;
        }
        if (parsed.data.wholeDrive === true) {
          for (const grant of input.value.grants.filter((item) => item[CONTAINMENT_WAIVER_KEY] === true)) {
            console.error(`warning  whole_drive waiver for ${grant.operationId}`);
          }
        }
        if (parsed.data.tokenOut === undefined) {
          emit(await api.credentialIssue(input.value), json, credentialHuman);
          return;
        }
        const reserved = await reserveTokenFile(parsed.data.tokenOut);
        if (!reserved.ok) {
          emit(reserved, json, () => '');
          return;
        }
        const issued = await api.credentialIssue(input.value);
        if (!issued.ok) {
          await abandonTokenFile(reserved.value);
          emit(issued, json, () => '');
          return;
        }
        const written = await writeTokenFile(reserved.value, issued.value.token, issued.value.credential.id);
        emit(
          written.ok ? ok({ credential: issued.value.credential, tokenFile: reserved.value.path, warnings: issued.value.warnings }) : written,
          json,
          credentialFileHuman,
        );
      });
    });

  credentialCommand
    .command('list')
    .description('list agent credentials')
    .action(async () => {
      const json = globals().json;
      await withClient(json, 'credList', async (api) => {
        const result = await api.credentialsList();
        const connections = json || !result.ok || result.value.length === 0 ? null : await api.connectionsList();
        const connectionText = (connectionId: string | null): string => {
          if (connectionId === null) return '—';
          const connection = connections?.ok === true ? connections.value.find((item) => item.id === connectionId) : undefined;
          return connection === undefined ? connectionId : `${connection.label} · ${connection.accountEmail}`;
        };
        emit(
          result,
          json,
          (value) =>
            value.length === 0
              ? 'No credentials.'
              : table(
                  value.map((credential) => [
                    credential.id,
                    [
                      `${credential.executionMode} ${credential.name}`,
                      `connection: ${connectionText(credential.connectionId)}`,
                      `status: ${credential.revokedAt === null ? 'active' : 'revoked'}`,
                      `expires: ${credential.expiresAt ?? 'never'}`,
                    ].join('  ') + credentialReleaseText(credential),
                  ]),
                ),
        );
      });
    });

  credentialCommand
    .command('revoke')
    .description('revoke an agent credential')
    .argument('<id>', 'credential id')
    .action(async (id: string) => {
      const json = globals().json;
      await withClient(json, 'credRevoke', async (api) => {
        const result = await api.credentialRevoke(id);
        emit(result, json, (value) => table([['status', value.credential.revokedAt === null ? 'active' : 'revoked']]));
      });
    });

  const finishConnectFlow = async (api: ApiClient, started: ConnectionStartOutput, json: boolean): Promise<void> => {
    console.error(`Open this URL in a browser on this machine and grant access:\n${started.authUrl}`);
    const callback = await awaitOAuthCallback({
      port: started.port,
      onListening: () => {
        console.error(`Waiting for the consent redirect on http://127.0.0.1:${String(started.port)}/callback`);
      },
    });
    if (!callback.ok) {
      emit(callback, json, () => '');
      return;
    }
    const completed = await api.connectionComplete(started.pendingId, callback.value);
    emit(completed, json, (value) =>
      table([
        ['id', value.connection.id],
        ['label', value.connection.label],
        ['account', value.connection.accountEmail],
        ['providers', value.connection.providers.join(' ')],
        ['status', value.connection.status],
        ['scopes', value.connection.grantedScopes.join(' ')],
      ]),
    );
  };

  const googleCommand = program.command('google').description('Google connection commands');

  googleCommand
    .command('list')
    .description('list Google connections')
    .action(async () => {
      const json = globals().json;
      await withClient(json, 'googleList', async (api) => {
        const result = await api.connectionsList();
        emit(
          result,
          json,
          (value) =>
            value.length === 0
              ? 'No connections.'
              : table(
                  value.map((connection) => [
                    connection.id,
                    `${connection.status} ${connection.label} ${connection.accountEmail} ${connection.providers.join(',')}`,
                  ]),
                ),
        );
      });
    });

  googleCommand
    .command('connect')
    .description('connect a Google account over the loopback consent flow')
    .requiredOption('--label <label>', 'connection label')
    .option('--provider <provider>', 'provider to include in the connection', collect, [])
    .action(async (opts: unknown) => {
      const json = globals().json;
      await withClient(json, 'googleConnect', async (api) => {
        const parsed = z.object({ label: z.string().min(1), provider: z.string().min(1).array().optional() }).safeParse(opts);
        if (!parsed.success) {
          emit(err(validation('Invalid connect options', parsed.error.issues)), json, () => '');
          return;
        }
        const started = await api.connectionStart({ label: parsed.data.label, providers: defaultProviders(parsed.data.provider) });
        if (!started.ok) {
          emit(started, json, () => '');
          return;
        }
        await finishConnectFlow(api, started.value, json);
      });
    });

  googleCommand
    .command('disconnect')
    .description('disconnect a Google account')
    .argument('<id>', 'connection id')
    .action(async (id: string) => {
      const json = globals().json;
      await withClient(json, 'googleDisconnect', async (api) => {
        const listed = await api.connectionsList();
        const target = listed.ok ? listed.value.find((connection) => connection.id === id) ?? null : null;
        const siblings =
          target === null
            ? []
            : listed.ok
              ? listed.value.filter(
                  (connection) =>
                    connection.id !== id &&
                    connection.status === 'active' &&
                    connection.accountEmail.toLowerCase() === target.accountEmail.toLowerCase(),
                )
              : [];
        if (siblings.length > 0) {
          console.error(
            `Google may also revoke sibling connections for this account: ${siblings
              .map((connection) => `${connection.label} (${connection.id})`)
              .join(', ')}`,
          );
        }
        const result = await api.connectionRevoke(id);
        emit(result, json, (value) => table([['status', value.connection.status]]));
      });
    });

  googleCommand
    .command('reconnect')
    .description('re-consent an existing connection without changing its id')
    .argument('<id>', 'connection id')
    .action(async (id: string) => {
      const json = globals().json;
      await withClient(json, 'googleReconnect', async (api) => {
        const started = await api.connectionReconnect(id);
        if (!started.ok) {
          emit(started, json, () => '');
          return;
        }
        await finishConnectFlow(api, started.value, json);
      });
    });

  googleCommand
    .command('probe')
    .description('run the minimal harmless call for an operation and report the observed scope outcome')
    .requiredOption('--operation <id>', 'operation id')
    .option('--connection <id>', 'connection id')
    .action(async (opts: unknown) => {
      const json = globals().json;
      await withClient(json, 'googleProbe', async (api) => {
        const parsed = z
          .object({ operation: z.string().min(1), connection: z.string().min(1).optional() })
          .safeParse(opts);
        if (!parsed.success) {
          emit(err(validation('Invalid probe options', parsed.error.issues)), json, () => '');
          return;
        }
        const result = await api.connectionProbe({
          operationId: parsed.data.operation,
          ...(parsed.data.connection === undefined ? {} : { connectionId: parsed.data.connection }),
        });
        emit(result, json, (value) =>
          table([
            ['operation', value.operationId],
            ['account', value.accountEmail],
            ['scopes', value.scopes.join(' ')],
            ['outcome', value.outcome],
            ['status', value.status === null ? 'none' : String(value.status)],
            ['error', value.errorCode ?? 'none'],
          ]),
        );
      });
    });

  const projectCommand = program.command('project').description('project commands');

  program
    .command('read')
    .description('execute a read-only operation')
    .argument('<operationId>', 'operation id')
    .requiredOption('--input <json>', 'operation input JSON')
    .option('--project <id>', 'project id')
    .action(async (operationId: string, opts: unknown) => {
      const json = globals().json;
      await withClient(json, 'read', async (api) => {
        const parsed = z.object({ input: z.string().min(1), project: z.string().min(1).optional() }).safeParse(opts);
        if (!parsed.success) {
          emit(err(validation('Invalid read options', parsed.error.issues)), json, () => '');
          return;
        }
        const input = jsonObjectInput(parsed.data.input);
        if (!input.ok) {
          emit(input, json, () => '');
          return;
        }
        const result = await api.read({
          operationId,
          input: input.value,
          ...(parsed.data.project === undefined ? {} : { projectId: parsed.data.project }),
        });
        emit(result, json, (value) => JSON.stringify(value.result));
      });
    });

  const runRead = async (operationId: string, input: JsonObject, projectId: string | undefined, out?: string): Promise<void> => {
    const json = globals().json;
    await withClient(json, 'read', async (api) => {
      const result = await api.read({
        operationId,
        input,
        ...(projectId === undefined ? {} : { projectId }),
      });
      if (result.ok && out !== undefined) {
        const written = await writeOutputFile(out, result.value.result);
        emit(
          written.ok
            ? ok({ operationId: result.value.operationId, operationRecordId: result.value.operationRecordId, out, bytes: written.value })
            : written,
          json,
          (value) => `wrote ${String(value.bytes)} bytes to ${value.out}`,
        );
        return;
      }
      emit(result, json, (value) => JSON.stringify(value.result));
    });
  };

  const readOptions = <Shape extends z.ZodRawShape>(
    shape: Shape,
    opts: unknown,
  ): z.output<z.ZodObject<Shape>> | null => {
    const parsed = z.object(shape).safeParse(opts);
    if (parsed.success) return parsed.data;
    emit(err(validation('Invalid read options', parsed.error.issues)), globals().json, () => '');
    return null;
  };

  const emitProposeResult = (result: Result<ProjectOperationProposeOutput, AppError>, json: boolean): void => {
    emit(
      result,
      json,
      (value) =>
        table([
          ['records', String(value.records.length)],
          ['created', String(value.created)],
        ]),
    );
  };

  const projectOption = { project: z.string().min(1).optional() };
  const formatOption = { format: z.string().min(1).optional() };

  const gmailCommand = program.command('gmail').description('gmail agent commands');
  const gmailLabels = gmailCommand.command('labels').description('gmail label commands');

  gmailLabels
    .command('list')
    .description('list gmail labels')
    .option('--project <id>', 'project id for bookkeeping')
    .action(async (opts: unknown) => {
      const parsed = readOptions(projectOption, opts);
      if (parsed === null) return;
      await runRead('gmail.labels.list', {}, parsed.project);
    });

  gmailLabels
    .command('create')
    .description('propose a gmail label creation')
    .requiredOption('--name <name>', 'label name')
    .requiredOption('--project <id>', 'project id')
    .option('--client-ref <ref>', 'idempotency key')
    .action(async (opts: unknown) => {
      const json = globals().json;
      await withClient(json, 'gmailLabelsCreate', async (api) => {
        const parsed = z
          .object({ name: z.string().min(1), project: z.string().min(1), clientRef: z.string().min(1).optional() })
          .safeParse(opts);
        if (!parsed.success) {
          emit(err(validation('Invalid gmail label create options', parsed.error.issues)), json, () => '');
          return;
        }
        const result = await api.projectOperationPropose(parsed.data.project, {
          operationId: 'gmail.labels.create',
          input: { name: parsed.data.name },
          ...(parsed.data.clientRef === undefined ? {} : { clientRef: parsed.data.clientRef }),
        });
        emit(
          result,
          json,
          (value) =>
            table([
              ['records', String(value.records.length)],
              ['created', String(value.created)],
            ]),
        );
      });
    });

  const gmailMessages = gmailCommand.command('messages').description('gmail message commands');

  gmailMessages
    .command('list')
    .description('list gmail messages')
    .option('--query <q>', 'Gmail search query (advisory, never a scope boundary)')
    .option('--max <n>', 'maximum messages to collect across pages')
    .option('--label <id>', 'label id to scope the search', collect, [])
    .option('--include-spam-trash', 'include spam and trash')
    .option('--page-token <token>', 'page token to resume from')
    .option('--project <id>', 'project id for bookkeeping')
    .action(async (opts: unknown) => {
      const parsed = readOptions(
        {
          ...projectOption,
          query: z.string().min(1).optional(),
          max: z.coerce.number().int().positive().optional(),
          label: z.string().min(1).array(),
          includeSpamTrash: z.boolean().optional(),
          pageToken: z.string().min(1).optional(),
        },
        opts,
      );
      if (parsed === null) return;
      await runRead(
        'gmail.messages.list',
        {
          ...(parsed.query === undefined ? {} : { q: parsed.query }),
          ...(parsed.max === undefined ? {} : { maxResults: parsed.max }),
          ...(parsed.label.length === 0 ? {} : { labelIds: parsed.label }),
          ...(parsed.includeSpamTrash === undefined ? {} : { includeSpamTrash: parsed.includeSpamTrash }),
          ...(parsed.pageToken === undefined ? {} : { pageToken: parsed.pageToken }),
        },
        parsed.project,
      );
    });

  gmailMessages
    .command('get')
    .description('get one gmail message')
    .argument('<id>', 'message id')
    .option('--format <format>', 'message format')
    .option('--project <id>', 'project id for bookkeeping')
    .action(async (id: string, opts: unknown) => {
      const parsed = readOptions({ ...projectOption, ...formatOption }, opts);
      if (parsed === null) return;
      await runRead('gmail.messages.get', { id, ...(parsed.format === undefined ? {} : { format: parsed.format }) }, parsed.project);
    });

  gmailCommand
    .command('threads')
    .description('gmail thread commands')
    .command('get')
    .description('get one gmail thread')
    .argument('<id>', 'thread id')
    .option('--format <format>', 'thread format')
    .option('--project <id>', 'project id for bookkeeping')
    .action(async (id: string, opts: unknown) => {
      const parsed = readOptions({ ...projectOption, ...formatOption }, opts);
      if (parsed === null) return;
      await runRead('gmail.threads.get', { id, ...(parsed.format === undefined ? {} : { format: parsed.format }) }, parsed.project);
    });

  const driveCommand = program.command('drive').description('Drive agent commands');

  driveCommand
    .command('ls')
    .description('list Drive files in a folder')
    .option('--parent <id>', 'parent folder id')
    .option('--name-contains <text>', 'file name substring')
    .option('--mime-type <mime>', 'mime type')
    .option('--modified-after <iso>', 'only files modified after this instant')
    .option('--page-size <n>', 'maximum files in one page')
    .option('--page-token <token>', 'page token to resume from')
    .option('--include-trashed', 'include trashed files')
    .option('--project <id>', 'project id for bookkeeping')
    .option('--out <file>', 'write the result to a new private file')
    .action(async (opts: unknown) => {
      const parsed = readOptions(
        {
          ...projectOption,
          parent: z.string().min(1).optional(),
          nameContains: z.string().min(1).optional(),
          mimeType: z.string().min(1).optional(),
          modifiedAfter: z.string().min(1).optional(),
          pageSize: z.coerce.number().int().min(1).max(100).optional(),
          pageToken: z.string().min(1).optional(),
          includeTrashed: z.boolean().optional(),
          out: z.string().min(1).optional(),
        },
        opts,
      );
      if (parsed === null) return;
      await runRead(
        'drive.files.list',
        {
          ...(parsed.parent === undefined ? {} : { parentId: parsed.parent }),
          ...(parsed.nameContains === undefined ? {} : { nameContains: parsed.nameContains }),
          ...(parsed.mimeType === undefined ? {} : { mimeType: parsed.mimeType }),
          ...(parsed.modifiedAfter === undefined ? {} : { modifiedAfter: parsed.modifiedAfter }),
          ...(parsed.pageSize === undefined ? {} : { pageSize: parsed.pageSize }),
          ...(parsed.pageToken === undefined ? {} : { pageToken: parsed.pageToken }),
          includeTrashed: parsed.includeTrashed === true,
        },
        parsed.project,
        parsed.out,
      );
    });

  driveCommand
    .command('get')
    .description('get Drive file metadata')
    .argument('<id>', 'file id')
    .option('--project <id>', 'project id for bookkeeping')
    .option('--out <file>', 'write the result to a new private file')
    .action(async (id: string, opts: unknown) => {
      const parsed = readOptions({ ...projectOption, out: z.string().min(1).optional() }, opts);
      if (parsed === null) return;
      await runRead('drive.files.get', { fileId: id }, parsed.project, parsed.out);
    });

  driveCommand
    .command('read')
    .description('read Drive file content')
    .argument('<id>', 'file id')
    .option('--export-as <mime>', 'export mime type for native Google files')
    .option('--project <id>', 'project id for bookkeeping')
    .option('--out <file>', 'write the content to a new private file')
    .action(async (id: string, opts: unknown) => {
      const parsed = readOptions({ ...projectOption, exportAs: z.string().min(1).optional(), out: z.string().min(1).optional() }, opts);
      if (parsed === null) return;
      await runRead(
        'drive.files.readContent',
        { fileId: id, ...(parsed.exportAs === undefined ? {} : { exportMimeType: parsed.exportAs }) },
        parsed.project,
        parsed.out,
      );
    });

  driveCommand
    .command('create')
    .description('propose a Drive file creation')
    .requiredOption('--project <id>', 'project id')
    .requiredOption('--parent <id>', 'parent folder id')
    .requiredOption('--name <name>', 'file name')
    .requiredOption('--from-file <path>', 'content file, or - for stdin')
    .option('--mime-type <mime>', 'source mime type')
    .option('--convert <kind>', 'conversion target')
    .option('--client-ref <ref>', 'idempotency key')
    .action(async (opts: unknown) => {
      const json = globals().json;
      await withClient(json, 'driveFilesCreate', async (api) => {
        const parsed = z
          .object({
            project: z.string().min(1),
            parent: z.string().min(1),
            name: z.string().min(1),
            fromFile: z.string().min(1),
            mimeType: z.string().min(1).optional(),
            convert: z.literal('document').optional(),
            clientRef: z.string().min(1).optional(),
          })
          .safeParse(opts);
        if (!parsed.success) {
          emit(err(validation('Invalid Drive create options', parsed.error.issues)), json, () => '');
          return;
        }
        const bytes = await readInputBytes(parsed.data.fromFile);
        if (!bytes.ok) {
          emit(bytes, json, () => '');
          return;
        }
        const mimeType = parsed.data.mimeType ?? (parsed.data.convert === 'document' ? 'text/markdown' : 'application/octet-stream');
        const textPayload = parsed.data.convert === 'document' || mimeType.startsWith('text/');
        const result = await api.projectOperationPropose(parsed.data.project, {
          operationId: 'drive.files.create',
          input: {
            parentId: parsed.data.parent,
            name: parsed.data.name,
            mimeType,
            ...(textPayload ? { content: bytes.value.toString('utf8') } : { contentBase64: bytes.value.toString('base64') }),
            ...(parsed.data.convert === undefined ? {} : { convertTo: parsed.data.convert }),
          },
          ...(parsed.data.clientRef === undefined ? {} : { clientRef: parsed.data.clientRef }),
        });
        emitProposeResult(result, json);
      });
    });

  driveCommand
    .command('copy')
    .description('propose a Drive file copy')
    .argument('<fileId>', 'source file id')
    .requiredOption('--project <id>', 'project id')
    .requiredOption('--to <folderId>', 'destination folder id')
    .option('--name <name>', 'copy name')
    .option('--client-ref <ref>', 'idempotency key')
    .action(async (fileId: string, opts: unknown) => {
      const json = globals().json;
      await withClient(json, 'driveFilesCopy', async (api) => {
        const parsed = z
          .object({
            project: z.string().min(1),
            to: z.string().min(1),
            name: z.string().min(1).optional(),
            clientRef: z.string().min(1).optional(),
          })
          .safeParse(opts);
        if (!parsed.success) {
          emit(err(validation('Invalid Drive copy options', parsed.error.issues)), json, () => '');
          return;
        }
        const result = await api.projectOperationPropose(parsed.data.project, {
          operationId: 'drive.files.copy',
          input: {
            fileId,
            parentId: parsed.data.to,
            ...(parsed.data.name === undefined ? {} : { name: parsed.data.name }),
          },
          ...(parsed.data.clientRef === undefined ? {} : { clientRef: parsed.data.clientRef }),
        });
        emitProposeResult(result, json);
      });
    });

  driveCommand
    .command('rename')
    .description('propose a Drive file rename')
    .argument('<fileId>', 'file id')
    .requiredOption('--project <id>', 'project id')
    .requiredOption('--name <name>', 'new file name')
    .option('--client-ref <ref>', 'idempotency key')
    .action(async (fileId: string, opts: unknown) => {
      const json = globals().json;
      await withClient(json, 'driveFilesRename', async (api) => {
        const parsed = z.object({ project: z.string().min(1), name: z.string().min(1), clientRef: z.string().min(1).optional() }).safeParse(opts);
        if (!parsed.success) {
          emit(err(validation('Invalid Drive rename options', parsed.error.issues)), json, () => '');
          return;
        }
        const result = await api.projectOperationPropose(parsed.data.project, {
          operationId: 'drive.files.rename',
          input: { fileId, name: parsed.data.name },
          ...(parsed.data.clientRef === undefined ? {} : { clientRef: parsed.data.clientRef }),
        });
        emitProposeResult(result, json);
      });
    });

  driveCommand
    .command('move')
    .description('propose a Drive file move')
    .argument('<fileId>', 'file id')
    .requiredOption('--project <id>', 'project id')
    .requiredOption('--to <folderId>', 'destination folder id')
    .option('--client-ref <ref>', 'idempotency key')
    .action(async (fileId: string, opts: unknown) => {
      const json = globals().json;
      await withClient(json, 'driveFilesMove', async (api) => {
        const parsed = z.object({ project: z.string().min(1), to: z.string().min(1), clientRef: z.string().min(1).optional() }).safeParse(opts);
        if (!parsed.success) {
          emit(err(validation('Invalid Drive move options', parsed.error.issues)), json, () => '');
          return;
        }
        const result = await api.projectOperationPropose(parsed.data.project, {
          operationId: 'drive.files.move',
          input: { fileId, newParentId: parsed.data.to },
          ...(parsed.data.clientRef === undefined ? {} : { clientRef: parsed.data.clientRef }),
        });
        emitProposeResult(result, json);
      });
    });

  const driveTrashCommand = (name: 'trash' | 'untrash', operationId: 'drive.files.trash' | 'drive.files.untrash', caller: 'driveFilesTrash' | 'driveFilesUntrash') => {
    driveCommand
      .command(name)
      .description(`propose a Drive file ${name}`)
      .argument('<fileId>', 'file id')
      .requiredOption('--project <id>', 'project id')
      .option('--client-ref <ref>', 'idempotency key')
      .action(async (fileId: string, opts: unknown) => {
        const json = globals().json;
        await withClient(json, caller, async (api) => {
          const parsed = z.object({ project: z.string().min(1), clientRef: z.string().min(1).optional() }).safeParse(opts);
          if (!parsed.success) {
            emit(err(validation(`Invalid Drive ${name} options`, parsed.error.issues)), json, () => '');
            return;
          }
          const result = await api.projectOperationPropose(parsed.data.project, {
            operationId,
            input: { fileId },
            ...(parsed.data.clientRef === undefined ? {} : { clientRef: parsed.data.clientRef }),
          });
          emitProposeResult(result, json);
        });
      });
  };

  driveTrashCommand('trash', 'drive.files.trash', 'driveFilesTrash');
  driveTrashCommand('untrash', 'drive.files.untrash', 'driveFilesUntrash');

  driveCommand
    .command('update-content')
    .description('propose a Drive binary content revision')
    .argument('<fileId>', 'file id')
    .requiredOption('--project <id>', 'project id')
    .requiredOption('--from-file <path>', 'content file, or - for stdin')
    .option('--client-ref <ref>', 'idempotency key')
    .action(async (fileId: string, opts: unknown) => {
      const json = globals().json;
      await withClient(json, 'driveFilesUpdateContent', async (api) => {
        const parsed = z
          .object({
            project: z.string().min(1),
            fromFile: z.string().min(1),
            clientRef: z.string().min(1).optional(),
          })
          .safeParse(opts);
        if (!parsed.success) {
          emit(err(validation('Invalid Drive update-content options', parsed.error.issues)), json, () => '');
          return;
        }
        const content = await readInputBytes(parsed.data.fromFile);
        if (!content.ok) {
          emit(content, json, () => '');
          return;
        }
        const result = await api.projectOperationPropose(parsed.data.project, {
          operationId: 'drive.files.updateContent',
          input: {
            fileId,
            contentBase64: content.value.toString('base64'),
          },
          ...(parsed.data.clientRef === undefined ? {} : { clientRef: parsed.data.clientRef }),
        });
        emitProposeResult(result, json);
      });
    });

  driveCommand
    .command('replace-doc')
    .description('propose a Google Doc content replacement')
    .argument('<fileId>', 'Google Doc file id')
    .requiredOption('--project <id>', 'project id')
    .requiredOption('--from-file <path>', 'content file, or - for stdin')
    .option('--source-type <mime>', 'source mime type')
    .option('--client-ref <ref>', 'idempotency key')
    .action(async (fileId: string, opts: unknown) => {
      const json = globals().json;
      await withClient(json, 'driveFilesReplaceDocContent', async (api) => {
        const parsed = z
          .object({
            project: z.string().min(1),
            fromFile: z.string().min(1),
            sourceType: z.enum(['text/markdown', 'text/html', 'text/plain']).optional(),
            clientRef: z.string().min(1).optional(),
          })
          .safeParse(opts);
        if (!parsed.success) {
          emit(err(validation('Invalid Drive replace-doc options', parsed.error.issues)), json, () => '');
          return;
        }
        const content = await readInputText(parsed.data.fromFile);
        if (!content.ok) {
          emit(content, json, () => '');
          return;
        }
        const result = await api.projectOperationPropose(parsed.data.project, {
          operationId: 'drive.files.replaceDocContent',
          input: {
            fileId,
            sourceMimeType: parsed.data.sourceType ?? 'text/markdown',
            content: content.value,
          },
          ...(parsed.data.clientRef === undefined ? {} : { clientRef: parsed.data.clientRef }),
        });
        emitProposeResult(result, json);
      });
    });

  projectCommand
    .command('create')
    .description('create a project')
    .requiredOption('--name <name>', 'project name')
    .option('--note <note>', 'project note')
    .action(async (opts: unknown) => {
      const json = globals().json;
      await withClient(json, 'projectCreate', async (api) => {
        const parsed = z.object({ name: z.string().min(1), note: z.string().optional() }).safeParse(opts);
        if (!parsed.success) {
          emit(err(validation('Invalid project options', parsed.error.issues)), json, () => '');
          return;
        }
        const result = await api.projectCreate({
          name: parsed.data.name,
          ...(parsed.data.note === undefined ? {} : { note: parsed.data.note }),
        });
        emit(
          result,
          json,
          (value) =>
            table([
              ['id', value.project.id],
              ['status', value.project.status],
              ['name', value.project.name],
            ]),
        );
      });
    });

  projectCommand
    .command('list')
    .description('list projects')
    .option('--status <status>', 'filter by derived project status')
    .action(async (opts: unknown) => {
      const json = globals().json;
      await withClient(json, 'projectList', async (api) => {
        const parsed = z.object({ status: projectStatusSchema.optional() }).safeParse(opts);
        if (!parsed.success) {
          emit(err(validation('Invalid project list options', parsed.error.issues)), json, () => '');
          return;
        }
        const result = await api.projectsList();
        const filtered = result.ok && parsed.data.status !== undefined
          ? ok(result.value.filter((project) => project.status === parsed.data.status))
          : result;
        emit(
          filtered,
          json,
          (value) =>
            value.length === 0
              ? 'No projects.'
              : table(value.map((project) => [project.id, `${project.status} ${projectListName(project.name)}`])),
        );
      });
    });

  projectCommand
    .command('show')
    .description('show a project')
    .argument('<id>', 'project id')
    .option('--preview', 'render the stored approval preview', false)
    .option('--all', 'render operation rows', false)
    .action(async (id: string, opts: unknown) => {
      const json = globals().json;
      await withClient(json, 'projectShow', async (api) => {
        const parsed = z.object({ preview: z.boolean().optional(), all: z.boolean().optional() }).safeParse(opts);
        if (!parsed.success) {
          emit(err(validation('Invalid project show options', parsed.error.issues)), json, () => '');
          return;
        }
        const result = parsed.data.preview === true ? await api.projectPreview(id) : await api.projectGet(id);
        const human = (value: ProjectGetOutput): string => {
          const detail =
            parsed.data.preview === true ? projectPreviewHuman(value, parsed.data.all === true) : projectDetailHuman(value);
          if (parsed.data.all !== true || value.operations.length === 0) return detail;
          return [detail, projectOperationRows(value)].join('\n');
        };
        emit(result, json, human);
      });
    });

  projectCommand
    .command('submit')
    .description('submit a project')
    .argument('<id>', 'project id')
    .option('--wait', 'wait until the project reaches a terminal status, live over the event stream or by polling', false)
    .option('--wait-timeout <s>', 'seconds to wait before giving up', '30')
    .action(async (id: string, opts: unknown) => {
      const json = globals().json;
      await withClient(json, 'projectSubmit', async (api) => {
        const parsed = z
          .object({ wait: z.boolean().optional(), waitTimeout: z.coerce.number().int().positive() })
          .safeParse(opts);
        if (!parsed.success) {
          emit(err(validation('Invalid project submit options', parsed.error.issues)), json, () => '');
          return;
        }
        const result = await api.projectSubmit(id);
        if (!result.ok || parsed.data.wait !== true) {
          emit(
            result,
            json,
            (value) =>
              table([
                ['id', value.project.id],
                ['status', value.project.status],
                value.executorEnqueued || value.awaiting !== 'owner'
                  ? ['executor', value.executorEnqueued ? 'enqueued' : 'not enqueued']
                  : ['awaiting', 'owner'],
              ]),
          );
          return;
        }
        if (result.value.awaiting === 'owner') console.error(ownerWaitLine('project', id));
        const waited = await projectWait('agent')(api, id, parsed.data.waitTimeout);
        emit(waited, json, projectWaitHuman);
        if (waited.ok) applyWorstProjectExitCode(waited.value);
      });
    });

  projectCommand
    .command('preview')
    .description('preview a submitted project')
    .argument('<id>', 'project id')
    .option('--all', 'render every preview item', false)
    .action(async (id: string, opts: unknown) => {
      const json = globals().json;
      await withClient(json, 'projectPreview', async (api) => {
        const parsed = z.object({ all: z.boolean().optional() }).safeParse(opts);
        if (!parsed.success) {
          emit(err(validation('Invalid project preview options', parsed.error.issues)), json, () => '');
          return;
        }
        const result = await api.projectPreview(id);
        emit(result, json, (value) => projectPreviewHuman(value, parsed.data.all === true));
      });
    });

  projectCommand
    .command('approve')
    .description('approve a project')
    .argument('<id>', 'project id')
    .option('--expect-hash <hash>', 'expected project hash')
    .option('--reject-item <id>', 'operation id to reject', collect, [])
    .option('--allow-stale', 'allow stale pre-state anchors', false)
    .option('--all', 'confirm the full preview was reviewed with project preview --all', false)
    .option('--wait', 'wait until the project reaches a terminal status, live over the event stream or by polling', false)
    .option('--wait-timeout <s>', 'seconds to wait before giving up', '30')
    .action(async (id: string, opts: unknown) => {
      const json = globals().json;
      await withClient(json, 'projectApprove', async (api) => {
        const parsed = z
          .object({
            expectHash: z.string().min(1).optional(),
            rejectItem: z.string().array(),
            allowStale: z.boolean().optional(),
            all: z.boolean().optional(),
            wait: z.boolean().optional(),
            waitTimeout: z.coerce.number().int().positive(),
          })
          .safeParse(opts);
        if (!parsed.success) {
          emit(err(validation('Invalid project approve options', parsed.error.issues)), json, () => '');
          return;
        }
        const evidence = await approvalHashEvidence(api, id, parsed.data.expectHash, parsed.data.all === true);
        if (!evidence.ok) {
          if (evidence.error.code === 'approval_invalid' && evidence.error.message === 'Preview required') {
            await refreshPreviewForReissue(api, id, json);
            return;
          }
          emit(evidence, json, () => '');
          return;
        }
        const result = await api.projectApprove(id, {
          expectedProjectHash: evidence.value.expectedProjectHash,
          expectedItems: evidence.value.expectedItems,
          ...(parsed.data.rejectItem.length === 0 ? {} : { rejectItemIds: parsed.data.rejectItem }),
          ...(parsed.data.allowStale === true ? { allowStale: true } : {}),
        });
        if (!result.ok && result.error.code === 'approval_invalid' && result.error.message === 'Preview required') {
          await refreshPreviewForReissue(api, id, json);
          return;
        }
        if (!result.ok || parsed.data.wait !== true) {
          emit(
            result,
            json,
            (value) =>
              table([
                ['status', value.project.status],
                ['executor', value.executorEnqueued ? 'enqueued' : 'not enqueued'],
              ]),
          );
          return;
        }
        const waited = await projectWait('owner')(api, id, parsed.data.waitTimeout);
        emit(waited, json, projectWaitHuman);
        if (waited.ok) applyWorstProjectExitCode(waited.value);
      });
    });

  projectCommand
    .command('undo')
    .description('undo a project')
    .argument('<id>', 'project id')
    .action(async (id: string) => {
      const json = globals().json;
      await withClient(json, 'projectUndo', async (api) => {
        const result = await api.projectUndo(id);
        emit(result, json, projectUndoHuman);
      });
    });

  projectCommand
    .command('reject')
    .description('reject a submitted project')
    .argument('<id>', 'project id')
    .action(async (id: string) => {
      const json = globals().json;
      await withClient(json, 'projectReject', async (api) => {
        const result = await api.projectReject(id);
        emit(result, json, (value) => table([['status', value.project.status]]));
      });
    });

  projectCommand
    .command('cancel')
    .description('cancel a project')
    .argument('<id>', 'project id')
    .action(async (id: string) => {
      const json = globals().json;
      await withClient(json, 'projectCancel', async (api) => {
        const result = await api.projectCancel(id);
        emit(result, json, (value) => table([['status', value.project.status]]));
      });
    });

  const operationCommand = program.command('op').description('operation commands');

  operationCommand
    .command('propose')
    .description('propose an operation into a project')
    .argument('<operationId>', 'operation id')
    .requiredOption('--project <id>', 'project id')
    .option('--input <json>', 'operation input JSON')
    .option('--input-file <path>', 'file containing operation input JSON, or - for stdin')
    .option('--batch <path>', 'JSONL batch file, or - for stdin')
    .option('--client-ref <ref>', 'idempotency key')
    .action(async (operationId: string, opts: unknown) => {
      const json = globals().json;
      await withClient(json, 'opPropose', async (api) => {
        const parsed = z
          .object({
            project: z.string().min(1),
            input: z.string().min(1).optional(),
            inputFile: z.string().min(1).optional(),
            batch: z.string().min(1).optional(),
            clientRef: z.string().min(1).optional(),
          })
          .safeParse(opts);
        if (!parsed.success) {
          emit(err(validation('Invalid operation options', parsed.error.issues)), json, () => '');
          return;
        }
        const inputSources = [parsed.data.input, parsed.data.inputFile, parsed.data.batch].filter((value) => value !== undefined);
        if (inputSources.length !== 1) {
          emit(err(validation('Provide exactly one of --input, --input-file or --batch')), json, () => '');
          return;
        }
        if (parsed.data.batch !== undefined && parsed.data.clientRef !== undefined) {
          emit(err(validation('--client-ref cannot be used with --batch')), json, () => '');
          return;
        }
        if (parsed.data.batch !== undefined) {
          const input = await batchInput(operationId, parsed.data.batch);
          if (!input.ok) {
            emit(input, json, () => '');
            return;
          }
          const result = await api.projectOperationPropose(parsed.data.project, { items: input.value.items });
          emitBatch(result.ok ? result : err(withBatchLines(result.error, input.value.lines)), json);
          return;
        }
        const input =
          parsed.data.inputFile === undefined
            ? jsonObjectInput(parsed.data.input ?? '')
            : await jsonObjectFromFile(parsed.data.inputFile);
        if (!input.ok) {
          emit(input, json, () => '');
          return;
        }
        const result = await api.projectOperationPropose(parsed.data.project, {
          operationId,
          input: input.value,
          clientRef: parsed.data.clientRef,
        });
        emit(
          result,
          json,
          (value) =>
            table([
              ['records', String(value.records.length)],
              ['created', String(value.created)],
            ]),
        );
      });
    });

  operationCommand
    .command('show')
    .description('show an operation')
    .argument('<id>', 'operation id')
    .action(async (id: string) => {
      const json = globals().json;
      await withClient(json, 'opShow', async (api) => {
        const result = await api.operationGet(id);
        emit(result, json, (value) => table([['status', value.status]]));
      });
    });

  operationCommand
    .command('undo')
    .description('undo an operation')
    .argument('<id>', 'operation id')
    .action(async (id: string) => {
      const json = globals().json;
      await withClient(json, 'opUndo', async (api) => {
        const result = await api.operationUndo(id);
        emit(result, json, (value) => table([['undoRecord', value.undoRecord.id]]));
      });
    });

  operationCommand
    .command('retry')
    .description('retry an operation')
    .argument('<id>', 'operation id')
    .option('--confirmed-outcome', 'confirm non-idempotent outcome before retry', false)
    .action(async (id: string, opts: unknown) => {
      const json = globals().json;
      await withClient(json, 'opRetry', async (api) => {
        const parsed = z.object({ confirmedOutcome: z.boolean().optional() }).safeParse(opts);
        if (!parsed.success) {
          emit(err(validation('Invalid operation retry options', parsed.error.issues)), json, () => '');
          return;
        }
        const result = await api.operationRetry(id, { confirmedOutcome: parsed.data.confirmedOutcome === true });
        emit(result, json, (value) => table([['status', value.status]]));
      });
    });

  const backupCommand = program.command('backup').description('backup commands');

  backupCommand
    .command('create')
    .description('create a verified live PGlite backup')
    .action(async () => {
      const json = globals().json;
      await withClient(json, 'backupCreate', async (api) => {
        const result = await api.backupCreate();
        emit(result, json, backupCreateHuman);
      });
    });

  backupCommand
    .command('list')
    .description('list backup manifests')
    .action(async () => {
      const json = globals().json;
      await withClient(json, 'backupList', async (api) => {
        const result = await api.backupsList();
        emit(result, json, backupListHuman);
      });
    });

  backupCommand.command('checkpoint')
    .description('export the audit checkpoint of a verified backup')
    .requiredOption('--directory <path>', 'exact backup directory reported by backup create')
    .action(async (opts: unknown) => {
      const json = globals().json;
      await withClient(json, 'backupCheckpoint', async (api) => {
        const parsed = z.object({ directory: z.string().min(1) }).safeParse(opts);
        if (!parsed.success) { emit(err(validation('A backup directory is required')), json, () => ''); return; }
        emit(await api.backupCheckpoint({ directory: parsed.data.directory }), json, (value) => table([
          ['seq', String(value.anchor.seq)], ['hash', value.anchor.hash], ['createdAt', value.createdAt], ['masterKeyKid', value.masterKeyKid],
        ]));
      });
    });

  const notifyCommand = program.command('notify').description('webhook notification commands');

  notifyCommand
    .command('test')
    .description('enqueue a signed test webhook delivery')
    .action(async () => {
      const json = globals().json;
      await withClient(json, 'notifyTest', async (api) => {
        const result = await api.notificationTest();
        emit(result, json, (value) => table([['event', value.event], ['deliveryId', value.deliveryId]]));
      });
    });

  const auditCommand = program.command('audit').description('audit log commands');

  auditCommand
    .command('list')
    .description('list audit events')
    .option('--since <iso>', 'only events at or after this instant')
    .option('--cursor <seq>', 'pagination cursor')
    .option('--limit <n>', 'maximum events to return')
    .action(async (opts: unknown) => {
      const json = globals().json;
      await withClient(json, 'auditList', async (api) => {
        const parsed = z
          .object({
            since: z.string().optional(),
            cursor: z.coerce.number().int().nonnegative().optional(),
            limit: z.coerce.number().int().positive().optional(),
          })
          .safeParse(opts);
        if (!parsed.success) {
          emit(err(validation('Invalid audit list options', parsed.error.issues)), json, () => '');
          return;
        }
        const result = await api.auditList(parsed.data);
        emit(
          result,
          json,
          (value) =>
            value.events.length === 0
              ? 'No audit events.'
              : table(value.events.map((event) => [String(event.seq), `${event.action} ${auditSubject(event.subject)}`])),
        );
      });
    });

  auditCommand
    .command('export')
    .description('export decrypted audit events as JSONL')
    .option('--since <iso>', 'only events at or after this instant')
    .requiredOption('--out <file>', 'output JSONL file')
    .action(async (opts: unknown) => {
      const json = globals().json;
      await withClient(json, 'auditExport', async (api) => {
        const parsed = z
          .object({
            since: z.string().optional(),
            out: z.string().min(1),
          })
          .safeParse(opts);
        if (!parsed.success) {
          emit(err(validation('Invalid audit export options', parsed.error.issues)), json, () => '');
          return;
        }
        const events: AuditListOutput['events'] = [];
        let cursor: number | undefined;
        for (;;) {
          const page = await api.auditList({ since: parsed.data.since, cursor, limit: 500 });
          if (!page.ok) {
            emit(page, json, () => '');
            return;
          }
          events.push(...page.value.events);
          if (page.value.nextCursor === null) break;
          cursor = page.value.nextCursor;
        }
        try {
          await writeFile(parsed.data.out, events.map((event) => JSON.stringify(event)).join('\n') + (events.length === 0 ? '' : '\n'), {
            mode: 0o600,
            flag: 'wx',
          });
        } catch (error) {
          const code = typeof error === 'object' && error !== null && 'code' in error ? error.code : null;
          emit(err(validation(code === 'EEXIST' ? 'Export file already exists' : 'Could not write audit export')), json, () => '');
          return;
        }
        console.error('warning: audit export is plaintext JSONL; protect or delete the file after review');
        emit(
          ok({ out: parsed.data.out, events: events.length }),
          json,
          (value) =>
            table([
              ['out', value.out],
              ['events', String(value.events)],
            ]),
        );
      });
    });

  auditCommand
    .command('verify')
    .description('verify the audit hash chain')
    .option('--checkpoint-file <path>', 'verify against a saved checkpoint without updating an anchor file')
    .action(async (opts: unknown) => {
      const json = globals().json;
      await withClient(json, 'auditVerify', async (api, resolved) => {
        const parsed = z.object({ checkpointFile: z.string().min(1).optional() }).safeParse(opts);
        if (!parsed.success) { emit(err(validation('Invalid checkpoint file option')), json, () => ''); return; }
        if (parsed.data.checkpointFile !== undefined) {
          const file = await readDrillFile(parsed.data.checkpointFile, false);
          if (!file.ok) { emit(file, json, () => ''); return; }
          let raw: unknown;
          try { raw = JSON.parse(file.value); } catch { raw = null; }
          const checkpoint = z.union([
            checkpointSchema,
            z.object({ ok: z.literal(true), data: checkpointSchema }).transform(({ data }) => data),
          ]).safeParse(raw);
          if (!checkpoint.success) { emit(err(validation('Invalid audit checkpoint')), json, () => ''); return; }
          emit(await api.verifyCheckpoint(checkpoint.data), json, (value) => table([['seq', String(value.seq)], ['hash', value.hash]]));
          return;
        }
        let anchor: AuditVerifyOutput | null = null;
        if (resolved.auditAnchorFile !== null) {
          try {
            anchor = parseLastAuditAnchor(await readFile(resolved.auditAnchorFile, 'utf8'));
          } catch {
            anchor = null;
          }
        }
        const result = await api.auditVerify(anchor === null ? {} : { atSeq: anchor.seq });
        if (result.ok && resolved.auditAnchorFile !== null) {
          const anchored = await anchorAudit(resolved.auditAnchorFile, result.value);
          if (!anchored.ok) {
            emit(anchored, json, () => '');
            return;
          }
        }
        emit(
          result,
          json,
          (value) =>
            table([
              ['seq', String(value.seq)],
              ['hash', value.hash],
            ]),
        );
      });
    });

  const keysCommand = program.command('keys').description('key management commands');

  keysCommand
    .command('rotate')
    .description('rotate encrypted ledger payloads')
    .requiredOption('--new-key-file <path>', 'file containing the new 32-byte base64 master key')
    .option('--confirm-env-update', 'acknowledge that ZTAB_MASTER_KEY must be updated before restart', false)
    .option('--dry-run', 'report row counts without changing ciphertext', false)
    .action(async (opts: unknown) => {
      const json = globals().json;
      await withClient(json, 'keysRotate', async (api) => {
        const parsed = z
          .object({
            newKeyFile: z.string().min(1),
            confirmEnvUpdate: z.boolean().optional(),
            dryRun: z.boolean().optional(),
          })
          .safeParse(opts);
        if (!parsed.success) {
          emit(err(validation('Invalid keys rotate options', parsed.error.issues)), json, () => '');
          return;
        }
        let newKey: string;
        try {
          newKey = (await readFile(parsed.data.newKeyFile, 'utf8')).trim();
        } catch {
          emit(err(validation('Could not read new key file')), json, () => '');
          return;
        }
        if (parsed.data.dryRun !== true && parsed.data.confirmEnvUpdate !== true) {
          emit(err(validation('Non-dry-run key rotation requires --confirm-env-update')), json, () => '');
          return;
        }
        const result = await api.keysRotate({
          newKey,
          dryRun: parsed.data.dryRun === true,
          ...(parsed.data.confirmEnvUpdate === true ? { confirmEnvUpdate: true } : {}),
        });
        if (result.ok && !result.value.dryRun) {
          console.error(`warning: update ZTAB_MASTER_KEY to the new key before restart; new kid ${result.value.kid}`);
        }
        emit(
          result,
          json,
          (value) =>
            table([
              ['dryRun', String(value.dryRun)],
              ['kid', value.kid],
              ['total', String(value.counts.total)],
            ]),
        );
      });
    });

  const poolCommand = program.command('pool').description('secret pool commands');

  poolCommand
    .command('create')
    .description('create a secret pool')
    .argument('<name>', 'pool name')
    .option('--description <text>', 'owner description')
    .action(async (name: string, opts: unknown) => {
      const json = globals().json;
      await withClient(json, 'poolCreate', async (api) => {
        const parsed = z.object({ description: z.string().optional() }).safeParse(opts);
        if (!parsed.success) {
          emit(err(validation('Invalid pool options', parsed.error.issues)), json, () => '');
          return;
        }
        const result = await api.secretPoolCreate({ name, ...(parsed.data.description === undefined ? {} : { description: parsed.data.description }) });
        emit(result, json, (value) => table([['id', value.id], ['pool', value.name]]));
      });
    });

  poolCommand
    .command('list')
    .description('list secret pools')
    .action(async () => {
      const json = globals().json;
      await withClient(json, 'poolList', async (api) => {
        const result = await api.secretPoolsList();
        emit(result, json, (value) =>
          value.length === 0 ? 'No secret pools.' : table(value.map((pool) => [pool.name, `${String(pool.secretCount)} secrets  ${pool.description}`])),
        );
      });
    });

  poolCommand
    .command('delete')
    .description('delete an empty secret pool')
    .argument('<name>', 'pool name')
    .action(async (name: string) => {
      const json = globals().json;
      await withClient(json, 'poolDelete', async (api) => {
        const pool = await resolvePool(api, name);
        if (!pool.ok) {
          emit(pool, json, () => '');
          return;
        }
        const result = await api.secretPoolDelete(pool.value.id);
        emit(result, json, (value) => table([['deleted', value.pool.name]]));
      });
    });

  const secretCommand = program.command('secret').description('secret commands; values are never printed or read back');

  secretCommand
    .command('create')
    .description('store a secret from stdin or a 0600 file')
    .argument('<ref>', '<pool>/<name>')
    .requiredOption('--value-file <path>', 'value file (mode 0600, owned by you) or - for stdin')
    .requiredOption('--placement <spec>', 'header:<Name>:bearer|token|raw|prefix=<text>, query:<name>, basic, json:<key>[.<key>]…, cookie:<name>')
    .requiredOption('--host <host[:port]>', 'allowlisted host (repeatable)', collect, [])
    .option('--allow-http <host>', 'opt a --host into plain http (repeatable)', collect, [])
    .option('--allow-header <Name>', 'admit an extra agent request header (repeatable)', collect, [])
    .option('--approval <policy>', 'batch or auto')
    .option('--calls-per-minute <n>', 'per-secret minute bucket')
    .option('--calls-per-day <n>', 'per-secret day bucket')
    .option('--grace <duration>', 'grace window after rotation, e.g. 0, 90s, 30m, 1h, 2d')
    .option('--description <text>', 'owner description')
    .action(async (ref: string, opts: unknown) => {
      const json = globals().json;
      await withClient(json, 'secretCreate', async (api) => {
        const parsed = z
          .object({
            valueFile: z.string().min(1),
            placement: z.string(),
            host: z.string().array().min(1),
            allowHttp: z.string().array(),
            allowHeader: z.string().array(),
            approval: z.enum(['batch', 'auto']).optional(),
            callsPerMinute: z.string().optional(),
            callsPerDay: z.string().optional(),
            grace: z.string().optional(),
            description: z.string().optional(),
          })
          .safeParse(opts);
        if (!parsed.success) {
          emit(err(validation('Invalid secret create options', parsed.error.issues)), json, () => '');
          return;
        }
        const request = secretCreateRequest(ref, parsed.data);
        if (!request.ok) {
          emit(request, json, () => '');
          return;
        }
        const value = await readSecretValue(parsed.data.valueFile, request.value.binding.placement, currentUid());
        if (!value.ok) {
          emit(value, json, () => '');
          return;
        }
        const pool = await resolvePool(api, request.value.pool);
        if (!pool.ok) {
          emit(pool, json, () => '');
          return;
        }
        const result = await api.secretCreate({ poolId: pool.value.id, name: request.value.name, value: value.value, ...request.value.binding });
        emit(result, json, secretWithWarningsHuman);
      });
    });

  secretCommand
    .command('list')
    .description('list secret metadata')
    .option('--pool <name>', 'only secrets of this pool')
    .action(async (opts: unknown) => {
      const json = globals().json;
      await withClient(json, 'secretList', async (api) => {
        const parsed = z.object({ pool: z.string().optional() }).safeParse(opts);
        if (!parsed.success) {
          emit(err(validation('Invalid secret list options', parsed.error.issues)), json, () => '');
          return;
        }
        const listed = await api.secretsList();
        const result = listed.ok ? ok(listed.value.filter((secret) => parsed.data.pool === undefined || secret.pool === parsed.data.pool)) : listed;
        emit(result, json, (value) => (value.length === 0 ? 'No secrets.' : value.map(secretSummary).join('\n')));
      });
    });

  secretCommand
    .command('show')
    .description('show secret metadata and versions, never the value')
    .argument('<ref>', '<pool>/<name>')
    .option('--usage', 'include recent calls, credentials able to use it and bucket state', false)
    .action(async (ref: string, opts: unknown) => {
      const json = globals().json;
      await withClient(json, 'secretShow', async (api) => {
        const parsed = z.object({ usage: z.boolean().optional() }).safeParse(opts);
        if (!parsed.success) {
          emit(err(validation('Invalid secret show options', parsed.error.issues)), json, () => '');
          return;
        }
        const secret = await resolveSecret(api, ref);
        if (!secret.ok) {
          emit(secret, json, () => '');
          return;
        }
        const detail = await api.secretGet(secret.value.id);
        if (!detail.ok || parsed.data.usage !== true) {
          emit(detail, json, (value) => table(secretDetailRows(value)));
          return;
        }
        const usage = await api.secretUsage(secret.value.id);
        emit(usage.ok ? ok({ secret: detail.value, usage: usage.value }) : usage, json, (value) =>
          table([
            ...secretDetailRows(value.secret),
            ['calls', String(value.usage.records.length)],
            ['credentials', value.usage.credentials.length === 0 ? '—' : value.usage.credentials.map((credential) => credential.name).join(' ')],
            ['minuteBucket', `${String(value.usage.buckets.callsPerMinute.used)}/${String(value.usage.buckets.callsPerMinute.limit)}`],
            ['dayBucket', `${String(value.usage.buckets.callsPerDay.used)}/${String(value.usage.buckets.callsPerDay.limit)}`],
          ]),
        );
      });
    });

  secretCommand
    .command('set')
    .description('change a secret binding or its release mode')
    .argument('<ref>', '<pool>/<name>')
    .option('--add-host <host[:port]>', 'allow another host (repeatable)', collect, [])
    .option('--remove-host <host[:port]>', 'remove an allowed host (repeatable)', collect, [])
    .option('--allow-header <Name>', 'admit an extra agent request header (repeatable)', collect, [])
    .option('--disallow-header <Name>', 'stop admitting an extra agent request header (repeatable)', collect, [])
    .option('--placement <spec>', 'new placement')
    .option('--approval <policy>', 'batch or auto')
    .option('--calls-per-minute <n>', 'per-secret minute bucket')
    .option('--calls-per-day <n>', 'per-secret day bucket')
    .option('--grace <duration>', 'grace window after rotation')
    .option('--move-to <pool>', 'move the secret to another pool')
    .option('--release <mode>', 'off, approval or lease: whether granted devices may obtain the value; set on its own')
    .action(async (ref: string, opts: unknown) => {
      const json = globals().json;
      await withClient(json, 'secretSet', async (api) => {
        const parsed = z
          .object({
            addHost: z.string().array(),
            removeHost: z.string().array(),
            allowHeader: z.string().array(),
            disallowHeader: z.string().array(),
            placement: z.string().optional(),
            approval: z.enum(['batch', 'auto']).optional(),
            callsPerMinute: z.string().optional(),
            callsPerDay: z.string().optional(),
            grace: z.string().optional(),
            moveTo: z.string().optional(),
            release: z.enum(['off', 'approval', 'lease']).optional(),
          })
          .safeParse(opts);
        if (!parsed.success) {
          emit(err(validation('Invalid secret set options', parsed.error.issues)), json, () => '');
          return;
        }
        const secret = await resolveSecret(api, ref);
        if (!secret.ok) {
          emit(secret, json, () => '');
          return;
        }
        const patch = await secretPatchFrom(api, secret.value, parsed.data);
        if (!patch.ok) {
          emit(patch, json, () => '');
          return;
        }
        const result = await api.secretUpdate(secret.value.id, patch.value);
        emit(result, json, secretWithWarningsHuman);
      });
    });

  secretCommand
    .command('rotate')
    .description('store a new secret version from stdin or a 0600 file')
    .argument('<ref>', '<pool>/<name>')
    .requiredOption('--value-file <path>', 'value file (mode 0600, owned by you) or - for stdin')
    .option('--grace <duration>', 'grace window for the superseded version')
    .action(async (ref: string, opts: unknown) => {
      const json = globals().json;
      await withClient(json, 'secretRotate', async (api) => {
        const parsed = z.object({ valueFile: z.string().min(1), grace: z.string().optional() }).safeParse(opts);
        if (!parsed.success) {
          emit(err(validation('Invalid secret rotate options', parsed.error.issues)), json, () => '');
          return;
        }
        const grace = optionalResult(parsed.data.grace, parseGrace, (graceSeconds) => ({ graceSeconds }));
        if (!grace.ok) {
          emit(grace, json, () => '');
          return;
        }
        const secret = await resolveSecret(api, ref);
        if (!secret.ok) {
          emit(secret, json, () => '');
          return;
        }
        const value = await readSecretValue(parsed.data.valueFile, secret.value.placement, currentUid());
        if (!value.ok) {
          emit(value, json, () => '');
          return;
        }
        const result = await api.secretRotate(secret.value.id, { value: value.value, ...grace.value });
        emit(result, json, (output) => table(secretDetailRows(output.secret)));
      });
    });

  secretCommand
    .command('probe')
    .description('make a harmless GET or HEAD call with the secret; the response comes back scrubbed')
    .argument('<ref>', '<pool>/<name>')
    .requiredOption('--path <path>', 'request path on the allowlisted host')
    .option('--method <method>', 'GET or HEAD', 'GET')
    .option('--host <host>', 'allowlisted host to call (default: the first host rule)')
    .action(async (ref: string, opts: unknown) => {
      const json = globals().json;
      await withClient(json, 'secretProbe', async (api) => {
        const parsed = z
          .object({ path: z.string().min(1), method: z.enum(['GET', 'HEAD']), host: z.string().min(1).optional() })
          .safeParse(opts);
        if (!parsed.success) {
          emit(err(validation('Invalid secret probe options', parsed.error.issues)), json, () => '');
          return;
        }
        const secret = await resolveSecret(api, ref);
        if (!secret.ok) {
          emit(secret, json, () => '');
          return;
        }
        const result = await api.secretProbe(secret.value.id, {
          method: parsed.data.method,
          path: parsed.data.path,
          ...(parsed.data.host === undefined ? {} : { host: parsed.data.host }),
        });
        emit(result, json, secretProbeHuman);
      });
    });

  for (const [name, command, description] of [
    ['rollback', 'secretRollback', 'restore the previous version within its grace window'],
    ['revoke', 'secretRevoke', 'destroy every version; the token stays valid at the provider until revoked there'],
  ] as const) {
    secretCommand
      .command(name)
      .description(description)
      .argument('<ref>', '<pool>/<name>')
      .action(async (ref: string) => {
        const json = globals().json;
        await withClient(json, command, async (api) => {
          const secret = await resolveSecret(api, ref);
          if (!secret.ok) {
            emit(secret, json, () => '');
            return;
          }
          const result = command === 'secretRollback' ? await api.secretRollback(secret.value.id) : await api.secretRevoke(secret.value.id);
          if (result.ok && command === 'secretRevoke') {
            console.error('warning: the token stays valid at the provider until you revoke it there');
          }
          emit(result, json, (output) => table(secretDetailRows(output.secret)));
        });
      });
  }

  const secretsCommand = program.command('secrets').description('agent view of the secrets this credential may use');

  secretsCommand
    .command('available')
    .description('list the secrets this credential may call with, their placement, hosts, approval policy and whether a call by this credential runs by itself, waits for the owner or is refused')
    .action(async () => {
      const json = globals().json;
      await withClient(json, 'secretsAvailable', async (api) => {
        const result = await api.secretsAvailable();
        emit(result.ok ? ok(result.value.map(withEffectiveApproval)) : result, json, (value) =>
          value.length === 0 ? 'No secrets available.' : value.map(availableSecretSummary).join('\n'),
        );
      });
    });

  program
    .command('call')
    .description('call a third-party API through a stored secret; without --project a one-item project is created and submitted')
    .argument('<ref>', '<pool>/<name>')
    .argument('<method>', 'GET, HEAD, POST, PUT, PATCH or DELETE')
    .argument('<url>', 'https:// or http:// URL on a host the secret allows; no user information, no fragment')
    .option('--header <header>', "agent header as 'Name: value'", collect, [])
    .option('--json-body <file>', 'JSON body file, or - for stdin')
    .option('--text-body <file>', 'text body file, or - for stdin')
    .option('--content-type <type>', 'media type of the --text-body')
    .option('--form <field>', 'form field as name=value', collect, [])
    .option('--project <id>', 'propose into this draft project instead of creating and submitting one')
    .option('--client-ref <ref>', 'idempotency key')
    .option('--note <text>', "why the call is needed, at most 2000 characters; the owner sees it as the project's untrusted note")
    .option('--wait', 'wait until the call has run, live over the event stream or by polling', false)
    .option('--wait-timeout <s>', 'seconds to wait before giving up', '30')
    .option('--fail-http', 'exit 25 when the upstream status is 400 or above', false)
    .action(async (ref: string, method: string, url: string, opts: unknown) => {
      const json = globals().json;
      await withClient(json, 'call', async (api) => {
        const parsed = callOptionsSchema.safeParse(opts);
        if (!parsed.success) {
          emit(err(validation('Invalid call options', parsed.error.issues)), json, () => '');
          return;
        }
        const input = await callRequestInput(ref, method, url, parsed.data);
        if (!input.ok) {
          emit(input, json, () => '');
          return;
        }
        const result = await runCall(
          api,
          input.value.input,
          {
            destination: input.value.destination,
            ref,
            project: parsed.data.project,
            clientRef: parsed.data.clientRef,
            note: parsed.data.note,
            wait: parsed.data.wait,
            waitTimeoutSeconds: parsed.data.waitTimeout,
            failHttp: parsed.data.failHttp,
          },
          {
            waitForProject: projectWait('agent'),
            notice: (line) => {
              console.error(line);
            },
          },
        );
        emit(result, json, callHuman);
      });
    });

  const websocket = program.command('ws').description('Home Assistant WebSocket sessions through the bridge');
  const wsNotice = (line: string): void => { console.error(line); };
  websocket.command('proxy')
    .requiredOption('--secret <ref>', '<pool>/<name>')
    .option('--listen <address>', 'loopback host and port', '127.0.0.1:0')
    .option('--origin <origin>', 'granted upstream ws:// or wss:// origin')
    .option('--path <path>', 'granted upstream WebSocket path')
    .option('--allow-origin <origin>', 'allow one exact trusted browser origin for the local proxy')
    .action(async (raw: unknown) => {
      const json = globals().json;
      await withClient(json, 'websocket', async (api, resolved) => {
        const { tokenFile } = resolved;
        const currentApi = tokenFile === undefined ? undefined : async (): Promise<Result<{ api: ApiClient; credential: string }, AppError>> => {
          const token = await rereadTokenFile(tokenFile);
          return token.ok ? ok({ api: client(resolved, token.value), credential: token.value }) : token;
        };
        const controller = new AbortController();
        const stop = (): void => { controller.abort(); };
        process.once('SIGINT', stop);
        process.once('SIGTERM', stop);
        controller.signal.addEventListener('abort', () => {
          process.off('SIGINT', stop);
          process.off('SIGTERM', stop);
        }, { once: true });
        const result = await proxyWebsocket(api, raw, projectWait('agent'), wsNotice, controller.signal, currentApi);
        if (!result.ok) stop();
        emit(result, json, ({ url }) => url);
      });
    });
  websocket.command('send')
    .requiredOption('--secret <ref>', '<pool>/<name>')
    .requiredOption('--message <json>', 'Home Assistant JSON command object with an integer id')
    .option('--origin <origin>', 'granted upstream ws:// or wss:// origin')
    .option('--path <path>', 'granted upstream WebSocket path')
    .option('--count <n>', 'number of replies', '1')
    .option('--timeout <s>', 'seconds to wait for replies', '30')
    .action(async (raw: unknown) => {
      const json = globals().json;
      await withClient(json, 'websocket', async (api) => {
        const result = await sendWebsocket(api, raw, projectWait('agent'), wsNotice, (line) => { console.log(line); });
        if (!result.ok) emit(result, json, () => '');
      });
    });

  program
    .command('events')
    .description('print the status events of this credential, or of every project and release with --as-owner, one JSON line per frame until the stream ends or Ctrl-C')
    .action(async () => {
      const json = globals().json;
      await withClient(json, 'events', async (api) => {
        const signals = options.release?.signals ?? process;
        const abort = new AbortController();
        const stop = (): void => {
          abort.abort();
        };
        signals.on('SIGINT', stop);
        try {
          const followed = await followEvents(eventsOf(api, currentActor === 'owner' ? 'owner' : 'agent'), abort.signal, (line) => {
            console.log(line);
          });
          if (!followed.ok) emit(followed, json, () => '');
        } finally {
          signals.off('SIGINT', stop);
        }
      });
    });

  const releaseCommand = program.command('release').description('secret release: command profiles and grants to device credentials');
  const releaseProfileCommand = releaseCommand.command('profile').description('owner command profiles: which secret goes where, for which command');

  const withCommandOptions = (command: Command): Command =>
    command
      .option('--exec <path>', 'absolute path of the executable a child target starts')
      .option('--sha256 <hex>', 'pin the executable content (set: none removes the pin)')
      .option('--args-json <array>', 'fixed leading arguments as a JSON array of strings')
      .option('--free-args <policy>', 'none or any: whether the device may append arguments')
      .option('--max-run <duration>', 'stop the child after it, e.g. 90s, 30m, 1h (set: none removes it)')
      .option('--description <text>', 'owner description shown to the granted agents');

  withCommandOptions(
    releaseProfileCommand
      .command('create')
      .description('create a command profile for one secret')
      .argument('<name>', 'profile name')
      .requiredOption('--secret <ref>', '<pool>/<name>')
      .requiredOption(
        '--target <spec>',
        'env:<NAME>, stdin, stdin:no-newline, file:<NAME>, arg, kubectl-exec-credential[:<duration>], git-credential:<host>[:<username>] or stdout',
      )
      .option('--acknowledge-argv', 'accept that the arg target shows the value in the process list', false),
  ).action(async (name: string, opts: unknown) => {
    const json = globals().json;
    await withClient(json, 'releaseProfileCreate', async (api) => {
      const parsed = releaseCommandOptionsSchema.extend({ secret: z.string().min(1), target: z.string(), acknowledgeArgv: z.boolean() }).safeParse(opts);
      if (!parsed.success) {
        emit(err(validation('Invalid release profile options', parsed.error.issues)), json, () => '');
        return;
      }
      const secret = await resolveSecret(api, parsed.data.secret);
      if (!secret.ok) {
        emit(secret, json, () => '');
        return;
      }
      const request = releaseProfileCreateRequest(name, secret.value.id, parsed.data);
      emit(request.ok ? await api.releaseProfileCreate(request.value) : request, json, releaseProfileHuman);
    });
  });

  releaseProfileCommand
    .command('list')
    .description('list command profiles with their grants')
    .action(async () => {
      const json = globals().json;
      await withClient(json, 'releaseProfileList', async (api) => {
        const result = await api.releaseProfilesList();
        emit(result, json, (value) => (value.length === 0 ? 'No release profiles.' : value.map(releaseProfileSummary).join('\n')));
      });
    });

  releaseProfileCommand
    .command('show')
    .description('show a command profile, its grants and recent releases')
    .argument('<name>', 'profile name')
    .action(async (name: string) => {
      const json = globals().json;
      await withClient(json, 'releaseProfileShow', async (api) => {
        const profile = await resolveReleaseProfile(api, name);
        const result = profile.ok ? await api.releaseProfileGet(profile.value.id) : profile;
        emit(result, json, (value) => table([...releaseProfileRows(value.profile), ['releases', String(value.releases.length)]]));
      });
    });

  withCommandOptions(
    releaseProfileCommand
      .command('set')
      .description('change a profile target, command or acknowledgement; bumps configVersion and ends its leases')
      .argument('<name>', 'profile name')
      .option('--target <spec>', 'new target, same grammar as create')
      .option('--acknowledge-argv', 'accept that the arg target shows the value in the process list'),
  ).action(async (name: string, opts: unknown) => {
    const json = globals().json;
    await withClient(json, 'releaseProfileSet', async (api) => {
      const parsed = releaseCommandOptionsSchema.extend({ target: z.string().optional(), acknowledgeArgv: z.boolean().optional() }).safeParse(opts);
      if (!parsed.success) {
        emit(err(validation('Invalid release profile options', parsed.error.issues)), json, () => '');
        return;
      }
      const profile = await resolveReleaseProfile(api, name);
      if (!profile.ok) {
        emit(profile, json, () => '');
        return;
      }
      const patch = releaseProfilePatch(profile.value, parsed.data);
      emit(patch.ok ? await api.releaseProfileUpdate(profile.value.id, patch.value) : patch, json, releaseProfileHuman);
    });
  });

  releaseProfileCommand
    .command('delete')
    .description('delete a command profile; removes its grants and ends its leases')
    .argument('<name>', 'profile name')
    .action(async (name: string) => {
      const json = globals().json;
      await withClient(json, 'releaseProfileDelete', async (api) => {
        const profile = await resolveReleaseProfile(api, name);
        emit(profile.ok ? await api.releaseProfileDelete(profile.value.id) : profile, json, releaseProfileHuman);
      });
    });

  releaseCommand
    .command('grant')
    .description('grant a profile to a connection-less device credential, or change the grant')
    .argument('<profile>', 'profile name')
    .requiredOption('--cred <name>', 'credential name or id')
    .requiredOption('--mode <mode>', 'approval or lease')
    .option('--lease <duration>', 'lease length for a lease grant, e.g. 1h')
    .option('--per-day <n>', 'releases per day (default ZTAB_RELEASE_DEFAULT_PER_DAY)')
    .action(async (profileName: string, opts: unknown) => {
      const json = globals().json;
      await withClient(json, 'releaseGrant', async (api) => {
        const parsed = z
          .object({ cred: z.string().min(1), mode: z.enum(['approval', 'lease']), lease: z.string().optional(), perDay: z.string().optional() })
          .safeParse(opts);
        if (!parsed.success) {
          emit(err(validation('Invalid release grant options', parsed.error.issues)), json, () => '');
          return;
        }
        const lease = optionalResult(parsed.data.lease, (spec) => parseDuration('--lease', spec), (leaseSeconds) => ({ leaseSeconds }));
        const perDay = optionalResult(parsed.data.perDay, (spec) => parseCount('--per-day', spec), (releasesPerDay) => ({ releasesPerDay }));
        if (!lease.ok || !perDay.ok) {
          emit(lease.ok ? perDay : lease, json, () => '');
          return;
        }
        const profile = await resolveReleaseProfile(api, profileName);
        const credential = profile.ok ? await resolveActiveCredential(api, parsed.data.cred) : profile;
        if (!profile.ok || !credential.ok) {
          emit(credential, json, () => '');
          return;
        }
        const result = await api.releaseGrantPut(profile.value.id, credential.value.id, { mode: parsed.data.mode, ...lease.value, ...perDay.value });
        emit(result, json, releaseGrantHuman);
      });
    });

  releaseCommand
    .command('ungrant')
    .description('remove the grant of a profile to a credential; ends its lease')
    .argument('<profile>', 'profile name')
    .requiredOption('--cred <name>', 'credential name or id')
    .action(async (profileName: string, opts: unknown) => {
      const json = globals().json;
      await withClient(json, 'releaseUngrant', async (api) => {
        const parsed = z.object({ cred: z.string().min(1) }).safeParse(opts);
        if (!parsed.success) {
          emit(err(validation('Invalid release ungrant options', parsed.error.issues)), json, () => '');
          return;
        }
        const profile = await resolveReleaseProfile(api, profileName);
        if (!profile.ok) {
          emit(profile, json, () => '');
          return;
        }
        const grant = grantedCredentialOf(profile.value, parsed.data.cred);
        emit(grant.ok ? await api.releaseGrantDelete(profile.value.id, grant.value.credentialId) : grant, json, releaseGrantHuman);
      });
    });

  releaseCommand
    .command('pending')
    .description('list releases waiting for the owner approval; on a terminal each with its full binding and hash')
    .action(async () => {
      const json = globals().json;
      await withClient(json, 'releasePending', async (api) => {
        const listed = await api.releasesList({ status: 'pending' });
        if (json || !listed.ok) {
          emit(listed, json, releaseListHuman);
          return;
        }
        const details: ReleaseDetailOutput[] = [];
        for (const entry of listed.value) {
          const detail = await api.releaseGet(entry.id);
          if (!detail.ok) {
            emit(detail, json, () => '');
            return;
          }
          details.push(detail.value);
        }
        emit(ok(details), json, pendingReleasesHuman);
      });
    });

  const uuidRef = (ref: string): string | null => (z.uuid().safeParse(ref).success ? ref : null);

  releaseCommand
    .command('history')
    .description('list releases, newest first')
    .option('--profile <name>', 'only releases of this profile (name or id)')
    .option('--cred <name>', 'only releases of this credential (name or id)')
    .action(async (opts: unknown) => {
      const json = globals().json;
      await withClient(json, 'releaseHistory', async (api) => {
        const parsed = z.object({ profile: z.string().min(1).optional(), cred: z.string().min(1).optional() }).safeParse(opts);
        if (!parsed.success) {
          emit(err(validation('Invalid release history options', parsed.error.issues)), json, () => '');
          return;
        }
        const { profile: profileRef, cred } = parsed.data;
        const profile = profileRef === undefined ? ok(undefined) : (uuidRef(profileRef) === null ? await resolveReleaseProfile(api, profileRef) : ok({ id: profileRef }));
        const credential = cred === undefined ? ok(undefined) : (uuidRef(cred) === null ? await resolveActiveCredential(api, cred) : ok({ id: cred }));
        if (!profile.ok || !credential.ok) {
          emit(profile.ok ? credential : profile, json, () => '');
          return;
        }
        emit(await api.releasesList({ profile: profile.value?.id, credential: credential.value?.id }), json, releaseListHuman);
      });
    });

  releaseCommand
    .command('approve')
    .description('approve a pending release: with --hash of the binding ztab release pending showed, or on a terminal after rendering the binding and a y/N confirmation; a lease grant opens its lease unless --no-lease')
    .argument('<id>', 'release id')
    .option('--hash <bindingHash>', 'the bindingHash of the binding you reviewed; the bridge refuses the approval when the release no longer matches it')
    .option('--no-lease', 'approve this release only, without opening the lease of a lease grant')
    .action(async (id: string, opts: unknown) => {
      const json = globals().json;
      const parsed = z.object({ hash: z.string().optional(), lease: z.boolean().optional() }).safeParse(opts);
      if (!parsed.success) {
        emit(err(validation('Invalid release approve options', parsed.error.issues)), json, () => '');
        return;
      }
      await withClient(json, 'releaseApprove', async (api) => {
        const input = { releaseId: id, hash: parsed.data.hash, noLease: parsed.data.lease === false, json };
        emit(await approveReleaseFromCli(api, input, options.approval ?? terminalApprovalIo()), json, releaseApprovalText);
      });
    });

  releaseCommand
    .command('reject')
    .description('reject a pending release')
    .argument('<id>', 'release id')
    .action(async (id: string) => {
      const json = globals().json;
      await withClient(json, 'releaseReject', async (api) => {
        emit(await api.releaseReject(id), json, releaseSummary);
      });
    });

  releaseCommand
    .command('lease')
    .description('leases of release grants')
    .command('end')
    .description('end the lease of a grant now')
    .argument('<profile>', 'profile name')
    .requiredOption('--cred <name>', 'credential name or id')
    .action(async (profileName: string, opts: unknown) => {
      const json = globals().json;
      await withClient(json, 'releaseLeaseEnd', async (api) => {
        const parsed = z.object({ cred: z.string().min(1) }).safeParse(opts);
        if (!parsed.success) {
          emit(err(validation('Invalid release lease options', parsed.error.issues)), json, () => '');
          return;
        }
        const profile = await resolveReleaseProfile(api, profileName);
        if (!profile.ok) {
          emit(profile, json, () => '');
          return;
        }
        const grant = grantedCredentialOf(profile.value, parsed.data.cred);
        emit(grant.ok ? await api.releaseGrantEndLease(profile.value.id, grant.value.credentialId) : grant, json, releaseGrantHuman);
      });
    });

  releaseCommand
    .command('list')
    .description('device: the command profiles granted to this credential')
    .action(async () => {
      const json = globals().json;
      await withClient(json, 'releaseList', async (api) => {
        emit(await api.registryReleases(), json, (value) =>
          value.length === 0 ? 'No release profiles are granted to this credential.' : value.map(releaseAgentSummary).join('\n'),
        );
      });
    });

  releaseCommand
    .command('run')
    .description('device: run the command of a profile with the secret where the owner put it; waits for the owner approval, exits with the command exit code')
    .argument('<profile>', 'profile name')
    .argument('[freeArgs...]', 'arguments appended after the fixed ones, given after --')
    .option('--wait-timeout <s>', 'seconds to wait for the owner approval', '300')
    .exitOverride((error) => {
      envelopeStream = 'stderr';
      throw error;
    })
    .action(async (profileName: string, freeArgs: string[], opts: unknown) => {
      envelopeStream = 'stderr';
      const json = globals().json;
      await withClient(json, 'releaseRun', async (api, resolved) => {
        const parsed = z.object({ waitTimeout: z.coerce.number().int().min(0).max(86_400) }).safeParse(opts);
        if (!parsed.success) {
          emit(err(validation('Invalid release run options', parsed.error.issues)), json, () => '');
          return;
        }
        const result = await runRelease(
          api,
          { server: resolved.server, profile: profileName, freeArgs, waitTimeoutSeconds: parsed.data.waitTimeout },
          {
            signals: options.release?.signals ?? process,
            pollMs: options.release?.pollMs ?? 1000,
            msPerSecond: options.liveWait?.msPerSecond,
            killGraceMs: options.release?.killGraceMs ?? 5000,
            env: options.env ?? process.env,
            notice: (line) => {
              console.error(line);
            },
          },
        );
        if (result.ok) process.exitCode = result.value;
        else emit(result, json, () => '');
      });
    });

  const helperIo = (): ReleaseHelperIo => ({
    signals: options.release?.signals ?? process,
    pollMs: options.release?.pollMs ?? 1000,
    msPerSecond: options.liveWait?.msPerSecond,
    env: options.env ?? process.env,
    now: options.release?.now ?? Date.now,
    write: (text) => {
      process.stdout.write(text);
    },
    stdin: options.release?.stdin ?? process.stdin,
    notice: (line) => {
      console.error(line);
    },
  });

  const runHelper = async (
    command: CommandKey,
    label: string,
    release: (api: ApiClient, input: ReleaseHelperInput, io: ReleaseHelperIo) => Promise<Result<void, AppError>>,
    profileName: string,
    opts: unknown,
  ): Promise<void> => {
    const json = globals().json;
    await withClient(json, command, async (api, resolved) => {
      const parsed = z.object({ waitTimeout: z.coerce.number().int().min(0).max(86_400) }).safeParse(opts);
      if (!parsed.success) {
        emit(err(validation(`Invalid release ${label} options`, parsed.error.issues)), json, () => '');
        return;
      }
      const result = await release(api, { server: resolved.server, profile: profileName, waitTimeoutSeconds: parsed.data.waitTimeout }, helperIo());
      if (result.ok) process.exitCode = 0;
      else emit(result, json, () => '');
    });
  };

  const helperCommand = (name: string, description: string): Command =>
    releaseCommand
      .command(name)
      .description(description)
      .argument('<profile>', 'profile name')
      .option('--wait-timeout <s>', 'seconds to wait for the owner approval', '300')
      .exitOverride((error) => {
        envelopeStream = 'stderr';
        throw error;
      })
      .hook('preAction', () => {
        envelopeStream = 'stderr';
      });

  helperCommand('exec-credential', 'device: kubectl exec credential plugin; prints an ExecCredential of client.authentication.k8s.io/v1 after the owner approval').action(
    async (profileName: string, opts: unknown) => {
      await runHelper('releaseExecCredential', 'exec-credential', releaseExecCredential, profileName, opts);
    },
  );

  helperCommand('git-credential', 'device: git credential helper; answers get for the https host of the profile, store and erase do nothing')
    .argument('<operation>', 'get, store or erase, as git passes it')
    .action(async (profileName: string, operation: string, opts: unknown) => {
      if (operation === 'get') await runHelper('releaseGitCredential', 'git-credential', releaseGitCredential, profileName, opts);
      else process.exitCode = 0;
    });

  helperCommand('print', 'device: print the value of a stdout profile after the owner approval').action(async (profileName: string, opts: unknown) => {
    await runHelper('releasePrint', 'print', releasePrint, profileName, opts);
  });

  releaseCommand
    .command('status')
    .description('device: show one release of this credential')
    .argument('<id>', 'release id')
    .action(async (id: string) => {
      const json = globals().json;
      await withClient(json, 'releaseStatus', async (api) => {
        emit(await api.releaseStatus(id), json, (value) => table(releaseStatusRows(value)));
      });
    });

  return program;
};

export const runCli = async (
  argv: readonly string[],
  options: RunCliOptions = {},
): Promise<void> => {
  const program = buildProgram(options);
  envelopeStream = 'stdout';
  try {
    await program.parseAsync([...argv]);
  } catch (error) {
    if (error instanceof CommanderError) {
      if (isHelpOrVersion(error)) return;
      emit(err(commanderInvocationError(error, program)), program.opts<{ json: boolean }>().json, () => '');
      return;
    }
    throw error;
  }
};

export interface CliSurface {
  globalOptions: readonly { flag: string; takesValue: boolean }[];
  commands: readonly string[];
}

const leafCommandPaths = (command: Command, prefix: readonly string[]): readonly string[] =>
  command.commands.length === 0
    ? [[...prefix, command.name()].join(' ')]
    : command.commands.flatMap((child) => leafCommandPaths(child, [...prefix, command.name()]));

export const cliSurface = (): CliSurface => {
  const program = buildProgram({});
  return {
    globalOptions: program.options.flatMap((option) =>
      option.long === undefined ? [] : [{ flag: option.long, takesValue: option.required || option.optional }],
    ),
    commands: program.commands.flatMap((command) => leafCommandPaths(command, [])),
  };
};
