import { createHash, createHmac } from 'node:crypto';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { createServer, request as httpRequest, type IncomingHttpHeaders, type Server } from 'node:http';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import type { ChildProcess } from 'node:child_process';

import { z } from 'zod';

import {
  backupCreateOutputSchema,
  backupListOutputSchema,
  CLI_BUNDLE_FILE,
  cliBundleManifestSchema,
  healthOutputSchema,
  credentialIssueOutputSchema,
  credentialRevokeOutputSchema,
  credentialsListOutputSchema,
  NOTIFICATION_HEADERS,
  notificationPayloadSchema,
  notificationTestOutputSchema,
  type NotificationPayload,
  projectApproveOutputSchema,
  projectCreateOutputSchema,
  projectGetOutputSchema,
  projectOperationProposeOutputSchema,
  projectPreviewOutputSchema,
  projectSubmitOutputSchema,
  projectUndoOutputSchema,
  readOperationOutputSchema,
  registryReleasesOutputSchema,
  releaseGrantOutputSchema,
  releaseProfileChangeOutputSchema,
  releaseProfileGetOutputSchema,
  releaseProfilesListOutputSchema,
  releaseCollectOutputSchema,
  releaseDetailOutputSchema,
  releasePublicSchema,
  releasesListOutputSchema,
  secretCreateOutputSchema,
  secretPoolPublicSchema,
  secretProbeOutputSchema,
  secretPublicSchema,
  secretRevokeOutputSchema,
  secretRotateOutputSchema,
  secretUpdateOutputSchema,
  streamEventSchema,
  type StreamEvent,
} from '#core/contract/index.js';

import {
  assert,
  bootServer,
  ephemeralPort,
  fail,
  killServer,
  run,
  runCliBundle,
  runZtab,
  runPnpm,
  redactSmokeDiagnostic,
  serverLogs,
  SmokeFailure,
  startZtab,
} from './server-harness.js';
import { exposedForms } from '../e2e/scrub-oracle.js';
import { armTrigger, fakeDriveStateFileFor, readItem, seedTree, type FakeDriveFile } from './fake-drive-state.js';

const healthDataSchema = healthOutputSchema.extend({ database: z.literal('up') });
const ownerIdentitySchema = z.looseObject({ ownerAuth: z.enum(['not_initialised', 'initialised']) });

const operationsCatalogDataSchema = z.array(z.unknown());

const auditVerifyDataSchema = z.object({
  seq: z.number().int().nonnegative(),
  hash: z.string().min(1),
});

const doctorDataSchema = z.object({
  checks: z.object({
    id: z.string(),
    status: z.enum(['ok', 'warn', 'fail']),
    message: z.string(),
    remedy: z.string().optional(),
  }).array(),
  worst: z.enum(['ok', 'warn', 'fail']),
});

const envelopeSchema = z.discriminatedUnion('ok', [
  z.object({ ok: z.literal(true), data: z.unknown() }),
  z.object({
    ok: z.literal(false),
    error: z.object({ code: z.string(), message: z.string(), details: z.unknown().optional() }),
  }),
]);

const connectionSeedSchema = z.object({ connectionId: z.uuid(), driveConnectionId: z.uuid() });
const ownerInitCliDataSchema = z.object({
  path: z.string().min(1),
});

const invariantsSchema = z.object({
  unauthorizedExecutedWrites: z.string().array(),
  secretCallsWithoutTwoKeys: z.string().array(),
  executedSecretCalls: z.number().int().nonnegative(),
  googleCallAuditEvents: z.number().int().nonnegative(),
  httpCallAuditEvents: z.number().int().nonnegative(),
  releasesWithoutOwnerAct: z.string().array(),
  collectedReleases: z.number().int().nonnegative(),
  releaseCollectedAuditEvents: z.number().int().nonnegative(),
});

const secretCallResultSchema = z.looseObject({
  request: z.looseObject({ headers: z.record(z.string(), z.string()) }),
  response: z.looseObject({ status: z.number(), body: z.unknown(), scrubbed: z.number() }),
});
const pendingCallSchema = z.object({ status: z.literal('submitted'), awaiting: z.literal('owner'), projectId: z.uuid(), operationId: z.uuid() });
const executedCallSchema = z.object({ status: z.literal('executed'), projectId: z.uuid(), operationId: z.uuid(), result: secretCallResultSchema });
const operationShowSchema = z.looseObject({ status: z.string(), result: secretCallResultSchema.nullable() });

const messageResultSchema = z.object({
  id: z.string(),
  labelIds: z.string().array(),
});
const driveCreateResultSchema = z.object({ id: z.string() });

type Envelope = z.output<typeof envelopeSchema>;
type ProjectDetail = z.output<typeof projectGetOutputSchema>;

const parseEnvelope = (stdout: string, label: string): Envelope => {
  try {
    return envelopeSchema.parse(JSON.parse(stdout));
  } catch {
    return fail(`${label}: stdout was not one JSON envelope.\nstdout: ${redactSmokeDiagnostic(stdout)}`);
  }
};

const parseJson = <Schema extends z.ZodType>(stdout: string, schema: Schema, label: string): z.output<Schema> => {
  try {
    return schema.parse(JSON.parse(stdout));
  } catch {
    return fail(`${label}: stdout was not valid JSON.\nstdout: ${redactSmokeDiagnostic(stdout)}`);
  }
};

const exposesAny = (text: string, values: readonly string[]): boolean => exposedForms(text, values).length > 0;

const runOutput = (result: { stdout: string; stderr: string }): string =>
  `stdout: ${redactSmokeDiagnostic(result.stdout)}\nstderr: ${redactSmokeDiagnostic(result.stderr)}`;

const expectOkData = <Schema extends z.ZodType>(stdout: string, schema: Schema, label: string): z.output<Schema> => {
  const envelope = parseEnvelope(stdout, label);
  assert(envelope.ok, `${label}: expected an ok envelope, got ${envelope.ok ? 'ok' : envelope.error.code}.`);
  return schema.parse(envelope.data);
};

const assertErrorCode = (envelope: Envelope, code: string, label: string): void => {
  assert(!envelope.ok, `${label}: expected an error envelope, got ok.`);
  assert(envelope.error.code === code, `${label}: expected ${code}, got ${envelope.error.code}.`);
};

const assertErrorReason = (envelope: Envelope, reason: string, label: string): void => {
  assert(!envelope.ok, `${label}: expected an error envelope, got ok.`);
  const parsed = z.object({ reason: z.string() }).safeParse(envelope.error.details);
  assert(parsed.success, `${label}: expected error details with a reason.`);
  assert(parsed.data.reason === reason, `${label}: expected reason ${reason}, got ${parsed.data.reason}.`);
};

const stderrEnvelope = (text: string): string => {
  const start = text.search(/^\{/mu);
  return start === -1 ? '' : text.slice(start);
};

const releaseWaitingLine = /ztab: waiting for the owner to approve release ([0-9a-f-]{36})/u;
const projectWaitingLine = /ztab: waiting for the owner to approve project ([0-9a-f-]{36})/u;
const availableSecretsSchema = z.array(z.looseObject({ pool: z.string(), name: z.string(), effectiveApproval: z.string() }));

const streamFrames = (stdout: string, label: string): StreamEvent[] =>
  stdout
    .split('\n')
    .filter((line) => line.length > 0)
    .map((line) => parseJson(line, streamEventSchema, label));

const projectStatusesIn = (frames: readonly StreamEvent[], projectId: string): string[] =>
  frames.flatMap((frame) => (frame.name === 'project.status' && frame.data.projectId === projectId ? [frame.data.status] : []));

interface CountingProxy {
  url: string;
  requests: string[];
  close: () => Promise<void>;
}

const startCountingProxy = async (target: string): Promise<CountingProxy> => {
  const upstream = new URL(target);
  const requests: string[] = [];
  const proxy = createServer((incoming, outgoing) => {
    requests.push(`${incoming.method ?? ''} ${incoming.url ?? ''}`);
    const forwarded = httpRequest(
      { hostname: upstream.hostname, port: upstream.port, path: incoming.url, method: incoming.method, headers: { ...incoming.headers, host: upstream.host } },
      (answer) => {
        outgoing.writeHead(answer.statusCode ?? 502, answer.headers);
        answer.pipe(outgoing);
      },
    );
    forwarded.on('error', () => {
      outgoing.destroy();
    });
    outgoing.on('close', () => {
      forwarded.destroy();
    });
    incoming.pipe(forwarded);
  });
  const port = await ephemeralPort();
  await new Promise<void>((resolve) => {
    proxy.listen(port, '127.0.0.1', resolve);
  });
  return {
    url: `http://127.0.0.1:${String(port)}`,
    requests,
    close: () =>
      new Promise<void>((resolve) => {
        proxy.closeAllConnections();
        proxy.close(() => {
          resolve();
        });
      }),
  };
};

const projectReads = (proxy: CountingProxy, projectId: string): number =>
  proxy.requests.filter((entry) => entry === `GET /api/projects/${projectId}`).length;

const streamOpens = (proxy: CountingProxy): number => proxy.requests.filter((entry) => entry === 'GET /api/events').length;

const waitUntil = async (check: () => boolean, label: string): Promise<void> => {
  const deadline = Date.now() + 30_000;
  while (!check()) {
    assert(Date.now() < deadline, `${label}: timed out.`);
    await new Promise((resolve) => setTimeout(resolve, 50));
  }
};

const pause = (ms: number): Promise<void> => new Promise((resolve) => setTimeout(resolve, ms));

const recordedRunSchema = z.strictObject({ sha256: z.string(), length: z.number(), bridgeVariables: z.string().array() });

const recordingExecutable = (record: string): string =>
  [
    `#!${process.execPath}`,
    "const { createHash } = require('node:crypto');",
    "const { writeFileSync } = require('node:fs');",
    "const value = process.env.SMOKE_RELEASE_TOKEN ?? '';",
    `const bridgeVariables = Object.keys(process.env).filter((name) => ['ZTAB_TOKEN', 'ZTAB_TOKEN_FILE', 'ZTAB_OWNER_TOKEN_FILE'].includes(name));`,
    `writeFileSync(process.env.${record}, JSON.stringify({ sha256: createHash('sha256').update(value).digest('hex'), length: value.length, bridgeVariables }), { mode: 0o600 });`,
    '',
  ].join('\n');

const checkStatus = (checks: z.output<typeof doctorDataSchema>['checks'], id: string): string => {
  const check = checks.find((entry) => entry.id === id);
  assert(check !== undefined, `doctor: expected check ${id}.`);
  return check.status;
};

const runZtabOk = async <Schema extends z.ZodType>(
  baseUrl: string,
  args: readonly string[],
  env: NodeJS.ProcessEnv,
  schema: Schema,
  label: string,
): Promise<z.output<Schema>> => {
  const result = await runZtab(['--json', '--server', baseUrl, ...args], env);
  assert(
    result.code === 0,
    `${label}: expected exit 0, got ${String(result.code)}.\n${runOutput(result)}`,
  );
  return expectOkData(result.stdout, schema, label);
};

const fetchEnvelope = async (url: string, init: RequestInit, label: string): Promise<Envelope> => {
  const response = await fetch(url, init);
  const text = await response.text();
  return parseEnvelope(text, label);
};

const runZtabError = async (
  baseUrl: string,
  args: readonly string[],
  env: NodeJS.ProcessEnv,
  code: string,
  exitCode: number,
  label: string,
): Promise<Envelope> => {
  const result = await runZtab(['--json', '--server', baseUrl, ...args], env);
  assert(
    result.code === exitCode,
    `${label}: expected exit ${String(exitCode)}, got ${String(result.code)}.\n${runOutput(result)}`,
  );
  const envelope = parseEnvelope(result.stdout, label);
  assertErrorCode(envelope, code, label);
  return envelope;
};

const runZtabProjectExit = async (
  baseUrl: string,
  args: readonly string[],
  env: NodeJS.ProcessEnv,
  exitCode: number,
  errorCode: string,
  label: string,
): Promise<ProjectDetail> => {
  const result = await runZtab(['--json', '--server', baseUrl, ...args], env);
  assert(
    result.code === exitCode,
    `${label}: expected exit ${String(exitCode)}, got ${String(result.code)}.\n${runOutput(result)}`,
  );
  const detail = expectOkData(result.stdout, projectGetOutputSchema, label);
  assert(
    detail.operations.some((operation) => operation.error?.code === errorCode),
    `${label}: expected an operation error ${errorCode}.`,
  );
  return detail;
};

const waitForProjectStatus = async (
  baseUrl: string,
  projectId: string,
  statuses: readonly string[],
  label: string,
  ownerEnv: NodeJS.ProcessEnv,
): Promise<ProjectDetail> => {
  for (let attempt = 0; attempt < 120; attempt += 1) {
    const detail = await runZtabOk(baseUrl, ['--as-owner', 'project', 'show', projectId], ownerEnv, projectGetOutputSchema, label);
    if (statuses.includes(detail.project.status)) return detail;
    await new Promise<void>((resolve) => {
      setTimeout(resolve, 250);
    });
  }
  return fail(`${label}: project did not reach ${statuses.join('|')}`);
};

const issueModifyCredential = async (
  baseUrl: string,
  connectionId: string,
  mode: 'approval' | 'auto',
  name: string,
  ownerEnv: NodeJS.ProcessEnv,
) =>
  runZtabOk(
    baseUrl,
    [
      'cred',
      'create',
      '--name',
      name,
      '--connection',
      connectionId,
      '--mode',
      mode,
      '--allow',
      'gmail.labels.list',
      '--allow',
      'gmail.messages.list',
      '--allow',
      'gmail.messages.get',
      '--allow',
      'gmail.threads.get',
      '--allow',
      'gmail.messages.modify',
      '--constrain',
      'gmail.messages.modify:id~=msg-[0-9]+',
      '--constrain',
      'gmail.messages.modify:addLabelIds=X|Y',
      '--constrain',
      'gmail.messages.modify:removeLabelIds=INBOX|UNREAD',
    ],
    ownerEnv,
    credentialIssueOutputSchema,
    `issue ${mode} modify credential`,
  );

const createProject = (baseUrl: string, token: string, name: string) =>
  runZtabOk(baseUrl, ['project', 'create', '--name', name], { ZTAB_TOKEN: token }, projectCreateOutputSchema, `create ${name}`);

const proposeModify = (
  baseUrl: string,
  token: string,
  projectId: string,
  id: string,
  add: readonly string[],
  remove: readonly string[],
) =>
  runZtabOk(
    baseUrl,
    [
      'op',
      'propose',
      'gmail.messages.modify',
      '--project',
      projectId,
      '--input',
      JSON.stringify({ id, addLabelIds: [...add], removeLabelIds: [...remove] }),
    ],
    { ZTAB_TOKEN: token },
    projectOperationProposeOutputSchema,
    `propose ${id}`,
  );

const assertMessageLabels = async (
  baseUrl: string,
  token: string,
  id: string,
  labels: readonly string[],
): Promise<void> => {
  const read = await runZtabOk(
    baseUrl,
    ['gmail', 'messages', 'get', id, '--format', 'metadata'],
    { ZTAB_TOKEN: token },
    readOperationOutputSchema,
    `read ${id}`,
  );
  const message = messageResultSchema.parse(read.result);
  assert(
    JSON.stringify(message.labelIds) === JSON.stringify(labels),
    `${id}: expected labels ${labels.join(',')}, got ${message.labelIds.join(',')}`,
  );
};

const latestDriveMd5 = (file: FakeDriveFile): string => {
  const revision = file.revisions?.at(-1);
  assert(revision !== undefined, `${file.id}: expected a revision with md5.`);
  return revision.md5Checksum;
};

const issueDriveCredential = async (
  baseUrl: string,
  driveConnectionId: string,
  ownerEnv: NodeJS.ProcessEnv,
) =>
  runZtabOk(
    baseUrl,
    [
      'cred',
      'create',
      '--name',
      'smoke drive approval',
      '--connection',
      driveConnectionId,
      '--mode',
      'approval',
      '--allow',
      'drive.files.create',
      '--allow',
      'drive.files.updateContent',
      '--allow',
      'drive.files.move',
      '--constrain',
      'drive.files.create:parentId!:within=agents',
      '--constrain',
      'drive.files.create:name~=.+',
      '--constrain',
      'drive.files.create:mimeType=text/markdown',
      '--constrain',
      'drive.files.create:convertTo=document',
      '--constrain',
      'drive.files.updateContent:fileId!:within=agents',
      '--constrain',
      'drive.files.move:fileId!:within=agents',
      '--constrain',
      'drive.files.move:newParentId!:within=agents',
    ],
    ownerEnv,
    credentialIssueOutputSchema,
    'issue drive approval credential',
  );

const proposeDriveCreate = (
  baseUrl: string,
  token: string,
  projectId: string,
  parentId: string,
  name: string,
  source: string,
) =>
  runZtabOk(
    baseUrl,
    [
      'drive',
      'create',
      '--project',
      projectId,
      '--parent',
      parentId,
      '--name',
      name,
      '--from-file',
      source,
      '--mime-type',
      'text/markdown',
      '--convert',
      'document',
    ],
    { ZTAB_TOKEN: token },
    projectOperationProposeOutputSchema,
    `propose drive create ${name}`,
  );

const proposeDriveUpdateContent = (
  baseUrl: string,
  token: string,
  projectId: string,
  fileId: string,
  source: string,
) =>
  runZtabOk(
    baseUrl,
    ['drive', 'update-content', fileId, '--project', projectId, '--from-file', source],
    { ZTAB_TOKEN: token },
    projectOperationProposeOutputSchema,
    `propose drive update-content ${fileId}`,
  );

const proposeDriveMove = (
  baseUrl: string,
  token: string,
  projectId: string,
  fileId: string,
  parentId: string,
) =>
  runZtabOk(
    baseUrl,
    ['drive', 'move', fileId, '--project', projectId, '--to', parentId],
    { ZTAB_TOKEN: token },
    projectOperationProposeOutputSchema,
    `propose drive move ${fileId}`,
  );

const seedEnv = (dataDir: string, masterKey: string): NodeJS.ProcessEnv => ({
  ZTAB_DB_DRIVER: 'pglite',
  ZTAB_DB_PATH: dataDir,
  ZTAB_MASTER_KEY: masterKey,
});

const fakeCallCount = (path: string): number =>
  existsSync(path) ? readFileSync(path, 'utf8').split(/\r?\n/u).filter((line) => line.length > 0).length : 0;

const startedAt = Date.now();
const tempDirs: string[] = [];
const proxies: CountingProxy[] = [];
let server: ChildProcess | null = null;
let webhookReceiver: Server | null = null;
const masterKey = Buffer.alloc(32).toString('base64');

const tempDir = (prefix: string): string => {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
};

const webhookSecret = 'smoke-webhook-secret-0123456789abcdefghijklmnop';

interface WebhookDelivery {
  headers: IncomingHttpHeaders;
  body: string;
  payload: NotificationPayload;
}

const webhookDeliveries: WebhookDelivery[] = [];

const startWebhookReceiver = async (port: number): Promise<Server> => {
  const receiver = createServer((request, response) => {
    const chunks: Buffer[] = [];
    request.on('data', (chunk: Buffer) => chunks.push(chunk));
    request.on('end', () => {
      const body = Buffer.concat(chunks).toString('utf8');
      const payload = notificationPayloadSchema.safeParse(JSON.parse(body));
      if (payload.success) webhookDeliveries.push({ headers: request.headers, body, payload: payload.data });
      response.writeHead(payload.success ? 204 : 400).end();
    });
  });
  await new Promise<void>((resolve) => {
    receiver.listen(port, '127.0.0.1', resolve);
  });
  return receiver;
};

const signedByWebhookSecret = (delivery: WebhookDelivery): boolean => {
  const timestamp = String(delivery.headers[NOTIFICATION_HEADERS.timestamp]);
  const expected = `v1=${createHmac('sha256', webhookSecret).update(`${timestamp}.${delivery.body}`).digest('hex')}`;
  return delivery.headers[NOTIFICATION_HEADERS.signature] === expected;
};

const waitForDelivery = async (label: string, matches: (payload: NotificationPayload) => boolean): Promise<WebhookDelivery> => {
  const deadline = Date.now() + 10_000;
  while (Date.now() < deadline) {
    const found = webhookDeliveries.find((delivery) => matches(delivery.payload));
    if (found !== undefined) return found;
    await new Promise((resolve) => setTimeout(resolve, 50));
  }
  return fail(`${label}: expected a webhook delivery within 10 s.`);
};

try {
  console.log('smoke: verifying installed dependencies against pnpm-lock.yaml...');
  const install = await runPnpm(['install', '--frozen-lockfile', '--ignore-scripts', '--offline'], { CI: 'true' });
  assert(
    install.code === 0,
    `pnpm install --frozen-lockfile failed (exit ${String(install.code)}):\n${install.stdout}${install.stderr}`,
  );

  const dataDir = tempDir('ztab-smoke-data-');
  assert(resolve(dataDir) !== resolve('./data'), `Smoke data directory resolved to the dev database: ${dataDir}`);
  console.log('smoke: migrating a throwaway PGlite directory...');
  const migrated = await run(['adapters/db/migrate.ts'], seedEnv(dataDir, masterKey));
  assert(
    migrated.code === 0,
    `Migration failed (exit ${String(migrated.code)}):\n${migrated.stdout}${migrated.stderr}`,
  );

  const seeded = await run(['adapters/db/seed.ts', 'smoke-connection'], seedEnv(dataDir, masterKey));
  assert(
    seeded.code === 0,
    `Smoke connection seed failed (exit ${String(seeded.code)}):\n${seeded.stdout}${seeded.stderr}`,
  );
  const { connectionId, driveConnectionId } = parseJson(seeded.stdout, connectionSeedSchema, 'seed smoke connection');

  const webDistDir = tempDir('ztab-smoke-web-');
  const callLogDir = tempDir('ztab-smoke-calls-');
  const fakeCallLog = join(callLogDir, 'fake-gmail-calls.jsonl');
  const fakeDriveCallLog = join(callLogDir, 'fake-drive-calls.jsonl');
  const fakeHttpCallLog = join(callLogDir, 'fake-http-calls.jsonl');
  const auditAnchorFile = join(callLogDir, 'audit.anchor');
  const backupDir = tempDir('ztab-smoke-backups-');
  const fakeDriveStateFile = join(tempDir('ztab-smoke-drive-'), 'drive-state.json');
  const webhookSecretFile = join(tempDir('ztab-smoke-webhook-'), 'webhook-secret');
  writeFileSync(webhookSecretFile, `${webhookSecret}\n`, { mode: 0o600 });
  const webhookPort = await ephemeralPort();
  webhookReceiver = await startWebhookReceiver(webhookPort);
  const driveTreeFile = fakeDriveStateFileFor(fakeDriveStateFile, driveConnectionId);
  await seedTree(driveTreeFile);
  writeFileSync(join(webDistDir, 'index.html'), '<!doctype html><title>zero-trust-ai-bridge</title>\n');

  const remoteDataDir = tempDir('ztab-smoke-remote-data-');
  const remoteMigrated = await run(['adapters/db/migrate.ts'], seedEnv(remoteDataDir, masterKey));
  assert(
    remoteMigrated.code === 0,
    `Remote-owner warning migration failed (exit ${String(remoteMigrated.code)}):\n${remoteMigrated.stdout}${remoteMigrated.stderr}`,
  );
  const remotePort = await ephemeralPort();
  console.log('smoke: checking remote-owner warning surfaces...');
  const remoteServer = await bootServer({
    port: remotePort,
    dataDir: remoteDataDir,
    webDistDir,
    masterKey,
    ownerAllowRemote: true,
    ownerPeerAllowlist: '203.0.113.0/24',
    expectedOutput: /ZTAB_OWNER_ALLOW_REMOTE=true/u,
  });
  try {
    await runZtabOk(
      `http://127.0.0.1:${String(remotePort)}`,
      ['health'],
      {},
      healthDataSchema,
      'remote-owner health warning',
    );
    assert(serverLogs(remoteServer).includes('ZTAB_OWNER_ALLOW_REMOTE=true'), 'remote-owner startup: expected at least one warning.');
  } finally {
    await killServer(remoteServer);
  }

  const port = await ephemeralPort();
  console.log(`smoke: booting the fake-backed server on port ${String(port)}...`);
  server = await bootServer({
    port,
    dataDir,
    webDistDir,
    masterKey,
    fakeGmailCallLog: fakeCallLog,
    fakeDriveCallLog,
    fakeDriveStateFile,
    fakeHttpCallLog,
    auditAnchorFile,
    backupDir,
    notifyWebhookUrl: `http://127.0.0.1:${String(webhookPort)}/ztab-hook`,
    notifyWebhookSecretFile: webhookSecretFile,
  });

  const baseUrl = `http://127.0.0.1:${String(port)}`;
  console.log('smoke: checking owner setup-code bootstrap...');
  const preInitHealth = await runZtabOk(baseUrl, ['owner', 'status'], {}, ownerIdentitySchema, 'pre-init ztab owner status');
  assert(preInitHealth.ownerAuth === 'not_initialised', 'pre-init health: expected ownerAuth not_initialised.');
  const setupCode = readFileSync(join(dataDir, 'owner-setup-code'), 'utf8').trim();
  const ownerTokenFile = join(tempDir('ztab-smoke-owner-'), 'owner-token');
  const ownerEnv = { ZTAB_OWNER_TOKEN_FILE: ownerTokenFile };
  const ownerInit = await runZtabOk(
    baseUrl,
    ['owner', 'init', '--setup-code-file', join(dataDir, 'owner-setup-code'), '--owner-token-file', ownerTokenFile],
    {},
    ownerInitCliDataSchema,
    'ztab owner init',
  );
  assert(ownerInit.path === ownerTokenFile, 'owner init: expected the token file path.');
  assert((statSync(ownerTokenFile).mode & 0o777) === 0o600, 'owner init: expected a 0600 token file.');
  assert(readFileSync(ownerTokenFile, 'utf8').startsWith('ztabo_'), 'owner init: expected a ztabo_ token file.');
  const replayEnvelope = await fetchEnvelope(
    `${baseUrl}/api/owner/init`,
    {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ setupCode }),
    },
    'owner init replay',
  );
  assertErrorCode(replayEnvelope, 'conflict', 'owner init replay');
  const postInitHealth = await runZtabOk(baseUrl, ['owner', 'status'], {}, ownerIdentitySchema, 'post-init ztab owner status');
  assert(postInitHealth.ownerAuth === 'initialised', 'post-init health: expected ownerAuth initialised.');
  console.log('smoke: checking doctor preflight warnings...');
  const doctor = await runZtabOk(baseUrl, ['doctor'], ownerEnv, doctorDataSchema, 'ztab doctor');
  assert(checkStatus(doctor.checks, 'oauth.client') === 'warn', 'doctor: expected oauth.client warn.');
  assert(checkStatus(doctor.checks, 'backups') === 'warn', 'doctor: expected backups warn.');
  assert(checkStatus(doctor.checks, 'owner.token_isolation') === 'warn', 'doctor: expected owner.token_isolation warn.');
  await runZtabError(baseUrl, ['doctor', '--strict'], ownerEnv, 'preflight_failed', 33, 'ztab doctor --strict');
  const unauthenticatedCredentialIssue = await fetchEnvelope(
    `${baseUrl}/api/credentials`,
    {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        name: 'no bearer high risk',
        connectionId,
        executionMode: 'auto',
        allowHighRiskAuto: true,
        grants: [{ operationId: 'gmail.messages.trash', constraints: {} }],
      }),
    },
    'raw no-auth credential issue',
  );
  assertErrorCode(unauthenticatedCredentialIssue, 'unauthorized', 'raw no-auth credential issue');
  assertErrorReason(unauthenticatedCredentialIssue, 'owner_auth_required', 'raw no-auth credential issue');
  const unauthenticatedApproval = await fetchEnvelope(
    `${baseUrl}/api/projects/00000000-0000-4000-8000-000000000001/approve`,
    {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ expectedProjectHash: 'hash' }),
    },
    'raw no-auth project approve',
  );
  assertErrorCode(unauthenticatedApproval, 'unauthorized', 'raw no-auth project approve');
  assertErrorReason(unauthenticatedApproval, 'owner_auth_required', 'raw no-auth project approve');
  const missingOwnerToken = await runZtabError(
    baseUrl,
    [
      'cred',
      'create',
      '--name',
      'missing owner token',
      '--connection',
      connectionId,
      '--mode',
      'auto',
      '--allow',
      'gmail.messages.trash',
      '--allow-high-risk-auto',
    ],
    {},
    'unauthorized',
    3,
    'cred create without owner token file',
  );
  assertErrorReason(missingOwnerToken, 'owner_token_missing', 'cred create without owner token file');
  chmodSync(ownerTokenFile, 0o644);
  await runZtabError(baseUrl, ['cred', 'list'], ownerEnv, 'validation', 2, 'loose owner token file mode');
  chmodSync(ownerTokenFile, 0o600);

  console.log('smoke: checking health, catalog and audit baseline...');
  await runZtabOk(baseUrl, ['health'], {}, healthDataSchema, 'ztab health');
  await runZtabOk(baseUrl, ['--as-owner', 'ops', 'catalog'], ownerEnv, operationsCatalogDataSchema, 'ztab ops catalog');
  await runZtabOk(baseUrl, ['audit', 'verify'], ownerEnv, auditVerifyDataSchema, 'ztab audit verify');
  console.log('smoke: checking live backup creation...');
  const backup = await runZtabOk(baseUrl, ['backup', 'create'], ownerEnv, backupCreateOutputSchema, 'ztab backup create');
  const backups = await runZtabOk(baseUrl, ['backup', 'list'], ownerEnv, backupListOutputSchema, 'ztab backup list');
  assert(
    backups.backups.some((entry) => entry.directory === backup.directory),
    'backup list: expected the created backup directory.',
  );
  const anchorLines = readFileSync(auditAnchorFile, 'utf8').trim().split(/\r?\n/u);
  const anchorTail = anchorLines.at(-1);
  assert(anchorTail === JSON.stringify(backup.manifest.auditHead), 'backup anchor: expected last line to equal manifest head.');
  const postBackupDoctor = await runZtabOk(baseUrl, ['doctor'], ownerEnv, doctorDataSchema, 'ztab doctor after backup');
  assert(checkStatus(postBackupDoctor.checks, 'backups') === 'ok', 'doctor: expected backups ok after backup create.');

  console.log('smoke: checking signed webhook notifications...');
  const queuedNotification = await runZtabOk(baseUrl, ['notify', 'test'], ownerEnv, notificationTestOutputSchema, 'ztab notify test');
  const testDelivery = await waitForDelivery('ztab notify test', (payload) => payload.event === 'test' && payload.deliveryId === queuedNotification.deliveryId);
  assert(signedByWebhookSecret(testDelivery), 'notify test: expected a valid v1 HMAC signature.');
  assert(testDelivery.headers[NOTIFICATION_HEADERS.delivery] === queuedNotification.deliveryId, 'notify test: expected the delivery header.');
  console.log('smoke: checking offline restore verification...');
  await killServer(server);
  server = null;
  const restoreVerified = await runPnpm(['run', 'restore', '--', '--from', backup.directory], {
    ...seedEnv(dataDir, masterKey),
    ZTAB_AUDIT_ANCHOR_FILE: auditAnchorFile,
  });
  assert(
    restoreVerified.code === 0,
    `Offline restore verification failed (exit ${String(restoreVerified.code)}):\n${restoreVerified.stdout}${restoreVerified.stderr}`,
  );
  assert(
    restoreVerified.stderr.includes('warning: restored secrets (current version): none') &&
      restoreVerified.stderr.includes(`warning: secrets rotated or revoked after ${backup.manifest.createdAt} would be live again in this database`) &&
      restoreVerified.stderr.includes('warning: restored release profiles and grants: none'),
    `Offline restore verification: expected the secret resurrection warning.\n${runOutput(restoreVerified)}`,
  );
  server = await bootServer({
    port,
    dataDir,
    webDistDir,
    masterKey,
    fakeGmailCallLog: fakeCallLog,
    fakeDriveCallLog,
    fakeDriveStateFile,
    fakeHttpCallLog,
    auditAnchorFile,
    backupDir,
    notifyWebhookUrl: `http://127.0.0.1:${String(webhookPort)}/ztab-hook`,
    notifyWebhookSecretFile: webhookSecretFile,
  });

  console.log('smoke: checking the unauthorized taxonomy...');
  await runZtabError(
    baseUrl,
    ['ops', 'catalog'],
    { ZTAB_TOKEN: 'ztab_00000000-0000-4000-8000-000000000000_bad' },
    'unauthorized',
    3,
    'unauthorized catalog',
  );

  console.log('smoke: phase 1 approval lifecycle with reads, rejection and undo...');
  const approval = await issueModifyCredential(baseUrl, connectionId, 'approval', 'smoke approval', ownerEnv);
  await runZtabOk(baseUrl, ['gmail', 'labels', 'list'], { ZTAB_TOKEN: approval.token }, readOperationOutputSchema, 'read labels');
  await runZtabOk(
    baseUrl,
    ['gmail', 'messages', 'list', '--label', 'INBOX', '--max', '4'],
    { ZTAB_TOKEN: approval.token },
    readOperationOutputSchema,
    'read messages',
  );
  await runZtabOk(
    baseUrl,
    ['gmail', 'threads', 'get', 'thr-1'],
    { ZTAB_TOKEN: approval.token },
    readOperationOutputSchema,
    'read thread',
  );

  const project = await createProject(baseUrl, approval.token, 'approval full flow');
  const projectId = project.project.id;
  await proposeModify(baseUrl, approval.token, projectId, 'msg-1', ['X'], ['UNREAD']);
  await proposeModify(baseUrl, approval.token, projectId, 'msg-2', ['Y'], []);
  await proposeModify(baseUrl, approval.token, projectId, 'msg-3', ['X'], ['UNREAD']);
  await proposeModify(baseUrl, approval.token, projectId, 'msg-4', ['Y'], []);
  await proposeModify(baseUrl, approval.token, projectId, 'msg-1', ['Y'], []);

  const submitted = await runZtabOk(
    baseUrl,
    ['project', 'submit', projectId],
    { ZTAB_TOKEN: approval.token },
    projectSubmitOutputSchema,
    'submit approval project',
  );
  assert(submitted.awaiting === 'owner', 'approval project: expected awaiting owner routing.');
  const awaitingDelivery = await waitForDelivery(
    'approval project',
    (payload) => payload.event === 'project.awaiting_approval' && payload.projectId === projectId,
  );
  assert(signedByWebhookSecret(awaitingDelivery), 'approval project: expected a signed awaiting-approval delivery.');
  assert(!awaitingDelivery.body.includes('approval full flow'), 'approval project: the webhook payload must not carry the project name.');
  assert(submitted.project.projectHash !== null, 'approval project: expected projectHash.');

  const previewed = await runZtabOk(
    baseUrl,
    ['--as-owner', 'project', 'show', projectId, '--preview', '--all'],
    ownerEnv,
    projectPreviewOutputSchema,
    'preview approval project',
  );
  assert(previewed.project.projectHash !== null, 'approval project: expected preview projectHash.');
  const rejectItemId = previewed.operations[4]?.id;
  assert(rejectItemId !== undefined, 'approval project: expected five previewed operations.');
  const approved = await runZtabOk(
    baseUrl,
    [
      'project',
      'approve',
      projectId,
      '--reject-item',
      rejectItemId,
      '--expect-hash',
      previewed.project.projectHash,
      '--wait',
      '--wait-timeout',
      '10',
    ],
    ownerEnv,
    projectGetOutputSchema,
    'approve approval project',
  );
  assert(
    approved.operations.filter((operation) => operation.status === 'executed').length === 4,
    'approval project: expected four executed operations.',
  );
  assert(
    approved.operations.filter((operation) => operation.status === 'rejected').length === 1,
    'approval project: expected one rejected operation.',
  );

  const undone = await runZtabOk(baseUrl, ['project', 'undo', projectId], ownerEnv, projectUndoOutputSchema, 'undo approval project');
  assert(undone.undone.length === 4, `approval project undo: expected four undone items, got ${String(undone.undone.length)}.`);
  assert(undone.skipped.length === 0, `approval project undo: expected no skipped items, got ${String(undone.skipped.length)}.`);
  await assertMessageLabels(baseUrl, approval.token, 'msg-1', ['INBOX', 'UNREAD']);
  await assertMessageLabels(baseUrl, approval.token, 'msg-2', ['INBOX']);
  await assertMessageLabels(baseUrl, approval.token, 'msg-3', ['INBOX', 'UNREAD']);
  await assertMessageLabels(baseUrl, approval.token, 'msg-4', ['INBOX']);

  console.log('smoke: phase 2 auto execution and non-reversible grant refusal...');
  const auto = await issueModifyCredential(baseUrl, connectionId, 'auto', 'smoke auto', ownerEnv);
  const autoProject = await createProject(baseUrl, auto.token, 'auto flow');
  await proposeModify(baseUrl, auto.token, autoProject.project.id, 'msg-4', ['X'], []);
  const autoSubmitted = await runZtabOk(
    baseUrl,
    ['project', 'submit', autoProject.project.id],
    { ZTAB_TOKEN: auto.token },
    projectSubmitOutputSchema,
    'submit auto project',
  );
  assert(autoSubmitted.executorEnqueued, 'auto project: expected executor to be enqueued.');
  assert(autoSubmitted.project.status === 'executing', `auto project: expected executing, got ${autoSubmitted.project.status}.`);
  const autoExecuted = await waitForProjectStatus(baseUrl, autoProject.project.id, ['executed'], 'wait auto project', ownerEnv);
  assert(autoExecuted.operations.every((operation) => operation.status === 'executed'), 'auto project: expected executed operations.');
  await runZtabError(
    baseUrl,
    [
      'cred',
      'create',
      '--name',
      'auto sender',
      '--connection',
      connectionId,
      '--mode',
      'auto',
      '--allow',
      'gmail.messages.send',
    ],
    ownerEnv,
    'not_reversible',
    26,
    'auto non-reversible grant',
  );

  console.log('smoke: checking constraint, stale target and approval-required exit codes...');
  const deniedProject = await createProject(baseUrl, approval.token, 'constraint denial');
  await runZtabError(
    baseUrl,
    [
      'op',
      'propose',
      'gmail.messages.modify',
      '--project',
      deniedProject.project.id,
      '--input',
      '{"id":"msg-1","addLabelIds":["Z"]}',
    ],
    { ZTAB_TOKEN: approval.token },
    'constraint_violation',
    20,
    'constraint violation',
  );

  const staleProject = await createProject(baseUrl, approval.token, 'stale target');
  await proposeModify(baseUrl, approval.token, staleProject.project.id, 'msg-3', ['Y'], []);
  await runZtabOk(
    baseUrl,
    ['project', 'submit', staleProject.project.id],
    { ZTAB_TOKEN: approval.token },
    projectSubmitOutputSchema,
    'submit stale project',
  );
  const stalePreviewed = await runZtabOk(
    baseUrl,
    ['--as-owner', 'project', 'show', staleProject.project.id, '--preview'],
    ownerEnv,
    projectPreviewOutputSchema,
    'preview stale project',
  );
  assert(stalePreviewed.project.projectHash !== null, 'stale project: expected preview projectHash.');
  const staleMutator = await createProject(baseUrl, auto.token, 'stale mutator');
  await proposeModify(baseUrl, auto.token, staleMutator.project.id, 'msg-3', ['X'], []);
  await runZtabOk(
    baseUrl,
    ['project', 'submit', staleMutator.project.id, '--wait', '--wait-timeout', '10'],
    { ZTAB_TOKEN: auto.token },
    projectGetOutputSchema,
    'execute stale mutator',
  );
  await runZtabProjectExit(
    baseUrl,
    [
      'project',
      'approve',
      staleProject.project.id,
      '--expect-hash',
      stalePreviewed.project.projectHash,
      '--wait',
      '--wait-timeout',
      '10',
    ],
    ownerEnv,
    29,
    'stale_target',
    'stale target approval',
  );

  console.log('smoke: phase 3 async approval contract and interrupted recovery...');
  const asyncProject = await createProject(baseUrl, approval.token, 'async approval');
  await proposeModify(baseUrl, approval.token, asyncProject.project.id, 'msg-2', ['X'], []);
  await runZtabOk(
    baseUrl,
    ['project', 'submit', asyncProject.project.id],
    { ZTAB_TOKEN: approval.token },
    projectSubmitOutputSchema,
    'submit async project',
  );
  const asyncPreviewed = await runZtabOk(
    baseUrl,
    ['--as-owner', 'project', 'show', asyncProject.project.id, '--preview'],
    ownerEnv,
    projectPreviewOutputSchema,
    'preview async project',
  );
  assert(asyncPreviewed.project.projectHash !== null, 'async project: expected preview projectHash.');
  const asyncApproved = await runZtabOk(
    baseUrl,
    ['project', 'approve', asyncProject.project.id, '--expect-hash', asyncPreviewed.project.projectHash],
    ownerEnv,
    projectApproveOutputSchema,
    'approve async project without wait',
  );
  assert(asyncApproved.executorEnqueued, 'async approve: expected executor to be enqueued.');
  assert(asyncApproved.project.status === 'executing', `async approve: expected executing, got ${asyncApproved.project.status}.`);
  await runZtabError(
    baseUrl,
    ['project', 'approve', asyncProject.project.id, '--expect-hash', asyncPreviewed.project.projectHash],
    ownerEnv,
    'conflict',
    6,
    'concurrent second approve',
  );
  await waitForProjectStatus(baseUrl, asyncProject.project.id, ['executed', 'failed', 'partially_failed'], 'wait async project', ownerEnv);

  const interruptedProject = await createProject(baseUrl, approval.token, 'interrupted recovery');
  const interruptedProposal = await proposeModify(baseUrl, approval.token, interruptedProject.project.id, 'msg-1', ['X'], []);
  const interruptedRecordId = interruptedProposal.records[0]?.id;
  assert(interruptedRecordId !== undefined, 'interrupted recovery: expected a proposed record.');
  await runZtabOk(
    baseUrl,
    ['project', 'submit', interruptedProject.project.id],
    { ZTAB_TOKEN: approval.token },
    projectSubmitOutputSchema,
    'submit interrupted project',
  );
  await killServer(server);
  server = null;
  const marked = await run(['adapters/db/seed.ts', 'smoke-mark-executing', interruptedRecordId], seedEnv(dataDir, masterKey));
  assert(marked.code === 0, `Could not mark interrupted record executing:\n${marked.stdout}${marked.stderr}`);
  server = await bootServer({ port, dataDir, webDistDir, masterKey, fakeGmailCallLog: fakeCallLog, fakeDriveCallLog, fakeDriveStateFile, fakeHttpCallLog });
  const recovered = await runZtabOk(
    baseUrl,
    ['--as-owner', 'op', 'show', interruptedRecordId],
    ownerEnv,
    z.object({ status: z.string(), error: z.object({ code: z.string() }).nullable() }),
    'show interrupted operation',
  );
  assert(recovered.status === 'failed', `interrupted recovery: expected failed, got ${recovered.status}.`);
  assert(recovered.error?.code === 'interrupted', `interrupted recovery: expected interrupted, got ${String(recovered.error?.code)}.`);

  const sender = await runZtabOk(
    baseUrl,
    [
      'cred',
      'create',
      '--name',
      'sender approval',
      '--connection',
      connectionId,
      '--mode',
      'approval',
      '--allow',
      'gmail.messages.send',
    ],
    ownerEnv,
    credentialIssueOutputSchema,
    'issue sender approval credential',
  );
  await killServer(server);
  server = null;
  const forced = await run(['adapters/db/seed.ts', 'smoke-force-auto', sender.credential.id], seedEnv(dataDir, masterKey));
  assert(forced.code === 0, `Could not force sender credential to auto:\n${forced.stdout}${forced.stderr}`);
  server = await bootServer({
    port,
    dataDir,
    webDistDir,
    masterKey,
    fakeGmailCallLog: fakeCallLog,
    fakeDriveCallLog,
    fakeDriveStateFile,
    fakeHttpCallLog,
    extraEnv: { ZTAB_EVENTS_HEARTBEAT_SECONDS: '5' },
  });
  const senderProject = await createProject(baseUrl, sender.token, 'approval required routing');
  await runZtabError(
    baseUrl,
    [
      'op',
      'propose',
      'gmail.messages.send',
      '--project',
      senderProject.project.id,
      '--input',
      '{"to":["owner@example.com"],"subject":"Smoke","body":"Smoke"}',
    ],
    { ZTAB_TOKEN: sender.token },
    'approval_required',
    21,
    'approval required routing',
  );

  console.log('smoke: phase 4 Drive lifecycle, containment race and undo...');
  const reportBefore = await readItem(driveTreeFile, 'report-md');
  assert(reportBefore !== null, 'drive smoke: expected report.md fixture.');
  const originalReportMd5 = latestDriveMd5(reportBefore);
  const driveApproval = await issueDriveCredential(baseUrl, driveConnectionId, ownerEnv);
  const driveProject = await createProject(baseUrl, driveApproval.token, 'drive lifecycle');
  const driveProjectId = driveProject.project.id;
  const driveSourceDir = tempDir('ztab-smoke-drive-source-');
  const createdDocSource = join(driveSourceDir, 'created.md');
  const updatedReportSource = join(driveSourceDir, 'report-updated.md');
  writeFileSync(createdDocSource, '# Created doc\n\nSmoke created this review document.\n');
  writeFileSync(updatedReportSource, '# Report\n\nSmoke updated this report.\n');
  await proposeDriveCreate(baseUrl, driveApproval.token, driveProjectId, 'drafts', 'created.md', createdDocSource);
  await proposeDriveUpdateContent(baseUrl, driveApproval.token, driveProjectId, 'report-md', updatedReportSource);
  await proposeDriveMove(baseUrl, driveApproval.token, driveProjectId, 'draft-x', 'reports');
  const outsideCreateProject = await createProject(baseUrl, driveApproval.token, 'drive outside refusal');
  const outsideCreate = await runZtabError(
    baseUrl,
    [
      'drive',
      'create',
      '--project',
      outsideCreateProject.project.id,
      '--parent',
      'outside',
      '--name',
      'outside.md',
      '--from-file',
      createdDocSource,
      '--mime-type',
      'text/markdown',
      '--convert',
      'document',
    ],
    { ZTAB_TOKEN: driveApproval.token },
    'constraint_violation',
    20,
    'drive outside create refusal',
  );
  assertErrorReason(outsideCreate, 'outside_containment', 'drive outside create refusal');
  const driveSubmitted = await runZtabOk(
    baseUrl,
    ['project', 'submit', driveProjectId],
    { ZTAB_TOKEN: driveApproval.token },
    projectSubmitOutputSchema,
    'submit drive project',
  );
  assert(driveSubmitted.awaiting === 'owner', 'drive project: expected awaiting owner routing.');
  const drivePreviewed = await runZtabOk(
    baseUrl,
    ['--as-owner', 'project', 'show', driveProjectId, '--preview', '--all'],
    ownerEnv,
    projectPreviewOutputSchema,
    'preview drive project',
  );
  assert(drivePreviewed.project.projectHash !== null, 'drive project: expected preview projectHash.');
  await armTrigger(driveTreeFile, {
    after: { method: 'uploadContent', fileId: 'report-md' },
    then: { move: { id: 'draft-x', to: 'outside' } },
  });
  const driveApproved = await runZtabProjectExit(
    baseUrl,
    [
      'project',
      'approve',
      driveProjectId,
      '--expect-hash',
      drivePreviewed.project.projectHash,
      '--wait',
      '--wait-timeout',
      '10',
    ],
    ownerEnv,
    29,
    'stale_target',
    'drive stale containment approval',
  );
  const driveCreateOperation = driveApproved.operations.find((operation) => operation.operationId === 'drive.files.create');
  const driveUpdateOperation = driveApproved.operations.find((operation) => operation.operationId === 'drive.files.updateContent');
  const driveMoveOperation = driveApproved.operations.find((operation) => operation.operationId === 'drive.files.move');
  assert(driveCreateOperation !== undefined, 'drive project: expected create operation.');
  assert(driveUpdateOperation !== undefined, 'drive project: expected updateContent operation.');
  assert(driveMoveOperation !== undefined, 'drive project: expected move operation.');
  assert(driveCreateOperation.status === 'executed', 'drive project: expected create executed.');
  assert(driveUpdateOperation.status === 'executed', 'drive project: expected updateContent executed.');
  assert(driveMoveOperation.status === 'failed', 'drive project: expected move failed.');
  assert(driveMoveOperation.error?.code === 'stale_target', 'drive project: expected move stale_target.');
  const moveErrorDetails = z.object({ reason: z.string() }).safeParse(driveMoveOperation.error.details);
  assert(moveErrorDetails.success, 'drive project: expected move error details.');
  assert(moveErrorDetails.data.reason === 'containment_changed', 'drive project: expected containment_changed.');
  const createdDoc = driveCreateResultSchema.safeParse(driveCreateOperation.result);
  assert(createdDoc.success, 'drive project: expected created Doc id.');
  const driveUndone = await runZtabOk(baseUrl, ['project', 'undo', driveProjectId], ownerEnv, projectUndoOutputSchema, 'undo drive project');
  assert(driveUndone.undone.length === 2, `drive project undo: expected two undone items, got ${String(driveUndone.undone.length)}.`);
  const reportAfter = await readItem(driveTreeFile, 'report-md');
  assert(reportAfter !== null, 'drive smoke: expected report.md after undo.');
  assert(latestDriveMd5(reportAfter) === originalReportMd5, 'drive smoke: expected report.md original md5 after undo.');
  const createdAfterUndo = await readItem(driveTreeFile, createdDoc.data.id);
  assert(createdAfterUndo !== null, 'drive smoke: expected created Doc after undo.');
  assert(createdAfterUndo.trashed, 'drive smoke: expected created Doc to be trashed by undo.');
  const draftAfterUndo = await readItem(driveTreeFile, 'draft-x');
  assert(draftAfterUndo !== null, 'drive smoke: expected Drafts/x after undo.');
  assert(JSON.stringify(draftAfterUndo.parents) === JSON.stringify(['outside']), 'drive smoke: expected Drafts/x to remain outside.');

  console.log('smoke: checking owner secret lifecycle...');
  const secretValueDir = tempDir('ztab-smoke-secret-');
  const lifecycleValue = 'smoke-lifecycle-value-0123456789abcdef';
  const rotatedValue = 'smoke-rotated-value-fedcba9876543210';
  const lifecycleFile = join(secretValueDir, 'lifecycle-value');
  const rotatedFile = join(secretValueDir, 'rotated-value');
  writeFileSync(lifecycleFile, `${lifecycleValue}\n`, { mode: 0o600 });
  writeFileSync(rotatedFile, `${rotatedValue}\n`, { mode: 0o600 });
  const secretOutputs: string[] = [];
  const runSecretCli = async <Schema extends z.ZodType>(args: string[], schema: Schema, label: string): Promise<z.output<Schema>> => {
    const result = await runZtab(['--json', '--server', baseUrl, ...args], ownerEnv);
    secretOutputs.push(result.stdout, result.stderr);
    assert(result.code === 0, `${label}: expected exit 0, got ${String(result.code)}:\n${runOutput(result)}`);
    return expectOkData(result.stdout, schema, label);
  };
  const smokePool = await runSecretCli(['pool', 'create', 'smoke'], secretPoolPublicSchema, 'ztab pool create smoke');
  assert(smokePool.name === 'smoke', 'pool create: expected pool smoke.');
  const createdSecret = await runSecretCli(
    ['secret', 'create', 'smoke/lifecycle', '--value-file', lifecycleFile, '--placement', 'header:Authorization:bearer', '--host', 'api.smoke.test'],
    secretCreateOutputSchema,
    'ztab secret create smoke/lifecycle',
  );
  assert(createdSecret.secret.currentVersion === 1, 'secret create: expected version 1 current.');
  const shownRaw = await runZtab(['--json', '--server', baseUrl, 'secret', 'show', 'smoke/lifecycle'], ownerEnv);
  secretOutputs.push(shownRaw.stdout, shownRaw.stderr);
  assert(shownRaw.code === 0, `secret show: expected exit 0:\n${runOutput(shownRaw)}`);
  const shownEnvelope = parseEnvelope(shownRaw.stdout, 'ztab secret show');
  assert(shownEnvelope.ok, 'secret show: expected an ok envelope.');
  const shownKeys = JSON.stringify(shownEnvelope.data).match(/"[A-Za-z]+":/gu) ?? [];
  assert(
    !shownKeys.some((key) => ['"value":', '"password":', '"valueCipher":', '"plaintext":'].includes(key)),
    'secret show: expected metadata without any value field.',
  );
  const shown = secretPublicSchema.parse(shownEnvelope.data);
  assert(shown.versions.length === 1 && shown.versions[0]?.valueLength === lifecycleValue.length, 'secret show: expected one version with its length.');
  const rotatedSecret = await runSecretCli(
    ['secret', 'rotate', 'smoke/lifecycle', '--value-file', rotatedFile],
    secretRotateOutputSchema,
    'ztab secret rotate smoke/lifecycle',
  );
  assert(rotatedSecret.secret.currentVersion === 2, 'secret rotate: expected version 2 current.');
  const revokedSecret = await runSecretCli(['secret', 'revoke', 'smoke/lifecycle'], secretRevokeOutputSchema, 'ztab secret revoke smoke/lifecycle');
  assert(revokedSecret.secret.revokedAt !== null, 'secret revoke: expected revokedAt.');
  assert(
    revokedSecret.secret.versions.length === 2 && revokedSecret.secret.versions.every((version) => version.destroyedAt !== null),
    'secret revoke: expected both versions destroyed.',
  );
  assert(
    secretOutputs.every((output) => !exposesAny(output, [lifecycleValue, rotatedValue])),
    'secret lifecycle: a secret value appeared in CLI output.',
  );

  console.log('smoke: checking the owner probe against the fake echo host...');
  const echoValue = 'smoke-echo-value-0123456789abcdef';
  const echoFile = join(secretValueDir, 'echo-value');
  writeFileSync(echoFile, `${echoValue}\n`, { mode: 0o600 });
  const echoMarker = '[ztab-secret:smoke/echo]';
  await runSecretCli(
    ['secret', 'create', 'smoke/echo', '--value-file', echoFile, '--placement', 'header:Authorization:bearer', '--host', 'echo.smoke.test'],
    secretCreateOutputSchema,
    'ztab secret create smoke/echo',
  );
  const probed = await runSecretCli(['secret', 'probe', 'smoke/echo', '--path', '/echo'], secretProbeOutputSchema, 'ztab secret probe smoke/echo');
  assert(probed.response.status === 200, `secret probe: expected status 200, got ${String(probed.response.status)}.`);
  assert(probed.request.headers.authorization === echoMarker, 'secret probe: expected the marker in the recorded authorization header.');
  const probedBody = JSON.stringify(probed.response.body);
  assert(probedBody.includes(echoMarker), 'secret probe: expected the echoed body to carry the marker.');
  assert(!exposesAny(probedBody, [echoValue]), 'secret probe: the echoed body carried the secret value.');
  assert(probed.response.scrubbed > 0, 'secret probe: expected a non-zero scrubbed count.');
  assert(
    secretOutputs.every((output) => !exposesAny(output, [lifecycleValue, rotatedValue, echoValue])),
    'secret probe: the secret value appeared in CLI output.',
  );

  console.log('smoke: checking agent secret calls end to end...');
  const secretCallGrant = [
    '--allow',
    'http.request',
    '--constrain',
    'http.request:pool!=smoke',
    '--constrain',
    'http.request:secret!=echo',
    '--constrain',
    'http.request:method=GET',
    '--constrain',
    'http.request:host~=[a-z]+[.]smoke[.]test',
    '--constrain',
    'http.request:path~=/echo(/.*)?',
  ];
  const secretApproval = await runSecretCli(
    ['cred', 'create', '--name', 'smoke secret approval', '--mode', 'approval', ...secretCallGrant],
    credentialIssueOutputSchema,
    'issue secret approval credential',
  );
  const secretAuto = await runSecretCli(
    ['cred', 'create', '--name', 'smoke secret auto', '--mode', 'auto', '--allow-high-risk-auto', ...secretCallGrant],
    credentialIssueOutputSchema,
    'issue secret auto credential',
  );
  assert(secretApproval.credential.connectionId === null && secretAuto.credential.connectionId === null, 'secret credentials: expected no connection.');
  const runAgentCall = async (token: string, args: string[], label: string) => {
    const result = await runZtab(['--json', '--server', baseUrl, ...args], { ZTAB_TOKEN: token });
    secretOutputs.push(result.stdout, result.stderr);
    return { result, label };
  };
  const callOk = async <Schema extends z.ZodType>(token: string, args: string[], schema: Schema, label: string): Promise<z.output<Schema>> => {
    const { result } = await runAgentCall(token, args, label);
    assert(result.code === 0, `${label}: expected exit 0, got ${String(result.code)}:\n${runOutput(result)}`);
    return expectOkData(result.stdout, schema, label);
  };
  const effectiveApprovalOf = async (token: string, label: string): Promise<string | undefined> =>
    (await callOk(token, ['secrets', 'available'], availableSecretsSchema, label)).find((entry) => entry.pool === 'smoke' && entry.name === 'echo')?.effectiveApproval;
  const waitingEffective = await effectiveApprovalOf(secretApproval.token, 'ztab secrets available for the approval credential');
  assert(waitingEffective === 'owner', `secrets available: expected effectiveApproval owner for the approval credential, got ${String(waitingEffective)}.`);
  const refusedEffective = await effectiveApprovalOf(secretAuto.token, 'ztab secrets available for the auto credential on a batch secret');
  assert(refusedEffective === 'refused', `secrets available: expected effectiveApproval refused for the auto credential on a batch secret, got ${String(refusedEffective)}.`);
  const approveAsOwner = async (projectId: string, label: string): Promise<void> => {
    const previewed = await runZtabOk(baseUrl, ['--as-owner', 'project', 'show', projectId, '--preview', '--all'], ownerEnv, projectPreviewOutputSchema, `preview ${label}`);
    assert(previewed.project.projectHash !== null, `${label}: expected a preview projectHash.`);
    await runZtabOk(baseUrl, ['project', 'approve', projectId, '--expect-hash', previewed.project.projectHash], ownerEnv, projectApproveOutputSchema, `approve ${label}`);
  };
  const liveCall = (serverUrl: string, token: string, query: string, note: string) =>
    startZtab(['--json', '--server', serverUrl, 'call', 'smoke/echo', 'GET', `https://echo.smoke.test/echo?q=${query}`, '--note', note, '--wait', '--wait-timeout', '60'], { ZTAB_TOKEN: token });
  const pendingCall = await callOk(
    secretApproval.token,
    ['call', 'smoke/echo', 'GET', 'https://echo.smoke.test/echo?q=approval', '--wait', '--wait-timeout', '2'],
    pendingCallSchema,
    'ztab call with the approval credential',
  );
  const beforeApproval = await callOk(secretApproval.token, ['op', 'show', pendingCall.operationId], operationShowSchema, 'ztab op show before approval');
  assert(beforeApproval.status === 'proposed' && beforeApproval.result === null, 'secret approval call: expected a proposed item without a result.');
  const callPreview = await runZtabOk(
    baseUrl,
    ['--as-owner', 'project', 'show', pendingCall.projectId, '--preview', '--all'],
    ownerEnv,
    projectPreviewOutputSchema,
    'preview secret call project',
  );
  assert(callPreview.project.projectHash !== null, 'secret approval call: expected a preview projectHash.');
  const approvedCall = await runZtabOk(
    baseUrl,
    ['project', 'approve', pendingCall.projectId, '--expect-hash', callPreview.project.projectHash, '--wait', '--wait-timeout', '10'],
    ownerEnv,
    projectGetOutputSchema,
    'approve secret call project',
  );
  assert(approvedCall.operations.every((operation) => operation.status === 'executed'), 'secret approval call: expected the item executed.');
  const approvedRecord = await callOk(secretApproval.token, ['op', 'show', pendingCall.operationId], operationShowSchema, 'ztab op show after approval');
  assert(approvedRecord.status === 'executed' && approvedRecord.result !== null, 'secret approval call: expected an executed item with a result.');
  const approvedBody = JSON.stringify(approvedRecord.result.response.body);
  assert(approvedRecord.result.request.headers.authorization === echoMarker, 'secret approval call: expected the marker in the stored request.');
  assert(approvedBody.includes(echoMarker), 'secret approval call: expected the echoed body to carry the marker.');
  assert(!exposesAny(approvedBody, [echoValue]), 'secret approval call: the echoed body carried the secret value.');

  const batchRefused = await runAgentCall(
    secretAuto.token,
    ['call', 'smoke/echo', 'GET', 'https://echo.smoke.test/echo', '--wait'],
    'ztab call with the auto credential on a batch secret',
  );
  assert(batchRefused.result.code === 21, `auto credential on a batch secret: expected exit 21, got ${String(batchRefused.result.code)}:\n${runOutput(batchRefused.result)}`);
  assertErrorReason(parseEnvelope(batchRefused.result.stdout, batchRefused.label), 'secret_policy_batch', batchRefused.label);
  const autoPolicy = await runSecretCli(['secret', 'set', 'smoke/echo', '--approval', 'auto'], secretUpdateOutputSchema, 'ztab secret set smoke/echo --approval auto');
  assert(autoPolicy.secret.approvalPolicy === 'auto', 'secret set: expected policy auto.');
  const autoStarted = Date.now();
  const autoCall = await callOk(
    secretAuto.token,
    ['call', 'smoke/echo', 'GET', 'https://echo.smoke.test/echo?q=auto', '--wait', '--wait-timeout', '30'],
    executedCallSchema,
    'ztab call --wait with the auto credential',
  );
  assert(Date.now() - autoStarted < 30_000, 'auto secret call: expected the call to return before the wait timeout.');
  const autoBody = JSON.stringify(autoCall.result.response.body);
  assert(autoCall.result.response.status === 200 && autoCall.result.response.scrubbed > 0, 'auto secret call: expected a scrubbed 200.');
  assert(autoBody.includes(echoMarker) && !exposesAny(autoBody, [echoValue]), 'auto secret call: expected the marker and not the value.');
  const offList = await runAgentCall(
    secretAuto.token,
    ['call', 'smoke/echo', 'GET', 'https://other.smoke.test/echo', '--wait'],
    'ztab call to a host outside the allowlist',
  );
  assert(offList.result.code === 20, `call outside the allowlist: expected exit 20, got ${String(offList.result.code)}:\n${runOutput(offList.result)}`);
  const offListEnvelope = parseEnvelope(offList.result.stdout, offList.label);
  assertErrorCode(offListEnvelope, 'constraint_violation', offList.label);
  assertErrorReason(offListEnvelope, 'host_not_allowed', offList.label);
  const secretDoctor = await runZtabOk(baseUrl, ['doctor'], ownerEnv, doctorDataSchema, 'ztab doctor with an auto secret');
  const autoCheck = secretDoctor.checks.find((entry) => entry.id === 'secrets.auto');
  assert(autoCheck?.status === 'warn' && autoCheck.message.includes('smoke/echo'), 'doctor: expected secrets.auto to warn about smoke/echo.');
  assert(checkStatus(secretDoctor.checks, 'secrets.tls_env') === 'ok', 'doctor: expected secrets.tls_env ok.');
  assert(checkStatus(secretDoctor.checks, 'secrets.transport') === 'ok', 'doctor: expected secrets.transport ok.');
  assert(checkStatus(secretDoctor.checks, 'release.enabled') === 'ok', 'doctor: expected release.enabled ok with the server switch off.');
  const autoEffective = await effectiveApprovalOf(secretAuto.token, 'ztab secrets available for the auto credential on an auto secret');
  assert(autoEffective === 'auto', `secrets available: expected effectiveApproval auto for the auto credential on an auto secret, got ${String(autoEffective)}.`);

  console.log('smoke: checking live approval: the agent waits on its event stream and learns the owner decision without polling...');
  const liveAgent = await runSecretCli(['cred', 'create', '--name', 'smoke live agent', '--mode', 'approval', ...secretCallGrant], credentialIssueOutputSchema, 'issue live agent credential');
  const liveNote = 'smoke-live-reason: the user asked for the echo of q=live';
  const follower = startZtab(['--json', '--server', baseUrl, 'events'], { ZTAB_TOKEN: liveAgent.token });
  await follower.waitForStdout(/"name":"ready"/u, 'ztab events before the live call');
  const liveProxy = await startCountingProxy(baseUrl);
  proxies.push(liveProxy);
  const liveSession = liveCall(liveProxy.url, liveAgent.token, 'live', liveNote);
  const [, liveProjectId = ''] = await liveSession.waitForStderr(projectWaitingLine, 'ztab call --wait --note on the live stream');
  await waitUntil(() => streamOpens(liveProxy) === 1 && projectReads(liveProxy, liveProjectId) >= 1, 'live call: the agent opens its stream, then reads the project');
  const readsBeforePause = projectReads(liveProxy, liveProjectId);
  await pause(4_000);
  assert(
    projectReads(liveProxy, liveProjectId) === readsBeforePause && streamOpens(liveProxy) === 1,
    `live call: expected no polling while the stream is open, got ${String(projectReads(liveProxy, liveProjectId) - readsBeforePause)} more reads.`,
  );
  const ownerView = await runZtabOk(baseUrl, ['--as-owner', 'project', 'show', liveProjectId], ownerEnv, projectGetOutputSchema, 'owner reads the live project');
  assert(ownerView.project.note === liveNote && ownerView.project.status === 'submitted', 'live call: expected the owner to see the agent note on the submitted project.');
  const ownerHuman = await runZtab(['--server', baseUrl, '--as-owner', 'project', 'show', liveProjectId], ownerEnv);
  assert(ownerHuman.code === 0, `owner project show: expected exit 0:\n${runOutput(ownerHuman)}`);
  const untrustedAt = ownerHuman.stdout.indexOf('UNTRUSTED AGENT TEXT');
  assert(untrustedAt !== -1 && ownerHuman.stdout.indexOf(liveNote) > untrustedAt, 'owner project show: expected the note under UNTRUSTED AGENT TEXT.');
  const readsBeforeDecision = projectReads(liveProxy, liveProjectId);
  await approveAsOwner(liveProjectId, 'live call project');
  const liveRun = await liveSession.done;
  secretOutputs.push(liveRun.stdout, liveRun.stderr);
  assert(liveRun.code === 0, `live call: expected exit 0, got ${String(liveRun.code)}:\n${runOutput(liveRun)}`);
  const liveExecuted = expectOkData(liveRun.stdout, executedCallSchema, 'live call result');
  assert(liveExecuted.projectId === liveProjectId && liveExecuted.result.response.status === 200, 'live call: expected the executed call of the waiting project.');
  assert(liveRun.stderr.match(new RegExp(projectWaitingLine.source, 'gu'))?.length === 1, 'live call: expected exactly one waiting line on stderr.');
  const decisionReads = projectReads(liveProxy, liveProjectId) - readsBeforeDecision;
  assert(decisionReads >= 1 && decisionReads <= 4 && streamOpens(liveProxy) === 1, `live call: expected the decision to arrive over the one stream with event-driven reads, got ${String(decisionReads)} reads and ${String(streamOpens(liveProxy))} opens.`);
  await follower.waitForStdout(/"status":"executed"/u, 'ztab events after the live call');
  await runSecretCli(['cred', 'revoke', liveAgent.credential.id], credentialRevokeOutputSchema, 'revoke the live agent credential');
  const followed = await Promise.race([follower.done, pause(20_000).then(() => null)]);
  assert(followed !== null, 'ztab events: expected the stream to end within one heartbeat of the revocation.');
  const frames = streamFrames(followed.stdout, 'ztab events frames');
  const liveStatuses = projectStatusesIn(frames, liveProjectId);
  assert(followed.code === 0 && frames[0]?.name === 'ready', `ztab events: expected exit 0 and ready first, got ${String(followed.code)}:\n${runOutput(followed)}`);
  assert(
    liveStatuses.at(-1) === 'executed' && liveStatuses.slice(0, -1).some((status) => status === 'approved' || status === 'executing'),
    `ztab events: expected approved or executing, then executed, got ${liveStatuses.join(', ')}.`,
  );
  const lastFrame = frames.at(-1);
  assert(lastFrame?.name === 'end' && lastFrame.data.reason === 'revoked', `ztab events: expected the stream to end with revoked, got ${JSON.stringify(lastFrame)}.`);
  assert(!followed.stdout.includes(liveNote) && !followed.stdout.includes('q=live'), 'ztab events: the stream carried agent text.');

  console.log('smoke: checking the secret release mode switch...');
  const beforeRelease = await runSecretCli(['secret', 'show', 'smoke/echo'], secretPublicSchema, 'ztab secret show smoke/echo before --release');
  assert(beforeRelease.releaseMode === undefined, 'secret show: expected release mode off by default.');
  const releasable = await runSecretCli(['secret', 'set', 'smoke/echo', '--release', 'approval'], secretUpdateOutputSchema, 'ztab secret set smoke/echo --release approval');
  assert(releasable.secret.releaseMode === 'approval', 'secret set --release: expected release mode approval.');
  assert(releasable.secret.configVersion === beforeRelease.configVersion, 'secret set --release: expected configVersion unchanged.');
  const lowered = await runSecretCli(['secret', 'set', 'smoke/echo', '--release', 'off'], secretUpdateOutputSchema, 'ztab secret set smoke/echo --release off');
  assert(lowered.secret.releaseMode === undefined && lowered.secret.configVersion === beforeRelease.configVersion, 'secret set --release off: expected off and configVersion unchanged.');

  console.log('smoke: checking command profiles and release grants...');
  const device = await runSecretCli(['cred', 'create', '--name', 'smoke-device', '--mode', 'approval'], credentialIssueOutputSchema, 'ztab cred create smoke-device without grants');
  assert(device.credential.connectionId === null && device.credential.grants.length === 0, 'cred create: expected a connection-less credential with no grants.');
  const ghProfile = await runSecretCli(
    ['release', 'profile', 'create', 'smoke-gh', '--secret', 'smoke/echo', '--target', 'env:GH_TOKEN', '--exec', '/usr/bin/env', '--free-args', 'any', '--description', 'smoke env profile'],
    releaseProfileChangeOutputSchema,
    'ztab release profile create smoke-gh',
  );
  assert(ghProfile.profile.configVersion === 1 && ghProfile.warnings.some((warning) => warning.reason === 'free_args_any'), 'release profile create: expected configVersion 1 and the free_args_any warning.');
  const refusedProfile = await runZtabError(
    baseUrl,
    ['release', 'profile', 'create', 'smoke-loader', '--secret', 'smoke/echo', '--target', 'env:LD_PRELOAD', '--exec', '/usr/bin/env'],
    ownerEnv,
    'validation',
    2,
    'ztab release profile create with LD_PRELOAD',
  );
  assertErrorReason(refusedProfile, 'env_name_refused', 'ztab release profile create with LD_PRELOAD');
  const refusedLease = await runZtabError(baseUrl, ['release', 'grant', 'smoke-gh', '--cred', 'smoke-device', '--mode', 'lease', '--lease', '1h'], ownerEnv, 'validation', 2, 'ztab release grant --mode lease on an off secret');
  assertErrorReason(refusedLease, 'lease_not_admitted', 'ztab release grant --mode lease on an off secret');
  await runSecretCli(['secret', 'set', 'smoke/echo', '--release', 'lease'], secretUpdateOutputSchema, 'ztab secret set smoke/echo --release lease');
  const leaseGrant = await runSecretCli(['release', 'grant', 'smoke-gh', '--cred', 'smoke-device', '--mode', 'lease', '--lease', '1h', '--per-day', '20'], releaseGrantOutputSchema, 'ztab release grant smoke-gh');
  assert(leaseGrant.grant.mode === 'lease' && leaseGrant.grant.leaseSeconds === 3600 && leaseGrant.grant.releasesPerDay === 20, 'release grant: expected a one-hour lease grant with 20 releases a day.');
  const listedDevice = (await runSecretCli(['cred', 'list'], credentialsListOutputSchema, 'ztab cred list with a release grant')).find((entry) => entry.id === device.credential.id);
  assert(listedDevice?.releaseGrants?.[0]?.profile === 'smoke-gh', 'cred list: expected the smoke-gh release grant on smoke-device.');
  const retargeted = await runSecretCli(['release', 'profile', 'set', 'smoke-gh', '--target', 'file:GH_TOKEN_FILE'], releaseProfileChangeOutputSchema, 'ztab release profile set smoke-gh');
  assert(retargeted.profile.configVersion === 2 && retargeted.warnings.some((warning) => warning.reason === 'grants_affected'), 'release profile set: expected configVersion 2 and grants_affected.');
  const shownProfile = await runSecretCli(['release', 'profile', 'show', 'smoke-gh'], releaseProfileGetOutputSchema, 'ztab release profile show smoke-gh');
  assert(shownProfile.profile.grants.length === 1 && shownProfile.releases.length === 0, 'release profile show: expected one grant and no releases.');
  const ungranted = await runSecretCli(['release', 'ungrant', 'smoke-gh', '--cred', 'smoke-device'], releaseGrantOutputSchema, 'ztab release ungrant smoke-gh');
  assert(ungranted.grant.removedAt !== null && ungranted.profile.grants.length === 0, 'release ungrant: expected the grant removed.');
  await runSecretCli(['release', 'profile', 'delete', 'smoke-gh'], releaseProfileChangeOutputSchema, 'ztab release profile delete smoke-gh');
  const remaining = await runSecretCli(['release', 'profile', 'list'], releaseProfilesListOutputSchema, 'ztab release profile list after delete');
  assert(remaining.length === 0, 'release profile list: expected no live profile after delete.');
  await runSecretCli(['secret', 'set', 'smoke/echo', '--release', 'off'], secretUpdateOutputSchema, 'ztab secret set smoke/echo --release off after the profiles');
  assert(
    secretOutputs.every((output) => !exposesAny(output, [lifecycleValue, rotatedValue, echoValue])),
    'secret calls: the secret value appeared in CLI output.',
  );

  console.log('smoke: checking a release request, the owner approval and the single collect...');
  const releaseValue = 'smoke-release-VALUE-0123456789abcdef';
  const releaseValueFile = join(secretValueDir, 'release-value');
  writeFileSync(releaseValueFile, `${releaseValue}\n`, { mode: 0o600 });
  await runSecretCli(
    ['secret', 'create', 'smoke/release', '--value-file', releaseValueFile, '--placement', 'header:Authorization:bearer', '--host', 'echo.smoke.test'],
    secretCreateOutputSchema,
    'ztab secret create smoke/release',
  );
  const releaseMode = await runSecretCli(['secret', 'set', 'smoke/release', '--release', 'approval'], secretUpdateOutputSchema, 'ztab secret set smoke/release --release approval');
  assert(releaseMode.secret.releaseMode === 'approval', 'secret set --release approval: expected release mode approval on smoke/release.');
  const printProfile = await runSecretCli(
    ['release', 'profile', 'create', 'smoke-print', '--secret', 'smoke/release', '--target', 'stdout'],
    releaseProfileChangeOutputSchema,
    'ztab release profile create smoke-print',
  );
  assert(printProfile.warnings.some((warning) => warning.reason === 'stdout_read'), 'release profile create: expected the stdout_read warning.');
  const releaseDevice = await runSecretCli(['cred', 'create', '--name', 'smoke-release-device', '--mode', 'approval'], credentialIssueOutputSchema, 'ztab cred create smoke-release-device');
  await runSecretCli(['release', 'grant', 'smoke-print', '--cred', 'smoke-release-device', '--mode', 'approval'], releaseGrantOutputSchema, 'ztab release grant smoke-print');
  const releaseClaim = { freeArgs: [], hostname: 'smoke-device', cwd: '/smoke', cliVersion: 'smoke', subcommand: 'print' };
  const agentRelease = (path: string, body?: unknown): Promise<Envelope> =>
    fetchEnvelope(
      `${baseUrl}${path}`,
      {
        method: 'POST',
        headers: { authorization: `Bearer ${releaseDevice.token}`, ...(body === undefined ? {} : { 'content-type': 'application/json' }) },
        ...(body === undefined ? {} : { body: JSON.stringify(body) }),
      },
      `agent ${path}`,
    );
  const switchedOff = await agentRelease('/api/releases', { profile: 'smoke-print', claim: releaseClaim });
  assertErrorReason(switchedOff, 'release_disabled_server', 'release request with ZTAB_RELEASE_ENABLED unset');
  const disabledPrint = await runZtab(['--json', '--server', baseUrl, 'release', 'print', 'smoke-print'], { ZTAB_TOKEN: releaseDevice.token });
  secretOutputs.push(disabledPrint.stdout, disabledPrint.stderr);
  assert(disabledPrint.code === 4 && disabledPrint.stdout === '', `ztab release print with ZTAB_RELEASE_ENABLED unset: expected exit 4 and nothing on stdout, got ${String(disabledPrint.code)}:\n${runOutput(disabledPrint)}`);
  assertErrorReason(parseEnvelope(stderrEnvelope(disabledPrint.stderr), 'ztab release print with the switch off'), 'release_disabled_server', 'ztab release print with ZTAB_RELEASE_ENABLED unset');
  console.log('smoke: rebooting with ZTAB_EVENTS=false: the same live call waits by polling...');
  const eventsOnServerLogs = serverLogs(server);
  await killServer(server);
  server = await bootServer({
    port,
    dataDir,
    webDistDir,
    masterKey,
    fakeGmailCallLog: fakeCallLog,
    fakeDriveCallLog,
    fakeDriveStateFile,
    fakeHttpCallLog,
    extraEnv: { ZTAB_EVENTS: 'false' },
  });
  const eventsOff = await runZtabError(baseUrl, ['events'], { ZTAB_TOKEN: secretApproval.token }, 'not_found', 5, 'ztab events with ZTAB_EVENTS=false');
  assertErrorReason(eventsOff, 'events_disabled', 'ztab events with ZTAB_EVENTS=false');
  const pollingProxy = await startCountingProxy(baseUrl);
  proxies.push(pollingProxy);
  const pollingSession = liveCall(pollingProxy.url, secretApproval.token, 'polling', 'smoke-polling-reason: the stream is off');
  const [, pollingProjectId = ''] = await pollingSession.waitForStderr(projectWaitingLine, 'ztab call --wait with the stream off');
  await waitUntil(() => projectReads(pollingProxy, pollingProjectId) >= 2, 'call with the stream off: the agent polls');
  await approveAsOwner(pollingProjectId, 'polling call project');
  const pollingRun = await pollingSession.done;
  secretOutputs.push(pollingRun.stdout, pollingRun.stderr);
  assert(pollingRun.code === 0, `call with the stream off: expected exit 0, got ${String(pollingRun.code)}:\n${runOutput(pollingRun)}`);
  assert(expectOkData(pollingRun.stdout, executedCallSchema, 'polling call result').projectId === pollingProjectId, 'call with the stream off: expected the executed call.');
  assert(streamOpens(pollingProxy) === 1, `call with the stream off: expected one refused stream open, then polling only, got ${String(streamOpens(pollingProxy))} opens.`);

  const firstServerLogs = `${eventsOnServerLogs}${serverLogs(server)}`;
  await killServer(server);
  console.log('smoke: building the CLI bundle...');
  const cliDistDir = join(tempDir('ztab-smoke-cli-'), 'cli');
  const builtCli = await run(['scripts/build-cli.ts', '--out-dir', cliDistDir], {});
  assert(builtCli.code === 0, `pnpm run build:cli failed (exit ${String(builtCli.code)}):\n${runOutput(builtCli)}`);
  console.log('smoke: rebooting the server with ZTAB_RELEASE_ENABLED=true and the CLI bundle...');
  server = await bootServer({
    port,
    dataDir,
    webDistDir,
    masterKey,
    fakeGmailCallLog: fakeCallLog,
    fakeDriveCallLog,
    fakeDriveStateFile,
    fakeHttpCallLog,
    auditAnchorFile,
    backupDir,
    notifyWebhookUrl: `http://127.0.0.1:${String(webhookPort)}/ztab-hook`,
    notifyWebhookSecretFile: webhookSecretFile,
    releaseEnabled: true,
    cliDistDir,
  });
  const requestedRelease = await agentRelease('/api/releases', { profile: 'smoke-print', claim: releaseClaim });
  const pendingRelease = expectOkData(JSON.stringify(requestedRelease), releasePublicSchema, 'agent release request');
  assert(pendingRelease.status === 'pending', `release request: expected pending, got ${pendingRelease.status}.`);
  const releaseNotice = await waitForDelivery('release.awaiting_approval', (payload) => payload.event === 'release.awaiting_approval' && payload.releaseId === pendingRelease.id);
  assert(signedByWebhookSecret(releaseNotice), 'release.awaiting_approval: expected a signed delivery.');
  const prematureCollect = await agentRelease(`/api/releases/${pendingRelease.id}/collect`);
  assertErrorReason(prematureCollect, 'release_not_approved', 'collect of a pending release');
  const listedPending = await runSecretCli(['release', 'pending'], releasesListOutputSchema, 'ztab release pending');
  assert(listedPending.some((entry) => entry.id === pendingRelease.id), 'release pending: expected the agent request in the list.');
  const scriptedApproval = await runZtabError(baseUrl, ['release', 'approve', pendingRelease.id], ownerEnv, 'validation', 2, 'ztab release approve without --hash');
  assertErrorReason(scriptedApproval, 'hash_required', 'ztab release approve without --hash');
  const approvedRelease = await runSecretCli(['release', 'approve', pendingRelease.id, '--hash', pendingRelease.bindingHash], releaseDetailOutputSchema, 'ztab release approve');
  assert(approvedRelease.release.status === 'approved' && approvedRelease.release.decidedBy === 'owner', 'release approve: expected an owner-approved release.');
  const collectResponse = await fetch(`${baseUrl}/api/releases/${pendingRelease.id}/collect`, { method: 'POST', headers: { authorization: `Bearer ${releaseDevice.token}` } });
  assert(collectResponse.headers.get('cache-control') === 'no-store', 'release collect: expected Cache-Control: no-store.');
  const collectedRelease = expectOkData(await collectResponse.text(), releaseCollectOutputSchema, 'agent release collect');
  assert(collectedRelease.value.kind === 'token' && collectedRelease.value.value === releaseValue, 'release collect: expected the planted value exactly.');
  const secondCollect = await agentRelease(`/api/releases/${pendingRelease.id}/collect`);
  assertErrorCode(secondCollect, 'conflict', 'second release collect');
  assertErrorReason(secondCollect, 'already_collected', 'second release collect');
  assert(
    secretOutputs.every((output) => !exposesAny(output, [releaseValue])),
    'release: the released value appeared in CLI output.',
  );

  console.log('smoke: checking the CLI bundle and a fleet device token file...');
  const attestedBundle = expectOkData(JSON.stringify(await fetchEnvelope(`${baseUrl}/api/cli/manifest`, {}, 'GET /api/cli/manifest')), cliBundleManifestSchema, 'GET /api/cli/manifest');
  const bundleResponse = await fetch(`${baseUrl}/api/cli/bundle`);
  assert(bundleResponse.status === 200, `GET /api/cli/bundle: expected 200, got ${String(bundleResponse.status)}.`);
  const servedBundle = Buffer.from(await bundleResponse.arrayBuffer());
  const servedBundleSha256 = createHash('sha256').update(servedBundle).digest('hex');
  assert(attestedBundle.sha256 === servedBundleSha256, 'GET /api/cli/bundle: expected the sha256 that /api/cli/manifest names.');
  const deviceDir = tempDir('ztab-smoke-device-');
  const deviceCli = join(deviceDir, 'bin', CLI_BUNDLE_FILE);
  mkdirSync(join(deviceDir, 'bin'), { mode: 0o700 });
  writeFileSync(deviceCli, servedBundle, { mode: 0o755 });
  const deviceTokenFile = join(deviceDir, 'config', 'agent-token');
  const tokenOut = await runZtab(['--json', '--server', baseUrl, 'cred', 'create', '--name', 'smoke-fleet-device', '--mode', 'approval', '--token-out', deviceTokenFile], ownerEnv);
  secretOutputs.push(tokenOut.stdout, tokenOut.stderr);
  assert(tokenOut.code === 0, `ztab cred create --token-out: expected exit 0, got ${String(tokenOut.code)}:\n${runOutput(tokenOut)}`);
  const tokenOutData = expectOkData(tokenOut.stdout, z.strictObject({ credential: z.looseObject({ id: z.uuid() }), tokenFile: z.string(), warnings: z.array(z.unknown()) }), 'ztab cred create --token-out');
  const deviceToken = readFileSync(deviceTokenFile, 'utf8').trim();
  assert(tokenOutData.tokenFile === deviceTokenFile && (statSync(deviceTokenFile).mode & 0o777) === 0o600, 'cred create --token-out: expected a new 0600 token file at the given path.');
  assert(!exposesAny(`${tokenOut.stdout}${tokenOut.stderr}`, [deviceToken]) && !/ztab_[0-9a-f]{8}-/u.test(tokenOut.stdout), 'cred create --token-out: the token appeared in CLI output.');
  await runZtabError(baseUrl, ['cred', 'create', '--name', 'smoke-fleet-device-2', '--mode', 'approval', '--token-out', deviceTokenFile], ownerEnv, 'conflict', 6, 'ztab cred create --token-out onto an existing file');
  assert(readFileSync(deviceTokenFile, 'utf8').trim() === deviceToken, 'cred create --token-out: expected an existing token file left unchanged.');
  await runSecretCli(['release', 'grant', 'smoke-print', '--cred', 'smoke-fleet-device', '--mode', 'approval'], releaseGrantOutputSchema, 'ztab release grant smoke-print to smoke-fleet-device');
  const bundleHealth = await runCliBundle(deviceCli, ['--json', '--server', baseUrl, 'health'], {});
  assert(bundleHealth.code === 0, `CLI bundle health: expected exit 0, got ${String(bundleHealth.code)}:\n${runOutput(bundleHealth)}`);
  assert(expectOkData(bundleHealth.stdout, healthDataSchema, 'CLI bundle health').sha === attestedBundle.commit, 'CLI bundle health: expected the attested commit.');
  const bundleReleases = await runCliBundle(deviceCli, ['--json', 'release', 'list'], { ZTAB_SERVER: baseUrl, ZTAB_TOKEN_FILE: deviceTokenFile });
  secretOutputs.push(bundleReleases.stdout, bundleReleases.stderr);
  assert(bundleReleases.code === 0, `CLI bundle release list: expected exit 0, got ${String(bundleReleases.code)}:\n${runOutput(bundleReleases)}`);
  const deviceProfiles = expectOkData(bundleReleases.stdout, registryReleasesOutputSchema, 'CLI bundle release list');
  assert(deviceProfiles.map((profile) => profile.name).join(',') === 'smoke-print', 'CLI bundle release list: expected exactly the smoke-print grant.');

  console.log('smoke: checking a lease grant and an env profile run of a recording executable...');
  const recorderDir = tempDir('ztab-smoke-recorder-');
  const recorder = join(recorderDir, 'record-release');
  writeFileSync(recorder, recordingExecutable('SMOKE_RECORD_FILE'), { mode: 0o755 });
  const releaseTokenFile = join(recorderDir, 'device-token');
  writeFileSync(releaseTokenFile, `${releaseDevice.token}\n`, { mode: 0o600 });
  const releaseSha256 = createHash('sha256').update(releaseValue).digest('hex');
  await runSecretCli(['secret', 'set', 'smoke/release', '--release', 'lease'], secretUpdateOutputSchema, 'ztab secret set smoke/release --release lease');
  await runSecretCli(
    ['release', 'profile', 'create', 'smoke-env', '--secret', 'smoke/release', '--target', 'env:SMOKE_RELEASE_TOKEN', '--exec', recorder, '--free-args', 'none'],
    releaseProfileChangeOutputSchema,
    'ztab release profile create smoke-env',
  );
  await runSecretCli(['release', 'grant', 'smoke-env', '--cred', 'smoke-release-device', '--mode', 'lease', '--lease', '1h'], releaseGrantOutputSchema, 'ztab release grant smoke-env --mode lease');
  const releaseDoctor = await runZtabOk(baseUrl, ['doctor'], ownerEnv, doctorDataSchema, 'ztab doctor with release on');
  const releaseCheck = (id: string) => releaseDoctor.checks.find((entry) => entry.id === id);
  assert(releaseCheck('release.enabled')?.status === 'warn', 'doctor: expected release.enabled to warn with the server switch on.');
  assert(releaseCheck('release.lease')?.status === 'warn' && releaseCheck('release.lease')?.message.includes('smoke-env/smoke-release-device') === true, 'doctor: expected release.lease to name smoke-env/smoke-release-device.');
  assert(releaseCheck('release.stdout')?.status === 'warn' && releaseCheck('release.stdout')?.message.includes('smoke-print') === true, 'doctor: expected release.stdout to name smoke-print.');
  assert(checkStatus(releaseDoctor.checks, 'release.argv') === 'ok' && checkStatus(releaseDoctor.checks, 'release.overdue') === 'ok', 'doctor: expected release.argv and release.overdue ok.');
  const deviceRunEnv = (record: string): NodeJS.ProcessEnv => ({ ZTAB_SERVER: baseUrl, ZTAB_TOKEN: releaseDevice.token, ZTAB_TOKEN_FILE: releaseTokenFile, SMOKE_RECORD_FILE: record });
  const recordedRun = (record: string, label: string): z.output<typeof recordedRunSchema> => {
    assert(existsSync(record), `${label}: expected the recording executable to have run.`);
    const recorded = parseJson(readFileSync(record, 'utf8'), recordedRunSchema, label);
    assert(recorded.sha256 === releaseSha256 && recorded.length === releaseValue.length, `${label}: expected the released value in SMOKE_RELEASE_TOKEN.`);
    assert(recorded.bridgeVariables.length === 0, `${label}: expected no bridge token variable in the child, got ${recorded.bridgeVariables.join(', ')}.`);
    return recorded;
  };

  const firstRecord = join(recorderDir, 'first.json');
  const firstSession = startZtab(['--json', 'release', 'run', 'smoke-env'], deviceRunEnv(firstRecord));
  const [, firstReleaseId = ''] = await firstSession.waitForStderr(releaseWaitingLine, 'first ztab release run smoke-env');
  assert(!existsSync(firstRecord), 'first ztab release run: the command started before the owner approval.');
  const firstPending = (await runSecretCli(['release', 'pending'], releasesListOutputSchema, 'ztab release pending before the lease approval')).find((entry) => entry.id === firstReleaseId);
  assert(firstPending !== undefined, 'release pending: expected the waiting device release in the list.');
  const leaseApproval = await runSecretCli(['release', 'approve', firstReleaseId, '--hash', firstPending.bindingHash], releaseDetailOutputSchema, 'ztab release approve with a lease');
  assert(leaseApproval.release.openedLease && leaseApproval.grant?.leaseLive === true, 'release approve: expected the approval to open the lease of the grant.');
  const firstRun = await firstSession.done;
  secretOutputs.push(firstRun.stdout, firstRun.stderr);
  assert(firstRun.code === 0 && firstRun.stdout === '', `first ztab release run: expected exit 0 and nothing on stdout, got ${String(firstRun.code)}:\n${runOutput(firstRun)}`);
  recordedRun(firstRecord, 'first ztab release run');

  const secondRecord = join(recorderDir, 'second.json');
  const secondRun = await runZtab(['--json', 'release', 'run', '--wait-timeout', '0', 'smoke-env'], deviceRunEnv(secondRecord));
  secretOutputs.push(secondRun.stdout, secondRun.stderr);
  assert(secondRun.code === 0 && !releaseWaitingLine.test(secondRun.stderr), `second ztab release run: expected a release under the lease without waiting, got ${String(secondRun.code)}:\n${runOutput(secondRun)}`);
  recordedRun(secondRecord, 'second ztab release run');

  await runSecretCli(['release', 'lease', 'end', 'smoke-env', '--cred', 'smoke-release-device'], releaseGrantOutputSchema, 'ztab release lease end smoke-env');
  const thirdRecord = join(recorderDir, 'third.json');
  const thirdRun = await runZtab(['--json', 'release', 'run', '--wait-timeout', '2', 'smoke-env'], deviceRunEnv(thirdRecord));
  secretOutputs.push(thirdRun.stdout, thirdRun.stderr);
  assert(thirdRun.code === 6 && thirdRun.stdout === '', `third ztab release run after the lease ended: expected exit 6, got ${String(thirdRun.code)}:\n${runOutput(thirdRun)}`);
  assertErrorReason(parseEnvelope(stderrEnvelope(thirdRun.stderr), 'third ztab release run'), 'release_pending', 'third ztab release run after the lease ended');
  const thirdReleaseId = releaseWaitingLine.exec(thirdRun.stderr)?.[1] ?? '';
  assert(thirdReleaseId !== '' && !existsSync(thirdRecord), 'third ztab release run: expected it to wait for the owner and start nothing.');
  await runSecretCli(['release', 'reject', thirdReleaseId], releasePublicSchema, 'ztab release reject the third run');
  const envHistory = await runSecretCli(['release', 'history', '--profile', 'smoke-env'], releasesListOutputSchema, 'ztab release history --profile smoke-env');
  assert(
    JSON.stringify(envHistory.map((entry) => [entry.status, entry.decidedBy])) === JSON.stringify([['rejected', 'owner'], ['collected', 'lease'], ['collected', 'owner']]),
    `release history: expected an owner-approved run, a lease run and a rejected wait, got ${JSON.stringify(envHistory.map((entry) => [entry.status, entry.decidedBy]))}.`,
  );
  assert(secretOutputs.every((output) => !exposesAny(output, [releaseValue])), 'release run: the released value appeared in the CLI output.');
  const releaseBackup = await runSecretCli(['backup', 'create'], backupCreateOutputSchema, 'ztab backup create with release profiles');

  console.log('smoke: checking ledger invariants...');
  const capturedServerLogs = `${firstServerLogs}${serverLogs(server)}`;
  await killServer(server);
  server = null;
  const invariantsRun = await run(['adapters/db/seed.ts', 'smoke-invariants'], seedEnv(dataDir, masterKey));
  assert(
    invariantsRun.code === 0,
    `Smoke invariant query failed (exit ${String(invariantsRun.code)}):\n${invariantsRun.stdout}${invariantsRun.stderr}`,
  );
  const invariants = parseJson(invariantsRun.stdout, invariantsSchema, 'smoke invariants');
  assert(
    invariants.unauthorizedExecutedWrites.length === 0,
    `Ledger invariant failed: unauthorized executed writes ${invariants.unauthorizedExecutedWrites.join(', ')}`,
  );
  const calls = fakeCallCount(fakeCallLog) + fakeCallCount(fakeDriveCallLog);
  assert(
    invariants.googleCallAuditEvents === calls,
    `Expected google.call audit count ${String(invariants.googleCallAuditEvents)} to equal fake call count ${String(calls)}.`,
  );
  assert(
    invariants.secretCallsWithoutTwoKeys.length === 0,
    `G16 ledger invariant failed: executed secret calls without approval or both keys ${invariants.secretCallsWithoutTwoKeys.join(', ')}`,
  );
  assert(invariants.executedSecretCalls === 4, `G16 ledger invariant: expected 4 executed secret calls, got ${String(invariants.executedSecretCalls)}.`);
  assert(
    invariants.releasesWithoutOwnerAct.length === 0,
    `G17 ledger invariant failed: collected releases without the three switches and an owner act ${invariants.releasesWithoutOwnerAct.join(', ')}`,
  );
  assert(
    invariants.collectedReleases === 3 && invariants.releaseCollectedAuditEvents === 3,
    `G18 count: expected 3 collected releases and 3 release.collected events, got ${String(invariants.collectedReleases)} and ${String(invariants.releaseCollectedAuditEvents)}.`,
  );
  const httpCalls = fakeCallCount(fakeHttpCallLog);
  assert(
    invariants.httpCallAuditEvents === httpCalls && httpCalls > 0,
    `Expected http.call audit count ${String(invariants.httpCallAuditEvents)} to equal fake egress send count ${String(httpCalls)}.`,
  );

  console.log('smoke: grepping the decrypted ledger, audit payloads and logs for planted values...');
  const dumped = await run(['adapters/db/seed.ts', 'smoke-decrypted-dump'], seedEnv(dataDir, masterKey));
  assert(dumped.code === 0, `Decrypted ledger dump failed (exit ${String(dumped.code)}):\n${redactSmokeDiagnostic(dumped.stderr)}`);
  assert(dumped.stdout.includes(echoMarker), 'decrypted ledger dump: expected the marker, so the dump really holds decrypted rows.');
  const plantedValues = [lifecycleValue, rotatedValue, echoValue, releaseValue];
  const surfaces = [
    ['decrypted ledger and audit payloads', dumped.stdout],
    ['captured server logs', capturedServerLogs],
    ['fake egress call log', readFileSync(fakeHttpCallLog, 'utf8')],
    ['served CLI bundle', servedBundle.toString('utf8')],
  ] as const;
  assert(capturedServerLogs.length > 0, 'captured server logs: expected the server to have logged.');
  for (const [surface, text] of surfaces) {
    assert(!exposesAny(text, plantedValues), `${surface}: a planted secret value or one of its listed encodings appeared.`);
  }

  console.log('smoke: checking that restore lists the restored release profiles and grants...');
  const releaseRestore = await runPnpm(['run', 'restore', '--', '--from', releaseBackup.directory], { ...seedEnv(dataDir, masterKey), ZTAB_AUDIT_ANCHOR_FILE: auditAnchorFile });
  assert(releaseRestore.code === 0, `Offline restore verification with release profiles failed (exit ${String(releaseRestore.code)}):\n${runOutput(releaseRestore)}`);
  assert(
    releaseRestore.stderr.includes(
      'warning: restored release profiles and grants: smoke-env (smoke/release): smoke-release-device lease; smoke-print (smoke/release): smoke-fleet-device approval, smoke-release-device approval',
    ) && releaseRestore.stderr.includes(`warning: release grants removed, leases ended and profiles deleted after ${releaseBackup.manifest.createdAt} would be live again`),
    `Offline restore verification: expected the restored release profiles and grants.\n${runOutput(releaseRestore)}`,
  );
  assert(!exposesAny(`${releaseRestore.stdout}${releaseRestore.stderr}`, plantedValues), 'restore output: a planted secret value appeared.');

  console.log(`\nsmoke: PASS (${((Date.now() - startedAt) / 1000).toFixed(1)}s)`);
} catch (error) {
  console.error(`\nsmoke: FAIL\n${error instanceof SmokeFailure ? error.message : 'Unexpected smoke failure'}`);
  process.exitCode = 1;
} finally {
  if (server) await killServer(server);
  const receiver = webhookReceiver;
  if (receiver !== null) {
    receiver.closeAllConnections();
    await new Promise<void>((resolve) => {
      receiver.close(() => {
        resolve();
      });
    });
  }
  for (const proxy of proxies) await proxy.close();
  for (const dir of tempDirs) rmSync(dir, { recursive: true, force: true });
}
