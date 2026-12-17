import { spawnSync } from 'node:child_process';
import { createHash, createHmac, pbkdf2Sync, randomBytes, randomUUID } from 'node:crypto';
import { chmod, mkdir, readFile, rename, writeFile } from 'node:fs/promises';
import { dirname, isAbsolute, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { z } from 'zod';

import { createApiClient } from '#core/client/index.js';
import { canonicalize, jsonValueSchema, splitPrefixedToken } from '#core/domain/index.js';
import type { AppError, ConstraintGrant, ExecutionMode, Result } from '#core/domain/index.js';

import { builtImageReference, completedKanikoDigest, createdBuildUid } from './kaniko-image.ts';

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const manifestsDir = join(repoRoot, 'ops/k8s/test-cluster');
const namespace = 'ztab';
const absolutePath = z.string().min(1).refine(isAbsolute);
const publicOrigin = () => z.url().refine((value) => {
  if (!URL.canParse(value)) return false;
  const url = new URL(value);
  return url.protocol === 'https:' && url.origin === value;
}).parse(process.env.ZTAB_TEST_CLUSTER_ORIGIN);
const basePath = '/ztab';
const publicUrl = () => `${publicOrigin()}${basePath}`;
const neighbourUrl = () => `${publicOrigin()}/hello`;
const bridgePageTitle = '<title>zero-trust-ai-bridge</title>';
const registryPushHost = 'registry.ztab.svc.cluster.local:5000';
const registryPullHost = 'localhost:30510';
const imageRepository = 'ztab/server';
const serverDeployment = 'ztab-server';
const serverSecretName = 'ztab-server-env';
const ownerSecretName = 'ztab-owner-token';
const ownerSecretKey = 'owner-token';
const ownerSetupCodeFile = '/data/db/owner-setup-code';
const databaseName = 'ztab';
const databaseRole = 'ztab';
const postgresPod = 'postgres-0';
const postgresNamespace = 'postgres';
const agentCredentialName = 'node-exec';
const agentPoolName = 'fleet-test';
const agentTokenPrefix = 'ztab_';
const probeImage = 'public.ecr.aws/docker/library/busybox:1.37.0-glibc@sha256:42a9ff19af33811ee466b24c66384461d37c32dcc28d1d27d49b8aca816bd5ee';
const tokenDir = () => absolutePath.parse(process.env.ZTAB_TEST_CLUSTER_TOKEN_DIR);
const ownerTokenFile = () => join(tokenDir(), 'owner-token');
const agentTokenFile = () => join(tokenDir(), 'agent-token');
export const resolveKubeconfig = (override: string | undefined): string => absolutePath.parse(override);

const kubeconfig = () => resolveKubeconfig(process.env.ZTAB_TEST_CLUSTER_KUBECONFIG);
const newNamespaceScript = () => absolutePath.parse(process.env.ZTAB_TEST_CLUSTER_NAMESPACE_SCRIPT);
const manifestAccept = [
  'application/vnd.oci.image.manifest.v1+json',
  'application/vnd.oci.image.index.v1+json',
  'application/vnd.docker.distribution.manifest.v2+json',
  'application/vnd.docker.distribution.manifest.list.v2+json',
].join(', ');

export const testClusterOwnerEquivalence =
  'On the test cluster the deploying agent and every holder of the cluster kubeconfig are owner-equivalent: approval mode separates nothing on this instance, so it may hold only values an agent may hold directly, and a deployment that holds real secrets must not reuse this owner bootstrap.';

export const redact = (text: string, hidden: Iterable<string>): string =>
  [...hidden].filter((value) => value.length > 0).reduce((current, value) => current.replaceAll(value, '[redacted]'), text);

interface Redactor {
  keep: (value: string) => string;
  line: (text: string) => string;
  values: () => Iterable<string>;
}

export const createRedactor = (): Redactor => {
  const kept = new Set<string>();
  return {
    keep: (value) => {
      kept.add(value);
      return value;
    },
    line: (text) => redact(text, kept),
    values: () => kept,
  };
};

const redactor = createRedactor();

export const errorMessage = (cause: unknown, fallback: string): string => cause instanceof Error ? cause.message : fallback;

export const reportLine = (printer: Redactor, line: string): string => printer.line(line);

export const failureLine = (printer: Redactor, cause: unknown): string => printer.line(errorMessage(cause, 'Deployment failed'));

export const buildFailureMessage = (printer: Redactor, job: string, logs: string): string => `Image build ${job} failed:\n${printer.line(logs)}`;

export const renderTemplate = (template: string, values: Readonly<Record<string, string>>): string =>
  template.replace(/\{\{([A-Z_]+)\}\}/gu, (placeholder: string, key: string) => {
    const value = values[key];
    if (value === undefined) throw new Error(`No value for ${placeholder}`);
    return value;
  });

export const configHash = (template: string, values: Readonly<Record<string, string>>): string =>
  createHash('sha256').update(renderTemplate(template, { ...values, CONFIG_HASH: '' })).digest('hex').slice(0, 16);

export const scramSha256Verifier = (password: string, salt: Buffer = randomBytes(16), iterations = 4096): string => {
  const salted = pbkdf2Sync(password.normalize('NFKC'), salt, iterations, 32, 'sha256');
  const clientKey = createHmac('sha256', salted).update('Client Key').digest();
  const storedKey = createHash('sha256').update(clientKey).digest();
  const serverKey = createHmac('sha256', salted).update('Server Key').digest();
  return `SCRAM-SHA-256$${String(iterations)}:${salt.toString('base64')}$${storedKey.toString('base64')}:${serverKey.toString('base64')}`;
};

export const databaseSetupSql = (verifier: string): string =>
  [
    `SELECT 'CREATE ROLE ${databaseRole} LOGIN' WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '${databaseRole}')\\gexec`,
    `ALTER ROLE ${databaseRole} WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION PASSWORD '${verifier}';`,
    `SELECT 'CREATE DATABASE ${databaseName} OWNER ${databaseRole}' WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = '${databaseName}')\\gexec`,
    `REVOKE ALL ON DATABASE ${databaseName} FROM PUBLIC;`,
    `GRANT ALL ON DATABASE ${databaseName} TO ${databaseRole};`,
    '',
  ].join('\n');

export const ownerPeerAllowlist = (podCidrs: readonly string[]): string => ['127.0.0.0/8', '::1/128', ...podCidrs].join(',');

export const firstAssetPath = (html: string, base: string): string | null => {
  const match = new RegExp(`(?:src|href)="(${base}/assets/[^"]+)"`, 'u').exec(html);
  return match?.[1] ?? null;
};

interface CommandResult {
  status: number;
  stdout: Buffer;
  stderr: string;
}

interface RunOptions {
  input?: string | Buffer;
}

export const commandResult = (result: { error?: Error; status: number | null; stdout: Buffer; stderr: Buffer }, hidden: Iterable<string>): CommandResult => {
  if (result.error !== undefined) throw result.error;
  return { status: result.status ?? 1, stdout: result.stdout, stderr: redact(result.stderr.toString('utf8'), hidden) };
};

const runCommand = (command: string, args: readonly string[], options: RunOptions = {}): CommandResult => {
  const result = spawnSync(command, args, {
    cwd: repoRoot,
    env: { ...process.env, KUBECONFIG: kubeconfig() },
    maxBuffer: 512 * 1024 * 1024,
    ...(options.input === undefined ? {} : { input: options.input }),
  });
  return commandResult(result, redactor.values());
};

export const commandSucceeded = (status: number | null): boolean => status === 0;

export const commandOutput = (command: string, args: readonly string[], result: CommandResult, hidden: Iterable<string>): Buffer => {
  if (!commandSucceeded(result.status)) {
    const shown = redact([command, ...args].join(' '), hidden);
    const detail = result.stderr.trim() === '' ? redact(result.stdout.toString('utf8').trim(), hidden) : result.stderr.trim();
    throw new Error(`${shown} exited ${String(result.status)}: ${detail}`);
  }
  return result.stdout;
};

const runBuffer = (command: string, args: readonly string[], options: RunOptions = {}): Buffer =>
  commandOutput(command, args, runCommand(command, args, options), redactor.values());

const run = (command: string, args: readonly string[], options: RunOptions = {}): string =>
  runBuffer(command, args, options).toString('utf8');

const kubectl = (args: readonly string[], options: RunOptions = {}): string => run('kubectl', ['--namespace', namespace, ...args], options);

export const parseKubectlOutput = <Schema extends z.ZodType>(schema: Schema, text: string): z.output<Schema> | null => {
  if (text.trim() === '') return null;
  const parsed: unknown = JSON.parse(text);
  return schema.parse(parsed);
};

const kubectlGet = <Schema extends z.ZodType>(schema: Schema, args: readonly string[]): z.output<Schema> | null =>
  parseKubectlOutput(schema, kubectl(['get', ...args, '--ignore-not-found', '--output', 'json']));

const sleep = (ms: number): Promise<void> =>
  new Promise((done) => {
    setTimeout(done, ms);
  });

const report = (line: string): void => {
  console.log(reportLine(redactor, line));
};

export const assertCleanWorktree = (status: string): void => {
  if (status.trim() !== '') throw new Error('The worktree has uncommitted changes; commit and push before deploying');
};

export const deployableRevision = (sha: string, short: string, remoteBranches: string): { sha: string; short: string } => {
  if (remoteBranches.trim() === '') throw new Error(`${short.trim()} is on no remote branch; push it before deploying`);
  return { sha: sha.trim(), short: short.trim() };
};

const deployableCommit = (): { sha: string; short: string } => {
  assertCleanWorktree(run('git', ['status', '--porcelain']));
  const sha = run('git', ['rev-parse', 'HEAD']).trim();
  const short = run('git', ['rev-parse', '--short', 'HEAD']).trim();
  return deployableRevision(sha, short, run('git', ['branch', '--remotes', '--contains', sha]));
};

const readManifest = (file: string): Promise<string> => readFile(join(manifestsDir, file), 'utf8');

const applyManifest = async (file: string, values: Readonly<Record<string, string>> = {}): Promise<void> => {
  kubectl(['apply', '--filename', '-'], { input: renderTemplate(await readManifest(file), values) });
};

const rollout = (deployment: string, timeoutSeconds: number): void => {
  kubectl(['rollout', 'status', `deployment/${deployment}`, `--timeout=${String(timeoutSeconds)}s`]);
};

const secretSchema = z.object({ data: z.record(z.string(), z.string()).default({}) });

export const decodeSecretValue = (secret: z.output<typeof secretSchema> | null, key: string): string | null => {
  const encoded = secret?.data[key];
  return encoded === undefined ? null : Buffer.from(encoded, 'base64').toString('utf8');
};

export const keptSecretValue = (registry: Redactor, secret: z.output<typeof secretSchema> | null, key: string): string | null => {
  const value = decodeSecretValue(secret, key);
  return value === null ? null : registry.keep(value);
};

const secretValue = (name: string, key: string): string | null => keptSecretValue(redactor, kubectlGet(secretSchema, ['secret', name]), key);

const secretManifest = (name: string, stringData: Readonly<Record<string, string>>): string =>
  JSON.stringify({
    apiVersion: 'v1',
    kind: 'Secret',
    type: 'Opaque',
    metadata: { name, namespace, labels: { 'app.kubernetes.io/part-of': 'ztab' } },
    stringData,
  });

export const secretWriteOperation = (exists: boolean): 'replace' | 'create' => exists ? 'replace' : 'create';

const writeSecret = (name: string, stringData: Readonly<Record<string, string>>, exists: boolean): void => {
  kubectl([secretWriteOperation(exists), '--filename', '-'], { input: secretManifest(name, stringData) });
};

export const serverSecretState = (databaseUrl: string | null, masterKey: string | null): 'keep' | 'generate' => {
  if (databaseUrl !== null && masterKey !== null) return 'keep';
  if (databaseUrl !== null || masterKey !== null) throw new Error(`Secret ${serverSecretName} is incomplete; delete it only together with database ${databaseName}`);
  return 'generate';
};

export const assertFreshDatabase = (exists: boolean): void => {
  if (exists) {
    throw new Error(`Database ${databaseName} exists without Secret ${serverSecretName}; its data needs the lost master key, so drop the database and role ${databaseRole} first`);
  }
};

export const keptDatabasePassword = (registry: Redactor, databaseUrl: string): string =>
  registry.keep(decodeURIComponent(new URL(databaseUrl).password));

export const generatedServerSecret = (
  registry: Redactor,
  passwordBytes: Buffer,
  keyBytes: Buffer,
): { databasePassword: string; stringData: { ZTAB_MASTER_KEY: string; DATABASE_URL: string } } => {
  const password = passwordBytes.toString('hex');
  // why: redaction replaces registered values in registration order, so the URL goes first or a printed URL keeps its host and role around the hidden password
  const databaseUrl = registry.keep(`postgres://${databaseRole}:${password}@postgres.postgres.svc:5432/${databaseName}`);
  return {
    databasePassword: registry.keep(password),
    stringData: { ZTAB_MASTER_KEY: registry.keep(keyBytes.toString('base64')), DATABASE_URL: databaseUrl },
  };
};

const ensureServerSecret = (): { databasePassword: string } => {
  const databaseUrl = secretValue(serverSecretName, 'DATABASE_URL');
  const masterKey = secretValue(serverSecretName, 'ZTAB_MASTER_KEY');
  if (serverSecretState(databaseUrl, masterKey) === 'keep') {
    report(`secret ${serverSecretName}: kept`);
    return { databasePassword: keptDatabasePassword(redactor, z.string().parse(databaseUrl)) };
  }
  assertFreshDatabase(databaseExists());
  const generated = generatedServerSecret(redactor, randomBytes(32), randomBytes(32));
  writeSecret(serverSecretName, generated.stringData, false);
  report(`secret ${serverSecretName}: generated`);
  return { databasePassword: generated.databasePassword };
};

export const psqlCommand = (tuplesOnly: boolean): string =>
  `exec psql -X -q ${tuplesOnly ? '-t -A ' : ''}-v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d postgres`;

const psql = (input: string, options: { tuplesOnly?: boolean } = {}): string =>
  run(
    'kubectl',
    [
      '--namespace',
      postgresNamespace,
      'exec',
      '--stdin',
      postgresPod,
      '--',
      'sh',
      '-c',
      psqlCommand(options.tuplesOnly === true),
    ],
    { input },
  );

export const databaseFound = (output: string): boolean => output.trim() === '1';

const databaseExists = (): boolean =>
  databaseFound(psql(`SELECT 1 FROM pg_database WHERE datname = '${databaseName}';\n`, { tuplesOnly: true }));

export const databaseSetupInput = (registry: Redactor, password: string, salt: Buffer): string =>
  databaseSetupSql(registry.keep(scramSha256Verifier(password, salt)));

const ensureDatabase = (password: string): void => {
  psql(databaseSetupInput(redactor, password, randomBytes(16)));
  report(`database ${databaseName} with role ${databaseRole}: ensured`);
};

const imageInRegistry = (digest: string): boolean =>
  commandSucceeded(runCommand('kubectl', [
    '--namespace',
    namespace,
    'exec',
    'deployment/registry',
    '--',
    'wget',
    '-q',
    '-O',
    '/dev/null',
    '--header',
    `Accept: ${manifestAccept}`,
    `http://127.0.0.1:5000/v2/${imageRepository}/manifests/${digest}`,
  ]).status);

const podListSchema = z.object({
  items: z
    .object({
      metadata: z.object({ name: z.string() }),
      status: z
        .object({
          initContainerStatuses: z.object({ state: z.object({ running: z.unknown().optional() }) }).array().optional(),
          conditions: z.object({ type: z.string(), status: z.string() }).array().optional(),
        })
        .optional(),
    })
    .array(),
});

const jobSchema = z.object({
  status: z.object({ succeeded: z.number().optional(), failed: z.number().optional() }).optional(),
});

export const deploymentDeadline = (minutes: number, now: number): number => now + minutes * 60_000;

export const deploymentTimeRemaining = (now: number, until: number): boolean => now < until;

const deadline = (minutes: number): number => deploymentDeadline(minutes, Date.now());

export const receivingBuildPod = (pods: z.output<typeof podListSchema> | null): string | null =>
  pods?.items.find((pod) => pod.status?.initContainerStatuses?.[0]?.state.running !== undefined)?.metadata.name ?? null;

export const buildJobState = (job: z.output<typeof jobSchema> | null): 'succeeded' | 'failed' | 'pending' => {
  if ((job?.status?.succeeded ?? 0) > 0) return 'succeeded';
  if ((job?.status?.failed ?? 0) > 0) return 'failed';
  return 'pending';
};

const waitForBuildPod = async (job: string, uid: string): Promise<string> => {
  const until = deadline(5);
  while (deploymentTimeRemaining(Date.now(), until)) {
    const pods = kubectlGet(podListSchema, ['pods', '--selector', `batch.kubernetes.io/controller-uid=${uid}`]);
    const receiving = receivingBuildPod(pods);
    if (receiving !== null) return receiving;
    await sleep(2000);
  }
  throw new Error(`Build pod of ${job} never started receiving its context`);
};

const waitForJob = async (job: string): Promise<void> => {
  const until = deadline(45);
  while (deploymentTimeRemaining(Date.now(), until)) {
    const state = buildJobState(kubectlGet(jobSchema, ['job', job]));
    if (state === 'succeeded') return;
    if (state === 'failed') {
      const logs = runCommand('kubectl', ['--namespace', namespace, 'logs', `job/${job}`, '--container', 'kaniko', '--tail', '40']);
      throw new Error(buildFailureMessage(redactor, job, logs.stdout.toString('utf8')));
    }
    await sleep(5000);
  }
  throw new Error(`Image build ${job} did not finish in time`);
};

export const assertImagePresent = (present: boolean, job: string, image: string): void => {
  if (!present) throw new Error(`Build ${job} finished but ${image} is not in the registry`);
};

const buildJobName = (shortSha: string): string => `ztab-build-${shortSha}`;

export const buildJobManifest = async (shortSha: string, tag = shortSha): Promise<string> => renderTemplate(await readManifest('build-job.yaml'), {
  BUILD_JOB: buildJobName(tag),
  PUSH_IMAGE: `${registryPushHost}/${imageRepository}:${tag}`,
  COMMIT_SHA: shortSha,
  BASE_PATH: basePath,
});

const ensureImage = async (commit: { sha: string; short: string }): Promise<string> => {
  const tag = `${commit.short}-${randomUUID().slice(0, 8)}`;
  const job = buildJobName(tag);
  const result = kubectl(['create', '--filename', '-', '--output', 'json'], { input: await buildJobManifest(commit.short, tag) });
  const uid = createdBuildUid(result, job);
  const pod = await waitForBuildPod(job, uid);
  const archive = runBuffer('git', ['archive', '--format=tar.gz', commit.sha]);
  kubectl(['exec', '--stdin', pod, '--container', 'receive-context', '--', 'sh', '-c', 'cat > /workspace/context.tar.gz && touch /workspace/context.ready'], {
    input: archive,
  });
  report(`image build ${job}: context of ${commit.short} sent (${String(archive.length)} bytes)`);
  await waitForJob(job);
  const digest = completedKanikoDigest(kubectl(['get', 'pod', pod, '--output', 'json']), job, uid, pod);
  const image = builtImageReference(`${registryPullHost}/${imageRepository}`, digest);
  assertImagePresent(imageInRegistry(digest), job, image);
  report(`image ${image}: built and pushed`);
  return image;
};

const nodeListSchema = z.object({
  items: z.object({ spec: z.object({ podCIDR: z.string().optional(), podCIDRs: z.string().array().optional() }) }).array(),
});

export const nodePodCidrs = (nodes: z.output<typeof nodeListSchema>): readonly string[] => {
  const cidrs = nodes.items.flatMap((node) => node.spec.podCIDRs ?? (node.spec.podCIDR === undefined ? [] : [node.spec.podCIDR]));
  if (cidrs.length === 0) throw new Error('No node reports a pod CIDR');
  return [...new Set(cidrs)];
};

const clusterPodCidrs = (): readonly string[] => {
  const text = run('kubectl', ['get', 'nodes', '--output', 'json']);
  const parsed: unknown = JSON.parse(text);
  return nodePodCidrs(nodeListSchema.parse(parsed));
};

export const testServerManifest = async (commitSha: string, image: string, podCidrs: readonly string[]): Promise<string> => {
  const template = await readManifest('server.yaml');
  const values = { IMAGE: image, COMMIT_SHA: commitSha, OWNER_PEER_ALLOWLIST: ownerPeerAllowlist(podCidrs), ZTAB_WS_AGENT_AUTH: 'bearer', PUBLIC_ORIGIN: publicOrigin() };
  return renderTemplate(template, { ...values, CONFIG_HASH: configHash(template, values) });
};

const deployServer = async (commit: { short: string }, image: string): Promise<void> => {
  kubectl(['apply', '--filename', '-'], { input: await testServerManifest(commit.short, image, clusterPodCidrs()) });
  rollout(serverDeployment, 600);
  report(`deployment ${serverDeployment}: rolled out ${image}`);
};

export const tokenClientOptions = (token: string | null): { baseUrl: string; headers?: () => { authorization: string } } => ({
  baseUrl: publicUrl(),
  ...(token === null ? {} : { headers: () => ({ authorization: `Bearer ${token}` }) }),
});

const apiClient = (token: string | null) => createApiClient(tokenClientOptions(token));

export const parseTokenFile = (text: string): string | null => text.trim() === '' ? null : text.trim();

export const isMissingFileError = (cause: unknown): boolean =>
  cause instanceof Error && 'code' in cause && cause.code === 'ENOENT';

export const tokenCandidates = (tokens: readonly (string | null)[]): readonly string[] => tokens.filter((token) => token !== null);

export const keptToken = (registry: Redactor, fileText: string): string | null => {
  const value = parseTokenFile(fileText);
  return value === null ? null : registry.keep(value);
};

const readTokenFile = async (path: string): Promise<string | null> => {
  try {
    return keptToken(redactor, await readFile(path, 'utf8'));
  } catch (cause) {
    if (isMissingFileError(cause)) return null;
    throw cause;
  }
};

const writePrivateFile = async (path: string, value: string): Promise<void> => {
  await mkdir(dirname(path), { recursive: true, mode: 0o700 });
  await chmod(dirname(path), 0o700);
  const temporary = `${path}.${randomBytes(6).toString('hex')}.tmp`;
  await writeFile(temporary, `${value}\n`, { mode: 0o600, flag: 'wx' });
  await rename(temporary, path);
  await chmod(path, 0o600);
};

export const ownerIdentityAccepts = (whoami: Result<{ actor: string }, unknown>): boolean =>
  whoami.ok && whoami.value.actor === 'owner';

const ownerTokenWorks = async (token: string): Promise<boolean> => ownerIdentityAccepts(await apiClient(token).ownerWhoami());

export const readyServerPod = (pods: z.output<typeof podListSchema> | null): string => {
  const ready = pods?.items.find((pod) => pod.status?.conditions?.some((condition) => condition.type === 'Ready' && condition.status === 'True'));
  if (ready === undefined) throw new Error(`No Ready pod of ${serverDeployment}`);
  return ready.metadata.name;
};

const serverPod = (): string => readyServerPod(kubectlGet(podListSchema, ['pods', '--selector', `app.kubernetes.io/name=${serverDeployment}`]));

export const ownerTokenFromPod = (registry: Redactor, stdout: Buffer): string => registry.keep(stdout.toString('utf8').trim());

const initialiseOwner = (): string => {
  const pod = serverPod();
  const inPod = (script: string): Buffer =>
    runBuffer('kubectl', ['--namespace', namespace, 'exec', pod, '--container', 'server', '--', 'sh', '-c', script]);
  inPod(
    [
      'umask 077',
      'rm -rf /tmp/owner-init',
      'mkdir /tmp/owner-init',
      `node --import tsx apps/cli/src/main.ts --json owner init --setup-code-file ${ownerSetupCodeFile} --owner-token-file /tmp/owner-init/owner-token > /dev/null`,
    ].join(' && '),
  );
  try {
    return ownerTokenFromPod(redactor, inPod('cat /tmp/owner-init/owner-token'));
  } finally {
    inPod('rm -rf /tmp/owner-init');
  }
};

export const ownerTokenSyncPlan = (candidate: string, fromFile: string | null, fromSecret: string | null): {
  writeFile: boolean;
  writeSecret: boolean;
  replaceSecret: boolean;
} => ({ writeFile: fromFile !== candidate, writeSecret: fromSecret !== candidate, replaceSecret: fromSecret !== null });

export const ownerBootstrapAction = (whoami: Result<{ ownerAuth: string }, { message: string }>): 'initialise' => {
  if (!whoami.ok) throw new Error(`Owner status unavailable: ${whoami.error.message}`);
  if (whoami.value.ownerAuth === 'initialised') {
    throw new Error(
      `The owner is initialised but neither ${ownerTokenFile()} nor Secret ${ownerSecretName} holds a working owner token; stop the server and run apps/server/src/owner-reset.ts in the pod`,
    );
  }
  return 'initialise';
};

export const assertNewOwnerToken = (works: boolean): void => {
  if (!works) throw new Error('The new owner token is refused through the ingress');
};

const ensureOwner = async (): Promise<string> => {
  const fromFile = await readTokenFile(ownerTokenFile());
  const fromSecret = secretValue(ownerSecretName, ownerSecretKey);
  for (const candidate of tokenCandidates([fromFile, fromSecret])) {
    if (!(await ownerTokenWorks(candidate))) continue;
    const sync = ownerTokenSyncPlan(candidate, fromFile, fromSecret);
    if (sync.writeFile) await writePrivateFile(ownerTokenFile(), candidate);
    if (sync.writeSecret) writeSecret(ownerSecretName, { [ownerSecretKey]: candidate }, sync.replaceSecret);
    report(`owner token: kept (${ownerTokenFile()}, Secret ${ownerSecretName})`);
    return candidate;
  }
  ownerBootstrapAction(await apiClient(null).ownerWhoami());
  const token = initialiseOwner();
  await writePrivateFile(ownerTokenFile(), token);
  writeSecret(ownerSecretName, { [ownerSecretKey]: token }, ownerTokenSyncPlan(token, fromFile, fromSecret).replaceSecret);
  assertNewOwnerToken(await ownerTokenWorks(token));
  report(`owner token: initialised (${ownerTokenFile()}, Secret ${ownerSecretName})`);
  return token;
};

export const unwrap = <Value>(result: Result<Value, AppError>, what: string): Value => {
  if (!result.ok) throw new Error(`${what} failed: ${result.error.code} ${result.error.message}`);
  return result.value;
};

const agentTokenWorks = async (token: string): Promise<boolean> => (await apiClient(token).secretsAvailable()).ok;

interface AgentCredentialShape {
  executionMode: ExecutionMode;
  grants: readonly ConstraintGrant[];
}

export const desiredAgentCredential = {
  executionMode: 'approval',
  grants: [
    {
      operationId: 'http.request',
      constraints: {
        pool: { kind: 'exact', value: agentPoolName, required: true },
        secret: { kind: 'pattern', regex: '[a-z0-9-]+', required: true },
      },
    },
  ],
} as const satisfies AgentCredentialShape;

const canonicalGrants = (grants: readonly ConstraintGrant[]): string =>
  JSON.stringify(grants.map((grant) => canonicalize(jsonValueSchema.parse(JSON.parse(JSON.stringify(grant))))).sort());

export const agentCredentialDiffers = (kept: AgentCredentialShape, desired: AgentCredentialShape): boolean =>
  kept.executionMode !== desired.executionMode || canonicalGrants(kept.grants) !== canonicalGrants(desired.grants);

export const keptAgentCredentialAction = (
  keptId: string,
  listedCredentials: readonly (AgentCredentialShape & { id: string })[],
  desired: AgentCredentialShape,
): 'keep' | 'replace' => {
  const kept = listedCredentials.find((credential) => credential.id === keptId);
  return kept !== undefined && !agentCredentialDiffers(kept, desired) ? 'keep' : 'replace';
};

export const agentPoolMissing = (pools: readonly { name: string }[]): boolean => !pools.some((pool) => pool.name === agentPoolName);

export const agentCredentialsToRevoke = (credentials: readonly { id: string; name: string; revokedAt: unknown }[]): readonly string[] =>
  credentials.filter((item) => item.name === agentCredentialName && item.revokedAt === null).map((credential) => credential.id);

export const issuedAgentToken = (registry: Redactor, issued: { token: string }): string => registry.keep(issued.token);

const ensureAgentCredential = async (ownerToken: string): Promise<string> => {
  const owner = apiClient(ownerToken);
  for (const existing of tokenCandidates([await readTokenFile(agentTokenFile())])) {
    if (!(await agentTokenWorks(existing))) continue;
    const keptId = splitPrefixedToken(existing, agentTokenPrefix).id;
    const listed = unwrap(await owner.credentialsList(), 'listing credentials');
    if (keptAgentCredentialAction(keptId, listed, desiredAgentCredential) === 'keep') {
      report(`agent credential ${agentCredentialName}: kept (${agentTokenFile()})`);
      return existing;
    }
    report(`agent credential ${agentCredentialName}: mode or grants differ from the desired ones, replacing it`);
  }
  const pools = unwrap(await owner.secretPoolsList(), 'listing secret pools');
  if (agentPoolMissing(pools)) {
    unwrap(await owner.secretPoolCreate({ name: agentPoolName, description: 'test-cluster pool for fleet agent credentials' }), 'creating the secret pool');
  }
  const credentials = unwrap(await owner.credentialsList(), 'listing credentials');
  for (const id of agentCredentialsToRevoke(credentials)) {
    unwrap(await owner.credentialRevoke(id), `revoking credential ${id}`);
  }
  const issued = unwrap(
    await owner.credentialIssue({
      name: agentCredentialName,
      executionMode: desiredAgentCredential.executionMode,
      grants: desiredAgentCredential.grants.map((grant) => ({ ...grant, constraints: { ...grant.constraints } })),
    }),
    'issuing the agent credential',
  );
  const token = issuedAgentToken(redactor, issued);
  await writePrivateFile(agentTokenFile(), token);
  report(`agent credential ${agentCredentialName}: issued ${issued.credential.id} (${agentTokenFile()})`);
  return token;
};

export const readBackLine = (ok: boolean, line: string): string => {
  if (!ok) throw new Error(`read-back failed: ${line}`);
  return `ok  ${line}`;
};

const check = (ok: boolean, line: string): void => {
  report(readBackLine(ok, line));
};

interface ReadBack {
  ok: boolean;
  line: string;
}

const healthSchema = z.object({ ok: z.literal(true), data: z.object({ sha: z.string() }) });

export const healthReadBack = (status: number, body: unknown, short: string): ReadBack => {
  const parsed = healthSchema.safeParse(body);
  return {
    ok: status === 200 && parsed.success && parsed.data.data.sha === short,
    line: `HTTP ${String(status)} sha ${parsed.success ? parsed.data.data.sha : 'unparsed'}`,
  };
};

const waitForPublicHealth = async (short: string): Promise<void> => {
  const until = deadline(3);
  let last = 'no answer';
  while (deploymentTimeRemaining(Date.now(), until)) {
    try {
      const response = await fetch(`${publicUrl()}/api/health`);
      const body: unknown = await response.json();
      const health = healthReadBack(response.status, body, short);
      last = health.line;
      if (health.ok) {
        check(true, `${publicUrl()}/api/health: ${last}`);
        return;
      }
    } catch (cause) {
      last = errorMessage(cause, 'request failed');
    }
    await sleep(3000);
  }
  throw new Error(`read-back failed: ${publicUrl()}/api/health never named ${short} (${last})`);
};

export const networkPolicyProbeCommand = (serviceHost: string): string =>
  `wget -T 5 -S -O /dev/null --header 'Host: localhost' http://${serviceHost}:47310/api/health/live 2>&1`;

export type NetworkPolicyProbeVerdict = 'reached' | 'blocked' | 'unverifiable';

export const networkPolicyProbeVerdict = (output: string): NetworkPolicyProbeVerdict => {
  if (/^\s*HTTP\/\d(?:\.\d)? \d{3}\b/mu.test(output) || output.includes('server returned error: HTTP/')) return 'reached';
  if (!/^Connecting to \S+ \(/mu.test(output)) return 'unverifiable';
  // why: kube-router rejects a denied connect and a dropping policy lets it time out; anything else proves nothing about the policy
  const refusedOrTimedOut = /^wget: (?:download timed out|can't connect to remote host \(.*\): (?:Connection refused|Connection timed out))$/mu;
  return refusedOrTimedOut.test(output) ? 'blocked' : 'unverifiable';
};

const networkPolicyProbeAttempts = 3;
const networkPolicyProbePauseMs = 10_000;
const shownProbeOutputLines = 6;

export const probeNetworkPolicyAgain = (verdict: NetworkPolicyProbeVerdict, attempt: number): boolean =>
  verdict === 'unverifiable' && attempt < networkPolicyProbeAttempts;

export const finalNetworkPolicyProbe = async (probe: () => string, pause: () => Promise<void>): Promise<string> => {
  let attempt = 1;
  let output = probe();
  while (probeNetworkPolicyAgain(networkPolicyProbeVerdict(output), attempt)) {
    await pause();
    attempt += 1;
    output = probe();
  }
  return output;
};

const shownProbeOutput = (probeOutput: string, hidden: Iterable<string>): string => {
  const lines = redact(probeOutput, hidden).trimEnd().split('\n').slice(0, shownProbeOutputLines);
  return lines.join('') === '' ? '; the last probe printed nothing' : `; last probe output:\n${lines.map((line) => `  ${line.trimEnd()}`).join('\n')}`;
};

export const networkPolicyReadBack = (probeOutput: string, hidden: Iterable<string>): { ok: boolean; line: string } => {
  const probe = networkPolicyProbeVerdict(probeOutput);
  const ok = probe === 'blocked';
  return {
    ok,
    line: `a pod in ${namespace} without the Traefik labels cannot reach ${serverDeployment}:47310 (probe ${probe})${ok ? '' : shownProbeOutput(probeOutput, hidden)}`,
  };
};

const networkPolicyProbe = (): string => {
  const name = `ztab-netpol-probe-${randomBytes(3).toString('hex')}`;
  const result = runCommand('kubectl', [
    '--namespace',
    namespace,
    'run',
    name,
    '--rm',
    '--attach',
    '--restart=Never',
    `--image=${probeImage}`,
    '--labels=app.kubernetes.io/part-of=ztab',
    '--',
    'sh',
    '-c',
    networkPolicyProbeCommand(`${serverDeployment}.${namespace}.svc.cluster.local`),
  ]);
  return result.stdout.toString('utf8');
};

export const webPageReadBack = (status: number, html: string, trailingSlash: boolean): ReadBack & { asset: string | null } => {
  const asset = firstAssetPath(html, basePath);
  return {
    ok: status === 200 && html.includes(bridgePageTitle) && (!trailingSlash || asset !== null),
    line: trailingSlash
      ? `${publicUrl()}/: HTTP ${String(status)}, first asset ${asset ?? 'missing'}`
      : `${publicUrl()} without a trailing slash: HTTP ${String(status)}`,
    asset,
  };
};

export const httpReadBack = (status: number, url: string): ReadBack => ({ ok: status === 200, line: `${url}: HTTP ${String(status)}` });

export const apiReadBack = (result: Result<unknown, { code: string }>): ReadBack => ({
  ok: result.ok,
  line: `agent ${agentCredentialName} GET /api/registry/secrets: ${result.ok ? 'ok' : result.error.code}`,
});

export const anonymousReadBack = (result: Result<unknown, { code: string }>): ReadBack => ({
  ok: !result.ok && result.error.code === 'unauthorized',
  line: `GET /api/registry/secrets without a token: ${result.ok ? 'ok' : result.error.code}`,
});

export const ownerReadBack = (result: Result<readonly unknown[], { code: string }>): ReadBack => ({
  ok: result.ok,
  line: `owner GET /api/credentials through the ingress: ${result.ok ? `${String(result.value.length)} credentials` : result.error.code}`,
});

export const podReadBack = (name: string): ReadBack => ({ ok: name !== '', line: `pod of ${serverDeployment} is Ready` });

export const siblingReadBack = (status: number, html: string): ReadBack => ({
  ok: !html.includes(bridgePageTitle),
  line: `${publicUrl()}x/ is not routed to the bridge: HTTP ${String(status)}`,
});

const readBack = async (commit: { short: string }, agentToken: string, ownerToken: string): Promise<void> => {
  await waitForPublicHealth(commit.short);
  const page = await fetch(`${publicUrl()}/`);
  const html = await page.text();
  const pageCheck = webPageReadBack(page.status, html, true);
  check(pageCheck.ok, pageCheck.line);
  const bare = await fetch(publicUrl());
  const bareHtml = httpReadBack(bare.status, publicUrl()).ok ? await bare.text() : '';
  const bareCheck = webPageReadBack(bare.status, bareHtml, false);
  check(bareCheck.ok, bareCheck.line);
  const assetUrl = `${publicOrigin()}${pageCheck.asset ?? ''}`;
  const assetResponse = await fetch(assetUrl);
  const assetCheck = httpReadBack(assetResponse.status, assetUrl);
  check(assetCheck.ok, assetCheck.line);
  const agentCall = apiReadBack(await apiClient(agentToken).secretsAvailable());
  check(agentCall.ok, agentCall.line);
  const anonymousCall = anonymousReadBack(await apiClient(null).secretsAvailable());
  check(anonymousCall.ok, anonymousCall.line);
  const ownerCall = ownerReadBack(await apiClient(ownerToken).credentialsList());
  check(ownerCall.ok, ownerCall.line);
  const neighbour = await fetch(neighbourUrl());
  const neighbourCheck = httpReadBack(neighbour.status, neighbourUrl());
  check(neighbourCheck.ok, neighbourCheck.line);
  const sibling = await fetch(`${publicUrl()}x/`);
  const siblingCheck = siblingReadBack(sibling.status, await sibling.text());
  check(siblingCheck.ok, siblingCheck.line);
  const probe = networkPolicyReadBack(await finalNetworkPolicyProbe(networkPolicyProbe, () => sleep(networkPolicyProbePauseMs)), redactor.values());
  check(probe.ok, probe.line);
  const ready = podReadBack(serverPod());
  check(ready.ok, ready.line);
};

export const closingReportLines = (short: string): readonly string[] => [
  `deployed ${short}: ${publicUrl()}/`,
  `warning: ${testClusterOwnerEquivalence}`,
];

const main = async (): Promise<void> => {
  publicOrigin();
  tokenDir();
  kubeconfig();
  newNamespaceScript();
  const commit = deployableCommit();
  report(`deploying ${commit.short} to ${publicUrl()}`);
  run(newNamespaceScript(), [namespace]);
  await applyManifest('network-policy.yaml');
  await applyManifest('registry.yaml');
  rollout('registry', 180);
  const { databasePassword } = ensureServerSecret();
  ensureDatabase(databasePassword);
  const image = await ensureImage(commit);
  await deployServer(commit, image);
  const ownerToken = await ensureOwner();
  const agentToken = await ensureAgentCredential(ownerToken);
  await readBack(commit, agentToken, ownerToken);
  closingReportLines(commit.short).forEach(report);
};

if (import.meta.url === `file://${process.argv[1] ?? ''}`) {
  try {
    await main();
  } catch (cause) {
    console.error(failureLine(redactor, cause));
    process.exitCode = 1;
  }
}
