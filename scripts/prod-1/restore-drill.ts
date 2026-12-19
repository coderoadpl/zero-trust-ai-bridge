import { spawn } from 'node:child_process';
import { chmod, lstat, mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { parseAuditAnchorHistory } from '#core/contract/index.js';

import { verifyBackupFiles, writeBackupDirectory, type LocalBackup } from './backup-dir.js';
import { openBackup, parseEnvelopeKey, Prod1Failure, sha256Hex } from './envelope.js';

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');
const restoreEntry = join(repoRoot, 'apps/server/src/restore.ts');
const restoreTimeoutMs = 300_000;
const inheritedEnvKeys = ['PATH', 'HOME', 'TMPDIR', 'LANG', 'LC_ALL'] as const;
const digestPattern = /^[0-9a-f]{64}$/u;

type CheckName = 'envelope' | 'decrypt' | 'integrity' | 'anchor' | 'isolation' | 'restore' | 'audit-chain';

interface DrillCheck {
  name: CheckName;
  ok: boolean;
  detail: string;
}

export interface DrillReport {
  result: 'pass' | 'fail';
  snapshotId: string | null;
  envelopeSha256: string | null;
  anchorSha256: string | null;
  auditHead: { seq: number; hash: string } | null;
  checks: DrillCheck[];
  durationMs: number;
}

interface DrillArgs {
  envelope: string;
  envelopeSha256: string | null;
  keyFile: string;
  masterKeyFile: string;
  anchorFile: string;
  workRoot: string;
  keep: boolean;
}

const valueFlags = ['--envelope', '--envelope-sha256', '--key-file', '--master-key-file', '--anchor-file', '--work-root'];
const usage =
  'usage: restore-drill --envelope <fetched file> --key-file <envelope key> --master-key-file <file> --anchor-file <independent audit anchor> [--envelope-sha256 <hex>] [--work-root <dir>] [--keep]';

const parseArgs = (argv: readonly string[]): DrillArgs => {
  const values = new Map<string, string>();
  let keep = false;
  for (let index = 0; index < argv.length; index += 1) {
    const flag = argv[index] ?? '';
    if (flag === '--') continue;
    if (flag === '--keep') {
      keep = true;
      continue;
    }
    const value = argv[index + 1];
    if (!valueFlags.includes(flag)) throw new Prod1Failure(`Unknown option ${flag}; the restore stage never takes object-store configuration`);
    if (value === undefined || value.startsWith('--')) throw new Prod1Failure(`${flag} requires a value`);
    values.set(flag, value);
    index += 1;
  }
  const envelope = values.get('--envelope');
  const keyFile = values.get('--key-file');
  const masterKeyFile = values.get('--master-key-file');
  const anchorFile = values.get('--anchor-file');
  if (envelope === undefined || keyFile === undefined || masterKeyFile === undefined || anchorFile === undefined) throw new Prod1Failure(usage);
  const envelopeSha256 = values.get('--envelope-sha256') ?? null;
  if (envelopeSha256 !== null && !digestPattern.test(envelopeSha256)) throw new Prod1Failure('--envelope-sha256 must be 64 lowercase hex');
  return {
    envelope,
    envelopeSha256,
    keyFile,
    masterKeyFile,
    anchorFile: resolve(anchorFile),
    workRoot: values.get('--work-root') ?? tmpdir(),
    keep,
  };
};

interface RestoreRun {
  code: number | null;
  stdout: string;
  stderr: string;
}

const runRestore = (env: NodeJS.ProcessEnv, backupDir: string): Promise<RestoreRun> =>
  new Promise((resolveRun) => {
    const child = spawn(process.execPath, ['--import', 'tsx', restoreEntry, '--from', backupDir, '--apply'], {
      cwd: repoRoot,
      env,
      stdio: ['ignore', 'pipe', 'pipe'],
      timeout: restoreTimeoutMs,
    });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (chunk: Buffer) => {
      stdout += chunk.toString('utf8');
    });
    child.stderr.on('data', (chunk: Buffer) => {
      stderr += chunk.toString('utf8');
    });
    child.on('error', () => {
      resolveRun({ code: null, stdout, stderr });
    });
    child.on('close', (code) => {
      resolveRun({ code, stdout, stderr });
    });
  });

export const restoreStageEnv = (parent: NodeJS.ProcessEnv, masterKey: string, dbPath: string, anchorFile: string): NodeJS.ProcessEnv => {
  const env: NodeJS.ProcessEnv = {};
  for (const key of inheritedEnvKeys) {
    const value = parent[key];
    if (value !== undefined) env[key] = value;
  }
  return {
    ...env,
    APP_COMMIT_SHA: 'restore-drill',
    ZTAB_MASTER_KEY: masterKey,
    ZTAB_DB_DRIVER: 'pglite',
    ZTAB_DB_PATH: dbPath,
    ZTAB_AUDIT_ANCHOR_FILE: anchorFile,
    ZTAB_GMAIL_ADAPTER: 'fake',
    ZTAB_DRIVE_ADAPTER: 'fake',
    ZTAB_HTTP_ADAPTER: 'fake',
    ZTAB_RELEASE_ENABLED: 'false',
    ZTAB_OWNER_ALLOW_REMOTE: 'false',
  };
};

const restoredHead = (stdout: string): { seq: number; hash: string } | null => {
  const match = /^Restore applied; [^\n]*: seq=(\d+) hash=([0-9a-f]+)$/mu.exec(stdout);
  return match?.[1] === undefined || match[2] === undefined ? null : { seq: Number(match[1]), hash: match[2] };
};

const firstLine = (text: string): string => text.split('\n').find((line) => line.trim().length > 0)?.trim() ?? 'no output';

interface AnchorVerdict {
  ok: boolean;
  detail: string;
}

const judgeAnchor = (contents: string, head: { seq: number; hash: string }): AnchorVerdict => {
  const anchors = parseAuditAnchorHistory(contents).anchorsSinceLastRestore.filter((anchor) => anchor.seq > 0);
  const newest = anchors.reduce<{ seq: number; hash: string } | null>((best, anchor) => (best === null || anchor.seq > best.seq ? anchor : best), null);
  if (newest === null) return { ok: false, detail: 'independent anchor holds no audit head' };
  if (newest.seq > head.seq) {
    return { ok: false, detail: `backup head seq=${String(head.seq)} predates independent anchor seq=${String(newest.seq)}` };
  }
  if (anchors.some((anchor) => anchor.seq === head.seq && anchor.hash !== head.hash)) {
    return { ok: false, detail: `backup head seq=${String(head.seq)} contradicts the independent anchor` };
  }
  return { ok: true, detail: `independent anchor seq=${String(newest.seq)} within backup head seq=${String(head.seq)}` };
};

const readIndependentAnchor = async (path: string): Promise<string> => {
  const info = await lstat(path).catch(() => null);
  if (info?.isFile() !== true) throw new Prod1Failure('--anchor-file must be a regular file held outside the backup');
  return readFile(path, 'utf8');
};

const isMissing = async (path: string): Promise<boolean> => {
  try {
    await lstat(path);
    return false;
  } catch {
    return true;
  }
};

export const runRestoreDrill = async (argv: readonly string[]): Promise<DrillReport> => {
  const started = Date.now();
  const checks: DrillCheck[] = [];
  const report = (result: DrillReport['result'], extra: Partial<DrillReport> = {}): DrillReport => ({
    result,
    snapshotId: null,
    envelopeSha256: null,
    anchorSha256: null,
    auditHead: null,
    ...extra,
    checks,
    durationMs: Date.now() - started,
  });
  const args = parseArgs(argv);
  const anchorContents = await readIndependentAnchor(args.anchorFile);
  const anchorSha256 = sha256Hex(Buffer.from(anchorContents, 'utf8'));
  const masterKey = (await readFile(args.masterKeyFile, 'utf8')).trim();
  let envelope: Buffer;
  let key: Buffer;
  try {
    key = parseEnvelopeKey(await readFile(args.keyFile, 'utf8'));
    envelope = await readFile(args.envelope);
  } catch (cause) {
    checks.push({ name: 'envelope', ok: false, detail: cause instanceof Prod1Failure ? cause.message : 'envelope or key is unreadable' });
    return report('fail', { anchorSha256 });
  }
  const envelopeSha256 = sha256Hex(envelope);
  const matchesFetch = args.envelopeSha256 === null || args.envelopeSha256 === envelopeSha256;
  checks.push({
    name: 'envelope',
    ok: matchesFetch,
    detail: matchesFetch ? `${String(envelope.length)} bytes` : 'envelope differs from the digest the fetch stage reported',
  });
  if (!matchesFetch) return report('fail', { envelopeSha256, anchorSha256 });
  let backup: LocalBackup;
  try {
    const opened = openBackup(envelope, key);
    checks.push({ name: 'decrypt', ok: true, detail: `${String(opened.files.length)} files` });
    backup = verifyBackupFiles(opened.snapshotId, opened.files);
    checks.push({ name: 'integrity', ok: true, detail: `archive ${backup.manifest.archiveSha256.slice(0, 12)}` });
  } catch (cause) {
    const name: CheckName = checks.some((check) => check.name === 'decrypt') ? 'integrity' : 'decrypt';
    checks.push({ name, ok: false, detail: cause instanceof Prod1Failure ? cause.message : 'envelope could not be opened' });
    return report('fail', { envelopeSha256, anchorSha256 });
  }
  const identity = { snapshotId: backup.snapshotId, envelopeSha256, anchorSha256, auditHead: backup.manifest.auditHead };
  const anchor = judgeAnchor(anchorContents, backup.manifest.auditHead);
  checks.push({ name: 'anchor', ...anchor });
  if (!anchor.ok) return report('fail', identity);
  await mkdir(args.workRoot, { recursive: true, mode: 0o700 });
  const workDir = await mkdtemp(join(resolve(args.workRoot), 'ztab-restore-drill-'));
  await chmod(workDir, 0o700);
  try {
    const backupDir = join(workDir, 'backups', backup.snapshotId);
    const instanceDir = join(workDir, 'instance');
    const dbPath = join(instanceDir, 'data', 'db');
    const anchorFile = join(instanceDir, 'anchor', 'ztab-audit.anchor');
    await mkdir(dirname(backupDir), { recursive: true, mode: 0o700 });
    await writeBackupDirectory(backupDir, backup.files);
    await mkdir(dirname(anchorFile), { recursive: true, mode: 0o700 });
    await writeFile(anchorFile, anchorContents, { mode: 0o600, flag: 'wx' });
    const isolated = await isMissing(dbPath);
    checks.push({ name: 'isolation', ok: isolated, detail: isolated ? 'fresh instance directory' : 'instance directory was not empty' });
    if (!isolated) return report('fail', identity);
    const run = await runRestore(restoreStageEnv(process.env, masterKey, dbPath, anchorFile), backupDir);
    const head = restoredHead(run.stdout);
    const restored = run.code === 0 && head !== null && !(await isMissing(dbPath));
    checks.push({ name: 'restore', ok: restored, detail: restored ? 'restored into an isolated instance' : firstLine(run.stderr) });
    if (!restored) return report('fail', identity);
    const continuous = head.seq === backup.manifest.auditHead.seq && head.hash === backup.manifest.auditHead.hash;
    checks.push({
      name: 'audit-chain',
      ok: continuous,
      detail: continuous ? `head seq=${String(head.seq)}` : `restored head seq=${String(head.seq)} differs from manifest`,
    });
    return report(continuous ? 'pass' : 'fail', identity);
  } finally {
    if (!args.keep) await rm(workDir, { recursive: true, force: true });
  }
};

if (process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    const drill = await runRestoreDrill(process.argv.slice(2));
    process.stdout.write(`${JSON.stringify(drill)}\n`);
    process.exitCode = drill.result === 'pass' ? 0 : 1;
  } catch (cause) {
    process.stderr.write(`restore drill usage error: ${cause instanceof Prod1Failure ? cause.message : 'unexpected error'}\n`);
    process.exitCode = 2;
  }
}
