import { spawn, type ChildProcess } from 'node:child_process';
import { createServer } from 'node:net';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { redactDiagnostic } from './redact-diagnostic.js';

const rootDir = join(dirname(fileURLToPath(import.meta.url)), '..');
const tsxBin = join(rootDir, 'node_modules/.bin/tsx');
const ztabBin = join(rootDir, 'apps/cli/bin/ztab');

// why: this host's fontconfig resolves sans-serif to a monospace face, which would misrepresent the UI to anyone judging its looks
export const sansFontConfig = `<?xml version="1.0"?>
<!DOCTYPE fontconfig SYSTEM "fonts.dtd">
<fontconfig>
  <include ignore_missing="yes">/etc/fonts/fonts.conf</include>
  <alias binding="strong"><family>sans-serif</family><prefer><family>Liberation Sans</family><family>DejaVu Sans</family></prefer></alias>
  <alias binding="strong"><family>system-ui</family><prefer><family>Liberation Sans</family><family>DejaVu Sans</family></prefer></alias>
</fontconfig>
`;

export class SmokeFailure extends Error {}

export const redactSmokeDiagnostic = redactDiagnostic;

export const fail = (message: string): never => {
  throw new SmokeFailure(message);
};

export function assert(condition: boolean, message: string): asserts condition {
  if (!condition) throw new SmokeFailure(message);
}

const delay = (ms: number): Promise<void> =>
  new Promise((resolve) => setTimeout(resolve, ms));

const inheritedEnvKeys = ['PATH', 'HOME', 'TMPDIR', 'TEMP', 'TMP', 'SHELL', 'USER', 'LOGNAME', 'PNPM_HOME'] as const;

const sanitizedEnv = (env: NodeJS.ProcessEnv): NodeJS.ProcessEnv => {
  const base: NodeJS.ProcessEnv = {};
  for (const key of inheritedEnvKeys) {
    const value = process.env[key];
    if (value !== undefined) base[key] = value;
  }
  return {
    ...base,
    ZTAB_TOKEN: '',
    ZTAB_AUDIT_ANCHOR_FILE: '',
    ZTAB_SERVER: '',
    ZTAB_KILL_SWITCH: 'off',
    ZTAB_OWNER_ALLOW_REMOTE: 'false',
    ZTAB_GMAIL_ADAPTER: 'fake',
    ZTAB_DRIVE_ADAPTER: 'fake',
    ...env,
  };
};

export interface Run {
  code: number;
  stdout: string;
  stderr: string;
}

const startProcess = (command: string, args: string[], env: NodeJS.ProcessEnv, cwd = rootDir): { stdout: () => string; stderr: () => string; done: Promise<Run> } => {
  const child = spawn(command, args, { cwd, env: sanitizedEnv(env) });
  let stdout = '';
  let stderr = '';
  child.stdout.on('data', (chunk) => {
    stdout += String(chunk);
  });
  child.stderr.on('data', (chunk) => {
    stderr += String(chunk);
  });
  const done = new Promise<Run>((resolve) => {
    child.on('error', (cause) => {
      const code = cause instanceof Error && 'code' in cause && typeof cause.code === 'string' ? ` (${cause.code})` : '';
      resolve({ code: 1, stdout, stderr: `${stderr}process failed to start${code}` });
    });
    child.on('close', (code) => {
      resolve({ code: code ?? 0, stdout, stderr });
    });
  });
  return { stdout: () => stdout, stderr: () => stderr, done };
};

const runProcess = (command: string, args: string[], env: NodeJS.ProcessEnv, cwd = rootDir): Promise<Run> => startProcess(command, args, env, cwd).done;

export interface ZtabSession {
  done: Promise<Run>;
  waitForStdout: (pattern: RegExp, label: string) => Promise<RegExpExecArray>;
  waitForStderr: (pattern: RegExp, label: string) => Promise<RegExpExecArray>;
}

export const startZtab = (args: string[], env: NodeJS.ProcessEnv): ZtabSession => {
  const started = startProcess(ztabBin, args, env);
  let finished = false;
  void started.done.then(() => {
    finished = true;
  });
  const waitFor = (stream: 'stdout' | 'stderr') => async (pattern: RegExp, label: string): Promise<RegExpExecArray> => {
    const deadline = Date.now() + 30_000;
    while (Date.now() < deadline) {
      const exited = finished;
      const match = pattern.exec(started[stream]());
      if (match !== null) return match;
      if (exited) break;
      await delay(50);
    }
    return fail(`${label}: ${stream} never matched ${pattern.source}.\nstdout: ${redactDiagnostic(started.stdout())}\nstderr: ${redactDiagnostic(started.stderr())}`);
  };
  return { done: started.done, waitForStdout: waitFor('stdout'), waitForStderr: waitFor('stderr') };
};

export const run = (args: string[], env: NodeJS.ProcessEnv): Promise<Run> =>
  runProcess(tsxBin, args, env);

export const runZtab = (args: string[], env: NodeJS.ProcessEnv): Promise<Run> =>
  runProcess(ztabBin, args, env);

export const runPnpm = (args: string[], env: NodeJS.ProcessEnv): Promise<Run> =>
  runProcess('pnpm', args, env);

export const runCliBundle = (bundle: string, args: string[], env: NodeJS.ProcessEnv): Promise<Run> =>
  runProcess(process.execPath, [bundle, ...args], env, dirname(bundle));

const canListen = (port: number): Promise<boolean> =>
  new Promise((resolve, reject) => {
    const probe = createServer();
    probe.once('error', (cause) => {
      const code = cause instanceof Error && 'code' in cause ? cause.code : undefined;
      if (code === 'EADDRINUSE' || code === 'EACCES') {
        resolve(false);
        return;
      }
      reject(cause);
    });
    probe.listen(port, '127.0.0.1', () => {
      probe.close(() => {
        resolve(true);
      });
    });
  });

export const ephemeralPort = async (): Promise<number> => {
  const firstPort = 47_000 + Math.floor(Math.random() * 1_000);
  for (let offset = 0; offset < 1_000; offset += 1) {
    const port = 47_000 + ((firstPort - 47_000 + offset) % 1_000);
    if (await canListen(port)) return port;
  }
  return fail('Could not allocate an ephemeral 47xxx port');
};

export const killServer = async (child: ChildProcess): Promise<void> => {
  if (child.exitCode !== null || child.signalCode !== null) return;
  const exited = new Promise<void>((resolve) => {
    child.once('exit', () => {
      resolve();
    });
  });
  child.kill('SIGTERM');
  await Promise.race([exited, delay(3000)]);
  child.kill('SIGKILL');
};

export interface BootTarget {
  port: number;
  dataDir: string;
  webDistDir: string;
  masterKey: string;
  fakeGmailCallLog?: string;
  fakeDriveCallLog?: string;
  fakeDriveStateFile?: string;
  fakeHttpCallLog?: string;
  auditAnchorFile?: string;
  backupDir?: string;
  notifyWebhookUrl?: string;
  notifyWebhookSecretFile?: string;
  ownerAllowRemote?: boolean;
  ownerPeerAllowlist?: string;
  releaseEnabled?: boolean;
  cliDistDir?: string;
  extraEnv?: NodeJS.ProcessEnv;
  expectedOutput?: RegExp;
}

const capturedLogs = new WeakMap<ChildProcess, () => string>();

export const serverLogs = (child: ChildProcess): string => capturedLogs.get(child)?.() ?? '';

export const bootServer = async (target: BootTarget): Promise<ChildProcess> => {
  const child = spawn(tsxBin, ['apps/server/src/entry.node.ts'], {
    cwd: rootDir,
    env: {
      ...sanitizedEnv({}),
      ZTAB_HOST: '127.0.0.1',
      ZTAB_PORT: String(target.port),
      ZTAB_DB_DRIVER: 'pglite',
      ZTAB_DB_PATH: target.dataDir,
      ZTAB_GMAIL_ADAPTER: 'fake',
      ZTAB_DRIVE_ADAPTER: 'fake',
      ZTAB_HTTP_ADAPTER: 'fake',
      ZTAB_OWNER_ALLOW_REMOTE: target.ownerAllowRemote === true ? 'true' : 'false',
      ...(target.ownerPeerAllowlist === undefined ? {} : { ZTAB_OWNER_PEER_ALLOWLIST: target.ownerPeerAllowlist }),
      ZTAB_MASTER_KEY: target.masterKey,
      ...(target.fakeGmailCallLog === undefined ? {} : { ZTAB_FAKE_GMAIL_CALL_LOG: target.fakeGmailCallLog }),
      ...(target.fakeDriveCallLog === undefined ? {} : { ZTAB_FAKE_DRIVE_CALL_LOG: target.fakeDriveCallLog }),
      ...(target.fakeDriveStateFile === undefined ? {} : { ZTAB_FAKE_DRIVE_STATE_FILE: target.fakeDriveStateFile }),
      ...(target.fakeHttpCallLog === undefined ? {} : { ZTAB_FAKE_HTTP_CALL_LOG: target.fakeHttpCallLog }),
      ...(target.auditAnchorFile === undefined ? {} : { ZTAB_AUDIT_ANCHOR_FILE: target.auditAnchorFile }),
      ...(target.backupDir === undefined ? {} : { ZTAB_BACKUP_DIR: target.backupDir }),
      ...(target.notifyWebhookUrl === undefined ? {} : { ZTAB_NOTIFY_WEBHOOK_URL: target.notifyWebhookUrl }),
      ...(target.notifyWebhookSecretFile === undefined ? {} : { ZTAB_NOTIFY_WEBHOOK_SECRET_FILE: target.notifyWebhookSecretFile }),
      ...(target.releaseEnabled === true ? { ZTAB_RELEASE_ENABLED: 'true' } : {}),
      ...(target.cliDistDir === undefined ? {} : { CLI_DIST_DIR: target.cliDistDir }),
      WEB_DIST_DIR: target.webDistDir,
      ...target.extraEnv,
    },
  });
  let logs = '';
  child.stdout.on('data', (chunk) => {
    logs += String(chunk);
  });
  child.stderr.on('data', (chunk) => {
    logs += String(chunk);
  });
  capturedLogs.set(child, () => logs);
  const healthUrl = `http://127.0.0.1:${String(target.port)}/api/health`;
  const deadline = Date.now() + 30_000;
  while (Date.now() < deadline) {
    if (child.exitCode !== null || child.signalCode !== null) {
      fail(`Server exited before becoming ready.\n--- server output ---\n${redactSmokeDiagnostic(logs)}`);
    }
    const response = await fetch(healthUrl).catch(() => null);
    if (response?.ok && (target.expectedOutput === undefined || target.expectedOutput.test(logs))) return child;
    await delay(300);
  }
  await killServer(child);
  return fail(
    `Server did not become ready within 30s on port ${String(target.port)}.\n--- server output ---\n${redactSmokeDiagnostic(logs)}`,
  );
};
