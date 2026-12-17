import { spawn } from 'node:child_process';
import { mkdir, readFile, realpath, rm, stat, writeFile } from 'node:fs/promises';
import { homedir } from 'node:os';
import { dirname, isAbsolute, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

export type ServicePlatform = 'darwin' | 'linux';
export type ServiceCommand = 'install' | 'uninstall' | 'status';

interface ServiceStats {
  mode: number;
  uid: number;
  isFile(): boolean;
}

export interface ServiceFs {
  mkdir(path: string, options: { recursive: boolean }): Promise<void>;
  readFile(path: string): Promise<string>;
  realpath(path: string): Promise<string>;
  rm(path: string, options: { force: boolean }): Promise<void>;
  stat(path: string): Promise<ServiceStats>;
  writeFile(path: string, data: string, options: { mode: number }): Promise<void>;
}

export interface ServiceExecResult {
  stdout: string;
  stderr: string;
}

export interface ServiceCommandSpec {
  command: string;
  args: readonly string[];
  ignoreFailure?: boolean;
}

export interface ServiceDeps {
  currentUid: number;
  exec(command: string, args: readonly string[]): Promise<ServiceExecResult>;
  fs: ServiceFs;
  homeDir: string;
  nodeExecutable: string;
  platform: NodeJS.Platform;
  repositoryRoot: string;
  searchPath: string;
}

interface ParsedArgs {
  apply: boolean;
  command: ServiceCommand;
  envFile?: string | undefined;
  label: string;
  platform?: ServicePlatform | undefined;
}

interface InstallPlan {
  destination: string;
  rendered: string;
  commands: readonly ServiceCommandSpec[];
}

const defaultLabel = 'zero-trust-ai-bridge';
const launchdTemplate = 'ops/launchd/zero-trust-ai-bridge.plist.template';
const systemdTemplate = 'ops/systemd/zero-trust-ai-bridge.service.template';

const isServiceCommand = (value: string): value is ServiceCommand =>
  value === 'install' || value === 'uninstall' || value === 'status';

const isServicePlatform = (value: string): value is ServicePlatform => value === 'darwin' || value === 'linux';

const hostPlatform = (platform: NodeJS.Platform): ServicePlatform => {
  if (platform === 'darwin' || platform === 'linux') return platform;
  throw new Error(`Unsupported service platform ${platform}; pass --platform darwin or --platform linux`);
};

const parseServiceArgs = (args: readonly string[]): ParsedArgs => {
  const first = args[0];
  if (first === undefined || !isServiceCommand(first)) {
    throw new Error('Usage: pnpm run service -- install|uninstall|status [--platform darwin|linux] [--label name] [--env-file path] [--apply]');
  }

  let apply = false;
  let envFile: string | undefined;
  let label = defaultLabel;
  let platform: ServicePlatform | undefined;

  for (let index = 1; index < args.length; index += 1) {
    const arg = args[index];
    if (arg === '--apply') {
      apply = true;
    } else if (arg === '--env-file') {
      const value = args[index + 1];
      if (value === undefined) throw new Error('--env-file requires a path');
      envFile = value;
      index += 1;
    } else if (arg === '--label') {
      const value = args[index + 1];
      if (value === undefined || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/u.test(value)) throw new Error('--label requires a file-safe label');
      label = value;
      index += 1;
    } else if (arg === '--platform') {
      const value = args[index + 1];
      if (value === undefined || !isServicePlatform(value)) throw new Error('--platform must be darwin or linux');
      platform = value;
      index += 1;
    } else {
      throw new Error(`Unknown service option ${arg}`);
    }
  }

  return { apply, command: first, envFile, label, platform };
};

const relativeToRoot = (root: string, candidate: string): boolean => {
  const rel = relative(root, candidate);
  return rel === '' || (!rel.startsWith('..') && !isAbsolute(rel));
};

const resolveFromRoot = (root: string, path: string): string => (isAbsolute(path) ? resolve(path) : resolve(root, path));

const readInstalled = async (fs: ServiceFs, path: string): Promise<string> => {
  try {
    return await fs.readFile(path);
  } catch {
    return '';
  }
};

const normalizeMode = (mode: number): number => mode & 0o777;

const realpathOf = async (fs: ServiceFs, path: string, label: string): Promise<string> => {
  try {
    return await fs.realpath(path);
  } catch {
    throw new Error(`${label} does not exist: ${path}`);
  }
};

const validateEnvFile = async (deps: ServiceDeps, envFile: string): Promise<{ absolutePath: string; env: ReadonlyMap<string, string> }> => {
  const root = resolve(deps.repositoryRoot);
  const absolutePath = resolveFromRoot(root, envFile);
  const realRoot = await realpathOf(deps.fs, root, 'Repository root');
  const realEnvFile = await realpathOf(deps.fs, absolutePath, 'ZTAB_ENV_FILE');
  if (relativeToRoot(root, absolutePath) || relativeToRoot(realRoot, realEnvFile)) {
    throw new Error('ZTAB_ENV_FILE must live outside the repository');
  }
  const file = await deps.fs.stat(realEnvFile);
  if (!file.isFile()) throw new Error('ZTAB_ENV_FILE must point to a regular file');
  if (normalizeMode(file.mode) !== 0o600) throw new Error('ZTAB_ENV_FILE must be mode 0600');
  if (file.uid !== deps.currentUid) throw new Error('ZTAB_ENV_FILE must be owned by the current uid');
  return { absolutePath: realEnvFile, env: parseEnvFile(await deps.fs.readFile(realEnvFile)) };
};

const parseEnvFile = (text: string): ReadonlyMap<string, string> => {
  const values = new Map<string, string>();
  for (const line of text.split(/\r?\n/u)) {
    const trimmed = line.trim();
    if (trimmed === '' || trimmed.startsWith('#')) continue;
    const separator = trimmed.indexOf('=');
    if (separator <= 0) continue;
    const key = trimmed.slice(0, separator).trim();
    const rawValue = trimmed.slice(separator + 1).trim();
    values.set(key, unquote(rawValue));
  }
  return values;
};

const unquote = (value: string): string => {
  if (value.length >= 2 && value.startsWith('"') && value.endsWith('"')) return value.slice(1, -1);
  if (value.length >= 2 && value.startsWith("'") && value.endsWith("'")) return value.slice(1, -1);
  return value;
};

const xmlEscape = (value: string): string =>
  value.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;').replaceAll('"', '&quot;').replaceAll("'", '&apos;');

const hasControlCharacter = (value: string): boolean =>
  Array.from(value).some((character) => {
    const code = character.codePointAt(0);
    return code !== undefined && (code < 32 || code === 127);
  });

const plistValue = (value: string, name: string): string => {
  if (hasControlCharacter(value)) throw new Error(`service path ${name} contains control characters`);
  return xmlEscape(value);
};

const systemdValue = (value: string, name: string): string => {
  if (/[\s%"'\\]/u.test(value) || hasControlCharacter(value)) {
    throw new Error(`service path ${name} contains characters systemd cannot take unquoted: ${value}`);
  }
  return value;
};

export const renderServiceTemplate = (
  template: string,
  values: ReadonlyMap<string, string>,
  escape: (value: string, name: string) => string = (value) => value,
): string => {
  let rendered = template;
  for (const [key, value] of values.entries()) {
    rendered = rendered.replaceAll(`{{${key}}}`, escape(value, key));
  }
  if (rendered.includes('{{')) throw new Error('Service template has an unresolved placeholder');
  if (rendered.includes('ZTAB_MASTER_KEY')) throw new Error('Rendered service file contains a forbidden secret key name');
  return rendered;
};

const lineDiff = (oldText: string, newText: string, oldName: string, newName: string): string => {
  if (oldText === newText) return 'installed content already matches\n';
  const oldLines = oldText === '' ? [] : oldText.split('\n');
  const newLines = newText === '' ? [] : newText.split('\n');
  return [`--- ${oldName}`, `+++ ${newName}`, ...oldLines.map((line) => `-${line}`), ...newLines.map((line) => `+${line}`)].join('\n');
};

const commandLine = (spec: ServiceCommandSpec): string =>
  [['$', spec.command, ...spec.args].join(' '), spec.ignoreFailure === true ? ' || true' : ''].join('');

const commandBlock = (commands: readonly ServiceCommandSpec[]): string =>
  commands.length === 0 ? '(none)\n' : `${commands.map(commandLine).join('\n')}\n`;

const launchdTarget = (deps: ServiceDeps, label: string): string => join(deps.homeDir, 'Library/LaunchAgents', `${label}.plist`);

const systemdUnitName = (label: string): string => (label.endsWith('.service') ? label : `${label}.service`);

const systemdTarget = (deps: ServiceDeps, label: string): string => join(deps.homeDir, '.config/systemd/user', systemdUnitName(label));

const serviceDomain = (uid: number): string => `gui/${uid}`;

const launchdInstallCommands = (uid: number, destination: string, label: string): readonly ServiceCommandSpec[] => [
  { command: 'launchctl', args: ['bootout', serviceDomain(uid), destination], ignoreFailure: true },
  { command: 'launchctl', args: ['bootstrap', serviceDomain(uid), destination] },
  { command: 'launchctl', args: ['enable', `${serviceDomain(uid)}/${label}`] },
  { command: 'launchctl', args: ['kickstart', '-k', `${serviceDomain(uid)}/${label}`] },
];

const systemdInstallCommands = (label: string): readonly ServiceCommandSpec[] => [
  { command: 'systemctl', args: ['--user', 'daemon-reload'] },
  { command: 'systemctl', args: ['--user', 'enable', '--now', systemdUnitName(label)] },
];

const isExecutableFile = async (fs: ServiceFs, path: string): Promise<boolean> => {
  try {
    const file = await fs.stat(path);
    return file.isFile() && (file.mode & 0o111) !== 0;
  } catch {
    return false;
  }
};

const resolveExecutable = async (deps: ServiceDeps, name: string): Promise<string> => {
  for (const directory of deps.searchPath.split(':')) {
    if (!isAbsolute(directory)) continue;
    const candidate = join(directory, name);
    if (await isExecutableFile(deps.fs, candidate)) return candidate;
  }
  throw new Error(`${name} was not found on PATH; run the installer from a shell where ${name} resolves`);
};

const servicePath = (executables: readonly string[]): string =>
  [...new Set([...executables.map((executable) => dirname(executable)), '/usr/bin', '/bin', '/usr/sbin', '/sbin'])].join(':');

const nonEmpty = (value: string | undefined): string | undefined => (value === undefined || value === '' ? undefined : value);

const readWritePathsFor = (root: string, env: ReadonlyMap<string, string>): string => {
  const dbPath = resolveFromRoot(root, nonEmpty(env.get('ZTAB_DB_PATH')) ?? './data');
  const optionalPaths = [
    nonEmpty(env.get('ZTAB_BACKUP_DIR')),
    ...[nonEmpty(env.get('ZTAB_AUDIT_ANCHOR_FILE')), nonEmpty(env.get('ZTAB_OWNER_SETUP_CODE_FILE'))].map((file) =>
      file === undefined ? undefined : dirname(file),
    ),
  ];
  const paths = [dbPath, ...optionalPaths.filter((path) => path !== undefined).map((path) => resolveFromRoot(root, path))];
  return [...new Set(paths)].map((path) => systemdValue(path, 'READ_WRITE_PATHS')).join(' ');
};

const installPlan = async (deps: ServiceDeps, parsed: ParsedArgs, platform: ServicePlatform): Promise<InstallPlan> => {
  if (parsed.envFile === undefined) throw new Error('install requires --env-file');
  const { absolutePath, env } = await validateEnvFile(deps, parsed.envFile);
  const pnpm = await resolveExecutable(deps, 'pnpm');
  const path = servicePath([deps.nodeExecutable, pnpm]);
  if (platform === 'darwin') {
    const template = await deps.fs.readFile(join(deps.repositoryRoot, launchdTemplate));
    const destination = launchdTarget(deps, parsed.label);
    const rendered = renderServiceTemplate(
      template,
      new Map([
        ['ENV_FILE', absolutePath],
        ['LABEL', parsed.label],
        ['LOG_DIR', join(deps.homeDir, 'Library/Logs/zero-trust-ai-bridge')],
        ['PNPM', pnpm],
        ['REPOSITORY_ROOT', deps.repositoryRoot],
        ['SERVICE_PATH', path],
      ]),
      plistValue,
    );
    return { destination, rendered, commands: launchdInstallCommands(deps.currentUid, destination, parsed.label) };
  }
  const template = await deps.fs.readFile(join(deps.repositoryRoot, systemdTemplate));
  const destination = systemdTarget(deps, parsed.label);
  const rendered = renderServiceTemplate(
    template,
    new Map([
      ['ENV_FILE', absolutePath],
      ['PNPM', pnpm],
      ['READ_WRITE_PATHS', readWritePathsFor(deps.repositoryRoot, env)],
      ['REPOSITORY_ROOT', deps.repositoryRoot],
      ['SERVICE_PATH', path],
    ]),
    (value, name) => name === 'READ_WRITE_PATHS' ? value : systemdValue(value, name),
  );
  return { destination, rendered, commands: systemdInstallCommands(parsed.label) };
};

const applyCommands = async (deps: ServiceDeps, commands: readonly ServiceCommandSpec[]): Promise<void> => {
  for (const spec of commands) {
    try {
      await deps.exec(spec.command, spec.args);
    } catch (cause) {
      if (spec.ignoreFailure !== true) throw cause;
    }
  }
};

const restoreInstalled = async (fs: ServiceFs, destination: string, previous: string): Promise<void> => {
  if (previous === '') await fs.rm(destination, { force: true });
  else await fs.writeFile(destination, previous, { mode: 0o644 });
};

const runInstall = async (deps: ServiceDeps, parsed: ParsedArgs, platform: ServicePlatform): Promise<string> => {
  const plan = await installPlan(deps, parsed, platform);
  const installed = await readInstalled(deps.fs, plan.destination);
  const changed = installed !== plan.rendered;
  const commands = changed ? plan.commands : [];
  if (parsed.apply && changed) {
    await deps.fs.mkdir(dirname(plan.destination), { recursive: true });
    if (platform === 'darwin') await deps.fs.mkdir(join(deps.homeDir, 'Library/Logs/zero-trust-ai-bridge'), { recursive: true });
    await deps.fs.writeFile(plan.destination, plan.rendered, { mode: 0o644 });
    try {
      await applyCommands(deps, commands);
    } catch (cause) {
      await restoreInstalled(deps.fs, plan.destination, installed);
      throw cause;
    }
  }
  const outcome = parsed.apply ? (changed ? 'applied' : 'no changes') : 'dry run';
  return [
    `service install ${outcome}`,
    `target: ${plan.destination}`,
    'rendered file:',
    plan.rendered,
    'diff:',
    lineDiff(installed, plan.rendered, plan.destination, 'rendered'),
    'commands:',
    commandBlock(commands),
  ].join('\n');
};

const uninstallCommands = (platform: ServicePlatform, deps: ServiceDeps, label: string, destination: string): readonly ServiceCommandSpec[] =>
  platform === 'darwin'
    ? [{ command: 'launchctl', args: ['bootout', serviceDomain(deps.currentUid), destination], ignoreFailure: true }]
    : [
        { command: 'systemctl', args: ['--user', 'disable', '--now', systemdUnitName(label)] },
        { command: 'systemctl', args: ['--user', 'daemon-reload'] },
      ];

const runUninstall = async (deps: ServiceDeps, parsed: ParsedArgs, platform: ServicePlatform): Promise<string> => {
  const destination = platform === 'darwin' ? launchdTarget(deps, parsed.label) : systemdTarget(deps, parsed.label);
  const commands = uninstallCommands(platform, deps, parsed.label, destination);
  if (parsed.apply) {
    await applyCommands(deps, commands);
    await deps.fs.rm(destination, { force: true });
  }
  return [
    `service uninstall ${parsed.apply ? 'applied' : 'dry run'}`,
    `target: ${destination}`,
    'commands:',
    commandBlock(commands),
  ].join('\n');
};

const statusCommand = (platform: ServicePlatform, deps: ServiceDeps, label: string): ServiceCommandSpec =>
  platform === 'darwin'
    ? { command: 'launchctl', args: ['print', `${serviceDomain(deps.currentUid)}/${label}`] }
    : { command: 'systemctl', args: ['--user', 'status', systemdUnitName(label)] };

const runStatus = async (deps: ServiceDeps, parsed: ParsedArgs, platform: ServicePlatform): Promise<string> => {
  const spec = statusCommand(platform, deps, parsed.label);
  const result = await deps.exec(spec.command, spec.args);
  return [`service status`, commandLine(spec), result.stdout, result.stderr].filter((line) => line !== '').join('\n');
};

export const runServiceInstaller = async (args: readonly string[], deps: ServiceDeps): Promise<string> => {
  const parsed = parseServiceArgs(args);
  const platform = parsed.platform ?? hostPlatform(deps.platform);
  if (parsed.command === 'install') return await runInstall(deps, parsed, platform);
  if (parsed.command === 'uninstall') return await runUninstall(deps, parsed, platform);
  return await runStatus(deps, parsed, platform);
};

const nodeExec = (command: string, args: readonly string[]): Promise<ServiceExecResult> =>
  new Promise((resolvePromise, reject) => {
    const child = spawn(command, [...args], { stdio: ['ignore', 'pipe', 'pipe'] });
    let stdout = '';
    let stderr = '';
    child.stdout.setEncoding('utf8');
    child.stderr.setEncoding('utf8');
    child.stdout.on('data', (chunk: string) => {
      stdout += chunk;
    });
    child.stderr.on('data', (chunk: string) => {
      stderr += chunk;
    });
    child.on('error', reject);
    child.on('close', (code) => {
      if (code === 0) {
        resolvePromise({ stdout, stderr });
      } else {
        reject(new Error(`${command} exited ${code ?? 'without a code'}\n${stderr}`));
      }
    });
  });

export const nodeServiceDeps = (repositoryRoot: string): ServiceDeps => {
  const currentUid = process.getuid?.();
  if (currentUid === undefined) throw new Error('Service installer requires a POSIX uid');
  return {
    currentUid,
    exec: nodeExec,
    fs: {
      mkdir: async (path: string, options: { recursive: boolean }) => {
        await mkdir(path, options);
      },
      readFile: (path: string) => readFile(path, 'utf8'),
      realpath: (path: string) => realpath(path),
      rm,
      stat,
      writeFile,
    },
    homeDir: homedir(),
    nodeExecutable: process.execPath,
    platform: process.platform,
    repositoryRoot,
    searchPath: process.env.PATH ?? '',
  };
};

const main = async (): Promise<void> => {
  const repositoryRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..');
  const output = await runServiceInstaller(process.argv.slice(2), nodeServiceDeps(repositoryRoot));
  process.stdout.write(`${output}\n`);
};

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  main().catch((error: unknown) => {
    const message = error instanceof Error ? error.message : 'service installer failed';
    process.stderr.write(`${message}\n`);
    process.exitCode = 1;
  });
}
