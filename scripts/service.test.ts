import { readdir, readFile } from 'node:fs/promises';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';

import { renderServiceTemplate, runServiceInstaller, type ServiceDeps, type ServiceExecResult, type ServiceFs } from './service.js';

interface MemoryStats {
  mode: number;
  uid: number;
  file: boolean;
}

class MemoryFs implements ServiceFs {
  readonly files = new Map<string, string>();
  readonly stats = new Map<string, MemoryStats>();
  readonly madeDirs: string[] = [];
  readonly removed: string[] = [];
  readonly links = new Map<string, string>();

  setFile(path: string, text: string, mode: number, uid: number): void {
    this.files.set(path, text);
    this.stats.set(path, { mode, uid, file: true });
  }

  mkdir(path: string): Promise<void> {
    this.madeDirs.push(path);
    return Promise.resolve();
  }

  readFile(path: string): Promise<string> {
    const text = this.files.get(path);
    return text === undefined ? Promise.reject(new Error(`missing ${path}`)) : Promise.resolve(text);
  }

  realpath(path: string): Promise<string> {
    const target = this.links.get(path) ?? path;
    return this.stats.has(target) || target === repo ? Promise.resolve(target) : Promise.reject(new Error(`missing ${path}`));
  }

  rm(path: string): Promise<void> {
    this.removed.push(path);
    this.files.delete(path);
    this.stats.delete(path);
    return Promise.resolve();
  }

  stat(path: string): Promise<{ mode: number; uid: number; isFile(): boolean }> {
    const value = this.stats.get(path);
    return value === undefined
      ? Promise.reject(new Error(`missing stat ${path}`))
      : Promise.resolve({ mode: value.mode, uid: value.uid, isFile: () => value.file });
  }

  writeFile(path: string, data: string, options: { mode: number }): Promise<void> {
    this.setFile(path, data, options.mode, 501);
    return Promise.resolve();
  }
}

const repo = '/repo/zero-trust-ai-bridge';
const home = '/home/user';
const envFile = '/home/user/.config/zero-trust-ai-bridge/server.env';
const linuxTemplatePath = `${repo}/ops/systemd/zero-trust-ai-bridge.service.template`;
const darwinTemplatePath = `${repo}/ops/launchd/zero-trust-ai-bridge.plist.template`;
const nodeExecutable = '/opt/node/bin/node';
const pnpmExecutable = '/opt/pnpm/bin/pnpm';
const servicePath = '/opt/node/bin:/opt/pnpm/bin:/usr/bin:/bin:/usr/sbin:/sbin';

const template = async (path: string): Promise<string> => await readFile(path, 'utf8');

const baseFs = async (): Promise<MemoryFs> => {
  const fs = new MemoryFs();
  fs.setFile(linuxTemplatePath, await template('ops/systemd/zero-trust-ai-bridge.service.template'), 0o644, 501);
  fs.setFile(darwinTemplatePath, await template('ops/launchd/zero-trust-ai-bridge.plist.template'), 0o644, 501);
  fs.setFile(envFile, ['ZTAB_DB_PATH=/srv/ztab/data', 'ZTAB_BACKUP_DIR=/srv/ztab/backups', 'ZTAB_MASTER_KEY=secret'].join('\n'), 0o600, 501);
  fs.setFile('/usr/bin/pnpm', 'not executable', 0o644, 0);
  fs.setFile(pnpmExecutable, '#!/usr/bin/env node', 0o755, 501);
  return fs;
};

const deps = (
  fs: MemoryFs,
  execs: string[] = [],
  failing: (line: string) => boolean = () => false,
): ServiceDeps => ({
  currentUid: 501,
  exec: (command: string, args: readonly string[]): Promise<ServiceExecResult> => {
    const line = [command, ...args].join(' ');
    execs.push(line);
    return failing(line) ? Promise.reject(new Error(`${command} exited 3`)) : Promise.resolve({ stdout: 'running', stderr: '' });
  },
  fs,
  homeDir: home,
  nodeExecutable,
  platform: 'linux',
  repositoryRoot: repo,
  searchPath: 'relative/bin:/missing/bin:/usr/bin:/opt/pnpm/bin',
});

describe('service installer', () => {
  it('renders the launchd template without secrets', async () => {
    const rendered = renderServiceTemplate(
      await template('ops/launchd/zero-trust-ai-bridge.plist.template'),
      new Map([
        ['ENV_FILE', envFile],
        ['LABEL', 'zero-trust-ai-bridge'],
        ['LOG_DIR', `${home}/Library/Logs/zero-trust-ai-bridge`],
        ['PNPM', pnpmExecutable],
        ['REPOSITORY_ROOT', repo],
        ['SERVICE_PATH', servicePath],
      ]),
    );

    expect(rendered).not.toContain('ZTAB_MASTER_KEY');
    expect(rendered).toMatchInlineSnapshot(`
      "<?xml version="1.0" encoding="UTF-8"?>
      <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
      <plist version="1.0">
      <dict>
        <key>Label</key>
        <string>zero-trust-ai-bridge</string>
        <key>WorkingDirectory</key>
        <string>/repo/zero-trust-ai-bridge</string>
        <key>EnvironmentVariables</key>
        <dict>
          <key>ZTAB_ENV_FILE</key>
          <string>/home/user/.config/zero-trust-ai-bridge/server.env</string>
          <key>PATH</key>
          <string>/opt/node/bin:/opt/pnpm/bin:/usr/bin:/bin:/usr/sbin:/sbin</string>
        </dict>
        <key>ProgramArguments</key>
        <array>
          <string>/opt/pnpm/bin/pnpm</string>
          <string>run</string>
          <string>start</string>
        </array>
        <key>RunAtLoad</key>
        <true/>
        <key>KeepAlive</key>
        <true/>
        <key>Umask</key>
        <integer>63</integer>
        <key>StandardOutPath</key>
        <string>/home/user/Library/Logs/zero-trust-ai-bridge/zero-trust-ai-bridge.out.log</string>
        <key>StandardErrorPath</key>
        <string>/home/user/Library/Logs/zero-trust-ai-bridge/zero-trust-ai-bridge.err.log</string>
      </dict>
      </plist>
      "
    `);
  });

  it('renders the systemd template without secrets', async () => {
    const rendered = renderServiceTemplate(
      await template('ops/systemd/zero-trust-ai-bridge.service.template'),
      new Map([
        ['ENV_FILE', envFile],
        ['PNPM', pnpmExecutable],
        ['READ_WRITE_PATHS', '/srv/ztab/data /srv/ztab/backups /srv/ztab/anchor'],
        ['REPOSITORY_ROOT', repo],
        ['SERVICE_PATH', servicePath],
      ]),
    );

    expect(rendered).not.toContain('ZTAB_MASTER_KEY');
    expect(rendered).toMatchInlineSnapshot(`
      "[Unit]
      Description=zero-trust-ai-bridge
      After=network-online.target

      [Service]
      Type=simple
      WorkingDirectory=/repo/zero-trust-ai-bridge
      Environment=ZTAB_ENV_FILE=/home/user/.config/zero-trust-ai-bridge/server.env
      Environment=PATH=/opt/node/bin:/opt/pnpm/bin:/usr/bin:/bin:/usr/sbin:/sbin
      EnvironmentFile=/home/user/.config/zero-trust-ai-bridge/server.env
      ExecStart=/opt/pnpm/bin/pnpm run start
      Restart=on-failure
      RestartSec=5
      UMask=0077
      NoNewPrivileges=true
      ProtectSystem=strict
      ReadWritePaths=/srv/ztab/data /srv/ztab/backups /srv/ztab/anchor
      PrivateTmp=true

      [Install]
      WantedBy=default.target
      "
    `);
  });

  it('dry-runs linux install with the rendered file, diff and commands', async () => {
    const fs = await baseFs();
    const execs: string[] = [];
    const output = await runServiceInstaller(['install', '--platform', 'linux', '--env-file', envFile], deps(fs, execs));

    expect(output).toContain('service install dry run');
    expect(output).toContain('EnvironmentFile=/home/user/.config/zero-trust-ai-bridge/server.env');
    expect(output).toContain('ReadWritePaths=/srv/ztab/data /srv/ztab/backups');
    expect(output).toContain('$ systemctl --user daemon-reload');
    expect(output).not.toContain('ZTAB_MASTER_KEY');
    expect(fs.files.has(`${home}/.config/systemd/user/zero-trust-ai-bridge.service`)).toBe(false);
    expect(execs).toEqual([]);
  });

  it('applies only the first changed install', async () => {
    const fs = await baseFs();
    const execs: string[] = [];
    await expect(runServiceInstaller(['install', '--platform', 'linux', '--env-file', envFile, '--apply'], deps(fs, execs))).resolves.toContain(
      'service install applied',
    );
    await expect(runServiceInstaller(['install', '--platform', 'linux', '--env-file', envFile, '--apply'], deps(fs, execs))).resolves.toContain(
      'service install no changes',
    );

    expect(fs.files.get(`${home}/.config/systemd/user/zero-trust-ai-bridge.service`)).toContain(`ExecStart=${pnpmExecutable} run start`);
    expect(execs).toEqual(['systemctl --user daemon-reload', 'systemctl --user enable --now zero-trust-ai-bridge.service']);
  });

  it('renders absolute program paths and every writable path the server needs under ProtectSystem=strict', async () => {
    const fs = await baseFs();
    fs.setFile(
      envFile,
      [
        'ZTAB_DB_PATH=/srv/ztab/data',
        'ZTAB_BACKUP_DIR=/srv/ztab/backups',
        'ZTAB_AUDIT_ANCHOR_FILE=/var/lib/ztab-anchor/audit.anchor',
        'ZTAB_OWNER_SETUP_CODE_FILE=/srv/ztab/data/owner-setup-code',
      ].join('\n'),
      0o600,
      501,
    );
    const output = await runServiceInstaller(['install', '--platform', 'linux', '--env-file', envFile], deps(fs));

    expect(output).toContain('ReadWritePaths=/srv/ztab/data /srv/ztab/backups /var/lib/ztab-anchor\n');
    expect(output).toContain(`ExecStart=${pnpmExecutable} run start`);
    expect(output).toContain(`Environment=PATH=${servicePath}`);
    const execStart = /^ExecStart=(\S+)/mu.exec(output)?.[1] ?? '';
    expect(execStart.startsWith('/')).toBe(true);
  });

  it('refuses to install when pnpm is not on PATH', async () => {
    const fs = await baseFs();
    await fs.rm(pnpmExecutable);
    await expect(runServiceInstaller(['install', '--platform', 'linux', '--env-file', envFile], deps(fs))).rejects.toThrow(
      'pnpm was not found on PATH',
    );
  });

  it('escapes rendered values for the launchd plist', async () => {
    const fs = await baseFs();
    const escapedEnvFile = '/home/user/.config/zero-trust-ai-bridge/server&<bridge>.env';
    fs.setFile(escapedEnvFile, 'ZTAB_DB_PATH=/srv/ztab/data', 0o600, 501);
    const output = await runServiceInstaller(['install', '--platform', 'darwin', '--env-file', escapedEnvFile], deps(fs));

    expect(output).toContain('<string>/home/user/.config/zero-trust-ai-bridge/server&amp;&lt;bridge&gt;.env</string>');
    expect(output).not.toContain('<string>/home/user/.config/zero-trust-ai-bridge/server&<bridge>.env</string>');
    const programPath = /<key>ProgramArguments<\/key>\s*<array>\s*<string>([^<]+)<\/string>/u.exec(output)?.[1] ?? '';
    expect(programPath).toBe(pnpmExecutable);
  });

  it('bootstraps a first darwin install even though bootout of an unloaded agent fails', async () => {
    const fs = await baseFs();
    const execs: string[] = [];
    const destination = `${home}/Library/LaunchAgents/zero-trust-ai-bridge.plist`;
    const output = await runServiceInstaller(
      ['install', '--platform', 'darwin', '--env-file', envFile, '--apply'],
      deps(fs, execs, (line) => line.startsWith('launchctl bootout')),
    );

    expect(output).toContain('service install applied');
    expect(output).toContain(`$ launchctl bootout gui/501 ${destination} || true`);
    expect(execs).toEqual([
      `launchctl bootout gui/501 ${destination}`,
      `launchctl bootstrap gui/501 ${destination}`,
      'launchctl enable gui/501/zero-trust-ai-bridge',
      'launchctl kickstart -k gui/501/zero-trust-ai-bridge',
    ]);
    expect(fs.files.get(destination)).toContain(`<string>${pnpmExecutable}</string>`);
  });

  it('rolls the installed file back when a reload command fails, so the next --apply retries', async () => {
    const fs = await baseFs();
    const execs: string[] = [];
    const destination = `${home}/.config/systemd/user/zero-trust-ai-bridge.service`;
    await expect(
      runServiceInstaller(
        ['install', '--platform', 'linux', '--env-file', envFile, '--apply'],
        deps(fs, execs, (line) => line.includes('enable --now')),
      ),
    ).rejects.toThrow('systemctl exited 3');
    expect(fs.files.has(destination)).toBe(false);

    fs.setFile(destination, 'previous unit', 0o644, 501);
    await expect(
      runServiceInstaller(
        ['install', '--platform', 'linux', '--env-file', envFile, '--apply'],
        deps(fs, execs, (line) => line.includes('enable --now')),
      ),
    ).rejects.toThrow('systemctl exited 3');
    expect(fs.files.get(destination)).toBe('previous unit');

    await expect(runServiceInstaller(['install', '--platform', 'linux', '--env-file', envFile, '--apply'], deps(fs, execs))).resolves.toContain(
      'service install applied',
    );
  });

  it('refuses env files that resolve into the repository through a symlink', async () => {
    const fs = await baseFs();
    const linked = '/home/user/.config/zero-trust-ai-bridge/linked.env';
    fs.links.set(linked, `${repo}/.env`);
    fs.setFile(`${repo}/.env`, 'ZTAB_DB_PATH=/srv/ztab/data', 0o600, 501);
    await expect(runServiceInstaller(['install', '--platform', 'linux', '--env-file', linked], deps(fs))).rejects.toThrow(
      'outside the repository',
    );
    await expect(
      runServiceInstaller(['install', '--platform', 'linux', '--env-file', '/home/user/missing.env'], deps(fs)),
    ).rejects.toThrow('ZTAB_ENV_FILE does not exist');
  });

  it('uses the real env file path and contents in both service templates', async () => {
    const fs = await baseFs();
    const link = '/home/user/.config/zero-trust-ai-bridge/linked.env';
    fs.links.set(link, envFile);
    for (const platform of ['linux', 'darwin'] as const) {
      const output = await runServiceInstaller(['install', '--platform', platform, '--env-file', link], deps(fs));
      expect(output).toContain(envFile);
      expect(output).not.toContain(link);
    }
  });

  it('rejects unsafe systemd paths, labels and plist control characters', async () => {
    const fs = await baseFs();
    const spacedRoot = '/repo/zero trust ai bridge';
    fs.stats.set(spacedRoot, { mode: 0o700, uid: 501, file: false });
    fs.setFile(`${spacedRoot}/ops/systemd/zero-trust-ai-bridge.service.template`, await template('ops/systemd/zero-trust-ai-bridge.service.template'), 0o644, 501);
    await expect(runServiceInstaller(['install', '--platform', 'linux', '--env-file', envFile], {
      ...deps(fs), repositoryRoot: spacedRoot,
    })).rejects.toThrow('service path REPOSITORY_ROOT contains characters systemd cannot take unquoted');
    fs.setFile(envFile, 'ZTAB_DB_PATH=/srv/%h/data', 0o600, 501);
    await expect(runServiceInstaller(['install', '--platform', 'linux', '--env-file', envFile], deps(fs))).rejects.toThrow(
      'service path READ_WRITE_PATHS contains characters systemd cannot take unquoted',
    );
    for (const label of ['a b', '../x']) {
      await expect(runServiceInstaller(['install', '--label', label, '--env-file', envFile], deps(fs))).rejects.toThrow('--label requires a file-safe label');
    }
    const controlEnvFile = '/home/user/.config/zero-trust-ai-bridge/bad\nenv';
    fs.setFile(controlEnvFile, 'ZTAB_DB_PATH=/srv/ztab/data', 0o600, 501);
    await expect(runServiceInstaller(['install', '--platform', 'darwin', '--env-file', controlEnvFile], deps(fs))).rejects.toThrow(
      'service path ENV_FILE contains control characters',
    );
  });

  it('refuses unsafe env files', async () => {
    const cases = [
      { path: envFile, mode: 0o644, uid: 501, message: 'mode 0600' },
      { path: envFile, mode: 0o600, uid: 502, message: 'owned by the current uid' },
      { path: `${repo}/.env`, mode: 0o600, uid: 501, message: 'outside the repository' },
    ];

    for (const item of cases) {
      const fs = await baseFs();
      fs.setFile(item.path, 'ZTAB_DB_PATH=/srv/ztab/data', item.mode, item.uid);
      await expect(runServiceInstaller(['install', '--platform', 'linux', '--env-file', item.path], deps(fs))).rejects.toThrow(item.message);
    }
  });

  it('drives uninstall and status through injected executors', async () => {
    const fs = await baseFs();
    const execs: string[] = [];
    await expect(runServiceInstaller(['uninstall', '--platform', 'darwin', '--apply'], deps(fs, execs))).resolves.toContain(
      'service uninstall applied',
    );
    await expect(runServiceInstaller(['status', '--platform', 'darwin'], deps(fs, execs))).resolves.toContain('running');

    expect(execs).toEqual([
      `launchctl bootout gui/501 ${home}/Library/LaunchAgents/zero-trust-ai-bridge.plist`,
      'launchctl print gui/501/zero-trust-ai-bridge',
    ]);
  });

  it('keeps platform service binaries out of test process spawns', async () => {
    const testFiles = await collectTestFiles('.');
    const apiNames = ['spawn', 'exec', 'execFile'];
    const tools = ['launchctl', 'systemctl'];

    for (const file of testFiles) {
      const text = await readFile(file, 'utf8');
      for (const apiName of apiNames) {
        for (const tool of tools) {
          expect(text).not.toMatch(new RegExp(`${apiName}\\s*\\(\\s*['"\`]${tool}`, 'u'));
        }
      }
    }
  });
});

const collectTestFiles = async (dir: string): Promise<string[]> => {
  const entries = await readdir(dir, { withFileTypes: true });
  const skipped = new Set(['.git', 'node_modules', 'coverage', 'dist']);
  const nested = await Promise.all(
    entries
      .filter((entry) => !skipped.has(entry.name))
      .map(async (entry) => {
        const path = join(dir, entry.name);
        if (entry.isDirectory()) return await collectTestFiles(path);
        return entry.isFile() && entry.name.endsWith('.test.ts') ? [path] : [];
      }),
  );
  return nested.flat();
};
