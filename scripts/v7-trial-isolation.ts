import { constants } from 'node:fs';
import { access, copyFile, cp, mkdir, mkdtemp, readFile, realpath, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join, relative } from 'node:path';

import { z } from 'zod';

import { repoRoot, runV7Process } from './v7-fixture.ts';

const runtimeFiles = [
  'apps/control-plane/src/app.ts', 'apps/control-plane/src/authority.ts', 'apps/control-plane/src/config.ts',
  'apps/control-plane/src/entry.node.ts', 'apps/control-plane/src/mailbox.ts', 'adapters/crypto/v7-object-id.ts', 'adapters/crypto/v7-process-lock.ts',
  'adapters/v7-store/database.ts', 'adapters/v7-store/mailbox.ts', 'core/contract/http-status.ts',
  'core/contract/v7-mailbox.ts', 'core/contract/v7-record.ts', 'core/contract/v7-relay.ts', 'core/contract/v7-wire.ts',
  'core/domain/canonical-json.ts', 'core/domain/errors.ts', 'core/domain/primitives.ts', 'core/domain/result.ts',
  'core/domain/v7-identity.ts', 'core/server/v7-mailbox.ts', 'core/server/v7-objects.ts',
];
const setpriv = '/usr/bin/setpriv';
const libraryPath = /(?:^|=>\s+)(\/(?:usr\/)?lib(?:64)?\/[a-zA-Z0-9_./+-]+)\s+\(0x[\da-f]+\)$/u;
const policy = z.object({ dependencies: z.record(z.string().regex(/^(?:@[a-z\d-]+\/)?[a-z\d-]+$/u), z.string()) });
const launch = `
set -eu
root=$1
volume=$2
shift 2
mount --bind "$root" "$root"
mount --bind "$volume" "$root/data"
mount -t proc -o ro,nosuid,nodev,noexec proc "$root/proc"
mount -o remount,bind,ro,nosuid,nodev "$root"
exec chroot "$root" /usr/bin/setpriv --no-new-privs --bounding-set=-all --inh-caps=-all --ambient-caps=-all /usr/bin/node "$@"
`;
const probe = (forbidden: readonly string[]) => `
import { accessSync, constants, readlinkSync, unlinkSync, writeFileSync } from 'node:fs';
import { chdir, stdin, stdout } from 'node:process';
if (process.pid !== 1 || readlinkSync('/proc/self') !== '1' || readlinkSync('/proc/1/ns/pid') !== readlinkSync('/proc/self/ns/pid')) {
  throw Error('missing PID namespace');
}
for (const path of ${JSON.stringify(forbidden)}) {
  try { accessSync(path, constants.R_OK); }
  catch (error) { if (['EACCES', 'ENOENT', 'EPERM'].includes(error.code)) continue; }
  throw Error('relay isolation refused');
}
let readOnly = false;
try { writeFileSync('/app/.trial-isolation', '', { flag: 'wx', mode: 0o600 }); }
catch (error) { readOnly = error.code === 'EROFS'; }
if (!readOnly) throw Error('relay runtime is not read-only');
writeFileSync('/data/.trial-isolation', '', { flag: 'wx', mode: 0o600 });
unlinkSync('/data/.trial-isolation');
chdir('/app');
stdout.write('v7: isolated custody and writable volume\\n');
stdin.once('end', () => { process.emit('SIGTERM'); });
stdin.resume();
`;
export const isolationReady = 'v7: isolated custody and writable volume\n';

export const stageV7TrialIsolation = async (data: string, forbidden: readonly string[], runtimeArgs: readonly string[]) => {
  if (process.platform !== 'linux' || forbidden.length < 4) throw new Error('trial relay requires Linux isolation and all custody controls');
  const volume = await realpath(data);
  for (const path of forbidden) {
    await access(path, constants.R_OK);
    const outside = relative(volume, await realpath(path));
    if (outside === '' || !outside.startsWith('../')) throw new Error('trial custody falls within the relay volume');
  }
  const root = await mkdtemp(join(tmpdir(), 'ztab-v7-relay-root-'));
  const clean = () => rm(root, { force: true, recursive: true });
  const copy = async (from: string, to: string) => {
    const destination = join(root, to);
    await mkdir(dirname(destination), { recursive: true });
    await copyFile(from, destination);
  };
  try {
    const app = 'apps/control-plane/image/package.image.json';
    const packages = Object.keys(policy.parse(JSON.parse(await readFile(join(repoRoot, app), 'utf8'))).dependencies);
    await copy(join(repoRoot, app), '/app/package.json');
    for (const file of runtimeFiles) await copy(join(repoRoot, file), `/app/${file}`);
    for (const name of packages) {
      await cp(await realpath(join(repoRoot, 'node_modules', name)), join(root, 'app/node_modules', name),
        { recursive: true, dereference: true, force: false, errorOnExist: true });
    }
    await copy(process.execPath, '/usr/bin/node');
    await copy(setpriv, setpriv);
    const libraries = new Set<string>();
    for (const binary of [process.execPath, setpriv]) {
      const { stdout } = await runV7Process('/usr/bin/ldd', [binary], { timeout: 5000, env: {} });
      for (const row of stdout.trim().split('\n')) {
        if (row.trimStart().startsWith('linux-vdso.')) continue;
        const path = libraryPath.exec(row.trim())?.[1];
        if (!path) throw new Error('trial relay could not establish its runtime library inventory');
        libraries.add(path);
      }
    }
    for (const path of libraries) await copy(path, path);
    await mkdir(join(root, 'data'));
    await mkdir(join(root, 'proc'));
    await writeFile(join(root, 'probe.mjs'), probe(forbidden), { flag: 'wx' });
    const entry = runtimeArgs.at(-1);
    if (entry !== 'apps/control-plane/src/entry.node.ts') throw new Error('unexpected v7 runtime entry');
    return { binary: '/usr/bin/unshare', args: ['--user', '--map-root-user', '--mount', '--pid', '--fork', '--kill-child',
      '/bin/sh', '-c', launch, 'v7-relay', root, volume, ...runtimeArgs.slice(0, -1), '--import', '/probe.mjs', `/app/${entry}`], clean };
  } catch (error) {
    await clean();
    throw error;
  }
};
