import { lstat } from 'node:fs/promises';
import { dirname } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';

import { z } from 'zod';

import { executorPaths, executorUnit, executorUser, verifyExecutorInvocation, verifyExecutorJournal } from './v7-executor-installation.ts';
import { runV7Process } from './v7-fixture.ts';

const run = async (binary: string, ...args: string[]) => (await runV7Process(`/usr/bin/${binary}`, args, { env: {}, timeout: 100_000 })).stdout;
const check = async (path: string, uid: number, gid: number, mode: number, directory = false) => {
  const target = await lstat(path);
  if (!(directory ? target.isDirectory() : target.isFile()) || target.uid !== uid || target.gid !== gid || (target.mode & 0o7777) !== mode) {
    throw new Error('unexpected executor installation ownership or mode');
  }
};
try {
  if (process.getuid?.() !== 0 || process.geteuid?.() !== 0) throw new Error('executor verification needs the local system administrator');
  const uid = z.coerce.number().int().positive().parse((await run('id', '-u', executorUser)).trim());
  const gid = z.coerce.number().int().positive().parse((await run('id', '-g', executorUser)).trim());
  const { base, node, step, device, settings, state } = executorPaths;
  for (const dir of [base, dirname(node), dirname(dirname(node)), dirname(step), dirname(settings)]) await check(dir, 0, 0, 0o755, true);
  await check(node, 0, 0, 0o755);
  for (const file of [step, device]) await check(file, 0, 0, 0o644);
  for (const file of [executorUnit, `${executorUser}.timer`]) await check(`/etc/systemd/system/${file}`, 0, 0, 0o644);
  await check(settings, uid, gid, 0o600);
  await check(state, uid, gid, 0o700, true);
  for (const name of ['seat-state.json', 'fixture-peer.json']) await check(`${state}/${name}`, uid, gid, 0o600);
  for (const unit of [executorUnit, `${executorUser}.timer`]) {
    if ((await run('systemctl', 'show', '-p', 'ActiveState', '--value', unit)).trim() !== 'inactive') throw new Error('executor unit and timer must both start inactive');
  }
  await run('systemctl', 'start', executorUnit);
  const started = verifyExecutorInvocation(await run('systemctl', 'show', executorUnit, '-p', 'User,Group,Result,Type,ExecMainStartTimestampMonotonic,ExecStart,ExecMainStatus'));
  let proved = false;
  for (let attempt = 0; attempt < 20 && !proved; attempt++) {
    const journal = await run('journalctl', '--no-pager', '-b', '-u', executorUnit, '-n', '100', '-o', 'json');
    try { verifyExecutorJournal(journal, started, uid); proved = true; } catch { await delay(100); }
  }
  if (!proved) throw new Error('executor journal did not prove the installed cycle');
  process.stdout.write('V7_INSTALLED_EXECUTOR_CYCLE=PASS\n');
} catch {
  process.stderr.write('verify:v7:executor-install: refused; check modes, service UID, TLS route and empty mailbox\n');
  process.exitCode = 1;
}
