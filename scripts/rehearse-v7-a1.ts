import assert from 'node:assert/strict';
import { constants } from 'node:fs';
import { chmod, chown, copyFile, lstat, mkdir, mkdtemp, readFile, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { z } from 'zod';

import { EXIT_CODE_BY_ERROR_CODE } from '#core/contract/http-status.ts';
import { v7MailRecordSchema } from '#core/contract/v7-mailbox.ts';

import { a1ProbeEnvironment, a1TrialConfig, assertNoA1Signature, runA1Rehearsal, verifyA1FileSeparation, type A1FileCheck } from './v7-a1-rehearsal.ts';
import { runV7Process } from './v7-fixture.ts';

const account = z.tuple([z.string(), z.string(), z.coerce.number().int().positive(), z.coerce.number().int().positive(),
  z.string(), z.string().startsWith('/'), z.string()]);
const role = async (name: string) => {
  const { stdout } = await runV7Process('/usr/bin/getent', ['passwd', name], { env: {}, timeout: 5000 });
  const [actual, , uid, gid, , home] = account.parse(stdout.trimEnd().split(':'));
  assert.equal(actual, name);
  return { uid, gid, home };
};
const identityCheck = `
const assert = require('node:assert/strict');
const fs = require('node:fs');
const [uid, permit, checks] = process.argv.slice(1);
assert.equal(process.getuid(), Number(uid));
assert.equal(process.geteuid(), Number(uid));
for (const [file, mode] of JSON.parse(checks)) {
  if (permit === 'yes') fs.accessSync(file, mode);
  else assert.throws(() => fs.accessSync(file, mode), error => error.code === 'EACCES' || error.code === 'EPERM');
}`;
const rejected = z.object({ code: z.literal(EXIT_CODE_BY_ERROR_CODE.forbidden), stdout: z.literal(''), stderr: z.literal('owner: forbidden\n') });

try {
  assert.equal(process.getuid?.(), 0);
  assert.equal(process.geteuid?.(), 0);
  const [mode, file] = z.tuple([z.enum(['baseline', 'update-and-verify']), z.string().min(1)]).parse(process.argv.slice(2));
  const probeEnvironment = a1ProbeEnvironment.parse(process.env);
  const configSchema = a1TrialConfig(new URL(probeEnvironment.ZTAB_A1_ORIGIN).hostname);
  const configFile = await lstat(file);
  assert.ok(configFile.isFile() && configFile.uid === 0 && (configFile.mode & 0o777) === 0o600);
  const config = configSchema.parse(JSON.parse(await readFile(file, 'utf8')));
  const [administrator, executor, updater] = await Promise.all([role(config.administrator), role(config.executor), role(config.updater)]);
  assert.equal(new Set([administrator.uid, executor.uid, updater.uid]).size, 3);
  const command = (user: typeof updater, args: string[], binary = config.node, probeEnv?: z.infer<typeof a1ProbeEnvironment>) => runV7Process('/usr/bin/setpriv',
    ['--reuid', String(user.uid), '--regid', String(user.gid), '--init-groups', '--no-new-privs', '--', binary, ...args],
    { cwd: '/', env: { HOME: user.home, PATH: '/usr/bin:/bin', ...probeEnv }, timeout: 30_000 });
  const probe = (user: typeof updater, permit: boolean) => async (checks: A1FileCheck[]) => {
    await command(user, ['-e', identityCheck, String(user.uid), permit ? 'yes' : 'no', JSON.stringify(checks)], process.execPath);
  };
  const probeA1 = async (step: 'baseline' | 'update' | 'updated' | 'routes') => {
    const { stdout } = await command(updater, [fileURLToPath(new URL('./v7-a1-probe.ts', import.meta.url)), step, String(updater.uid), config.tokenFile, config.fixtureHost, config.host], config.node, probeEnvironment);
    process.stdout.write(stdout);
  };
  const files = [config.node, config.ownerBundle, config.deviceBundle, config.executorStep];
  const verifyResources = async () => {
    await verifyA1FileSeparation({ files, keys: { owner: join(config.ownerCustody, 'owner.json'), executor: join(config.executorCustody, 'seat-state.json') },
      updaterUid: updater.uid, administratorUid: administrator.uid, executorUid: executor.uid,
      verifyAdmin: probe(administrator, true), verifyExecutor: probe(executor, true), verifyUpdater: probe(updater, false) });
    await probe(administrator, true)([[config.node, constants.X_OK]]);
    process.stdout.write('A1_V7_FILE_SEPARATION=PASS\n');
  };
  const signing = async () => {
    const intent = v7MailRecordSchema.parse(JSON.parse(await readFile(config.intentFile, 'utf8')));
    assert.equal(intent.kind, 'intent');
    const spool = await mkdtemp('/var/tmp/ztab-v7-signing-');
    const roleDir = async (name: string, user: typeof updater) => {
      const dir = join(spool, name);
      await mkdir(dir, { mode: 0o700 });
      await chown(dir, user.uid, user.gid);
      return dir;
    };
    try {
      await chmod(spool, 0o711);
      const [negative, positive, verifier] = await Promise.all([roleDir('a1', updater), roleDir('owner', administrator), roleDir('verifier', executor)]);
      const output = (dir: string) => join(dir, 'review.json');
      const sign = (user: typeof updater, dir: string) => command(user,
        ['--tls-min-v1.3', config.ownerBundle, 'review-open', config.ownerCustody, intent.id, output(dir)]);
      await assert.rejects(sign(updater, negative), (error: unknown) => rejected.safeParse(error).success);
      await assertNoA1Signature(output(negative));
      const { stdout } = await sign(administrator, positive);
      const review = v7MailRecordSchema.parse(JSON.parse(await readFile(output(positive), 'utf8')));
      assert.equal(review.kind, 'review-open');
      assert.equal(stdout, `review-open=${review.id}\n`);
      const deliveredIntent = join(verifier, 'intent.json');
      await copyFile(config.intentFile, deliveredIntent, constants.COPYFILE_EXCL);
      await copyFile(output(positive), output(verifier), constants.COPYFILE_EXCL);
      for (const path of [deliveredIntent, output(verifier)]) {
        await chmod(path, 0o600);
        await chown(path, executor.uid, executor.gid);
      }
      const verify = (...args: string[]) => command(executor, ['--tls-min-v1.3', config.deviceBundle, ...args]);
      assert.equal((await verify('receive-intent', config.executorCustody, deliveredIntent)).stdout, `pending=${intent.id}\n`);
      const challenge = join(verifier, 'challenge.json');
      await verify('receive-review', config.executorCustody, output(verifier), challenge);
      assert.equal(v7MailRecordSchema.parse(JSON.parse(await readFile(challenge, 'utf8'))).kind, 'challenge');
      process.stdout.write('A1_V7_LOCAL_SIGNING_DENIAL=PASS\n');
    } finally { await rm(spool, { recursive: true, force: true }); }
  };
  await runA1Rehearsal(mode, { verifyResources, baseline: () => probeA1('baseline'), update: () => probeA1('update'), updated: () => probeA1('updated'),
    relayRoutes: () => probeA1('routes'), signing });
} catch {
  process.stderr.write('rehearse:v7:a1: refused; check the synthetic fixture, pinned origin, installation and account boundaries\n');
  process.exitCode = 1;
}
