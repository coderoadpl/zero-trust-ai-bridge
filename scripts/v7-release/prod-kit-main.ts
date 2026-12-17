import { randomUUID } from 'node:crypto';
import { constants, readFileSync } from 'node:fs';
import { lstat, open, realpath, rename, rm } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

import { z } from 'zod';

import { parseV7Wire, v7CanonicalBytes } from '#core/contract/v7-wire.ts';

import { prodKitCommand, runV7ProdKit, v7ProdKitFileLimit, type V7ProdKitPorts } from './prod-kit.ts';
import { prodKitHash, prodKitRecordHash } from './prod-kit-render.ts';

const seatDirectory = '.ztab-v7-rehearsal';
const clock = z.int().positive().max(253_402_300_799_999);
const fixture = z.strictObject({
  mode: z.literal('REHEARSAL'), now: clock, seat: z.json(), provenance: z.json(), readyAfter: z.json(),
  transition: z.json(), snapshotReadBack: z.json(), restoreReadBack: z.json(),
  syntheticPrerequisites: z.json(), emptyAuthority: z.json(),
});
const mutation = new Set(['bootstrap', 'promote-synthetic', 'promote-empty', 'rollback']);
const refuse = () => { throw new Error('Unapproved rehearsal input'); };
const insecureMode = 0o077;
const argvSchema = z.tuple([prodKitCommand, z.literal('APPROVED.json')]);

export const localV7RehearsalKitSha256 = () => prodKitRecordHash(Object.fromEntries(
  ['prod-kit-main.ts', 'prod-kit.ts', 'prod-kit-render.ts', 'installer.ts', '../v7-off-node-reopen.ts', '../v7-off-node-repository.ts']
    .map(file => [file, prodKitHash(readFileSync(new URL(file, import.meta.url)))]),
));

const privateDirectory = async (directory: string) => {
  const info = await lstat(directory);
  if (!info.isDirectory() || (info.mode & insecureMode) !== 0 || info.uid !== process.getuid?.()
    || await realpath(directory) !== directory) return refuse();
};
const readBytes = async (path: string) => {
  const file = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const before = await file.stat();
    if (!before.isFile() || before.nlink !== 1 || before.uid !== process.getuid?.() || (before.mode & insecureMode) !== 0
      || before.size <= 0 || before.size > v7ProdKitFileLimit) return refuse();
    const buffer = Buffer.alloc(before.size + 1);
    const { bytesRead } = await file.read(buffer, 0, buffer.length, 0);
    const after = await file.stat();
    if (bytesRead !== before.size || before.ctimeMs !== after.ctimeMs || before.size !== after.size) return refuse();
    return buffer.subarray(0, bytesRead);
  } finally { await file.close(); }
};
const readJson = async <T>(path: string, schema: z.ZodType<T>) => {
  const result = parseV7Wire(schema, await readBytes(path));
  if (!result.ok) return refuse();
  return result.value;
};
const durableWrite = async (directory: string, name: string, value: unknown) => {
  const temporary = join(directory, `.write-${randomUUID()}`);
  const file = await open(temporary, 'wx', 0o600);
  try {
    try {
      await file.writeFile(v7CanonicalBytes(value));
      await file.sync();
    } finally { await file.close(); }
    await rename(temporary, join(directory, name));
    const parent = await open(directory, constants.O_RDONLY | constants.O_DIRECTORY);
    try { await parent.sync(); } finally { await parent.close(); }
  } finally { await rm(temporary, { force: true }); }
};

const fixturePorts = (directory: string, settings: z.infer<typeof fixture>, writable: boolean): V7ProdKitPorts => {
  const read = (file: string) => readJson(join(directory, file), z.json());
  const write = (file: string, value: unknown) => writable ? durableWrite(directory, file, value) : refuse();
  const readAuthenticatedLatest = () => read('latest.json');
  const readOffNodeOwnerCopy = () => read('owner-copy.json');
  const livePath = 'live.json';
  const checkout = () => readBytes(join(directory, 'render.yaml'));
  const fixtureTarget = z.object({ target: z.json() }).parse(settings.seat).target;
  const apply: V7ProdKitPorts['reconcileExact'] = async ({ coordinates, bytes }) => {
    if (!Buffer.from(bytes).equals(await checkout()) || prodKitHash(bytes) !== coordinates.renderSha256) return refuse();
    await write(livePath, settings.readyAfter);
  };
  return {
    now: () => settings.now,
    withExclusive: async (_target, run) => {
      const guard = {
        readAuthenticatedLatest, readOffNodeOwnerCopy,
        compareAndWriteDurably: async (expected: string, next: string) => {
          if (!writable || expected !== await readAuthenticatedLatest() || expected !== await readOffNodeOwnerCopy()) return false;
          await write('latest.json', next);
          await write('owner-copy.json', next);
          return true;
        },
      };
      if (!writable) return run(guard);
      const path = join(directory, 'mutation.lock');
      const lock = await open(path, 'wx', 0o600);
      try { return await run(guard); } finally {
        await lock.close();
        await rm(path);
      }
    },
    observeSeat: () => Promise.resolve(settings.seat),
    checkoutExact: checkout,
    observeProvenance: () => Promise.resolve(settings.provenance),
    observeWorkload: () => read(livePath),
    readTransition: () => Promise.resolve(settings.transition),
    readEvidence: () => readBytes(join(directory, 'evidence.json')),
    readSyntheticPrerequisites: () => Promise.resolve(settings.syntheticPrerequisites),
    observeEmptyAuthority: () => Promise.resolve(settings.emptyAuthority),
    bootstrapSuspended: bootstrapSha256 => write(livePath, { state: 'suspended', target: fixtureTarget, bootstrapSha256, freshVolume: true }),
    reconcileExact: apply,
    contain: () => write(livePath, { state: 'contained', target: fixtureTarget, ingressClosed: true, reconciliationSuspended: true }),
    verifySnapshot: () => Promise.resolve(settings.snapshotReadBack),
    restoreIsolated: () => Promise.resolve(settings.restoreReadBack),
    activateRestored: apply,
  };
};

const run = async (argv: string[], cwd: string) => {
  const args = argvSchema.safeParse(argv);
  if (!args.success) return { status: 'REFUSED', exit: 2 };
  const [command, file] = args.data;
  let approved: unknown;
  let pins: unknown;
  const directory = join(cwd, seatDirectory);
  try {
    await privateDirectory(directory);
    approved = await readJson(join(cwd, file), z.json());
    pins = await readJson(join(directory, 'pins.json'), z.json());
  } catch { return { status: 'REFUSED', exit: 2 }; }
  try {
    const settings = await readJson(join(directory, 'observations.json'), fixture);
    const result = await runV7ProdKit({ command, pins, approved, localKitSha256: localV7RehearsalKitSha256() },
      fixturePorts(directory, settings, mutation.has(command)));
    if (result.ok) return { status: result.value.status, exit: 0 };
    if (result.error === 'refused') return { status: 'REFUSED', exit: 2 };
  } catch { return { status: 'STOPPED', exit: 3 }; }
  return { status: 'STOPPED', exit: 3 };
};

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  const result = await run(process.argv.slice(2), process.cwd());
  process.stdout.write(`REHEARSAL ${result.status}\n`);
  process.exitCode = result.exit;
}
