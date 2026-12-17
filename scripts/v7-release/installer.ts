import { createHash, createPublicKey, verify } from 'node:crypto';
import { lstat, mkdtemp, open, realpath, rm, type FileHandle } from 'node:fs/promises';
import { isAbsolute, join } from 'node:path';

import { z } from 'zod';

import { parseV7Wire, v7Base64url, v7CanonicalBytes, v7Protocol } from '#core/contract/v7-wire.ts';

const digest = z.string().regex(/^[0-9a-f]{64}$/u);
const spki = v7Base64url(91);
const counter = z.int().positive();
const maximumPackageBytes = 256 * 1024 * 1024;
const packageLength = z.int().positive().max(maximumPackageBytes);
const releaseVersion = z.string().regex(/^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$/u);
const installationId = z.string().regex(/^[a-z0-9][a-z0-9-]{0,63}$/u);
const role = z.enum(['signer', 'executor']);
const pilot = { role, profile: z.literal('pilot'), abi: z.literal('node24-v7') };
const target = z.discriminatedUnion('os', [
  z.strictObject({ ...pilot, os: z.literal('linux'), arch: z.literal('x64') }),
  z.strictObject({ ...pilot, os: z.literal('darwin'), arch: z.literal('arm64') }),
]);
const signerExecutables = z.strictObject({ node: digest, 'ztab-v7-owner.mjs': digest });
const executorExecutables = z.strictObject({ node: digest, 'ztab-v7-device.mjs': digest, 'ztab-v7-executor-step.mjs': digest });
const installedFields = { target, version: releaseVersion, executables: z.union([signerExecutables, executorExecutables]) };
const matchesRole = ({ target: tuple, executables }: z.infer<z.ZodObject<typeof installedFields>>) =>
  (tuple.role === 'signer') === ('ztab-v7-owner.mjs' in executables);
const releaseBody = z.strictObject({
  ...installedFields, counter, packageBytes: packageLength, packageSha256: digest,
  sourceSha: z.string().regex(/^[0-9a-f]{40}$/u),
}).refine(matchesRole);
const release = z.strictObject({
  format: z.literal(7), kind: z.literal('native-release'), body: releaseBody, signature: v7Base64url(64),
});
const approval = z.strictObject({
  format: z.literal(7), kind: z.literal('native-release-approval'), signature: v7Base64url(64),
  body: z.strictObject({ installationId, target, counter, packageSha256: digest, manifestSha256: digest }),
});
const pinsSchema = z.strictObject({
  installationId, target, publisherSpki: spki, ownerSpki: spki, nativeSignerSha256: digest,
  stagingRoot: z.string().min(1),
});
const candidateSchema = z.strictObject({
  manifest: z.instanceof(Uint8Array), approval: z.instanceof(Uint8Array),
  package: z.instanceof(Uint8Array).refine((value) => packageLength.safeParse(value.byteLength).success),
});
const authority = { custodySha256: digest, authoritySha256: digest };
const unusedInstallation = z.strictObject({ state: z.literal('unused'), ...authority });
const runningInstallation = z.strictObject({ state: z.literal('running'), ...installedFields, ...authority }).refine(matchesRole);
const observedInstallation = z.discriminatedUnion('state', [unusedInstallation, runningInstallation]);
const genesis = z.strictObject({
  phase: z.literal('unused'), counter: z.literal(0), installationId, target, installation: unusedInstallation,
});
const trackedRelease = {
  installationId, target, counter, packageSha256: digest, manifestSha256: digest, predecessorSha256: digest,
  installation: runningInstallation,
};
const pending = z.strictObject({ phase: z.literal('pending'), ...trackedRelease });
const accepted = z.strictObject({ phase: z.literal('accepted'), ...trackedRelease });
const checkpoint = z.discriminatedUnion('phase', [genesis, pending, accepted]);
const checkpointCopies = z.strictObject({ latest: checkpoint, ownerCopy: checkpoint });
const nativeEvidence = z.strictObject({
  target, version: releaseVersion, packageId: z.string(), packageSha256: digest, nativeSignerSha256: digest,
  verification: z.enum(['linux-detached', 'macos-signed-notarized-stapled']),
});

type Pins = z.infer<typeof pinsSchema>;
type Target = z.infer<typeof target>;
type Checkpoint = z.infer<typeof checkpoint>;
type TrackedRelease = z.infer<typeof pending> | z.infer<typeof accepted>;
type Release = z.infer<typeof releaseBody>;
type Package = Readonly<{ sha256: string; byteLength: number; readBytes: () => Uint8Array }>;
type Guard = {
  readAuthenticatedLatest: () => Promise<unknown>;
  compareAndWriteDurably: (expected: Checkpoint, next: TrackedRelease) => Promise<boolean>;
};
type Reason = 'invalid-candidate' | 'checkpoint-unavailable' | 'pending-owner-resolution' | 'not-next'
  | 'running-mismatch' | 'stage-unconfirmed' | 'native-unverified' | 'checkpoint-unconfirmed' | 'activation-unconfirmed';
type Outcome = { state: 'suspended'; reason: Reason } | {
  state: 'accepted'; counter: number; packageSha256: string; manifestSha256: string;
};

export type V7InstallerPorts = {
  checkpoint: {
    withExclusive: (installationId: string, run: (guard: Guard) => Promise<Outcome>) => Promise<Outcome>;
  };
  platform: {
    verifyNativePackage: (target: Target, artifact: Package) => Promise<unknown>;
    observeInstallation: (installationId: string) => Promise<unknown>;
    activateVerifiedPackage: (installationId: string, target: Target, artifact: Package) => Promise<void>;
  };
};

const suspend = (reason: Reason): Outcome => ({ state: 'suspended', reason });
const sha256 = (bytes: Uint8Array) => createHash('sha256').update(bytes).digest('hex');
const recordDigest = (record: unknown) => sha256(v7CanonicalBytes(record));
const equal = (left: unknown, right: unknown) => Buffer.from(v7CanonicalBytes(left)).equals(v7CanonicalBytes(right));

const pinnedKey = (encoded: string) => {
  const der = Buffer.from(encoded, 'base64url');
  const key = createPublicKey({ key: der, type: 'spki', format: 'der' });
  if (key.export({ format: 'jwk' }).crv !== 'P-256' || !key.export({ type: 'spki', format: 'der' }).equals(der)) {
    throw new Error('Invalid pinned release key');
  }
  return key;
};

const authentic = (key: ReturnType<typeof pinnedKey>, signature: string, preimage: unknown) =>
  verify('sha256', v7CanonicalBytes(preimage), { key, dsaEncoding: 'ieee-p1363' }, Buffer.from(signature, 'base64url'));

const verifyCandidate = (pins: Pins, untrustedCandidate: unknown) => {
  const candidate = candidateSchema.parse(untrustedCandidate);
  if (pins.publisherSpki === pins.ownerSpki) return undefined;
  const published = parseV7Wire(release, candidate.manifest);
  const approved = parseV7Wire(approval, candidate.approval);
  if (!published.ok || !approved.ok) return undefined;
  const { body, kind, signature } = published.value;
  const manifestSha256 = recordDigest(published.value);
  const pin = approved.value;
  const expectedPin = {
    installationId: pins.installationId, target: pins.target, counter: body.counter, packageSha256: body.packageSha256, manifestSha256,
  };
  if (!equal(body.target, pins.target) || !equal(pin.body, expectedPin)
    || !authentic(pinnedKey(pins.publisherSpki), signature, [v7Protocol, kind, body.target, body])
    || !authentic(pinnedKey(pins.ownerSpki), pin.signature, [v7Protocol, pin.kind, pins.installationId, pin.body])) return undefined;
  const packageBytes = Buffer.from(candidate.package);
  if (packageBytes.length !== body.packageBytes || sha256(packageBytes) !== body.packageSha256) return undefined;
  return { body, manifestSha256, packageBytes };
};

type Candidate = NonNullable<ReturnType<typeof verifyCandidate>>;

const readCurrent = async (guard: Guard, pins: Pins) => {
  const result = checkpointCopies.safeParse(await guard.readAuthenticatedLatest());
  if (!result.success) return undefined;
  const { latest, ownerCopy } = result.data;
  if (latest.installationId !== pins.installationId || !equal(latest.target, pins.target) || !equal(latest, ownerCopy)) return undefined;
  if (latest.phase !== 'unused' && !equal(latest.installation.target, pins.target)) return undefined;
  return latest;
};

const persistConfirmed = async (guard: Guard, pins: Pins, prior: Checkpoint, next: TrackedRelease) => {
  try {
    const persisted: unknown = await guard.compareAndWriteDurably(structuredClone(prior), structuredClone(next));
    if (persisted !== true) return false;
    const confirmed = await readCurrent(guard, pins);
    return confirmed !== undefined && equal(confirmed, next);
  } catch {
    return false;
  }
};

const matchesInstallation = async (ports: V7InstallerPorts, pins: Pins, expected: Checkpoint['installation']) => {
  try {
    const observed = observedInstallation.safeParse(await ports.platform.observeInstallation(pins.installationId));
    return observed.success && equal(observed.data, expected);
  } catch {
    return false;
  }
};

const packageIdentity = (tuple: Target) => tuple.os === 'linux' ? `ztab-v7-${tuple.role}` : `io.ztab.v7.${tuple.role}`;
const verifyNative = async (ports: V7InstallerPorts, pins: Pins, version: string, artifact: Package) => {
  try {
    const expected = {
      target: pins.target, version, packageId: packageIdentity(pins.target), packageSha256: artifact.sha256,
      nativeSignerSha256: pins.nativeSignerSha256,
      verification: pins.target.os === 'linux' ? 'linux-detached' : 'macos-signed-notarized-stapled',
    };
    const observed = nativeEvidence.safeParse(await ports.platform.verifyNativePackage(structuredClone(pins.target), artifact));
    return observed.success && equal(observed.data, expected);
  } catch {
    return false;
  }
};

const readStage = async (handle: FileHandle, path: string, body: Release) => {
  const file = await handle.stat({ bigint: true });
  const entry = await lstat(path, { bigint: true });
  if (!file.isFile() || file.nlink !== 1n || (file.mode & 0o777n) !== 0o400n || file.size !== BigInt(body.packageBytes)
    || file.dev !== entry.dev || file.ino !== entry.ino) throw new Error('Unconfirmed package stage');
  const bytes = Buffer.alloc(body.packageBytes);
  const { bytesRead } = await handle.read(bytes, 0, bytes.length, 0);
  if (bytesRead !== bytes.length || sha256(bytes) !== body.packageSha256) throw new Error('Changed package stage');
  return bytes;
};

const useStage = async (
  pins: Pins, candidate: Candidate, run: (artifact: Package, confirmStage: () => Promise<void>) => Promise<Outcome>,
): Promise<Outcome> => {
  try {
    if (!isAbsolute(pins.stagingRoot) || await realpath(pins.stagingRoot) !== pins.stagingRoot) return suspend('stage-unconfirmed');
    const root = await lstat(pins.stagingRoot);
    if (!root.isDirectory() || (root.mode & 0o077) !== 0) return suspend('stage-unconfirmed');
    const directory = await mkdtemp(join(pins.stagingRoot, `${candidate.body.packageSha256}-`));
    try {
      const path = join(directory, candidate.body.packageSha256);
      const handle = await open(path, 'wx+', 0o400);
      try {
        await handle.writeFile(candidate.packageBytes);
        await handle.sync();
        const bytes = await readStage(handle, path, candidate.body);
        const artifact = Object.freeze({ sha256: candidate.body.packageSha256, byteLength: bytes.length, readBytes: () => Buffer.from(bytes) });
        return await run(artifact, async () => { await readStage(handle, path, candidate.body); });
      } finally {
        await handle.close();
      }
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  } catch {
    return suspend('stage-unconfirmed');
  }
};

const installUnderGuard = async (guard: Guard, pins: Pins, candidate: Candidate, ports: V7InstallerPorts): Promise<Outcome> => {
  const current = await readCurrent(guard, pins);
  if (!current) return suspend('checkpoint-unavailable');
  if (current.phase === 'pending') return suspend('pending-owner-resolution');
  const { body, manifestSha256 } = candidate;
  if (body.counter !== current.counter + 1) return suspend('not-next');
  if (!await matchesInstallation(ports, pins, current.installation)) return suspend('running-mismatch');
  const next = {
    installationId: pins.installationId, target: pins.target, counter: body.counter,
    packageSha256: body.packageSha256, manifestSha256, predecessorSha256: recordDigest(current),
    installation: {
      state: 'running', target: body.target, version: body.version, executables: body.executables,
      custodySha256: current.installation.custodySha256, authoritySha256: current.installation.authoritySha256,
    },
  } as const;
  return useStage(pins, candidate, async (artifact, confirmStage) => {
    if (!await verifyNative(ports, pins, body.version, artifact)) return suspend('native-unverified');
    await confirmStage();
    const inFlight = { ...next, phase: 'pending' } as const;
    if (!await persistConfirmed(guard, pins, current, inFlight)) return suspend('checkpoint-unconfirmed');
    if (!await matchesInstallation(ports, pins, current.installation)) return suspend('running-mismatch');
    await confirmStage();
    try {
      await ports.platform.activateVerifiedPackage(pins.installationId, structuredClone(pins.target), artifact);
    } catch {
      return suspend('activation-unconfirmed');
    }
    if (!await matchesInstallation(ports, pins, next.installation)) return suspend('running-mismatch');
    if (!await persistConfirmed(guard, pins, inFlight, { ...next, phase: 'accepted' })) return suspend('checkpoint-unconfirmed');
    return { state: 'accepted', counter: body.counter, packageSha256: body.packageSha256, manifestSha256 };
  });
};

export const verifyAndInstallV7Release = async (localPins: unknown, candidate: unknown, ports: V7InstallerPorts): Promise<Outcome> => {
  try {
    const pins = pinsSchema.parse(localPins);
    const verified = verifyCandidate(pins, candidate);
    if (!verified) return suspend('invalid-candidate');
    try {
      return await ports.checkpoint.withExclusive(pins.installationId, (guard) => installUnderGuard(guard, pins, verified, ports));
    } catch {
      return suspend('checkpoint-unavailable');
    }
  } catch {
    return suspend('invalid-candidate');
  }
};
