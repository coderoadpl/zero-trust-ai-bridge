import { createHash, ECDH, generateKeyPairSync, sign, type KeyObject } from 'node:crypto';
import { chmod, link, lstat, mkdir, mkdtemp, readFile, readdir, realpath, rename, rm, symlink, unlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { describe, expect, it, vi } from 'vitest';
import { z } from 'zod';

import { API_PATHS, CLI_BUNDLE_FILE } from '#core/contract/index.js';
import { v7CanonicalBytes, v7Protocol } from '#core/contract/v7-wire.ts';

import { updateTrialA1Client } from '../v7-a1-update.ts';
import { verifyAndInstallV7Release, type V7InstallerPorts } from './installer.ts';

const publisher = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
const owner = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
const other = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
const der = (key: KeyObject) => key.export({ type: 'spki', format: 'der' });
const sha256 = (bytes: Uint8Array | string) => createHash('sha256').update(bytes).digest('hex');
const encoded = (key: KeyObject) => der(key).toString('base64url');
const installationId = 'pilot-seat-1';
const custody = { custodySha256: sha256('fixed custody'), authoritySha256: sha256('fixed authority') };
const unused = { state: 'unused', ...custody } as const;

type Target = Parameters<V7InstallerPorts['platform']['verifyNativePackage']>[0];
type Guard = Parameters<Parameters<V7InstallerPorts['checkpoint']['withExclusive']>[1]>[0];
type Checkpoint = Parameters<Guard['compareAndWriteDurably']>[0];
const linux = { os: 'linux', arch: 'x64', role: 'executor', profile: 'pilot', abi: 'node24-v7' } as const;
const mac = { os: 'darwin', arch: 'arm64', role: 'signer', profile: 'pilot', abi: 'node24-v7' } as const;
const genesis = (target: Target) => ({ phase: 'unused', counter: 0, installationId, target, installation: unused } as const);
const decodeImage = (bytes: Uint8Array): unknown => JSON.parse(new TextDecoder().decode(bytes));
const signature = (key: KeyObject, input: unknown, dsaEncoding: 'ieee-p1363' | 'der' = 'ieee-p1363') =>
  sign('sha256', v7CanonicalBytes(input), { key, dsaEncoding }).toString('base64url');

const publishedWire = (target: unknown, body: unknown, key = publisher.privateKey, domain = 'native-release') => v7CanonicalBytes({
  format: 7, kind: 'native-release', body, signature: signature(key, [v7Protocol, domain, target, body]),
});
type ApprovalBody = { installationId: string; target: Target; counter: number; packageSha256: string; manifestSha256: string };
const approvedWire = (body: ApprovalBody, key = owner.privateKey) => v7CanonicalBytes({
  format: 7, kind: 'native-release-approval', body, signature: signature(key, [v7Protocol, 'native-release-approval', body.installationId, body]),
});

const releaseFixture = (target: Target = linux, counter = 1, revision = 'reviewed', version = `2.0.${counter}`) => {
  const node = sha256('native Node executable');
  const executables = target.role === 'signer'
    ? { node, 'ztab-v7-owner.mjs': sha256(`signer ${revision}`) }
    : { node, 'ztab-v7-device.mjs': sha256(`executor ${revision}`), 'ztab-v7-executor-step.mjs': sha256(`service step ${revision}`) };
  const image = { state: 'running', target, version, executables, ...custody } as const;
  const artifact = v7CanonicalBytes(image);
  const body = {
    target, version, executables, counter, packageBytes: artifact.byteLength, packageSha256: sha256(artifact), sourceSha: 'a'.repeat(40),
  };
  const manifest = publishedWire(target, body);
  const approvalBody = { installationId, target, counter, packageSha256: body.packageSha256, manifestSha256: sha256(manifest) };
  return { body, image, approvalBody, wire: { manifest, approval: approvedWire(approvalBody), package: artifact } };
};

const nativeSigner = (target: Target) => sha256(`native signer for ${target.os}`);
const nativeObservation = (target: Target, packageSha256: string, version: string) => ({
  target, packageSha256, version,
  nativeSignerSha256: nativeSigner(target),
  packageId: target.os === 'linux' ? `ztab-v7-${target.role}` : `io.ztab.v7.${target.role}`,
  verification: target.os === 'linux' ? 'linux-detached' : 'macos-signed-notarized-stapled',
});

const harness = (stagingRoot: string, target: Target) => {
  const pins = { installationId, target, publisherSpki: encoded(publisher.publicKey), ownerSpki: encoded(owner.publicKey),
    nativeSignerSha256: nativeSigner(target), stagingRoot };
  const events: string[] = [];
  let latest: Checkpoint = genesis(target);
  let ownerCopy: Checkpoint = structuredClone(latest);
  let running: unknown = unused;
  let previous = Promise.resolve();
  const copies = () => ({ latest: structuredClone(latest), ownerCopy: structuredClone(ownerCopy) });
  const read = vi.fn<Guard['readAuthenticatedLatest']>(() => {
    events.push(`read:${latest.phase}`);
    return Promise.resolve(copies());
  });
  const commit: Guard['compareAndWriteDurably'] = (before, after) => {
    events.push(`write:${after.phase}`);
    expect(latest).toEqual(before);
    expect(ownerCopy).toEqual(before);
    expect(after.counter).toBe(before.counter + (after.phase === 'pending' ? 1 : 0));
    latest = structuredClone(after);
    ownerCopy = structuredClone(after);
    return Promise.resolve(true);
  };
  const compare = vi.fn(commit);
  const exclusive = vi.fn<V7InstallerPorts['checkpoint']['withExclusive']>((key, run) => {
    expect(key).toBe(installationId);
    const result = previous.then(() => run({ readAuthenticatedLatest: read, compareAndWriteDurably: compare }));
    previous = result.then(() => undefined, () => undefined);
    return result;
  });
  const observe = vi.fn<V7InstallerPorts['platform']['observeInstallation']>((key) => {
    expect(key).toBe(installationId);
    events.push('observe');
    return Promise.resolve(structuredClone(running));
  });
  const verify: V7InstallerPorts['platform']['verifyNativePackage'] = (tuple, artifact) => {
    events.push('native');
    const bytes = artifact.readBytes();
    expect(bytes.byteLength).toBe(artifact.byteLength);
    expect(sha256(bytes)).toBe(artifact.sha256);
    const { version } = z.object({ version: z.string() }).parse(decodeImage(bytes));
    return Promise.resolve(nativeObservation(tuple, sha256(bytes), version));
  };
  const native = vi.fn(verify);
  const switchRunning: V7InstallerPorts['platform']['activateVerifiedPackage'] = (key, tuple, artifact) => {
    events.push('activate');
    expect(key).toBe(installationId);
    expect(tuple).toEqual(target);
    expect(latest.phase).toBe('pending');
    const bytes = artifact.readBytes();
    expect(sha256(bytes)).toBe(artifact.sha256);
    expect(artifact.sha256).toBe(latest.phase === 'pending' && latest.packageSha256);
    running = decodeImage(bytes);
    return Promise.resolve();
  };
  const activate = vi.fn(switchRunning);
  const ports: V7InstallerPorts = {
    checkpoint: { withExclusive: exclusive }, platform: { observeInstallation: observe, verifyNativePackage: native, activateVerifiedPackage: activate },
  };
  return { pins, events, copies, read, compare, commit, exclusive, observe, verify, native, switchRunning, activate, ports,
    running: () => structuredClone(running), install: (candidate: unknown) => verifyAndInstallV7Release(pins, candidate, ports) };
};

type Harness = ReturnType<typeof harness>;
const inFixture = async (run: (fixture: Harness, stagingRoot: string) => Promise<void>, target: Target = linux) => {
  const directory = await mkdtemp(join(await realpath(tmpdir()), 'ztab-v7-installer-'));
  try {
    await run(harness(directory, target), directory);
    expect(await readdir(directory)).toEqual([]);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
};
const refused = (reason: string) => ({ state: 'suspended', reason });
const withoutMutation = (fixture: Harness) => {
  expect(fixture.compare).not.toHaveBeenCalled();
  expect(fixture.activate).not.toHaveBeenCalled();
  expect(fixture.running()).toEqual(unused);
};

const republish = (candidate: ReturnType<typeof releaseFixture>, body: unknown, target: unknown = linux) => {
  const manifest = publishedWire(target, body);
  return { ...candidate.wire, manifest, approval: approvedWire({ ...candidate.approvalBody, manifestSha256: sha256(manifest) }) };
};

const stagedPath = async (directory: string, digest: string) => {
  const entries = await readdir(directory);
  expect(entries).toEqual([expect.stringMatching(new RegExp(`^${digest}-`))]);
  const [entry] = entries;
  if (!entry) throw new Error('Missing fixture stage');
  return join(directory, entry, digest);
};

const unexpectedP256 = () => {
  const publicPoint = der(publisher.publicKey).subarray(-65);
  const compressed = ECDH.convertKey(publicPoint, 'prime256v1', undefined, undefined, 'compressed');
  return Buffer.concat([Buffer.from('3039301306072a8648ce3d020106082a8648ce3d030107032200', 'hex'), Buffer.from(compressed), Buffer.alloc(32)])
    .toString('base64url');
};

describe('v7 native release trust', () => {
  it.each([linux, { ...linux, role: 'signer' }, mac, { ...mac, role: 'executor' }] as const)('uses an exact publisher artifact and independent approval on $os/$role', (target) => inFixture(async (fixture, directory) => {
    const candidate = releaseFixture(target);
    const competing = releaseFixture(target, 1, 'also published');
    expect(await fixture.install({ ...competing.wire, approval: candidate.wire.approval })).toEqual(refused('invalid-candidate'));
    expect(fixture.events).toEqual([]);
    withoutMutation(fixture);
    fixture.native.mockImplementationOnce(async (tuple, artifact) => {
      const path = await stagedPath(directory, artifact.sha256);
      expect((await lstat(path)).mode & 0o777).toBe(0o400);
      expect(await readFile(path)).toEqual(Buffer.from(candidate.wire.package));
      artifact.readBytes().fill(0);
      candidate.wire.package.fill(0);
      return fixture.verify(tuple, artifact);
    });
    expect(await fixture.install(candidate.wire)).toEqual({ state: 'accepted', counter: 1,
      packageSha256: candidate.body.packageSha256, manifestSha256: candidate.approvalBody.manifestSha256 });
    expect(fixture.events).toEqual(['read:unused', 'observe', 'native', 'write:pending', 'read:pending', 'observe', 'activate', 'observe', 'write:accepted', 'read:accepted']);
    expect(fixture.running()).toEqual(candidate.image);
    expect(fixture.copies().latest).toMatchObject({ phase: 'accepted', counter: 1, installation: candidate.image,
      predecessorSha256: sha256(v7CanonicalBytes(genesis(target))) });
    expect(fixture.copies().latest).toEqual(fixture.copies().ownerCopy);
  }, target));

  it('rejects malformed, mixed, unpinned and noncanonical inputs before the authority fence', () => inFixture(async (fixture) => {
    const c = releaseFixture();
    const bodyChanges = [
      { counter: 0 }, { counter: Number.MAX_SAFE_INTEGER + 1 }, { sourceSha: 'A'.repeat(40) }, { version: '0.01.0' },
      { target: { ...linux, arch: 'arm64' } }, { target: { ...linux, os: 'darwin' } }, { target: { ...linux, profile: 'a1' } },
      { target: { ...linux, abi: 'node23' } }, { target: { ...linux, role: 'signer' } },
      { executables: { node: sha256('node'), 'ztab-v7-device.mjs': sha256('device') } },
      { executables: { ...c.body.executables, updater: sha256('updater') } }, { sourceUrl: 'https://unused.invalid' },
      { packageBytes: 256 * 1024 * 1024 + 1 }, { packageBytes: c.body.packageBytes + 1 }, { packageSha256: sha256('other') },
    ];
    const approvalChanges = [
      { counter: 2 }, { target: mac }, { installationId: 'other-seat' },
      { packageSha256: sha256('different package') }, { manifestSha256: sha256('different manifest') },
    ];
    const wrongDomain = publishedWire(linux, c.body, publisher.privateKey, 'staging-promotion');
    const wrongPublisher = publishedWire(linux, c.body, other.privateKey);
    const derManifest = v7CanonicalBytes({ format: 7, kind: 'native-release', body: c.body,
      signature: signature(publisher.privateKey, [v7Protocol, 'native-release', linux, c.body], 'der') });
    const candidates = [
      ...bodyChanges.map((change) => republish(c, { ...c.body, ...change })),
      ...approvalChanges.map((change) => ({ ...c.wire, approval: approvedWire({ ...c.approvalBody, ...change }) })),
      ...[wrongDomain, wrongPublisher, derManifest].map((manifest) => ({ ...c.wire, manifest,
        approval: approvedWire({ ...c.approvalBody, manifestSha256: sha256(manifest) }) })),
      { ...c.wire, manifest: Buffer.concat([c.wire.manifest, Buffer.from('\n')]) },
      { ...c.wire, manifest: new Uint8Array(64 * 1024 + 1) },
      { ...c.wire, approval: approvedWire(c.approvalBody, publisher.privateKey) },
      { ...c.wire, approval: Buffer.from('{"format":7,"format":7}') },
      { ...c.wire, package: new Uint8Array(c.body.packageBytes) },
      { ...c.wire, package: new Uint8Array(0) },
      { ...c.wire, package: '/tmp/not-a-package-source' },
      { ...c.wire, installerUrl: 'https://unused.invalid' },
      releaseFixture(mac).wire,
    ];
    for (const candidate of candidates) expect(await fixture.install(candidate)).toEqual(refused('invalid-candidate'));
    const wrongCurve = der(generateKeyPairSync('ec', { namedCurve: 'secp256k1' }).publicKey);
    const localPinChanges = [
      { ownerSpki: fixture.pins.publisherSpki }, { ownerSpki: encoded(other.publicKey) }, { publisherSpki: encoded(other.publicKey) },
      { publisherSpki: Buffer.alloc(91).toString('base64url') }, { publisherSpki: unexpectedP256() },
      { publisherSpki: Buffer.concat([wrongCurve, Buffer.alloc(91 - wrongCurve.length)]).toString('base64url') },
      { ownerSpki: `${fixture.pins.ownerSpki}=` }, { installationId: 'renamed-seat' },
    ];
    for (const change of localPinChanges) {
      expect(await verifyAndInstallV7Release({ ...fixture.pins, ...change }, c.wire, fixture.ports)).toEqual(refused('invalid-candidate'));
    }
    expect(fixture.exclusive).not.toHaveBeenCalled();
    expect(fixture.native).not.toHaveBeenCalled();
    withoutMutation(fixture);
  }));

  it('requires explicit current unused genesis and rejects missing, stale, forked or foreign checkpoint evidence', () => inFixture(async (fixture) => {
    const c = releaseFixture();
    const before = genesis(linux);
    const otherPhase = { ...before, phase: 'accepted', counter: 1 };
    for (const response of [undefined, { latest: before }, { latest: otherPhase, ownerCopy: before },
      { latest: { ...before, installationId: 'foreign' }, ownerCopy: before },
      { latest: before, ownerCopy: genesis({ ...linux, role: 'signer' }) },
      { latest: genesis(mac), ownerCopy: genesis(mac) }]) {
      fixture.read.mockResolvedValueOnce(response);
      expect(await fixture.install(c.wire)).toEqual(refused('checkpoint-unavailable'));
    }
    fixture.read.mockRejectedValueOnce(new Error('independent source unavailable'));
    expect(await fixture.install(c.wire)).toEqual(refused('checkpoint-unavailable'));
    fixture.exclusive.mockRejectedValueOnce(new Error('authority fence unavailable'));
    expect(await fixture.install(c.wire)).toEqual(refused('checkpoint-unavailable'));
    expect(fixture.observe).not.toHaveBeenCalled();
    withoutMutation(fixture);
  }));

  it('advances one exact step regardless of the semantic order of release payload versions', () => inFixture(async (fixture) => {
    const first = releaseFixture();
    const second = releaseFixture(linux, 2, 'compatible older payload repackaged', '1.0.0');
    expect(await fixture.install(second.wire)).toEqual(refused('not-next'));
    expect(await fixture.install(first.wire)).toMatchObject({ state: 'accepted', counter: 1 });
    const predecessor = fixture.copies().latest;
    const divergent = { ...predecessor, installation: releaseFixture({ ...linux, role: 'signer' }).image };
    fixture.read.mockResolvedValueOnce({ latest: predecessor, ownerCopy: genesis(linux) });
    expect(await fixture.install(second.wire)).toEqual(refused('checkpoint-unavailable'));
    fixture.read.mockResolvedValueOnce({ latest: divergent, ownerCopy: divergent });
    expect(await fixture.install(second.wire)).toEqual(refused('checkpoint-unavailable'));
    fixture.read.mockResolvedValueOnce({ latest: genesis(linux), ownerCopy: genesis(linux) });
    expect(await fixture.install(first.wire)).toEqual(refused('running-mismatch'));
    expect(await fixture.install(first.wire)).toEqual(refused('not-next'));
    expect(await fixture.install(releaseFixture(linux, 3).wire)).toEqual(refused('not-next'));
    expect(await fixture.install(second.wire)).toMatchObject({ state: 'accepted', counter: 2 });
    expect(fixture.copies().latest).toMatchObject({ predecessorSha256: sha256(v7CanonicalBytes(predecessor)) });
    expect(fixture.running()).toEqual(second.image);
    expect(fixture.activate).toHaveBeenCalledTimes(2);
    expect(fixture.compare).toHaveBeenCalledTimes(4);
  }));

  it('serializes competing installs on the independent installation identity', () => inFixture(async (fixture) => {
    const first = releaseFixture();
    const second = releaseFixture(linux, 1, 'different approved artifact');
    const [a, b] = await Promise.all([fixture.install(first.wire), fixture.install(second.wire)]);
    expect(a).toMatchObject({ state: 'accepted', packageSha256: first.body.packageSha256 });
    expect(b).toEqual(refused('not-next'));
    expect(fixture.activate).toHaveBeenCalledOnce();
    expect(fixture.compare).toHaveBeenCalledTimes(2);
    expect(fixture.running()).toEqual(first.image);
  }));

  it.each([linux, mac])('requires pinned native verification and exact identity on $os', (target) => inFixture(async (fixture) => {
    const c = releaseFixture(target);
    const expected = nativeObservation(target, c.body.packageSha256, c.body.version);
    for (const difference of [
      { packageId: 'wrong-package' }, { version: '2.0.100' }, { target: { ...target, profile: 'other' } }, { nativeSignerSha256: sha256('wrong signer') },
      { packageSha256: sha256('different staged bytes') }, { verification: 'unverified' }, { autoUpdate: true },
    ]) {
      fixture.native.mockResolvedValueOnce({ ...expected, ...difference });
      expect(await fixture.install(c.wire)).toEqual(refused('native-unverified'));
    }
    fixture.native.mockRejectedValueOnce(new Error('invalid native package signature'));
    expect(await fixture.install(c.wire)).toEqual(refused('native-unverified'));
    withoutMutation(fixture);
  }, target));
});

describe('v7 staging and installer interruption', () => {
  it('does not use a relative, missing, aliased or nonprivate staging root', () => inFixture(async (fixture, directory) => {
    const c = releaseFixture();
    const alias = join(directory, 'alias');
    const file = join(directory, 'ordinary');
    await symlink(directory, alias);
    await writeFile(file, 'not a directory');
    try {
      for (const stagingRoot of ['relative', join(directory, 'missing'), alias, file, `${directory}/`]) {
        expect(await verifyAndInstallV7Release({ ...fixture.pins, stagingRoot }, c.wire, fixture.ports)).toEqual(refused('stage-unconfirmed'));
      }
      await chmod(directory, 0o755);
      expect(await fixture.install(c.wire)).toEqual(refused('stage-unconfirmed'));
      expect(fixture.native).not.toHaveBeenCalled();
      withoutMutation(fixture);
    } finally {
      await chmod(directory, 0o700);
      await unlink(alias);
      await unlink(file);
    }
  }));

  const stageChanges = [
    ['substitution', async (path: string, bytes: Uint8Array) => { await rename(path, `${path}.old`); await writeFile(path, bytes); }],
    ['symlink', async (path: string) => { await rename(path, `${path}.old`); await symlink(`${path}.old`, path); }],
    ['hard link', async (path: string) => { await link(path, `${path}.link`); }],
    ['permission change', async (path: string) => { await chmod(path, 0o600); }],
    ['partial write', async (path: string) => { await chmod(path, 0o600); await writeFile(path, 'partial'); await chmod(path, 0o400); }],
    ['content change', async (path: string, bytes: Uint8Array) => {
      await chmod(path, 0o600); await writeFile(path, new Uint8Array(bytes.length)); await chmod(path, 0o400);
    }],
    ['stage loss', async (path: string) => { await unlink(path); }],
  ] as const;

  it.each(stageChanges)('rejects %s after the native check and before writing pending', (_description, change) => inFixture(async (fixture, directory) => {
    const c = releaseFixture();
    fixture.native.mockImplementationOnce(async (tuple, artifact) => {
      const proof = await fixture.verify(tuple, artifact);
      await change(await stagedPath(directory, artifact.sha256), artifact.readBytes());
      return proof;
    });
    expect(await fixture.install(c.wire)).toEqual(refused('stage-unconfirmed'));
    withoutMutation(fixture);
  }));

  it('suspends if an interrupted or lost pending write is not confirmed, without changing the prior running image', () => inFixture(async (fixture, directory) => {
    const first = releaseFixture();
    const second = releaseFixture(linux, 2);
    await fixture.install(first.wire);
    fixture.compare.mockResolvedValueOnce(false);
    expect(await fixture.install(second.wire)).toEqual(refused('checkpoint-unconfirmed'));
    fixture.compare.mockRejectedValueOnce(new Error('power loss before pending committed'));
    expect(await fixture.install(second.wire)).toEqual(refused('checkpoint-unconfirmed'));
    fixture.compare.mockImplementationOnce(async (before, after) => {
      await fixture.commit(before, after);
      await unlink(await stagedPath(directory, second.body.packageSha256));
      throw new Error('power loss after pending committed');
    });
    expect(await fixture.install(second.wire)).toEqual(refused('checkpoint-unconfirmed'));
    expect(fixture.running()).toEqual(first.image);
    expect(await fixture.install(second.wire)).toEqual(refused('pending-owner-resolution'));
    expect(fixture.activate).toHaveBeenCalledOnce();
    expect(fixture.copies().latest).toMatchObject({ phase: 'pending', counter: 2 });
  }));

  it('requires fresh exact independent read-back of a reported pending write', () => inFixture(async (fixture) => {
    fixture.compare.mockResolvedValueOnce(true);
    expect(await fixture.install(releaseFixture().wire)).toEqual(refused('checkpoint-unconfirmed'));
    expect(fixture.activate).not.toHaveBeenCalled();
    fixture.compare.mockImplementationOnce(async (before, after) => {
      await fixture.commit(before, after);
      fixture.read.mockResolvedValueOnce(undefined);
      return true;
    });
    expect(await fixture.install(releaseFixture().wire)).toEqual(refused('checkpoint-unconfirmed'));
    expect(fixture.activate).not.toHaveBeenCalled();
    expect(fixture.copies().latest).toMatchObject({ phase: 'pending', counter: 1 });
  }));

  it('reconfirms staged bytes after durable pending and does not activate a changed stage', () => inFixture(async (fixture, directory) => {
    const c = releaseFixture();
    fixture.compare.mockImplementationOnce(async (before, after) => {
      await fixture.commit(before, after);
      const path = await stagedPath(directory, c.body.packageSha256);
      await rename(path, `${path}.moved`);
      await writeFile(path, c.wire.package);
      return true;
    });
    expect(await fixture.install(c.wire)).toEqual(refused('stage-unconfirmed'));
    expect(fixture.activate).not.toHaveBeenCalled();
    expect(fixture.running()).toEqual(unused);
    expect(fixture.copies().latest).toMatchObject({ phase: 'pending', counter: 1 });
  }));

  it('rechecks the prior installation after confirmed pending but before activation', () => inFixture(async (fixture) => {
    const c = releaseFixture();
    fixture.observe.mockResolvedValueOnce(unused).mockResolvedValueOnce({ ...unused, custodySha256: sha256('unexpected change') });
    expect(await fixture.install(c.wire)).toEqual(refused('running-mismatch'));
    expect(fixture.activate).not.toHaveBeenCalled();
    expect(fixture.copies().latest).toMatchObject({ phase: 'pending' });
  }));

  it.each([false, true])('does not retry or fall back on activation interruption (after switch: %s)', (after) => inFixture(async (fixture) => {
    const c = releaseFixture();
    fixture.activate.mockImplementationOnce(async (...args) => {
      if (after) await fixture.switchRunning(...args);
      throw new Error('lost activation result');
    });
    expect(await fixture.install(c.wire)).toEqual(refused('activation-unconfirmed'));
    expect(fixture.running()).toEqual(after ? c.image : unused);
    expect(await fixture.install(c.wire)).toEqual(refused('pending-owner-resolution'));
    expect(fixture.activate).toHaveBeenCalledOnce();
    expect(fixture.compare).toHaveBeenCalledOnce();
  }));

  it.each(['missing', 'error', 'version', 'step', 'target', 'custody', 'authority'] as const)('does not accept an unconfirmed running observation: %s', (failure) => inFixture(async (fixture) => {
    const c = releaseFixture();
    const altered = {
      missing: undefined, error: undefined, version: { ...c.image, version: '0.0.0' },
      step: { ...c.image, executables: { ...c.image.executables, 'ztab-v7-executor-step.mjs': sha256('wrong step') } },
      target: { ...c.image, target: { ...linux, abi: 'other' } },
      custody: { ...c.image, custodySha256: sha256('replaced custody') },
      authority: { ...c.image, authoritySha256: sha256('replaced authority') },
    };
    fixture.observe.mockResolvedValueOnce(unused).mockResolvedValueOnce(unused);
    if (failure === 'error') fixture.observe.mockRejectedValueOnce(new Error('lost running observation'));
    else fixture.observe.mockResolvedValueOnce(altered[failure]);
    expect(await fixture.install(c.wire)).toEqual(refused('running-mismatch'));
    expect(fixture.compare).toHaveBeenCalledOnce();
    expect(fixture.running()).toEqual(c.image);
    expect(await fixture.install(releaseFixture(linux, 2).wire)).toEqual(refused('pending-owner-resolution'));
  }));

  it('does not report success when accepted is written but exact independent read-back is lost', () => inFixture(async (fixture) => {
    const c = releaseFixture();
    fixture.compare.mockImplementationOnce(fixture.commit).mockImplementationOnce(async (before, after) => {
      await fixture.commit(before, after);
      fixture.read.mockResolvedValueOnce({ latest: after, ownerCopy: before });
      return true;
    });
    expect(await fixture.install(c.wire)).toEqual(refused('checkpoint-unconfirmed'));
    expect(fixture.running()).toEqual(c.image);
    expect(fixture.copies().latest).toMatchObject({ phase: 'accepted' });
    expect(await fixture.install(c.wire)).toEqual(refused('not-next'));
    expect(fixture.activate).toHaveBeenCalledOnce();
  }));

  it('keeps the existing A1 updater confined to its synthetic installation', () => inFixture(async (fixture, directory) => {
    const c = releaseFixture();
    expect(await fixture.install(c.wire)).toMatchObject({ state: 'accepted' });
    const accepted = fixture.copies();
    const protectedResources = {
      binary: Buffer.from(c.wire.package), pin: Buffer.from(c.wire.approval), custody: Buffer.from('custody witness'),
      signing: Buffer.from('signing witness'),
    };
    const a1 = join(directory, 'a1');
    const v7 = join(directory, 'v7');
    await mkdir(a1, { mode: 0o700 });
    await mkdir(v7, { mode: 0o700 });
    const cli = 'synthetic updated A1 bytes';
    const fetch = vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(Response.json({ ok: true,
      data: { sha256: sha256(cli), commit: 'a1-fixture' } })).mockResolvedValueOnce(new Response(cli));
    try {
      for (const [file, bytes] of Object.entries(protectedResources)) await writeFile(join(v7, file), bytes, { mode: 0o400 });
      await expect(updateTrialA1Client('https://a1.invalid', a1)).resolves.toEqual({ executable: join(a1, CLI_BUNDLE_FILE), sha256: sha256(cli) });
      expect(fetch.mock.calls.map(([url]) => url)).toEqual([`https://a1.invalid${API_PATHS.cliBundleManifest}`, `https://a1.invalid${API_PATHS.cliBundle}`]);
      expect(await readFile(join(a1, CLI_BUNDLE_FILE), 'utf8')).toBe(cli);
      expect(await readdir(v7)).toEqual(Object.keys(protectedResources).sort());
      for (const [file, bytes] of Object.entries(protectedResources)) expect(await readFile(join(v7, file))).toEqual(bytes);
      expect(fixture.copies()).toEqual(accepted);
      expect(fixture.running()).toEqual(c.image);
      expect(fixture.activate).toHaveBeenCalledOnce();
    } finally {
      fetch.mockRestore();
      await rm(a1, { recursive: true, force: true });
      await rm(v7, { recursive: true, force: true });
    }
  }));
});
