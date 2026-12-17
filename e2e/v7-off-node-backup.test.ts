import { createHash, generateKeyPairSync, randomBytes, randomUUID, sign, X509Certificate, type KeyObject } from 'node:crypto';
import * as fs from 'node:fs/promises';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { createServer, request, type Server } from 'node:https';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { performance } from 'node:perf_hooks';

import { describe, expect, it, vi } from 'vitest';
import { parseAllDocuments } from 'yaml';

import { generateV7KeyPair } from '#adapters/crypto/v7-keys.ts';
import { sealV7StoredVersion } from '#adapters/crypto/v7-record.ts';
import { exportV7CiphertextBackup } from '#adapters/v7-store/ciphertext-backup.ts';
import { openV7ObjectStore } from '#adapters/v7-store/database.ts';
import { restoreV7OffNodeArchive } from '#adapters/v7-store/off-node-restore.ts';
import { parseV7StoredVersion, v7SigningBytes, v7TrialStaticHeader } from '#core/contract/v7-record.ts';
import { v7CanonicalBytes, v7Protocol } from '#core/contract/v7-wire.ts';

import { selfSignedCertificate } from './self-signed-certificate.ts';
import {
  connectV7OffNodeRepository, openV7OffNodeArchive, sealV7OffNodeArchive, v7ArchiveMaxBytes, v7OffNodeSha256, type V7RepositoryCapability,
} from '../scripts/v7-off-node-repository.ts';
import { planV7OffNodeRetention, rehearseV7OffNodeReopen, verifyV7OffNodeCopy } from '../scripts/v7-off-node-reopen.ts';
import { shipV7OffNodeArchive } from '../scripts/v7-off-node-shipper.ts';
import { planV7StagingOverlay } from '../scripts/v7-staging-overlay.ts';

const hostname = 'backup-fixture.invalid';
const certificate = selfSignedCertificate(hostname);
const foreignCertificate = selfSignedCertificate('foreign-backup.invalid');
const prefix = '/approved-backups';
const installation = { origin: 'https://zero-trust-ai-bridge-v7.example.invalid', namespace: 'zero-trust-ai-bridge', tenantId: randomUUID() };
const sourceSha = 'a'.repeat(40);
const author = generateV7KeyPair(installation.tenantId, 'owner-signing');
const executor = generateV7KeyPair(installation.tenantId, 'executor-recipient');
const recovery = generateV7KeyPair(installation.tenantId, 'recovery-recipient');
const outerKey = generateKeyPairSync('x25519');
const archiveKey = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
const ownerKey = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
const der = (key: KeyObject) => key.export({ type: 'spki', format: 'der' });
const spki = (key: KeyObject) => der(key).toString('base64url');
const signerPin = spki(author.publicKey.key);
const shaPin = (bytes: Uint8Array) => createHash('sha256').update(bytes).digest('base64url');
const context = { origin: installation.origin, tenantId: installation.tenantId, signerKid: shaPin(der(author.publicKey.key)), sourceSha };
const signWith = (bytes: Uint8Array, key: KeyObject) => sign('sha256', bytes, { key, dsaEncoding: 'ieee-p1363' });
const identity = [context.origin, context.tenantId, context.signerKid] as const;
const recipientPin = spki(outerKey.publicKey);
const token = () => randomBytes(32).toString('base64url');
const appendToken = token();
const revokedReader = token();
const retentionToken = token();
const now = Date.parse('2026-12-11T12:00:00Z');
const mediaType = 'application/vnd.ztab.v7.off-node-backup';
const vheader = 'x-ztab-version';
const evidenceFor = (bytes: Uint8Array, archivedAt = now - 60_000) => ({
  context, namespace: installation.namespace, snapshotId: randomUUID(), archiveSha256: v7OffNodeSha256(bytes), archiveBytes: bytes.byteLength, archivedAt,
});
type Evidence = ReturnType<typeof evidenceFor>;
const openOptions = (evidence: Evidence, locator: unknown, readCapability: unknown) => ({
  ownerEvidence: evidence, ownerLocator: locator, readCapability, outerKey: outerKey.privateKey, recipientPin, now,
});
const invalidReceipt = () => Promise.reject(new Error('Rejected copy unexpectedly produced an independent receipt'));

const serve = async <T>(server: Server, use: (port: number) => Promise<T>) => {
  try {
    await new Promise<void>((resolve, reject) => {
      server.once('error', reject);
      server.listen(0, '127.0.0.1', resolve);
    });
    const address = server.address();
    if (!address || typeof address === 'string') throw new Error('Missing fixture address');
    return await use(address.port);
  } finally {
    await new Promise<void>(resolve => { server.close(() => { resolve(); }); server.closeAllConnections(); });
  }
};
const rawRequest = async (port: number, method: string, path: string, credential?: string) => new Promise<number | undefined>((resolve, reject) => {
  const req = request({ host: '127.0.0.1', port, path, method, ca: certificate.cert, servername: hostname, agent: false,
    headers: credential ? { authorization: `Bearer ${credential}` } : {} }, res => { res.resume().once('end', () => { resolve(res.statusCode); }); });
  req.once('error', reject);
  req.end();
});
const serveRepository = async (use: (repo: ReturnType<typeof repositoryFixture>, port: number) => Promise<void>, tls = certificate) => {
  const repo = repositoryFixture();
  await serve(createServer(tls, repo.handler), port => use(repo, port));
};
const capability = (port: number, role: V7RepositoryCapability['role'], credential: string, tls = certificate): V7RepositoryCapability => ({
  peer: { format: 7, origin: `https://${hostname}:${port}`, port, address: '127.0.0.1', ca: tls.cert,
    spki: shaPin(der(new X509Certificate(tls.cert).publicKey)) },
  role, token: credential, prefix,
});
const closeResponse = (response: ServerResponse, status: number, version?: string) => {
  response.writeHead(status, { 'content-length': 0, ...(version ? { [vheader]: version } : {}) }).end();
};
const repositoryFixture = () => {
  const versions = new Map<string, { bytes: Buffer; version: string }>();
  const protectedCopies = new Set<string>();
  const writes: { object: string; version: string; digest: string }[] = [];
  const options = { dropFirstReply: false, redirect: false, corrupt: false, wrongLength: false, wrongVersion: false };
  let currentReadToken = revokedReader;
  const issueRead = (port: number) => { currentReadToken = token(); return capability(port, 'read', currentReadToken); };
  const handler = (input: IncomingMessage, output: ServerResponse) => {
    const match = input.url?.match(/^\/approved-backups\/([0-9a-f-]{36}-[a-f0-9]{64})(?:\?version=([a-f0-9]{64}))?$/u);
    const object = match?.[1];
    const version = match?.[2];
    if (!object) { closeResponse(output, 403); return; }
    const auth = input.headers.authorization;
    if (input.method === 'PUT' && version === undefined && auth === `Bearer ${appendToken}`) {
      const claimed = input.headers[vheader];
      if (typeof claimed !== 'string' || input.headers['if-none-match'] !== '*' || input.headers['content-type'] !== mediaType) {
        closeResponse(output, 403); return;
      }
      const chunks: Buffer[] = [];
      input.on('data', (chunk: unknown) => { if (Buffer.isBuffer(chunk)) chunks.push(chunk); });
      input.on('end', () => {
        const bytes = Buffer.concat(chunks);
        const digest = v7OffNodeSha256(bytes);
        writes.push({ object, version: claimed, digest });
        if (digest !== claimed) { closeResponse(output, 400); return; }
        if (versions.has(object)) { closeResponse(output, 412); return; }
        versions.set(object, { bytes, version: claimed });
        if (options.dropFirstReply) { options.dropFirstReply = false; input.destroy(); }
        else closeResponse(output, 201, claimed);
      });
      return;
    }
    const stored = versions.get(object);
    if (input.method === 'GET' && version && auth === `Bearer ${currentReadToken}` && input.headers[vheader] === version) {
      if (options.redirect) { output.writeHead(307, { location: `https://127.0.0.1${input.url ?? ''}` }).end(); return; }
      if (!stored || version !== stored.version) { closeResponse(output, 404); return; }
      const bytes = Buffer.from(stored.bytes);
      if (options.corrupt) bytes.writeUInt8(bytes.readUInt8(bytes.length - 1) ^ 1, bytes.length - 1);
      output.writeHead(200, { 'content-type': mediaType, 'content-length': bytes.length + (options.wrongLength ? 1 : 0),
        [vheader]: options.wrongVersion ? '0'.repeat(64) : stored.version }).end(bytes);
      return;
    }
    if (input.method === 'DELETE' && version && auth === `Bearer ${retentionToken}` && version === stored?.version) {
      if (protectedCopies.has(version)) { closeResponse(output, 403); return; }
      versions.delete(object);
      closeResponse(output, 204);
      return;
    }
    closeResponse(output, 403);
  };
  return { issueRead, handler, writes, versions, protectedCopies, options };
};

const makeArchive = async (directory: string, source: string) => {
  const payload = randomBytes(32);
  const header = v7TrialStaticHeader({ tenantId: installation.tenantId, poolId: randomUUID(), secretId: randomUUID() });
  const item = await sealV7StoredVersion(header, payload, { author: author.privateKey, executor: executor.publicKey, recovery: recovery.publicKey });
  if (!item.ok) throw new Error('Invalid test object');
  const wire = item.value;
  const parsed = parseV7StoredVersion(wire);
  if (!parsed.ok) throw new Error('Invalid test wire');
  const row = { id: shaPin(v7SigningBytes(parsed.value.body)), wire };
  const db = await openV7ObjectStore(source, identity);
  try {
    expect(await db.store.put(row.id, wire)).toBe(true);
    const snapshotId = randomUUID();
    const archivePath = join(directory, `${snapshotId}.json`);
    const exported = await exportV7CiphertextBackup(db, { archivePath, context, archiveSignerSpki: spki(archiveKey.publicKey),
      objectSignerSpki: signerPin, signArchive: bytes => Promise.resolve(signWith(bytes, archiveKey.privateKey)) });
    const bytes = await fs.readFile(archivePath);
    const evidence = { ...evidenceFor(bytes), snapshotId };
    expect(evidence.archiveSha256).toBe(exported.sha256);
    return { evidence, archivePath, bytes, payload, row, inventory: [{ id: row.id, bytes: wire.byteLength, sha256: v7OffNodeSha256(wire) }] };
  } finally {
    await db.close();
  }
};
const withTree = async (test: (paths: { shipment: string; source: string; clean: string; root: string }) => Promise<void>) => {
  const root = await fs.mkdtemp(join(tmpdir(), 'ztab-off-node-'));
  try {
    const shipment = join(root, 'archives');
    const source = join(root, 'source');
    const clean = join(root, 'clean');
    for (const dir of [shipment, source, clean]) await fs.mkdir(dir, { mode: 0o700 });
    await test({ shipment, source, clean, root });
  } finally {
    await fs.rm(root, { recursive: true, force: true });
  }
};
const restoreOptions = (archive: Awaited<ReturnType<typeof makeArchive>>, candidateParent: string) => ({
  context, archiveSha256: archive.evidence.archiveSha256, archiveSignerSpki: spki(archiveKey.publicKey), objectSignerSpki: signerPin,
  inventory: archive.inventory, candidateParent,
});
const shipperConfig = (port: number, evidence: Evidence, publisherUid: number) => ({
  repository: capability(port, 'append', appendToken), evidence, publisherUid, recipientPin, archiveSignerSpki: spki(archiveKey.publicKey),
});
const ignoredProposal = () => Promise.reject(new Error('Unpublished source unexpectedly produced a proposal'));

const freshTokens = {
  ZTAB_V7_READER_SHA256: token(), ZTAB_V7_WRITER_SHA256: token(), ZTAB_V7_MAIL_AGENT_SHA256: token(),
  ZTAB_V7_MAIL_OWNER_SHA256: token(), ZTAB_V7_MAIL_EXECUTOR_SHA256: token(),
};
const previousTransportDigests = Array.from({ length: 5 }, () => shaPin(randomBytes(32)));
const emptyWorkload = { state: 'empty-disposable', resources: [] };
const yamlValues = (yaml: string) => parseAllDocuments(yaml).map(doc => {
  expect(doc.errors).toEqual([]);
  const value: unknown = doc.toJS({ maxAliasCount: 0 });
  return value;
});
const promotion = (revision: string, active = true) => {
  const image = `ghcr.io/coderoadpl/ztab-control-plane-v7-staging@sha256:${'a'.repeat(64)}`;
  const input = { origin: installation.origin, image, pullRef: 'ztab-v7-staging-pull',
    identity: { ZTAB_V7_TENANT: installation.tenantId, ZTAB_V7_SIGNER_SPKI: signerPin,
      ...Object.fromEntries(Object.entries(freshTokens).map(([field, value]) => [field, shaPin(Buffer.from(value, 'base64url'))])) },
    ...(active ? { activation: { S1: true, S2a: true, S3: true } } : {}) };
  const report = planV7StagingOverlay(input, 'https://zero-trust-ai-bridge-v7.example.invalid');
  const body = { installation, sequence: 2, priorAccepted: 'f'.repeat(64), sourceSha, promotionSha: revision.repeat(40),
    renderSha256: report.renderSha256, image };
  const wire = v7CanonicalBytes({ format: 7, kind: 'staging-promotion', body,
    signature: signWith(v7CanonicalBytes([v7Protocol, 'staging-promotion', installation.tenantId, body]), ownerKey.privateKey).toString('base64url') });
  const checkpoint = { ...body, phase: 'accepted', manifestSha256: v7OffNodeSha256(wire) };
  const resources = yamlValues(report.yaml);
  const checkout = { promotionSha: body.promotionSha, sourceSha, input, renderBytes: Buffer.from(report.yaml) };
  const provenance = { sourceSha, image, platform: 'linux/amd64', artifact: 'platform-manifest', installation };
  const live = { state: 'present', promotionSha: body.promotionSha, ready: true, resources, imageIds: { plane: image, 'prepare-data': image } };
  return { wire, checkpoint, checkout, provenance, live };
};
type ReopenPorts = Parameters<typeof rehearseV7OffNodeReopen>[1];
const workloadRig = (expected: ReturnType<typeof promotion>) => {
  let fenced = false;
  let blocked = true;
  let live: unknown = emptyWorkload;
  let head: unknown = { latest: expected.checkpoint, ownerCopy: expected.checkpoint };
  const reads = vi.fn(() => { expect(fenced).toBe(true); return Promise.resolve(structuredClone(head)); });
  const setHead = (next: unknown) => { head = next; };
  const setLive = (state: unknown) => { live = state; };
  const withExclusive: ReopenPorts['checkpoint']['withExclusive'] = async (target, run) => {
    expect(target).toEqual(installation);
    expect(fenced).toBe(false);
    fenced = true;
    try {
      return await run({ readAuthenticatedLatest: reads, compareAndWriteDurably: () => { throw new Error('Recovery cannot write owner state'); } });
    } finally {
      fenced = false;
    }
  };
  const applyIsolated = vi.fn<ReopenPorts['workload']['applyIsolated']>(async ({ renderBytes, image, candidate, freshTokens: tokens }) => {
    expect(fenced && blocked).toBe(true);
    expect(renderBytes).toEqual(new Uint8Array(expected.checkout.renderBytes));
    expect(image).toBe(expected.live.imageIds.plane);
    expect(tokens).toEqual(freshTokens);
    const restored = await openV7ObjectStore(candidate.candidateDirectory, identity);
    try {
      expect((await restored.readBackupSnapshot()).objects).toHaveLength(candidate.count);
    } finally {
      await restored.close();
    }
    setLive(expected.live);
  });
  const assertBlocked = () => { expect(fenced && blocked).toBe(true); };
  const activate = vi.fn(() => { assertBlocked(); expect(reads).toHaveBeenCalledTimes(3); blocked = false; return Promise.resolve(); });
  const blockAndConfirm = vi.fn(() => { expect(fenced).toBe(true); blocked = true; return Promise.resolve(); });
  const readBack = vi.fn(() => { assertBlocked(); return Promise.resolve(structuredClone(live)); });
  const ports: ReopenPorts = {
    pull: { checkoutExact: () => Promise.resolve(expected.checkout), observeCompatiblePlatformImage: () => Promise.resolve(expected.provenance) },
    checkpoint: { withExclusive }, workload: { readBack, applyIsolated }, traffic: { activate, blockAndConfirm },
  };
  return { ports, reads, setHead, setLive, activate, applyIsolated, readBack, blocked: () => blocked };
};
const reopenArgs = (expected: ReturnType<typeof promotion>, restored: Awaited<ReturnType<typeof restoreV7OffNodeArchive>>, evidence: Evidence) => {
  const { candidateDirectory, sha256, count, totalBytes, context } = restored;
  return { pins: { installation, ownerSpki: spki(ownerKey.publicKey) }, exactHeadApproval: expected.wire,
    candidate: { candidateDirectory, sha256, count, totalBytes, context }, ownerEvidence: evidence, freshTokens, previousTransportDigests };
};

describe('v7 off-node recovery', () => {
  it('loses the upload reply without overwrite, restores on a clean host, then rehearses actual checkpoint-gated rematerialization', () => withTree(async paths => {
    const archive = await makeArchive(paths.shipment, paths.source);
    await serveRepository(async (repo, port) => {
      repo.options.dropFirstReply = true;
      const writer = shipperConfig(port, archive.evidence, (await fs.stat(paths.shipment)).uid);
      const ownerRecorder = vi.fn<Parameters<typeof shipV7OffNodeArchive>[2]>(() => { expect(repo.writes).toHaveLength(0); return Promise.resolve(); });
      await expect(shipV7OffNodeArchive(paths.shipment, { ...writer, archiveSignerSpki: spki(ownerKey.publicKey) }, ignoredProposal)).rejects.toThrow('Unpublished');
      await expect(shipV7OffNodeArchive(paths.shipment, writer, () => Promise.reject(new Error('Recorder unavailable')))).rejects.toThrow('Recorder unavailable');
      const shipped = await shipV7OffNodeArchive(paths.shipment, writer, ownerRecorder);
      const { locator } = shipped;
      expect(ownerRecorder).toHaveBeenCalledExactlyOnceWith(locator);
      expect(shipped.upload).toBe('unconfirmed');
      expect(repo.writes).toEqual(Array.from({ length: 2 }, () => ({ object: locator.object, version: locator.version, digest: locator.version })));
      expect(repo.versions.size).toBe(1);
      const originalObject = Buffer.from(repo.versions.get(locator.object)?.bytes ?? []);
      expect(originalObject.includes(archive.bytes)).toBe(false);
      expect(originalObject.includes(archive.payload)).toBe(false);
      expect(originalObject.includes(Buffer.from(appendToken))).toBe(false);
      const conflicting = sealV7OffNodeArchive(archive.bytes, archive.evidence, locator.repository, recipientPin);
      expect(conflicting.locator.version).not.toBe(locator.version);
      expect(await connectV7OffNodeRepository(writer.repository).create(conflicting.locator, conflicting.wire)).toMatchObject({ upload: 'unconfirmed' });
      expect(repo.versions.get(locator.object)?.bytes).toEqual(originalObject);
      const exactRead = `${prefix}/${locator.object}?version=${locator.version}`;
      expect(await rawRequest(port, 'GET', exactRead, appendToken)).toBe(403);
      expect(await rawRequest(port, 'DELETE', exactRead, appendToken)).toBe(403);
      expect(await rawRequest(port, 'GET', exactRead)).toBe(403);
      expect(await rawRequest(port, 'GET', prefix, appendToken)).toBe(403);
      const replacementTimer = performance.now();
      await fs.rm(paths.source, { recursive: true, force: true });
      await fs.rm(paths.shipment, { recursive: true, force: true });
      await expect(shipV7OffNodeArchive(paths.shipment, writer, ignoredProposal)).rejects.toThrow();
      const retrievalTimer = performance.now();
      const readCapability = repo.issueRead(port);
      await expect(verifyV7OffNodeCopy(openOptions(archive.evidence, locator, capability(port, 'read', revokedReader)), invalidReceipt)).rejects.toThrow('Unconfirmed');
      expect(await rawRequest(port, 'GET', prefix, readCapability.token)).toBe(403);
      expect(await rawRequest(port, 'GET', `${prefix}/${locator.object}`, readCapability.token)).toBe(403);
      expect(await rawRequest(port, 'DELETE', exactRead, readCapability.token)).toBe(403);
      const record = vi.fn<Parameters<typeof verifyV7OffNodeCopy>[1]>(() => Promise.resolve());
      const verified = await verifyV7OffNodeCopy(openOptions(archive.evidence, locator, readCapability), record);
      expect(record).toHaveBeenCalledExactlyOnceWith({ evidence: archive.evidence, locator, verifiedAt: now });
      expect(verified.receipt).toEqual({ evidence: archive.evidence, locator, verifiedAt: now });
      expect(JSON.stringify(verified.receipt)).not.toContain(readCapability.token);
      expect(verified.archive).toEqual(archive.bytes);
      const restored = await restoreV7OffNodeArchive(verified.archive, restoreOptions(archive, paths.clean));
      expect(await fs.readdir(restored.attemptDirectory)).toHaveLength(1);
      const isolated = await openV7ObjectStore(restored.candidateDirectory, identity);
      try {
        expect((await isolated.readBackupSnapshot()).objects).toEqual([archive.row]);
      } finally {
        await isolated.close();
      }
      const retrievalMs = performance.now() - retrievalTimer;
      expect(retrievalMs).toBeLessThan(30 * 60 * 1000);
      const retention = planV7OffNodeRetention([verified.receipt], now, locator);
      expect(retention).toMatchObject({ keep: [locator], eligible: [], alert: false });
      repo.protectedCopies.add(locator.version);
      expect(await rawRequest(port, 'DELETE', exactRead, retentionToken)).toBe(403);
      repo.options.corrupt = true;
      await expect(verifyV7OffNodeCopy(openOptions(archive.evidence, locator, readCapability), invalidReceipt)).rejects.toThrow('Unconfirmed');
      repo.options.corrupt = false;
      const preserved = repo.versions.get(locator.object);
      repo.versions.delete(locator.object);
      await expect(verifyV7OffNodeCopy(openOptions(archive.evidence, locator, readCapability), invalidReceipt)).rejects.toThrow('Unconfirmed');
      expect(planV7OffNodeRetention([], now, locator)).toMatchObject({ alert: true, lossExposure: 'unbounded', eligible: [] });
      if (preserved) repo.versions.set(locator.object, preserved);

      const expected = promotion('d');
      const stale = promotion('e');
      const args = reopenArgs(expected, restored, archive.evidence);
      const rig = workloadRig(expected);
      await serve(createServer(certificate, (_req, response) => { closeResponse(response, rig.blocked() ? 503 : 200); }), async healthPort => {
        expect(await rawRequest(healthPort, 'GET', '/v7/health')).toBe(503);
        await expect(rehearseV7OffNodeReopen(args, rig.ports)).resolves.toMatchObject({ state: 'rematerialized', sequence: expected.checkpoint.sequence });
        expect(rig.applyIsolated).toHaveBeenCalledOnce();
        expect(rig.activate).toHaveBeenCalledOnce();
        expect(await rawRequest(healthPort, 'GET', '/v7/health')).toBe(200);
      });
      const replacementMs = performance.now() - replacementTimer;
      expect(replacementMs).toBeGreaterThan(retrievalMs);
      process.stdout.write(`Synthetic off-node drills: clean retrieval and reopened inventory ${Math.ceil(retrievalMs)} ms, replacement through HTTPS ${Math.ceil(replacementMs)} ms\n`);
      const badHeads = [null, { latest: stale.checkpoint, ownerCopy: stale.checkpoint },
        { latest: expected.checkpoint, ownerCopy: stale.checkpoint },
        { latest: { ...expected.checkpoint, phase: 'pending' }, ownerCopy: expected.checkpoint },
        { latest: { phase: 'genesis', installation, sequence: 0, priorAccepted: null }, ownerCopy: expected.checkpoint }];
      for (const head of badHeads) {
        const refused = workloadRig(expected);
        refused.setHead(head);
        await expect(rehearseV7OffNodeReopen(args, refused.ports)).rejects.toThrow('not confirmed');
        expect(refused.applyIsolated).not.toHaveBeenCalled();
        expect(refused.activate).not.toHaveBeenCalled();
      }
      const preexisting = workloadRig(expected);
      preexisting.setLive(expected.live);
      await expect(rehearseV7OffNodeReopen(args, preexisting.ports)).rejects.toThrow();
      expect(preexisting.applyIsolated).not.toHaveBeenCalled();
      const reused = workloadRig(expected);
      await expect(rehearseV7OffNodeReopen({ ...args, previousTransportDigests: [shaPin(Buffer.from(freshTokens.ZTAB_V7_READER_SHA256, 'base64url')),
        ...previousTransportDigests.slice(1)] }, reused.ports)).rejects.toThrow();
      expect(reused.applyIsolated).not.toHaveBeenCalled();
      const mismatch = workloadRig(expected);
      await expect(rehearseV7OffNodeReopen({ ...args, freshTokens: { ...freshTokens, ZTAB_V7_READER_SHA256: token() } }, mismatch.ports)).rejects.toThrow();
      expect(mismatch.applyIsolated).not.toHaveBeenCalled();
      const wrongLive = workloadRig(expected);
      wrongLive.readBack.mockResolvedValueOnce(emptyWorkload).mockResolvedValueOnce({ ...expected.live, ready: false });
      await expect(rehearseV7OffNodeReopen(args, wrongLive.ports)).rejects.toThrow();
      expect(wrongLive.activate).not.toHaveBeenCalled();
      const drift = workloadRig(expected);
      drift.reads.mockResolvedValueOnce({ latest: expected.checkpoint, ownerCopy: expected.checkpoint })
        .mockResolvedValueOnce({ latest: expected.checkpoint, ownerCopy: expected.checkpoint })
        .mockResolvedValueOnce({ latest: stale.checkpoint, ownerCopy: stale.checkpoint });
      await expect(rehearseV7OffNodeReopen(args, drift.ports)).rejects.toThrow();
      expect(drift.applyIsolated).toHaveBeenCalledOnce();
      expect(drift.activate).not.toHaveBeenCalled();
      expect(drift.blocked()).toBe(true);
      const failedActivation = workloadRig(expected);
      failedActivation.activate.mockRejectedValueOnce(new Error('Fixture activation failed'));
      await expect(rehearseV7OffNodeReopen(args, failedActivation.ports)).rejects.toThrow();
      expect(failedActivation.blocked()).toBe(true);
      const closed = promotion('b', false);
      const closedRig = workloadRig(closed);
      await expect(rehearseV7OffNodeReopen(reopenArgs(closed, restored, archive.evidence), closedRig.ports)).rejects.toThrow();
      expect(closedRig.activate).not.toHaveBeenCalled();
    });
  }), 60_000);

  it('rejects tampered bytes, independent evidence, TLS pins, capability roles and redirect responses', () => serveRepository(async (repo, port) => {
    const bytes = Buffer.from('synthetic ciphertext archive');
    const evidence = evidenceFor(bytes);
    const writer = capability(port, 'append', appendToken);
    const sealed = sealV7OffNodeArchive(bytes, evidence, { origin: writer.peer.origin, prefix }, recipientPin);
    const { wire, locator } = sealed;
    const readCapability = repo.issueRead(port);
    const fetch = (changes: Partial<ReturnType<typeof openOptions>> = {}) =>
      verifyV7OffNodeCopy({ ...openOptions(evidence, locator, readCapability), ...changes }, vi.fn(() => Promise.resolve()));
    expect(sealV7OffNodeArchive(bytes, evidence, locator.repository, recipientPin).wire).not.toEqual(wire);
    expect(await connectV7OffNodeRepository(writer).create(locator, wire)).toEqual({ locator, upload: 'created' });
    expect((await fetch()).archive).toEqual(bytes);
    await expect(connectV7OffNodeRepository(writer).read(locator)).rejects.toThrow();
    await expect(connectV7OffNodeRepository(readCapability).create(locator, wire)).rejects.toThrow();
    await expect(connectV7OffNodeRepository(writer).create(locator, Buffer.alloc(wire.length))).rejects.toThrow();
    await expect(fetch({ ownerLocator: { ...locator, bytes: locator.bytes - 1 } })).rejects.toThrow();
    await expect(fetch({ ownerLocator: { ...locator, version: '0'.repeat(64) } })).rejects.toThrow();
    await expect(fetch({ ownerLocator: { ...locator, repository: { ...locator.repository, prefix: '/different' } } })).rejects.toThrow();
    await expect(fetch({ ownerEvidence: { ...evidence, snapshotId: randomUUID() } })).rejects.toThrow();
    await expect(fetch({ ownerEvidence: { ...evidence, archiveSha256: '0'.repeat(64) } })).rejects.toThrow();
    await expect(fetch({ ownerEvidence: { ...evidence, context: { ...context, tenantId: randomUUID() } } })).rejects.toThrow();
    await expect(fetch({ outerKey: generateKeyPairSync('x25519').privateKey })).rejects.toThrow();
    await expect(fetch({ outerKey: outerKey.publicKey })).rejects.toThrow();
    await expect(fetch({ recipientPin: spki(generateKeyPairSync('x25519').publicKey) })).rejects.toThrow();
    await expect(fetch({ now: evidence.archivedAt - 1 })).rejects.toThrow();
    await expect(fetch({ readCapability: { ...readCapability, peer: { ...readCapability.peer, spki: token() } } })).rejects.toThrow();
    await expect(fetch({ readCapability: { ...readCapability, peer: { ...readCapability.peer, ca: foreignCertificate.cert } } })).rejects.toThrow();
    const damaged = Buffer.from(wire);
    damaged.writeUInt8(damaged.readUInt8(damaged.length - 1) ^ 1, damaged.length - 1);
    expect(() => openV7OffNodeArchive(damaged, { ...locator, version: v7OffNodeSha256(damaged) }, evidence, recipientPin, outerKey.privateKey)).toThrow();
    const badHeader = Buffer.from(wire);
    badHeader.writeUInt32BE(0);
    expect(() => openV7OffNodeArchive(badHeader, { ...locator, version: v7OffNodeSha256(badHeader) }, evidence, recipientPin, outerKey.privateKey)).toThrow();
    expect(() => sealV7OffNodeArchive(Buffer.alloc(v7ArchiveMaxBytes + 1), { ...evidence, archiveBytes: v7ArchiveMaxBytes + 1 }, locator.repository, recipientPin)).toThrow();
    for (const field of ['redirect', 'wrongVersion', 'wrongLength'] as const) {
      repo.options[field] = true;
      await expect(fetch()).rejects.toThrow();
      repo.options[field] = false;
    }
  }));

  it('rejects a trusted TLS certificate for the wrong server name', () => serveRepository(async (repo, port) => {
    const writer = capability(port, 'append', appendToken, foreignCertificate);
    const bytes = Buffer.from('fixture');
    const sealed = sealV7OffNodeArchive(bytes, evidenceFor(bytes), { origin: writer.peer.origin, prefix }, recipientPin);
    expect(await connectV7OffNodeRepository(writer).create(sealed.locator, sealed.wire)).toMatchObject({ upload: 'unconfirmed' });
    expect(repo.writes).toHaveLength(0);
  }, foreignCertificate));

  it('refuses partial or replaced publications and cleans only its own failed restore attempt', () => withTree(async paths => {
    const archive = await makeArchive(paths.shipment, paths.source);
    const options = restoreOptions(archive, paths.clean);
    const writer = shipperConfig(49152, archive.evidence, (await fs.stat(paths.shipment)).uid);
    const unrelated = join(paths.clean, 'preserved');
    await fs.writeFile(unrelated, 'prior known good');
    await expect(restoreV7OffNodeArchive(Buffer.alloc(0), options)).rejects.toThrow('archive size');
    await expect(restoreV7OffNodeArchive(Buffer.alloc(v7ArchiveMaxBytes + 1), options)).rejects.toThrow('archive size');
    await expect(restoreV7OffNodeArchive(archive.bytes, { ...options, candidateParent: unrelated })).rejects.toThrow('restore parent');
    const symlinkParent = join(paths.root, 'indirect');
    await fs.symlink(paths.clean, symlinkParent);
    await expect(restoreV7OffNodeArchive(archive.bytes, { ...options, candidateParent: `${paths.clean}/.` })).rejects.toThrow('restore parent');
    await expect(restoreV7OffNodeArchive(archive.bytes, { ...options, candidateParent: symlinkParent })).rejects.toThrow('restore parent');
    await fs.chmod(paths.clean, 0o755);
    await expect(restoreV7OffNodeArchive(archive.bytes, options)).rejects.toThrow('restore parent');
    await fs.chmod(paths.clean, 0o700);
    const actualGetUid = process.getuid;
    process.getuid = () => (actualGetUid?.() ?? 0) + 1;
    try {
      await expect(restoreV7OffNodeArchive(archive.bytes, options)).rejects.toThrow('restore parent');
    } finally {
      if (actualGetUid) process.getuid = actualGetUid;
      else delete process.getuid;
    }
    for (const invalid of [{ archiveSha256: 'b'.repeat(64) }, { inventory: [] }, { archiveSignerSpki: spki(ownerKey.publicKey) },
      { objectSignerSpki: spki(ownerKey.publicKey) }]) {
      await expect(restoreV7OffNodeArchive(archive.bytes, { ...options, ...invalid })).rejects.toThrow();
      expect(await fs.readdir(paths.clean)).toEqual(['preserved']);
    }
    expect(await fs.readFile(unrelated, 'utf8')).toBe('prior known good');
    const partial = `${archive.archivePath}.partial`;
    await fs.rename(archive.archivePath, partial);
    await expect(shipV7OffNodeArchive(paths.shipment, writer, ignoredProposal)).rejects.toThrow();
    await fs.symlink(partial, archive.archivePath);
    await expect(shipV7OffNodeArchive(paths.shipment, writer, ignoredProposal)).rejects.toThrow();
    await fs.unlink(archive.archivePath);
    await fs.link(partial, archive.archivePath);
    await expect(shipV7OffNodeArchive(paths.shipment, writer, ignoredProposal)).rejects.toThrow('Unpublished');
    await fs.unlink(partial);
    await fs.truncate(archive.archivePath, archive.bytes.length - 1);
    await expect(shipV7OffNodeArchive(paths.shipment, writer, ignoredProposal)).rejects.toThrow('Unpublished');
    await fs.writeFile(archive.archivePath, Buffer.alloc(archive.bytes.length));
    await expect(shipV7OffNodeArchive(paths.shipment, writer, ignoredProposal)).rejects.toThrow('Unpublished');
  }), 30_000);

  it('keeps only confirmed UTC generations and never offers deletion when the newest copy is missing or stale', () => {
    const bytes = Buffer.from('fixture');
    const hours = (count: number) => count * 60 * 60 * 1000;
    const count = [1, 2, ...Array.from({ length: 121 }, (_, index) => 24 * (index + 1))];
    const records = count.map(age => {
      const evidence = evidenceFor(bytes, now - hours(age));
      const { locator } = sealV7OffNodeArchive(bytes, evidence, { origin: `https://${hostname}`, prefix }, recipientPin);
      return { evidence, locator, verifiedAt: now };
    });
    const [first, second] = records;
    if (!first || !second) throw new Error('Missing retention fixtures');
    const plan = planV7OffNodeRetention(records, now, first.locator);
    expect(plan).toMatchObject({ alert: false, lossExposure: hours(1) });
    expect(plan.keep).toContainEqual(first.locator);
    expect(plan.keep.length).toBeGreaterThanOrEqual(7);
    expect(plan.keep.length).toBeLessThanOrEqual(14);
    expect(plan.eligible).toContainEqual(second.locator);
    expect(plan.keep.length + plan.eligible.length).toBe(records.length);
    expect(planV7OffNodeRetention(records.slice(1), now, first.locator)).toMatchObject({ alert: true, lossExposure: 'unbounded', eligible: [] });
    expect(planV7OffNodeRetention([{ ...first, verifiedAt: now + hours(8) }], now + hours(8), first.locator)).toMatchObject({ alert: true, eligible: [] });
    expect(() => planV7OffNodeRetention([{ ...first, verifiedAt: now - 1 }], now, first.locator)).toThrow();
  });

  it('ships a suspended isolated workload template with exact storage egress, not an installed role', async () => {
    const input = await fs.readFile(new URL('../ops/k8s/v7-off-node-backup/shipper.yaml.template', import.meta.url), 'utf8');
    const docs = yamlValues(input.replace('${APPROVED_STORAGE_HTTPS_PORT}', '49152'));
    expect(docs).toMatchObject([
      { kind: 'CronJob', spec: { suspend: true, schedule: '0 */6 * * *', concurrencyPolicy: 'Forbid',
        jobTemplate: { spec: { parallelism: 1, backoffLimit: 0, template: { spec: {
          automountServiceAccountToken: false, securityContext: { runAsNonRoot: true },
          volumes: [{ persistentVolumeClaim: { claimName: '${ARCHIVE_ONLY_PVC}', readOnly: true } }, { name: 'access' }],
        } } } },
      } },
      { kind: 'NetworkPolicy', spec: { ingress: [], policyTypes: ['Ingress', 'Egress'],
        egress: [{ to: [{ ipBlock: { cidr: '${APPROVED_STORAGE_IPV4}/32' } }], ports: [{ protocol: 'TCP', port: 49152 }] }],
      } },
    ]);
  });
});
