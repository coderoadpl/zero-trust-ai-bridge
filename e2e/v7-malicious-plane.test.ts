import { createCipheriv, createDecipheriv, createHash, generateKeyPairSync, randomBytes, randomUUID, sign, X509Certificate, type KeyObject } from 'node:crypto';
import { mkdir, readFile, rename, rm, writeFile } from 'node:fs/promises';
import { createServer, request, type Server } from 'node:https';
import { join } from 'node:path';
import { performance } from 'node:perf_hooks';

import { describe, expect, it, vi } from 'vitest';
import { parseAllDocuments } from 'yaml';
import { z } from 'zod';

import { openV7DataKey } from '#adapters/crypto/v7-hpke.ts';
import { createV7AuthorityFence, type V7AuthorityFencePorts } from '#adapters/crypto/v7-fence-restore.ts';
import { runV7InstalledRole, type V7MacosProvider } from '#adapters/crypto/v7-installed-role.ts';
import { generateV7KeyPair } from '#adapters/crypto/v7-keys.ts';
import { replaceV7Bytes, withV7Lock } from '#adapters/crypto/v7-local-store.ts';
import { sealV7StoredVersion } from '#adapters/crypto/v7-record.ts';
import { exportV7CiphertextBackup } from '#adapters/v7-store/ciphertext-backup.ts';
import { openV7ObjectStore } from '#adapters/v7-store/database.ts';
import { openV7MailboxPersistence, v7MailboxDirectory } from '#adapters/v7-store/mailbox.ts';
import { restoreV7OffNodeArchive } from '#adapters/v7-store/off-node-restore.ts';
import { API_PATHS } from '#core/contract/routes.ts';
import { v7MailPollSchema, v7MailboxAckPath, v7MailboxMediaType, v7ReceiptDispatchSchema } from '#core/contract/v7-mailbox.ts';
import { parseV7StoredVersion, v7SigningBytes, v7TrialStaticHeader } from '#core/contract/v7-record.ts';
import { v7FixtureAddress, v7CompiledHaRead, v7HaFixturePeerName } from '#core/contract/v7-scoped-read.ts';
import { v7RelayMediaType, v7RelayPaths, v7RelayRoutes } from '#core/contract/v7-relay.ts';
import { v7CanonicalBytes, v7Protocol } from '#core/contract/v7-wire.ts';
import { ok, type Result } from '#core/domain/result.ts';

import { buildV7Relay } from '../apps/control-plane/src/app.ts';
import { createV7ObjectAuthority } from '../apps/control-plane/src/authority.ts';
import { parseV7RelayEnv } from '../apps/control-plane/src/config.ts';
import { repoRoot } from '../scripts/v7-fixture.ts';
import { provisionV7FixturePeer, startV7FixtureProvider } from '../scripts/v7-fixture-provider.ts';
import { rehearseV7OffNodeReopen, verifyV7OffNodeCopy } from '../scripts/v7-off-node-reopen.ts';
import { connectV7OffNodeRepository, sealV7OffNodeArchive } from '../scripts/v7-off-node-repository.ts';
import { reconcileV7Promotion } from '../scripts/v7-promotion-verifier.ts';
import { composeV7ProdKitBackup, runV7ProdKit, type V7ProdKitPorts, type prodKitCommand } from '../scripts/v7-release/prod-kit.ts';
import { localV7RehearsalKitSha256 } from '../scripts/v7-release/prod-kit-main.ts';
import { prodKitHash, prodKitRecordHash, renderV7ProdKit } from '../scripts/v7-release/prod-kit-render.ts';
import { runV7ExactRehearsal, verifyV7RehearsalManifest } from '../scripts/v7-release-evidence/rehearsal.ts';
import { assertV7CustodyFiles } from '../scripts/v7-smoke-custody.ts';
import { planV7StagingOverlay } from '../scripts/v7-staging-overlay.ts';
import { selfSignedCertificate } from './self-signed-certificate.ts';
import { authorityAt, liveOutcome, mail, noRequest, required, seatRecord, successful, trial, withProvider } from './v7-effects-harness.ts';

const sourceSha = '497c28b80fe7786f3ace28c808ff9e86effaac85';
const profile = 'ha.rest.status.v1';
const now = Date.parse('2026-12-11T12:00:00Z');
const key = () => generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
const der = (k: KeyObject) => k.export({ format: 'der', type: 'spki' });
const b64 = (bytes: Uint8Array) => Buffer.from(bytes).toString('base64url');
const spki = (k: KeyObject) => b64(der(k));
const pin = (bytes: Uint8Array) => createHash('sha256').update(bytes).digest('base64url');
const nonce = () => b64(randomBytes(32));
const id = () => prodKitHash(randomBytes(32));
const hashWire = (wire: string) => prodKitHash(Buffer.from(wire, 'base64url'));
const signP256 = (bytes: Uint8Array, key: KeyObject) => sign('sha256', bytes, { key, dsaEncoding: 'ieee-p1363' });
const signed = (kind: string, body: unknown, key: KeyObject) => b64(v7CanonicalBytes({
  format: 7, kind, body, signature: b64(signP256(v7CanonicalBytes([v7Protocol, kind, body]), key)),
}));
const fixtureValue = <T>(result: Result<T, unknown>) => {
  if (!result.ok) throw new Error('Rehearsal operation refused');
  return result.value;
};
type KitCommand = z.infer<typeof prodKitCommand>;
type Snapshot = Parameters<V7ProdKitPorts['verifySnapshot']>[0];
type Peer = { name: string; address: string; port: number; spki: string; caSha256: string };
const storageCertificate = selfSignedCertificate('storage.example.invalid');
const kitKeys = { publisher: key(), owner: key(), journal: key(), haOwner: key(), executor: key() };
const kitSha256 = localV7RehearsalKitSha256();
const git = { repository: 'ssh://git@git.example.invalid/owner/ztab-v7-promotions', path: './approved/v7',
  hostKeySha256: id(), principal: 'ztab-v7-rehearsal-git-reader' };
const capability = {
  gitReadOnly: true, restrictedPsa: true, cniPolicy: true, nodeMetadataBlocked: true, inventoryAdmission: true, workloadApiToken: false,
  secretAccess: false, podExec: false, rbacWrite: false, clusterWrite: false, retainedPvcDelete: false, prune: false,
  backupPrincipal: 'ztab-v7-off-node-shipper', storageCidr: '192.0.2.17/32', archiveOnlyMount: true, legacy: false, google: false, fleet: false,
};
const roleReceipt = (runningSha256: string, checkpointSha256: string) => ({
  receipt: { state: 'accepted', counter: 1, packageSha256: runningSha256, manifestSha256: checkpointSha256 }, runningSha256, checkpointSha256,
});
type Roles = { signer: ReturnType<typeof roleReceipt>; executor: ReturnType<typeof roleReceipt>;
  requester: { profile: 'attended-requester'; artifactSha256: string; admissionSha256: string } };
const image = { plane: `sha256:${id()}`, backup: `sha256:${id()}` };
const newInput = (phase: string, tenantId: string = randomUUID(), signerSpki = spki(kitKeys.owner.publicKey)) => {
  const plane: Snapshot['baseline']['plane'] = `registry.example.invalid/ztab/plane@${image.plane}`;
  const backup: Snapshot['baseline']['backup'] = `registry.example.invalid/ztab/backup@${image.backup}`;
  return { target: { host: `${phase}.example.invalid`, namespace: `ztab-v7-rehearsal-${phase}`, tenantId, storeId: randomUUID(),
    hostKeySha256: id(), caSha256: id(), principal: 'ztab-v7-rehearsal-owner' }, plane, backup,
    signerSpki, transport: { READER_SHA256: nonce(), WRITER_SHA256: nonce(), MAIL_AGENT_SHA256: nonce(), MAIL_OWNER_SHA256: nonce(), MAIL_EXECUTOR_SHA256: nonce() } };
};
const signedJournal = (value: unknown) => signed('prod-kit-journal', value, kitKeys.journal.privateKey);
const makeKit = (input: ReturnType<typeof newInput>, phase: 'synthetic' | 'empty', roles: Roles, haPeer: Peer,
  sequence = 1, prior = signedJournal({ state: 'genesis', target: input.target, phase, sequence: 0 }), executorSpki = spki(kitKeys.executor.publicKey)) => {
  const rendered = renderV7ProdKit(input);
  const { renderSha256, inventorySha256, bootstrapSha256, templateSha256, rendererSha256 } = rendered;
  const render = { renderSha256, inventorySha256, bootstrapSha256, templateSha256, rendererSha256 };
  const coordinates = { promotionSha: randomBytes(20).toString('hex'), sourceSha, renderSha256, inventorySha256, plane: input.plane, backup: input.backup };
  const evidence = { plane: randomUUID(), custody: randomUUID(), empty: randomUUID(), backup: randomUUID(), ha: randomUUID(), status: randomUUID() };
  const predecessor = hashWire(prior);
  const manifest = signed('prod-kit', { publisher: 'ztab-v7-rehearsal-publisher', scope: 'REHEARSAL', platform: 'linux/amd64',
    kitSha256, sequence, phase, predecessor, coordinates, render, input, git, roles, evidence }, kitKeys.publisher.privateKey);
  const manifestSha256 = hashWire(manifest);
  const tracked = { target: input.target, phase, sequence, predecessor, coordinates, manifestSha256 };
  const transition = { pending: signedJournal({ ...tracked, state: 'pending' }), accepted: signedJournal({ ...tracked, state: 'accepted' }) };
  const scope = (evidenceId: string) => ({ target: input.target, coordinates, evidenceId, observedAt: now - 1000 });
  const approve = (command: KitCommand, current: string, proof: unknown, signer = kitKeys.owner.privateKey) => {
    const approval = signed('prod-kit-approval', { command, manifestSha256, currentSha256: hashWire(current),
      notBefore: now - 2000, expiresAt: now + 60_000 }, signer);
    return { command, approved: { manifest, approval }, localKitSha256: kitSha256, pins: { scope: 'REHEARSAL', target: input.target, phase,
      publisherSpki: spki(kitKeys.publisher.publicKey), ownerSpki: spki(kitKeys.owner.publicKey), journalSpki: spki(kitKeys.journal.publicKey),
      haOwnerSpki: spki(kitKeys.haOwner.publicKey), executorSpki,
      kitSha256, manifestSha256, approvalSha256: hashWire(approval), render, git, roles, haPeer,
      evidenceSha256: proof === null ? null : prodKitRecordHash(proof) } };
  };
  const ready = {
    state: 'ready', target: input.target, ready: true, sourceRevision: coordinates.promotionSha, appliedRevision: coordinates.promotionSha,
    renderSha256, inventorySha256, imageIds: rendered.imageIds,
    https: { host: input.target.host, tls: 'TLSv1.3', verified: true, httpApiForwarded: false, format: 7, status: 200 },
  };
  return { input, rendered, render, ready, coordinates, roles, prior, sequence, transition, scope, evidence, approve };
};
type Kit = ReturnType<typeof makeKit>;
const kitSeat = (initial: Kit, capacity: { availableRamMiB: number; freeBytes: number; peakWithBackupMiB: number; requestsMiB: number },
  backup: Pick<V7ProdKitPorts, 'verifySnapshot' | 'restoreIsolated'>) => {
  let workload: unknown = { state: 'unused', target: initial.input.target };
  let latest = initial.prior;
  let copy = latest;
  let changes = 0;
  const run = async (kit: Kit, command: KitCommand, proof: unknown = null, options?: { synthetic: unknown; authority: () => Promise<unknown> },
    signer?: KeyObject, readBack = kit.ready) => {
    const reconcile: V7ProdKitPorts['reconcileExact'] = request => {
      expect(latest).toBe(kit.transition.pending);
      expect(copy).toBe(latest);
      expect(prodKitHash(request.bytes)).toBe(kit.render.renderSha256);
      changes++;
      workload = readBack;
      return Promise.resolve();
    };
    const ports: V7ProdKitPorts = {
      ...backup, now: () => now, observeWorkload: () => Promise.resolve(workload),
      observeSeat: () => Promise.resolve({ scope: 'REHEARSAL', target: initial.input.target, git, capability, roles: kit.roles,
        capacity: { ramAvailableMiB: capacity.availableRamMiB, diskFreeBytes: capacity.freeBytes, appWorkingSetMiB: capacity.peakWithBackupMiB,
          appRequestsMiB: capacity.requestsMiB } }),
      observeProvenance: () => Promise.resolve({ platform: 'linux/amd64', coordinates: kit.coordinates, git, sourceSignatureVerified: true, artifactAttestationsVerified: true }),
      checkoutExact: revision => { expect(revision).toBe(kit.coordinates.promotionSha); return Promise.resolve(Buffer.from(kit.rendered.yaml)); },
      withExclusive: (_target, work) => work({ readAuthenticatedLatest: () => Promise.resolve(latest), readOffNodeOwnerCopy: () => Promise.resolve(copy),
        compareAndWriteDurably: (old, next) => {
          if (old !== latest || old !== copy) return Promise.resolve(false);
          latest = next;
          copy = next;
          return Promise.resolve(true);
        } }),
      readTransition: () => Promise.resolve(kit.transition), readEvidence: () => Promise.resolve(v7CanonicalBytes(proof)),
      readSyntheticPrerequisites: () => Promise.resolve(options?.synthetic), observeEmptyAuthority: () => options?.authority() ?? Promise.resolve(),
      bootstrapSuspended: bootstrapSha256 => {
        workload = { state: 'suspended', target: initial.input.target, bootstrapSha256, freshVolume: true };
        return Promise.resolve();
      },
      reconcileExact: reconcile, activateRestored: reconcile,
      contain: () => {
        workload = { state: 'contained', target: initial.input.target, ingressClosed: true, reconciliationSuspended: true };
        return Promise.resolve();
      },
    };
    const approved = kit.approve(command, latest, proof, signer);
    const outcome = await runV7ProdKit(approved, ports);
    return { outcome, approvalId: approved.pins.approvalSha256, head: latest, observation: workload, changes };
  };
  return { run, head: () => latest, workload: () => workload };
};

const withTls = async <T>(server: Server, action: (port: number, stop: () => Promise<void>) => Promise<T>) => {
  const stop = () => new Promise<void>(resolve => { server.close(() => { resolve(); }); server.closeAllConnections(); });
  try {
    await new Promise<void>((resolve, reject) => { server.once('error', reject); server.listen(0, v7FixtureAddress, resolve); });
    const address = server.address();
    if (!address || typeof address === 'string') throw new Error('Missing local TLS address');
    return await action(address.port, stop);
  } finally { if (server.listening) await stop(); }
};
const body = async (stream: AsyncIterable<unknown>) => {
  const chunks: Buffer[] = [];
  for await (const chunk of stream) if (Buffer.isBuffer(chunk)) chunks.push(chunk);
  return Buffer.concat(chunks);
};
const scan = (bytes: Uint8Array | string, markers: readonly string[]) => {
  for (const mark of markers) {
    const raw = Buffer.from(mark);
    for (const variant of [mark, raw.toString('hex'), raw.toString('base64'), raw.toString('base64url'),
      [...raw].map(octet => `%${octet.toString(16).padStart(2, '0')}`).join('')]) {
      expect(Buffer.from(bytes).includes(variant)).toBe(false);
    }
  }
};
const localRequest = (port: number, hostname: string, ca: string, method: string, path: string, token?: string,
  bytes?: Uint8Array, contentType = v7RelayMediaType) => new Promise<{ status: number | undefined; bytes: Buffer }>((resolve, reject) => {
  const req = request({ host: v7FixtureAddress, servername: hostname, ca, port, path, method, agent: false, minVersion: 'TLSv1.3',
    headers: { host: hostname, ...(token ? { authorization: `Bearer ${token}` } : {}),
      ...(bytes ? { 'content-type': contentType, 'content-length': bytes.byteLength } : {}) } }, response => {
    body(response).then(bytes => { resolve({ status: response.statusCode, bytes }); }, reject);
  });
  req.once('error', reject);
  req.end(bytes);
});
const offNodeRepository = () => {
  const storage = new Map<string, { bytes: Buffer; version: string }>();
  const writerToken = nonce();
  const readerToken = nonce();
  const prefix = '/backups';
  const mediaType = 'application/vnd.ztab.v7.off-node-backup';
  const server = createServer({ ...storageCertificate, minVersion: 'TLSv1.3' }, (req, res) => {
    const path = (req.url ?? '').split('?')[0] ?? '';
    const version = req.headers['x-ztab-version'];
    const supplied = req.headers.authorization;
    if (!path.startsWith(`${prefix}/`) || typeof version !== 'string') { res.writeHead(403).end(); return; }
    if (req.method === 'PUT' && supplied === `Bearer ${writerToken}` && req.headers['if-none-match'] === '*') {
      body(req).then(bytes => {
        if (storage.has(path)) { res.writeHead(412).end(); return; }
        if (version !== prodKitHash(bytes)) { res.writeHead(400).end(); return; }
        storage.set(path, { bytes, version });
        res.writeHead(201, { 'content-length': 0, 'x-ztab-version': version }).end();
      }, () => { res.destroy(); });
      return;
    }
    const found = storage.get(path);
    if (req.method === 'GET' && supplied === `Bearer ${readerToken}` && found?.version === version && req.url === `${path}?version=${version}`) {
      res.writeHead(200, { 'content-type': mediaType, 'content-length': found.bytes.byteLength, 'x-ztab-version': found.version }).end(found.bytes);
      return;
    }
    res.writeHead(403).end();
  });
  const capabilities = (port: number) => {
    const origin = `https://storage.example.invalid:${port}`;
    const peer = { format: 7, origin, port, address: v7FixtureAddress, ca: storageCertificate.cert,
      spki: pin(der(new X509Certificate(storageCertificate.cert).publicKey)) };
    return { repository: { origin, prefix }, reader: { peer, prefix, token: readerToken, role: 'read' },
      writer: { peer, prefix, token: writerToken, role: 'append' } };
  };
  return { server, capabilities, storage };
};
type Repository = ReturnType<ReturnType<typeof offNodeRepository>['capabilities']>;
const archiveKeys = { recipient: generateKeyPairSync('x25519'), signer: key() };
const storeIdentity = ({ input: { target, signerSpki } }: Kit) =>
  [`https://${target.host}`, target.tenantId, pin(Buffer.from(signerSpki, 'base64url'))] as const;
const uploadArchive = async (target: Kit['input'], db: Awaited<ReturnType<typeof openV7ObjectStore>>, directory: string, remote: Repository) => {
  const { host, tenantId, namespace } = target.target;
  const origin = `https://${host}`;
  const signerKid = pin(Buffer.from(target.signerSpki, 'base64url'));
  const context = { origin, tenantId, signerKid, sourceSha };
  const snapshotId = randomUUID();
  const archivePath = join(directory, `${snapshotId}.json`);
  const archiveSignerSpki = spki(archiveKeys.signer.publicKey);
  const inventory = (await db.readBackupSnapshot()).objects.map(({ id, wire }) => ({ id, bytes: wire.byteLength, sha256: prodKitHash(wire) }));
  const result = await exportV7CiphertextBackup(db, { archivePath, context, archiveSignerSpki, objectSignerSpki: target.signerSpki,
    signArchive: bytes => Promise.resolve(signP256(bytes, archiveKeys.signer.privateKey)) });
  const bytes = await readFile(archivePath);
  try {
    const evidence = { context, namespace, archiveSha256: result.sha256, archiveBytes: bytes.byteLength, snapshotId, archivedAt: now - 1000 };
    const { locator, wire } = sealV7OffNodeArchive(bytes, evidence, remote.repository, spki(archiveKeys.recipient.publicKey));
    expect(await connectV7OffNodeRepository(remote.writer).create(locator, wire)).toMatchObject({ upload: 'created' });
    return { evidence, locator, inventory, archiveSignerSpki };
  } finally { bytes.fill(0); await rm(archivePath); }
};
const upload = async (kit: Kit, db: Awaited<ReturnType<typeof openV7ObjectStore>>, directory: string, remote: Repository): Promise<Snapshot> =>
  ({ ...await uploadArchive(kit.input, db, directory, remote), baseline: kit.coordinates });
const copyOptions = (remote: Repository, snapshot: Pick<Snapshot, 'locator' | 'evidence'>) => ({ readCapability: remote.reader, ownerEvidence: snapshot.evidence,
  ownerLocator: snapshot.locator, outerKey: archiveKeys.recipient.privateKey, recipientPin: spki(archiveKeys.recipient.publicKey), now });
const kitBackup = (kit: Kit, remote: Repository, parent: string, markers: readonly string[]) => composeV7ProdKitBackup({
  readCapability: remote.reader, recipientPin: spki(archiveKeys.recipient.publicKey), outerKey: archiveKeys.recipient.privateKey, now: () => now,
  importIsolated: async (bytes, expected) => {
    scan(bytes, markers);
    const restored = await restoreV7OffNodeArchive(bytes, { ...expected, objectSignerSpki: kit.input.signerSpki, candidateParent: parent });
    const db = await openV7ObjectStore(restored.candidateDirectory, storeIdentity(kit));
    try {
      const objects = (await db.readBackupSnapshot()).objects;
      expect(objects.map(({ id, wire }) => ({ id, bytes: wire.byteLength, sha256: prodKitHash(wire) }))).toEqual(expected.inventory);
      for (const { wire } of objects) scan(wire, markers);
      await expect(readFile(join(restored.candidateDirectory, v7MailboxDirectory, 'metadata.json'))).rejects.toMatchObject({ code: 'ENOENT' });
      return { context: restored.context, archiveSha256: restored.sha256, inventory: expected.inventory, freshVolume: true, ingressDisabled: true, jobs: 0 };
    } finally { await db.close(); }
  },
});

const relayAt = async (kit: Kit, directory: string, db: Awaited<ReturnType<typeof openV7ObjectStore>>, markers: readonly string[]) => {
  const hostname = kit.input.target.host;
  const tls = selfSignedCertificate(hostname);
  const tokens = { reader: nonce(), writer: nonce(), agent: nonce(), owner: nonce(), executor: nonce() };
  const env = { ZTAB_V7_ORIGIN: `https://${hostname}`, ZTAB_V7_DATA: directory, ZTAB_V7_TENANT: kit.input.target.tenantId,
    ZTAB_V7_SIGNER_SPKI: kit.input.signerSpki, ZTAB_V7_READER_SHA256: pin(Buffer.from(tokens.reader, 'base64url')),
    ZTAB_V7_WRITER_SHA256: pin(Buffer.from(tokens.writer, 'base64url')), ZTAB_V7_MAIL_AGENT_SHA256: pin(Buffer.from(tokens.agent, 'base64url')),
    ZTAB_V7_MAIL_OWNER_SHA256: pin(Buffer.from(tokens.owner, 'base64url')), ZTAB_V7_MAIL_EXECUTOR_SHA256: pin(Buffer.from(tokens.executor, 'base64url')) };
  expect(parseV7RelayEnv({ ...env, DATABASE_URL: 'legacy' }).success).toBe(false);
  const parsed = parseV7RelayEnv(env);
  if (!parsed.success) throw new Error('Rejected fixture environment');
  const failures: string[] = [];
  const mailbox = await openV7MailboxPersistence(directory);
  const relay = buildV7Relay(parsed.data, db.store, createV7ObjectAuthority(parsed.data), () => { failures.push('relay-error'); }, mailbox, () => now);
  const counters = { requests: 0, responses: 0 };
  const errors: unknown[] = [];
  const server = createServer({ ...tls, minVersion: 'TLSv1.3' }, (req, res) => {
    const forward = async () => {
      const inbound = await body(req);
      scan(v7CanonicalBytes([req.url ?? '', req.rawHeaders, req.rawTrailers]), markers);
      scan(inbound, markers);
      counters.requests++;
      const headers = new Headers();
      for (const [name, value] of Object.entries(req.headers)) if (typeof value === 'string') headers.set(name, value);
      const response = await relay.request(new URL(req.url ?? '/', env.ZTAB_V7_ORIGIN), {
        method: required(req.method), headers, ...(inbound.length ? { body: Uint8Array.from(inbound) } : {}),
      });
      const outbound = Buffer.from(await response.arrayBuffer());
      scan(v7CanonicalBytes([...response.headers]), markers);
      scan(outbound, markers);
      counters.responses++;
      res.writeHead(response.status, Object.fromEntries(response.headers)).end(outbound);
    };
    void forward().catch((error: unknown) => { errors.push(error); res.writeHead(500).end(); });
  });
  const use = <T>(run: (call: (method: string, path: string, token?: string, bytes?: Uint8Array, mediaType?: string) => ReturnType<typeof localRequest>) => Promise<T>) =>
    withTls(server, async port => {
      await expect(localRequest(port, hostname, storageCertificate.cert, 'GET', v7RelayPaths.health)).rejects.toThrow();
      return run((method, path, token, bytes, mediaType) => localRequest(port, hostname, tls.cert, method, path, token, bytes, mediaType));
    });
  const proveClosed = () => {
    relay.closeMailbox();
    scan(failures.join('\n'), markers);
    expect(errors).toEqual([]);
    expect(server.listening).toBe(false);
    expect(counters.requests).toBe(counters.responses);
    expect(counters.requests).toBeGreaterThan(0);
  };
  return { use, proveClosed, tokens, env: Object.keys(env).sort() };
};
const installedAdmissions = async (tenant: string, peer: Peer) => {
  const roles = ['owner-signer-reviewer', 'requester', 'outbound-executor'] as const;
  type Role = typeof roles[number];
  const p = (key: KeyObject) => ({ spki: spki(key), kid: pin(der(key)) });
  const nativeKey = () => {
    const pair = key();
    const pub = p(pair.publicKey);
    return { ...pair, pin: { ...pub, id: `${randomUUID()}.${pub.kid}` } };
  };
  const root = key();
  const publisher = key();
  const issued = { issuedAt: now - 1000, expiresAt: now + 30_000 };
  const epoch = 5;
  const bound = (kind: string, value: unknown) => v7CanonicalBytes([v7Protocol, kind, tenant, value]);
  const claim = (kind: string, body: unknown, author: KeyObject) => ({ body, signature: b64(signP256(bound(kind, body), author)) });
  const member = (role: Role, uid: number, purposes: readonly [string, string]) => {
    const signer = nativeKey();
    const receiver = nativeKey();
    const issuer = key();
    return { signer, receiver, issuer, purposes, enrollmentRecipient: p(key().publicKey), seat: {
      role, principal: randomUUID(), ...issued, issuer: p(issuer.publicKey).kid,
      binding: { installationId: randomUUID(), deviceId: randomUUID(), uid, accessGroup: `TEAM.io.ztab.${role}` },
      artifact: { platform: 'macos-arm64', abi: 'ztab-v7-installed-role-1', sequence: 1, host: nonce(), bridge: nonce(), module: nonce() },
      floors: { signing: 'hardware-required', recipient: 'hardware-required' }, keys: { signing: signer.pin, recipient: receiver.pin },
    } };
  };
  const members = {
    'owner-signer-reviewer': member('owner-signer-reviewer', 601, ['owner-signing', 'owner-review']),
    requester: member('requester', 602, ['agent-signing', 'agent-reply']),
    'outbound-executor': member('outbound-executor', 603, ['executor-signing', 'executor-recipient']),
  };
  const manifest = { tenant, epoch, ...issued, publisher: p(publisher.publicKey),
    seats: { 'owner-signer-reviewer': members['owner-signer-reviewer'].seat, requester: members.requester.seat,
      'outbound-executor': members['outbound-executor'].seat },
    issuers: roles.map(role => ({ role, signing: p(members[role].issuer.publicKey), enrollmentRecipient: members[role].enrollmentRecipient })),
    recovery: { disconnectedSeat: randomUUID(), recipient: p(key().publicKey) },
    resource: { ...v7TrialStaticHeader({ tenantId: tenant, poolId: randomUUID(), secretId: randomUUID() }), writeEpoch: epoch },
    effect: { origin: `https://${v7HaFixturePeerName}`, peer: peer.spki, method: 'GET', path: '/api/', projection: 'bounded-status' },
  };
  const manifestPin = pin(bound('installed-manifest', manifest));
  const checkpoint = { tenant, epoch, ...issued, manifest: manifestPin, clockFloor: now };
  const current = v7CanonicalBytes(claim('installed-checkpoint', checkpoint, root.privateKey));
  const run = async (role: Role) => {
    const local = members[role];
    const { principal, binding, artifact, floors } = local.seat;
    const trust = v7CanonicalBytes({ tenant, epoch, manifest: manifestPin, root: p(root.publicKey), role,
      installationId: binding.installationId, checkpoint: pin(bound('installed-checkpoint', checkpoint)), clockFloor: now });
    const admission = v7CanonicalBytes({ manifest: claim('installed-manifest', manifest, root.privateKey),
      certificate: claim('installed-certificate', { ...local.seat, tenant, epoch }, local.issuer.privateKey),
      release: claim('installed-release', { principal, binding, artifact, floors, tenant, role }, publisher.privateKey) });
    const observed = { role, binding, artifact };
    let operations = 0;
    const provider: V7MacosProvider = {
      snapshot: () => ({ trust, admission, current, observed, now }), readProtectedInput: () => undefined, confirmReview: () => false,
      perform: async operation => {
        operations++;
        expect(operation.binding).toEqual(binding);
        expect(operation.scope).toMatchObject({ tenantId: tenant, floor: 'hardware-required' });
        const match = operation.scope.purpose === local.purposes[0] ? local.signer : operation.scope.purpose === local.purposes[1] ? local.receiver : undefined;
        if (!match || operation.operation === 'create' || operation.id !== match.pin.id) return { ok: false, error: 'operation_refused' };
        if (operation.operation === 'describe') return { ok: true, value: { ...match.pin, binding, scope: operation.scope, provenance: 'secure-enclave' } };
        if (operation.operation === 'sign') return { ok: true, value: signP256(operation.bytes, match.privateKey) };
        const { enc, wrappedKey, info, aad } = operation.input;
        return { ok: true, value: required(await openV7DataKey({ key: match.privateKey, publicKey: match.publicKey }, info, aad, { enc: b64(enc), wrappedKey: b64(wrappedKey) })) };
      },
    };
    const command = v7CanonicalBytes({ command: 'enroll' });
    expect(await runV7InstalledRole(command, { ...provider, snapshot: () => ({ trust, admission, current, now,
      observed: { ...observed, artifact: { ...artifact, module: nonce() } } }) })).toEqual({ ok: false, error: 'refused' });
    expect(operations).toBe(0);
    expect(fixtureValue(await runV7InstalledRole(command, provider))).toEqual({ status: 'enrolled' });
    expect(operations).toBeGreaterThan(0);
    return { runtime: prodKitRecordHash(artifact), current: prodKitHash(current), admission: prodKitHash(admission) };
  };
  const signer = await run('owner-signer-reviewer');
  const executor = await run('outbound-executor');
  const requester = await run('requester');
  return { signer: roleReceipt(signer.runtime, signer.current), executor: roleReceipt(executor.runtime, executor.current),
    requester: { profile: 'attended-requester' as const, artifactSha256: requester.runtime, admissionSha256: requester.admission } };
};

type Head = Parameters<V7AuthorityFencePorts['restore']['stageWithoutIngressOrWorkers']>[0]['successor'];
const asJson = (bytes: Uint8Array): unknown => JSON.parse(Buffer.from(bytes).toString('utf8'));
const readOptional = (file: string) => readFile(file).catch((error: unknown) => {
  if (error instanceof Error && 'code' in error && error.code === 'ENOENT') return undefined;
  throw error;
});
const authorityRestore = async (directory: string, archiveCiphertext: Uint8Array, installAdmissionsId: string) => {
  const start = performance.now();
  const root = join(directory, 'customer-authority');
  await mkdir(root, { mode: 0o700 });
  const paths = { original: join(root, 'original'), clean: join(root, 'clean'), owner: join(root, 'owner'), copy: join(root, 'independent'),
    archive: join(root, 'archive'), kit: join(root, 'offline-kit'), keys: join(root, 'key-backup') };
  for (const dir of Object.values(paths)) await mkdir(dir, { mode: 0o700 });
  const scope = { installation: randomUUID(), pool: randomUUID(), rootGeneration: 1 };
  const owner = key();
  const independent = key();
  const agent = key();
  const original = { executor: key(), writer: key() };
  const fresh = { executor: key(), writer: key() };
  const roles = (pair: typeof original) => ({ executor: spki(pair.executor.publicKey), writer: spki(pair.writer.publicKey) });
  const wireBody = z.strictObject({ format: z.literal(7), kind: z.literal('authority-head'), body: z.unknown(), signature: z.string(), writerSignature: z.string() });
  const digest = (kind: string, value: unknown) => pin(v7CanonicalBytes([v7Protocol, kind, value]));
  const headId = (bytes: Uint8Array) => digest('authority-head', wireBody.parse(asJson(bytes)).body);
  const record = (kind: string, body: unknown, key: KeyObject) => ({ format: 7, kind, body,
    signature: b64(signP256(v7CanonicalBytes([v7Protocol, kind, scope.installation, body]), key)) });
  const checkpoint = (body: unknown, writer = original.writer.privateKey) => v7CanonicalBytes({
    ...record('authority-head', body, owner.privateKey), writerSignature: record('authority-head', body, writer).signature,
  });
  let clock = now;
  const lease = (duration: number) => ({ issuedAt: clock, expiresAt: clock + duration, credentialExpiresAt: clock + duration,
    certificateExpiresAt: clock + duration, policyExpiresAt: clock + duration, drainMs: 25, agent: spki(agent.publicKey), grant: nonce() });
  const genesis: Head = { sequence: 1, previous: null, clockFloor: now, retireAfter: now + 60_025, scope, epoch: 1, roles: roles(original),
    policy: nonce(), namespace: nonce(), retiredKeys: [], lease: lease(60_000), jobs: [], receipts: [],
    journal: { watermark: 0, spent: 0, digest: nonce() }, restore: null };
  const persist = async (directory: string, filename: string, bytes: Uint8Array) =>
    fixtureValue(await replaceV7Bytes(directory, filename, bytes, () => Promise.resolve(ok(true))));
  const readHead = (where: string) => readOptional(join(where, 'head'));
  const initial = checkpoint(genesis);
  for (const directory of [paths.original, paths.owner, paths.copy]) await persist(directory, 'head', initial);
  await persist(paths.original, 'floor', v7CanonicalBytes(now));
  await persist(paths.clean, 'floor', v7CanonicalBytes(0));
  let current = genesis;
  let effects = 0;
  const observed = async (directory: string, kind: string, nonce: string, by: KeyObject) => {
    const bytes = await readHead(directory);
    return bytes && { signed: bytes, signature: record(`authority-observed-${kind}`, { scope, nonce, checkpoint: headId(bytes) }, by).signature };
  };
  const ports = (directory: string, pair: typeof original): V7AuthorityFencePorts => ({
    withExclusivePoolAuthority: task => withV7Lock(paths.owner, task),
    readLocalCheckpoint: () => readHead(directory),
    readOwnerAuthenticatedLatest: nonce => observed(paths.owner, 'owner', nonce, owner.privateKey),
    readIndependentOwnerCopy: nonce => observed(paths.copy, 'independent', nonce, independent.privateKey),
    trustedNow: () => clock,
    readDurableClockFloor: async () => asJson(await readFile(join(directory, 'floor'))),
    raiseDurableClockFloor: async floor => { await persist(directory, 'floor', v7CanonicalBytes(floor)); return true; },
    signExactSuccessor: proposed => Promise.resolve(checkpoint(asJson(proposed), pair.writer.privateKey)),
    confirmActiveRoleSeat: async target => target.roles.writer === roles(fresh).writer
      ? (await readOptional(join(paths.clean, 'staged'))) !== undefined : (await readOptional(join(paths.original, 'stopped'))) === undefined,
    compareAndSwapDurableCheckpoints: async ({ previous, local, signed, publishBefore }) => {
      const head = await readHead(directory);
      if (headId(required(await readHead(paths.owner))) !== previous || headId(required(await readHead(paths.copy))) !== previous
        || (local === 'clean' ? head !== undefined : !head || headId(head) !== previous) || clock >= publishBefore) return false;
      for (const destination of [directory, paths.owner, paths.copy]) await persist(destination, 'head', signed);
      return true;
    },
    stopRolesDirectly: async target => {
      await persist(paths.original, 'stopped', v7CanonicalBytes(target));
      return { ...target, executorStopped: true, writerStopped: true, inFlightDrained: true };
    },
    readStoredSealedReceipt: () => Promise.resolve(undefined),
    runBoundedApprovedEffect: () => { effects++; return Promise.resolve(Uint8Array.of(7)); },
    restore: {
      confirmCleanIsolatedSeat: async () => directory === paths.clean && !(await readHead(directory))
        ? { clean: true, isolated: true, ingressOff: true, workersOff: true } : undefined,
      authenticateOfflineMaterials: async expected => {
        const kit = await readOptional(join(paths.kit, 'key'));
        if (!kit) return undefined;
        try {
          const ciphertext = await readFile(join(paths.archive, 'sealed'));
          const encrypted = await readFile(join(paths.keys, 'sealed'));
          if (pin(kit) !== expected.kit || pin(ciphertext) !== expected.ciphertext || pin(encrypted) !== expected.encryptedKeys
            || pin(v7CanonicalBytes([installAdmissionsId, pin(ciphertext)])) !== expected.inventory) return undefined;
          const decipher = createDecipheriv('aes-256-gcm', kit, encrypted.subarray(0, 12)).setAAD(v7CanonicalBytes(scope)).setAuthTag(encrypted.subarray(-16));
          decipher.update(encrypted.subarray(12, -16)).fill(0);
          decipher.final().fill(0);
          return { ...expected, kitSource: 'offline-kit', backupSource: 'separate-customer-backup', archiveSource: 'customer-ciphertext-archive' };
        } finally { kit.fill(0); }
      },
      stageWithoutIngressOrWorkers: async ({ expected, successor }) => {
        expect(successor.jobs).toEqual([]);
        expect(successor.namespace).not.toBe(genesis.namespace);
        expect(successor.roles).toEqual(roles(fresh));
        current = successor;
        const checkpoint = digest('authority-head', successor);
        await persist(paths.clean, 'staged', v7CanonicalBytes(checkpoint));
        return { checkpoint, inventory: expected.inventory, ciphertext: expected.ciphertext, isolated: true, ingressOff: true, workersOff: true,
          pendingInvalidated: true };
      },
      openOnlyAtCheckpoint: async (checkpoint, openBefore) => {
        if (clock >= openBefore) return false;
        for (const directory of [paths.clean, paths.owner, paths.copy]) expect(headId(required(await readHead(directory)))).toBe(checkpoint);
        await persist(paths.clean, 'open', v7CanonicalBytes(checkpoint));
        return true;
      },
    },
  });
  const fence = (directory: string, pair: typeof original) => fixtureValue(createV7AuthorityFence({ scope, owner: spki(owner.publicKey),
    independent: spki(independent.publicKey), localRoles: roles(pair) }, ports(directory, pair)));
  const intentUntil = (expiresAt: number) => v7CanonicalBytes(record('authority-intent', {
    scope, epoch: 1, namespace: genesis.namespace, policy: genesis.policy, grant: genesis.lease.grant,
    job: nonce(), effect: nonce(), issuedAt: now, expiresAt,
  }, agent.privateKey));
  const active = fence(paths.original, original);
  const expiring = intentUntil(now + 1000);
  const shortChallenge = fixtureValue(await active.openReview(expiring));
  const shortApproval = v7CanonicalBytes(record('authority-approval', shortChallenge, owner.privateKey));
  const pending = intentUntil(now + 20_000);
  const challenge = fixtureValue(await active.openReview(pending));
  const approval = v7CanonicalBytes(record('authority-approval', challenge, owner.privateKey));
  const latest = required(await readHead(paths.owner));
  const head = z.strictObject({ ...wireBody.shape, body: z.strictObject({ ...Object.fromEntries(Object.keys(genesis).map(name => [name, z.unknown()])),
    journal: z.strictObject({ watermark: z.int(), spent: z.int(), digest: z.string() }) }) }).parse(asJson(latest)).body;
  const wrapping = randomBytes(32);
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', wrapping, iv).setAAD(v7CanonicalBytes(scope));
  const planeOnly = v7CanonicalBytes(record('authority-restore-material', {}, key().privateKey));
  const sealed = Buffer.concat([iv, cipher.update(randomBytes(32)), cipher.final(), cipher.getAuthTag()]);
  const material = { scope, checkpoint: headId(latest), kit: pin(wrapping), encryptedKeys: pin(sealed), ciphertext: pin(archiveCiphertext),
    inventory: pin(v7CanonicalBytes([installAdmissionsId, pin(archiveCiphertext)])), journal: head.journal, receipt: null };
  const manifest = v7CanonicalBytes(record('authority-restore-material', material, owner.privateKey));
  await persist(paths.keys, 'sealed', sealed);
  await persist(paths.archive, 'sealed', archiveCiphertext);
  const restore = fence(paths.clean, fresh);
  const update = { method: 'direct', policy: nonce(), lease: lease(60_000) };
  try {
    expect(await restore.restore(planeOnly, update)).toMatchObject({ ok: false });
    expect(await restore.restore(manifest, update)).toMatchObject({ ok: false });
    await persist(paths.kit, 'key', wrapping);
  } finally { wrapping.fill(0); }
  await rename(join(paths.copy, 'head'), join(paths.copy, 'unavailable'));
  expect(await active.execute(pending, approval)).toMatchObject({ ok: false });
  const authorityLoss = effects;
  expect(await restore.restore(manifest, update)).toMatchObject({ ok: false });
  await rename(join(paths.copy, 'unavailable'), join(paths.copy, 'head'));
  clock = shortChallenge.expiresAt;
  expect(await active.execute(expiring, shortApproval)).toMatchObject({ ok: false });
  const renewed = { ...update, lease: lease(60_000) };
  const restored = fixtureValue(await restore.restore(manifest, renewed));
  expect(await readOptional(join(paths.original, 'stopped'))).toBeDefined();
  expect(current.epoch).toBe(2);
  expect(current.jobs).toEqual([]);
  expect(clock).toBeLessThan(challenge.expiresAt);
  expect(await fence(paths.original, original).execute(pending, approval)).toMatchObject({ ok: false });
  expect(await fence(paths.clean, fresh).execute(pending, approval)).toMatchObject({ ok: false });
  expect(effects).toBe(0);
  return { counters: { authorityLoss, revoked: effects - authorityLoss }, report: {
    kitId: prodKitHash(manifest), archiveId: prodKitHash(archiveCiphertext), checkpointId: prodKitHash(latest), installAdmissionsId,
    restoreStatusId: prodKitHash(restored), independentlyCurrent: true, freshIndependentPins: true, oldWriterFenced: true,
    pendingInvalidated: true, missingKitRefused: true, missingCheckpointRefused: true, planeOnlyRefused: true,
    elapsedMs: Math.max(1, Math.ceil(performance.now() - start)),
  } };
};
const stagingFixture = (kit: Kit) => {
  const origin = 'https://zero-trust-ai-bridge-v7.example.invalid';
  const installation = { origin, namespace: 'zero-trust-ai-bridge', tenantId: kit.input.target.tenantId };
  const planImage = `ghcr.io/coderoadpl/ztab-control-plane-v7-staging@${image.plane}`;
  const freshTokens = { ZTAB_V7_READER_SHA256: nonce(), ZTAB_V7_WRITER_SHA256: nonce(), ZTAB_V7_MAIL_AGENT_SHA256: nonce(),
    ZTAB_V7_MAIL_OWNER_SHA256: nonce(), ZTAB_V7_MAIL_EXECUTOR_SHA256: nonce() };
  const identity = { ZTAB_V7_TENANT: installation.tenantId, ZTAB_V7_SIGNER_SPKI: kit.input.signerSpki,
    ...Object.fromEntries(Object.entries(freshTokens).map(([field, token]) => [field, pin(Buffer.from(token, 'base64url'))])) };
  const input = { origin, image: planImage, pullRef: 'ztab-v7-staging-pull', identity, activation: { S1: true, S2a: true, S3: true } };
  const rendered = planV7StagingOverlay(input, 'https://zero-trust-ai-bridge-v7.example.invalid');
  const promotion = (sequence: number, priorAccepted: string | null) => {
    const body = { installation, sequence, priorAccepted, sourceSha, promotionSha: randomBytes(20).toString('hex'),
      renderSha256: rendered.renderSha256, image: planImage };
    const signature = signP256(v7CanonicalBytes([v7Protocol, 'staging-promotion', installation.tenantId, body]), kitKeys.owner.privateKey);
    const wire = v7CanonicalBytes({ format: 7, kind: 'staging-promotion', body, signature: b64(signature) });
    return { wire, head: { ...body, phase: 'accepted', manifestSha256: prodKitHash(wire) } };
  };
  const older = promotion(1, null);
  const current = promotion(2, prodKitRecordHash(older.head));
  const coordinates = { revision: current.head.promotionSha, renderSha256: rendered.renderSha256, inventorySha256: prodKitRecordHash(rendered.inventory) };
  const target = { ...kit.input, target: { ...kit.input.target, host: new URL(origin).hostname, namespace: installation.namespace } };
  return { coordinates, async reopen(directory: string, remote: Repository, rows: { id: string; wire: Uint8Array }[], markers: readonly string[]) {
    const [source, clean, ownerPath, copyPath] = ['staging-source', 'staging-restored', 'staging-owner-head', 'staging-off-node-head']
      .map(path => join(directory, path));
    const sourcePath = required(source);
    const cleanPath = required(clean);
    const owner = required(ownerPath);
    const copy = required(copyPath);
    await mkdir(sourcePath, { mode: 0o700 });
    await mkdir(cleanPath, { mode: 0o700 });
    const dbIdentity = [origin, installation.tenantId, pin(Buffer.from(target.signerSpki, 'base64url'))] as const;
    const db = await openV7ObjectStore(sourcePath, dbIdentity);
    const saved = await (async () => {
      try {
        expect(rows.length).toBeGreaterThan(0);
        for (const { id, wire } of rows) expect(await db.store.put(id, wire)).toBe(true);
        return await uploadArchive(target, db, directory, remote);
      } finally { await db.close(); }
    })();
    await writeFile(owner, v7CanonicalBytes(current.head), { flag: 'wx', mode: 0o600 });
    await writeFile(copy, v7CanonicalBytes(current.head), { flag: 'wx', mode: 0o600 });
    await rename(sourcePath, join(directory, 'lost-staging-source'));
    await expect(readFile(join(sourcePath, 'format'))).rejects.toMatchObject({ code: 'ENOENT' });
    const { archive } = await verifyV7OffNodeCopy(copyOptions(remote, saved), () => Promise.resolve());
    const { candidateDirectory, sha256, count, totalBytes, context } = await (async () => {
      try {
        scan(archive, markers);
        return await restoreV7OffNodeArchive(archive, { context: saved.evidence.context, inventory: saved.inventory,
          archiveSha256: saved.evidence.archiveSha256, archiveSignerSpki: saved.archiveSignerSpki,
          objectSignerSpki: target.signerSpki, candidateParent: cleanPath });
      } finally { archive.fill(0); }
    })();
    type ReopenPorts = Parameters<typeof rehearseV7OffNodeReopen>[1];
    let blocked = true;
    let live: unknown = { state: 'empty-disposable', resources: [] };
    let lock = false;
    const checkpoint: ReopenPorts['checkpoint'] = { withExclusive: async (target, work) => {
      expect(target).toEqual(installation);
      expect(lock).toBe(false);
      lock = true;
      try {
        return await work({ readAuthenticatedLatest: async () => ({ latest: asJson(await readFile(owner)), ownerCopy: asJson(await readFile(copy)) }),
          compareAndWriteDurably: () => { throw new Error('Reopen must not advance owner checkpoint'); } });
      } finally { lock = false; }
    } };
    const pull = { checkoutExact: () => Promise.resolve({ promotionSha: current.head.promotionSha, sourceSha, input, renderBytes: Buffer.from(rendered.yaml) }),
      observeCompatiblePlatformImage: () => Promise.resolve({ sourceSha, image: planImage, platform: 'linux/amd64', artifact: 'platform-manifest', installation }) };
    const pins = { installation, ownerSpki: spki(kitKeys.owner.publicKey) };
    const readBack = () => Promise.resolve(structuredClone(live));
    const applyVerified = vi.fn(() => Promise.reject(new Error('Superseded approval was applied')));
    expect(await reconcileV7Promotion(pins, older.wire, { checkpoint, pull, workload: { readBack, applyVerified } }))
      .toEqual({ state: 'suspended', reason: 'not-current-or-next' });
    expect(applyVerified).not.toHaveBeenCalled();
    const applyIsolated = vi.fn<ReopenPorts['workload']['applyIsolated']>(async ({ candidate, image, renderBytes, freshTokens: tokens }) => {
      expect(lock && blocked).toBe(true);
      expect(image).toBe(planImage);
      expect(prodKitHash(renderBytes)).toBe(rendered.renderSha256);
      expect(tokens).toEqual(freshTokens);
      const restored = await openV7ObjectStore(candidate.candidateDirectory, dbIdentity);
      try {
        expect((await restored.readBackupSnapshot()).objects).toEqual(rows);
      } finally { await restored.close(); }
      live = { state: 'present', promotionSha: current.head.promotionSha, ready: true,
        resources: parseAllDocuments(rendered.yaml).map(document => z.json().parse(document.toJS({ maxAliasCount: 0 }))),
        imageIds: { plane: planImage, 'prepare-data': planImage } };
    });
    const reopen = () => rehearseV7OffNodeReopen({ pins, exactHeadApproval: current.wire, candidate: { candidateDirectory, sha256, count, totalBytes, context },
      ownerEvidence: saved.evidence, freshTokens, previousTransportDigests: Object.values(kit.input.transport) }, { checkpoint, pull,
      workload: { readBack, applyIsolated }, traffic: { blockAndConfirm: () => { blocked = true; return Promise.resolve(); },
        activate: (_installation, head) => { expect(lock && blocked).toBe(true); expect(head).toEqual(current.head); blocked = false; return Promise.resolve(); } } });
    await rename(copy, `${copy}.offline`);
    await expect(reopen()).rejects.toThrow();
    expect(blocked).toBe(true);
    expect(applyIsolated).not.toHaveBeenCalled();
    await rename(`${copy}.offline`, copy);
    const receipt = await reopen();
    expect(blocked).toBe(false);
    expect(applyIsolated).toHaveBeenCalledTimes(1);
    return prodKitRecordHash(receipt);
  } };
};

const inventoryFor = async (kit: Kit) => {
  const entrypoint = 'apps/control-plane/src/entry.node.ts';
  const read = (file: string) => readFile(join(repoRoot, file), 'utf8');
  const stage = required((await read('Dockerfile')).split(' AS control-plane-v7\n')[1]?.split('\nFROM ')[0]);
  const copies = [...stage.matchAll(/^COPY (?!-)(.+) (\.\/\S+)$/gmu)].flatMap(match => match[1]?.split(' ') ?? []);
  expect(stage.match(/^CMD .*$/gmu)).toEqual([expect.stringContaining(`"${entrypoint}"]`)]);
  expect(stage.match(/^USER .*$/gmu)).toEqual(['USER node']);
  expect(copies).toContain(entrypoint);
  expect(copies.every(path => /^(?:apps\/control-plane\/|core\/|adapters\/(?:v7-store\/|crypto\/v7-(?:object-id|process-lock)\.ts))/u.test(path))).toBe(true);
  const imageLock = await read('apps/control-plane/image/package-lock.image.json');
  const dependencies = z.object({ dependencies: z.record(z.string(), z.string()) }).parse(JSON.parse(await read('apps/control-plane/image/package.image.json')));
  expect(Object.keys(dependencies.dependencies).sort()).toEqual(['@electric-sql/pglite', '@hono/node-server', 'hono', 'zod']);
  const resources = parseAllDocuments(kit.rendered.yaml).map(document => {
    expect(document.errors).toEqual([]);
    return z.object({ kind: z.string(), metadata: z.object({ name: z.string() }), spec: z.unknown() }).parse(document.toJS({ maxAliasCount: 0 }));
  });
  const deployment = z.object({ template: z.object({ spec: z.object({ automountServiceAccountToken: z.literal(false),
    volumes: z.array(z.strictObject({ name: z.literal('data'), persistentVolumeClaim: z.strictObject({ claimName: z.string() }) }).or(
      z.strictObject({ name: z.literal('tmp'), emptyDir: z.strictObject({ sizeLimit: z.literal('32Mi') }) }))),
    containers: z.tuple([z.object({ env: z.array(z.strictObject({ name: z.string(), value: z.string() })), volumeMounts: z.array(z.strictObject({ name: z.string(), mountPath: z.string() })) })]),
  }) }) }).parse(resources.find(({ kind }) => kind === 'Deployment')?.spec).template.spec;
  const [plane] = deployment.containers;
  expect(plane.volumeMounts).toEqual([{ name: 'data', mountPath: '/var/lib/ztab-v7' }, { name: 'tmp', mountPath: '/tmp' }]);
  expect(plane.env.map(({ name }) => name).sort()).toEqual(['ZTAB_V7_DATA', 'ZTAB_V7_LISTEN_HOST', 'ZTAB_V7_LISTEN_PORT', 'ZTAB_V7_MAIL_AGENT_SHA256',
    'ZTAB_V7_MAIL_EXECUTOR_SHA256', 'ZTAB_V7_MAIL_OWNER_SHA256', 'ZTAB_V7_ORIGIN', 'ZTAB_V7_READER_SHA256', 'ZTAB_V7_SIGNER_SPKI',
    'ZTAB_V7_TENANT', 'ZTAB_V7_WRITER_SHA256']);
  const policies = resources.filter(({ kind }) => kind === 'NetworkPolicy');
  expect(policies.map(({ spec }) => z.object({ egress: z.array(z.unknown()) }).parse(spec).egress)).toEqual([[], [], [
    { to: [{ ipBlock: { cidr: '192.0.2.17/32' } }], ports: [{ protocol: 'TCP', port: 443 }] },
  ]]);
  return { inventory: { routes: prodKitRecordHash(v7RelayRoutes), entrypoint: prodKitHash(await read(entrypoint)), env: prodKitRecordHash(plane.env),
    assets: prodKitRecordHash(copies), mounts: prodKitRecordHash(deployment.volumes),
    imports: prodKitRecordHash(await Promise.all(copies.filter(path => path.endsWith('.ts')).map(async path => [path, prodKitHash(await read(path))]))),
    sbom: prodKitHash(imageLock) }, egress: { evidenceId: prodKitRecordHash(policies), public: 0, private: 0, node: 0, metadata: 0, ipv6: 0, backupStorageOnly: true } };
};
const storePins = ({ host, namespace, storeId, tenantId }: { host: string; namespace: string; storeId: string; tenantId: string }) => ({
  hostId: prodKitRecordHash(host), namespaceId: prodKitRecordHash(namespace), storeId, tenantId,
});
const readBack = (value: unknown) => {
  const target = z.strictObject({ host: z.string(), namespace: z.string(), storeId: z.uuid(), tenantId: z.uuid(),
    hostKeySha256: z.string(), caSha256: z.string(), principal: z.string() });
  const found = z.strictObject({ state: z.literal('ready'), target, ready: z.literal(true), sourceRevision: z.string(), appliedRevision: z.string(),
    renderSha256: z.string(), inventorySha256: z.string(), imageIds: z.strictObject({ plane: z.string(), 'prepare-data': z.string(), backup: z.string() }),
    https: z.strictObject({ host: z.string(), tls: z.literal('TLSv1.3'), verified: z.literal(true), httpApiForwarded: z.literal(false), status: z.literal(200), format: z.literal(7) }),
  }).parse(value);
  return { ...storePins(found.target), sourceSha, sourceRevision: found.sourceRevision, appliedRevision: found.appliedRevision, renderSha256: found.renderSha256,
    inventorySha256: found.inventorySha256, imageIds: { plane: found.imageIds.plane, prepareData: found.imageIds['prepare-data'], backup: found.imageIds.backup },
    immutableInventory: true, ready: found.ready, tls13: found.https.verified, plainHttpApi: 0, principalRights: {
      evidenceId: prodKitRecordHash(capability), sourceReadOnly: capability.gitReadOnly, namespacedReconcileOnly: capability.inventoryAdmission,
      backupArchiveOnly: capability.archiveOnlyMount, secrets: 0, exec: 0, rbacWrite: 0, crossNamespaceWrite: 0, retainedPvcDelete: 0, workloadApiTokens: 0,
    } };
};
const statusId = (output: Awaited<ReturnType<ReturnType<typeof kitSeat>['run']>>) =>
  prodKitRecordHash([fixtureValue(output.outcome), hashWire(output.head), output.approvalId]);
const peerIdentity = (peer: { port: number; ca: string; spki: string }): Peer => ({ name: v7HaFixturePeerName, address: v7FixtureAddress,
  port: peer.port, spki: peer.spki, caSha256: pin(new X509Certificate(peer.ca).raw) });
const peerId = (peer: Peer) => prodKitRecordHash(peer);
const exactStore = (kit: Kit) => ({ ...storePins(kit.input.target), revision: kit.coordinates.promotionSha,
  renderSha256: kit.render.renderSha256, inventorySha256: kit.render.inventorySha256 });
const elapsed = (start: number) => Math.max(1, Math.ceil(performance.now() - start));
const observation = (kind: string, report: unknown, binding: { subjectSha256: string; previousSha256: string }, author: KeyObject,
  scope = 'synthetic/preflight') => {
  const body = { kind, scope, ...binding, observedAt: now, report };
  return v7CanonicalBytes({ body, signature: b64(sign(null, v7CanonicalBytes([v7Protocol, 'exact-rehearsal-observation-v1', body]), author)) });
};
const deniedHa = async () => {
  let wrong: { peerId: string; wrongPeer: number; uncertainRestart: number } | undefined;
  let denied: { invalidBinding: number; expired: number } | undefined;
  let executorOffline: number | undefined;
  await trial(async f => {
    const authority = await authorityAt(f);
    const expected = await authority.leaf('intended');
    const other = await startV7FixtureProvider(await (await authorityAt(f, 'wrong-ca')).leaf('other'), (_req, res) => { res.end(); });
    try {
      await provisionV7FixturePeer(f.executor, { ...other.peer, spki: expected.spki, ca: expected.ca }, v7HaFixturePeerName);
      await f.approve();
      await successful(f.dispatch());
      await f.acceptReceipt({ status: 'uncertain_outcome' });
      noRequest(other, 1);
      const wrongPeer = other.requests.length;
      const retried = join(f.directory, 'retried.json');
      await successful(f.dispatch(f.decision, retried));
      expect(await readFile(retried)).toEqual(await readFile(f.receipt));
      noRequest(other, 1);
      wrong = { peerId: peerId(peerIdentity(other.peer)), wrongPeer, uncertainRestart: other.requests.length - wrongPeer };
    } finally { await other.close(); }
  }, profile);
  await trial(async f => {
    let expiry = f.start;
    await withProvider(f, (_req, res) => { res.end(); }, async provider => {
      expiry = (await f.approve()).binding.expiresAt;
      expect((await f.dispatch(f.challenge)).code).not.toBe(0);
      noRequest(provider);
      const invalidBinding = provider.requests.length;
      await successful(f.dispatch());
      await f.acceptReceipt({ status: 'uncertain_outcome' });
      noRequest(provider, 1);
      denied = { invalidBinding, expired: provider.requests.length - invalidBinding };
    }, () => { f.setTime(expiry); });
  }, profile);
  await trial(f => withProvider(f, (_req, res) => { res.end(); }, async provider => {
    await f.approve();
    const stopped = join(f.directory, 'executor-stopped');
    await rename(f.executor, stopped);
    expect((await f.dispatch()).code).not.toBe(0);
    noRequest(provider);
    executorOffline = provider.requests.length;
  }), profile);
  const { peerId: mismatchedPeerId, wrongPeer, uncertainRestart } = required(wrong);
  return { mismatchedPeerId, counters: { wrongPeer, uncertainRestart, ...required(denied), executorOffline: required(executorOffline) } };
};

const withClosableProvider = async (f: Parameters<Parameters<typeof trial>[0]>[0], marker: string,
  run: (provider: Awaited<ReturnType<typeof startV7FixtureProvider>>, stop: () => Promise<void>) => Promise<void>) => {
  const provider = await startV7FixtureProvider(await (await authorityAt(f)).leaf('intended'), (req, res) => {
    req.resume(); req.once('end', () => { res.setHeader('x-fixture', marker); res.end(marker); });
  });
  let closing: Promise<void> | undefined;
  const stop = () => closing ??= provider.close();
  try {
    await provisionV7FixturePeer(f.executor, provider.peer, v7HaFixturePeerName);
    await run(provider, stop);
  } finally { await stop(); }
};

const runFixture = (check: (value: {
  result: Awaited<ReturnType<typeof runV7ExactRehearsal>>; subject: unknown;
}) => void | Promise<void>) => trial(async f => {
  const markers = [f.sentinel, `response-${id()}`, `credential-${id()}`, `legacy-${id()}`];
  const responseMarker = required(markers[1]);
  const offNode = offNodeRepository();
  await withTls(offNode.server, async (repositoryPort, stopRepository) => {
    const remote = offNode.capabilities(repositoryPort);
    await withClosableProvider(f, responseMarker, async (provider, stopProvider) => {
      const haPeer = peerIdentity(provider.peer);
      const syntheticInput = newInput('synthetic');
      const emptyInput = newInput('empty', f.tenant, f.trust.genesis.signing);
      const roles = await installedAdmissions(syntheticInput.target.tenantId, haPeer);
      const emptyRoles = await installedAdmissions(emptyInput.target.tenantId, haPeer);
      const synthetic = makeKit(syntheticInput, 'synthetic', roles, haPeer);
      const empty = makeKit(emptyInput, 'empty', emptyRoles, haPeer, 1, undefined, f.trust.executor.signing);
      const staging = stagingFixture(synthetic);
      const seatPaths = { source: join(f.directory, 'synthetic-plane'), empty: join(f.directory, 'empty-plane'),
        recovery: join(f.directory, 'plane-recovery'), legacy: join(f.directory, 'legacy-plane') };
      for (const dir of Object.values(seatPaths)) await mkdir(dir, { mode: 0o700 });
      await writeFile(join(seatPaths.legacy, 'format'), v7CanonicalBytes(['ztab-control-plane', 1]));
      const capacity = { peakWithBackupMiB: 640, requestsMiB: synthetic.rendered.requestsMiB, availableRamMiB: 4096, freeBytes: 40_000_000_000 };
      const backup = kitBackup(synthetic, remote, seatPaths.recovery, markers);
      const syntheticSeat = kitSeat(synthetic, capacity, backup);
      const emptySeat = kitSeat(empty, capacity, kitBackup(empty, remote, seatPaths.recovery, markers));
      const local = generateKeyPairSync('ed25519');
      const haOwner = generateKeyPairSync('ed25519');
      const subject = { runId: randomUUID(), startedAt: now, candidate: { sourceSha, platform: 'linux/amd64',
        images: { ...image, prepareData: image.plane }, synthetic: exactStore(synthetic), empty: exactStore(empty), staging: staging.coordinates,
        tools: { kit: kitSha256, renderer: synthetic.render.rendererSha256,
          evidenceHarness: prodKitHash(await readFile(join(repoRoot, 'scripts/v7-release-evidence/rehearsal.ts'))), builder: id() },
        roles: { signer: roles.signer.runningSha256, executor: roles.executor.runningSha256, requester: roles.requester.artifactSha256 } },
        procedures: { staging: 'S1-S6', ownerKit: 'Z17R', rehearsal: 'Z17D', phase: 23 },
        gates: { check: id(), smoke: id(), smokeV7: id(), postgres: null, maliciousPlane: id(), reviewClaude: id(), reviewCrossFamily: id(), adjudication: id() } };
      const plan = { subject, trust: { local: spki(local.publicKey), haOwner: spki(haOwner.publicKey), staging: null, hardware: null } };
      let snapshot: Snapshot | undefined;
      let ciphertextRows: Awaited<ReturnType<Awaited<ReturnType<typeof openV7ObjectStore>>['readBackupSnapshot']>>['objects'] = [];
      let planeStatus: string | undefined;
      let custodyStatus: string | undefined;
      let custodyDenials: Awaited<ReturnType<typeof authorityRestore>>['counters'] | undefined;
      let emptyProof: Awaited<ReturnType<typeof acceptEmpty>> | undefined;
      let authorizedRead: { wire: string; decisionId: string; executorExpiry: number } | undefined;
      const acceptEmpty = async () => {
        const db = await openV7ObjectStore(seatPaths.empty, storeIdentity(empty));
        let saved: Snapshot;
        try { saved = await upload(empty, db, f.directory, remote); }
        finally { await db.close(); }
        const head = syntheticSeat.head();
        const prerequisites = { head: { latest: head, ownerCopy: head }, planeDrillSha256: required(planeStatus), custodyDrillSha256: required(custodyStatus) };
        const authorityScope = empty.scope(empty.evidence.empty);
        const authority = { ...authorityScope, roles: emptyRoles, envelopes: 0, jobs: 0, providers: 0, fresh: true };
        const proof = { ...authorityScope, kind: 'empty', synthetic: prerequisites, release: {
          ...authorityScope, imageIds: empty.rendered.imageIds, tlsVersion: 'TLSv1.3',
        }, authority, backup: { ...empty.scope(empty.evidence.backup), snapshot: saved } };
        const options = { synthetic: prerequisites, authority: async () => {
          const reopened = await openV7ObjectStore(seatPaths.empty, storeIdentity(empty));
          try { expect((await reopened.readBackupSnapshot()).objects).toEqual([]); }
          finally { await reopened.close(); }
          await expect(readFile(join(seatPaths.empty, v7MailboxDirectory, 'metadata.json'))).rejects.toMatchObject({ code: 'ENOENT' });
          return authority;
        } };
        expect((await emptySeat.run(empty, 'bootstrap', { ...proof, release: synthetic.ready }, options)).outcome).toEqual({ ok: false, error: 'refused' });
        expect(fixtureValue((await emptySeat.run(empty, 'bootstrap', proof, options)).outcome).status).toBe('BOOTSTRAP OK');
        const result = await emptySeat.run(empty, 'promote-empty', proof, options);
        expect(fixtureValue(result.outcome).status).toBe('REAL PLANE EMPTY OK');
        return { proof, options, result };
      };
      const observed = (kind: string, read: (binding: Parameters<Parameters<typeof runV7ExactRehearsal>[1]['synthetic']>[0]) => unknown,
        author = local.privateKey) => async (binding: Parameters<typeof read>[0]) => observation(kind, await read(binding), binding, author);
      const contain = async () => {
        await stopProvider();
        await stopRepository();
        return !offNode.server.listening && provider.connections.active === 0;
      };
      const ports: Parameters<typeof runV7ExactRehearsal>[1] = {
        now: () => now, contain,
        synthetic: observed('synthetic', async () => {
          const inventory = await inventoryFor(synthetic);
          const preflight = await syntheticSeat.run(synthetic, 'preflight');
          expect(fixtureValue(preflight.outcome).status).toBe('PREFLIGHT OK');
          expect(fixtureValue((await syntheticSeat.run(synthetic, 'bootstrap')).outcome).status).toBe('BOOTSTRAP OK');
          const promoted = await syntheticSeat.run(synthetic, 'promote-synthetic');
          expect(promoted.head).toBe(synthetic.transition.accepted);
          expect(fixtureValue(promoted.outcome).status).toBe('PROMOTION OK');
          await expect(openV7ObjectStore(seatPaths.legacy, storeIdentity(synthetic))).rejects.toThrow('Invalid v7 volume');
          const db = await openV7ObjectStore(seatPaths.source, storeIdentity(synthetic));
          try {
            const relay = await relayAt(synthetic, seatPaths.source, db, markers);
            try {
              const header = v7TrialStaticHeader({ tenantId: syntheticInput.target.tenantId, poolId: randomUUID(), secretId: randomUUID() });
              const payload = Buffer.from(required(markers[2]));
              const item = fixtureValue(await sealV7StoredVersion(header, payload, { author: { key: kitKeys.owner.privateKey, tenantId: header.tenantId, purpose: 'owner-signing' },
                executor: generateV7KeyPair(header.tenantId, 'executor-recipient').publicKey,
                recovery: generateV7KeyPair(header.tenantId, 'recovery-recipient').publicKey }));
              payload.fill(0);
              const rowId = pin(v7SigningBytes(fixtureValue(parseV7StoredVersion(item)).body));
              const objectPath = v7RelayPaths.object.replace(':id', rowId);
              await relay.use(async call => {
                expect(asJson((await call('GET', v7RelayPaths.health)).bytes)).toEqual({ format: 7, status: 'ok' });
                expect((await call('PUT', objectPath, relay.tokens.reader, item)).status).toBe(401);
                expect((await call('PUT', objectPath, relay.tokens.writer, item)).status).toBe(200);
                expect((await call('GET', objectPath, relay.tokens.writer)).status).toBe(401);
                expect((await call('GET', objectPath, relay.tokens.reader)).bytes).toEqual(Buffer.from(item));
                expect((await call('GET', '/v7/inbox/receipts', relay.tokens.owner)).status).toBe(403);
                for (const path of ['/v1/health', '/api/health', API_PATHS.cliBundle, API_PATHS.cliBundleManifest, '/assets/index.js', '/']) {
                  expect((await call('GET', path)).status).toBe(404);
                }
              });
              ciphertextRows = (await db.readBackupSnapshot()).objects;
              for (const { wire } of ciphertextRows) scan(wire, markers);
              snapshot = await upload(synthetic, db, f.directory, remote);
            } finally { relay.proveClosed(); }
          } finally { await db.close(); }
          return { platform: readBack(promoted.observation), preflightId: statusId(preflight), promotionStatusId: statusId(promoted), capacity,
            surface: { ...inventory, disclosure: { request: 0, response: 0, rows: 0, queue: 0, files: 0, errors: 0, logs: 0, traces: 0, restored: 0 },
              refusal: { legacyClient: true, legacyConfig: true, legacyStore: true, a1Fallback: 0 } } };
        }),
        planeRecovery: observed('planeRecovery', async () => {
          const started = performance.now();
          const saved = required(snapshot);
          const disconnected = join(f.directory, 'unavailable-plane');
          await rename(seatPaths.source, disconnected);
          await expect(readFile(join(seatPaths.source, 'format'))).rejects.toMatchObject({ code: 'ENOENT' });
          const coldStart = performance.now();
          const read = await verifyV7OffNodeCopy(copyOptions(remote, saved), () => Promise.resolve());
          try { scan(read.archive, markers); } finally { read.archive.fill(0); }
          const isolated = await backup.restoreIsolated(saved);
          const readyHostColdRestoreMs = elapsed(coldStart);
          const reopenStatusId = await staging.reopen(f.directory, remote, ciphertextRows, markers);
          const totalServiceRecoveryMs = elapsed(started);
          const drill = await syntheticSeat.run(synthetic, 'drill-plane', { ...synthetic.scope(synthetic.evidence.plane), kind: 'plane', snapshot: saved,
            signedSupersededRefused: true, noReplay: true, readyHostRestoreMs: readyHostColdRestoreMs, serviceRecoveryMs: totalServiceRecoveryMs });
          expect(fixtureValue(drill.outcome).status).toBe('PLANE DRILL OK');
          planeStatus = statusId(drill);
          return { archiveId: saved.evidence.archiveSha256, offNodeReadBackId: prodKitRecordHash(read.receipt), checkpointId: hashWire(drill.head),
            restoreStatusId: prodKitRecordHash(isolated), reopenStatusId, sourceNodeUnavailable: true, independentRestoreAccess: true, freshIsolatedVolume: true,
            inventoryMatches: true, ciphertextOnly: true, resumableJobs: 0, supersededPromotionRefused: true, readyHostColdRestoreMs,
            totalServiceRecoveryMs };
        }),
        customerRecovery: observed('customerRecovery', async () => {
          const read = await verifyV7OffNodeCopy(copyOptions(remote, required(snapshot)), () => Promise.resolve());
          const { report: recovered, counters } = await (async () => {
            try { return await authorityRestore(f.directory, read.archive, prodKitRecordHash(emptyRoles)); }
            finally { read.archive.fill(0); }
          })();
          custodyDenials = counters;
          const drill = await syntheticSeat.run(synthetic, 'drill-custody', { ...synthetic.scope(synthetic.evidence.custody),
            kind: 'custody', roles, isolatedRecovery: recovered.independentlyCurrent, rejectedUnpinnedUpdate: true,
            rejectedCloudOnly: recovered.planeOnlyRefused, oldExecutorFenced: recovered.oldWriterFenced,
            pendingInvalidated: recovered.pendingInvalidated, expiryObserved: true });
          expect(fixtureValue(drill.outcome).status).toBe('CUSTODY DRILL OK');
          custodyStatus = statusId(drill);
          return recovered;
        }),
        empty: observed('empty', async () => {
          emptyProof = await acceptEmpty();
          const { result, proof } = emptyProof;
          return { platform: readBack(result.observation), promotionStatusId: statusId(result), receipts: [
            { kind: 'release', id: prodKitRecordHash(proof.release) }, { kind: 'authority', id: prodKitRecordHash(proof.authority), envelopes: 0, jobs: 0, providers: 0 },
            { kind: 'backup', id: prodKitRecordHash(proof.backup), offNodeVerified: true },
          ] };
        }),
        haInterlock: observed('haInterlock', async ({ previousSha256 }) => {
          expect(emptySeat.head()).toBe(empty.transition.accepted);
          const { effect, binding } = await f.approve();
          const selector = { operation: v7CompiledHaRead.operation, method: v7CompiledHaRead.method, path: v7CompiledHaRead.path,
            projection: v7CompiledHaRead.projection, calls: 1, mode: 'attended' };
          expect(effect).toMatchObject({ operation: selector.operation, method: selector.method, path: selector.path,
            projection: selector.projection, peer: haPeer });
          noRequest(provider);
          const expiresAt = now + Math.min(binding.expiresAt - f.clock(), 30_000);
          const decisionId = prodKitHash(await readFile(f.decision));
          const wire = signed('prod-kit-local-ha-read', { ...empty.scope(empty.evidence.ha), command: 'enroll-first-provider', readId: randomUUID(),
            peer: haPeer, profile, selector, expiresAt }, kitKeys.haOwner.privateKey);
          authorizedRead = { wire, decisionId, executorExpiry: f.clock() + expiresAt - now };
          return { emptyWitnessSha256: previousSha256, exactReadId: hashWire(wire), decisionId, peerId: peerId(haPeer), expiresAt,
            profile, method: selector.method, path: selector.path, projection: selector.projection, calls: selector.calls, mode: selector.mode };
        }, haOwner.privateKey),
        firstRead: async (challenge, approval) => {
          const emptyEvidence = required(emptyProof);
          const { wire: exactRead, decisionId, executorExpiry } = required(authorizedRead);
          noRequest(provider);
          expect(approval.peerId).toBe(peerId(haPeer));
          expect(approval.exactReadId).toBe(hashWire(exactRead));
          expect(approval.expiresAt).toBeGreaterThan(now);
          expect(approval.decisionId).toBe(decisionId);
          expect(prodKitHash(await readFile(f.decision))).toBe(approval.decisionId);
          expect(f.clock()).toBeLessThan(executorExpiry);
          const dispatch = await successful(f.dispatch());
          const accepted = await f.acceptReceipt(liveOutcome);
          const record = await mail(f.receipt);
          const replay = join(f.directory, 'same.json');
          const beforeReplay = provider.requests.length;
          await successful(f.dispatch(f.decision, replay));
          expect(await readFile(replay)).toEqual(await readFile(f.receipt));
          expect(provider.requests.map(({ authorization, method, target }) => ({ authenticated: authorization === `Bearer ${f.sentinel}`, method, target })))
            .toEqual([{ authenticated: true, method: 'GET', target: '/api/' }]);
          scan(dispatch.stdout + dispatch.stderr + accepted.status + JSON.stringify(accepted.opened), markers);
          const db = await openV7ObjectStore(seatPaths.empty, storeIdentity(empty));
          const relay = await relayAt(empty, seatPaths.empty, db, markers);
          try {
            const { state } = (await seatRecord(f.executor)).body;
            if (state.phase !== 'executor') throw new Error('Missing local executor');
            const dispatch = v7ReceiptDispatchSchema.parse({ format: 7, receipt: record,
              deadline: required(state.outbox.find(({ receipt }) => receipt.id === record.id)).deadline });
            const bytes = v7CanonicalBytes(dispatch);
            await relay.use(async call => {
              const path = '/v7/inbox/receipts';
              expect((await call('POST', path, relay.tokens.owner, bytes, v7MailboxMediaType)).status).toBe(403);
              expect((await call('POST', path, relay.tokens.executor, bytes, v7MailboxMediaType)).status).toBe(200);
              const poll = v7MailPollSchema.parse(asJson((await call('GET', path, relay.tokens.agent)).bytes));
              expect(poll.record).toEqual(record);
              const queue = await readFile(join(seatPaths.empty, v7MailboxDirectory, 'metadata.json'));
              expect(queue.includes(record.id)).toBe(true);
              scan(queue, markers);
              const ack = v7CanonicalBytes({ format: 7, id: record.id, delivery: required(poll.delivery) });
              const ackPath = v7MailboxAckPath.replace(':inbox', 'receipts');
              expect((await call('POST', ackPath, relay.tokens.executor, ack, v7MailboxMediaType)).status).toBe(403);
              expect((await call('POST', ackPath, relay.tokens.agent, ack, v7MailboxMediaType)).status).toBe(200);
              expect(v7MailPollSchema.parse(asJson((await call('GET', path, relay.tokens.agent)).bytes)).record).toBeNull();
            });
            for (const mark of markers) await assertV7CustodyFiles(seatPaths.empty, mark);
          } finally { relay.proveClosed(); await db.close(); }
          const receipt = signed('prod-kit-ha-receipt', { readSha256: hashWire(exactRead), completedAt: now, result: accepted.opened.outcome.status === 'ok'
            ? accepted.opened.outcome.projection : undefined }, f.executorSign.key);
          await rename(join(seatPaths.empty, v7MailboxDirectory), join(f.directory, 'closed-mailbox'));
          const result = await emptySeat.run(empty, 'enroll-first-provider', { ...empty.scope(empty.evidence.ha), kind: 'ha', currentEmptySha256: prodKitRecordHash(emptyEvidence.proof),
            empty: emptyEvidence.proof, exactRead, receipt, peer: haPeer }, emptyEvidence.options);
          expect(fixtureValue(result.outcome).status).toBe('FIRST READ OK');
          const { mismatchedPeerId, counters } = await deniedHa();
          return observation('firstRead', { approvalId: challenge.previousSha256, exactReadId: hashWire(exactRead), decisionId, receiptId: prodKitRecordHash(record),
            statusId: statusId(result), profile, mode: 'attended', effects: { intendedPeerId: peerId(haPeer), mismatchedPeerId,
              authenticatedGets: beforeReplay, signedProjectedReceipts: 1,
              denied: { ...counters, ...required(custodyDenials), replay: provider.requests.length - beforeReplay } } },
          challenge, local.privateKey);
        },
        rollback: observed('rollback', async () => {
          const kit = makeKit(emptyInput, 'empty', emptyRoles, haPeer, 2, emptySeat.head());
          const proof = { ...kit.scope(kit.evidence.backup), kind: 'rollback', strategy: 'compatible-forward', storeFormatCompatible: true,
            baseline: empty.transition.accepted, lastAccepted: empty.transition.accepted, snapshot: required(emptyProof).proof.backup.snapshot };
          expect((await emptySeat.run(kit, 'rollback', proof, undefined, kitKeys.executor.privateKey)).outcome).toEqual({ ok: false, error: 'refused' });
          const result = await emptySeat.run(kit, 'rollback', proof);
          expect(fixtureValue(result.outcome).status).toBe('ROLLBACK OK');
          expect(result.head).toBe(kit.transition.accepted);
          return { action: 'compatible-forward', approvalId: result.approvalId, statusId: statusId(result), previousSequence: 1, sequence: kit.sequence,
            compatible: true, isolatedStoreVerified: true, imageId: image.plane, resumedJobs: 0 };
        }),
        cleanup: observed('cleanup', async () => {
          expect(await contain()).toBe(true);
          await expect(localRequest(provider.peer.port, haPeer.name, provider.peer.ca, 'GET', '/api/'))
            .rejects.toMatchObject({ code: 'ECONNREFUSED' });
          for (const { bytes } of offNode.storage.values()) { scan(bytes, markers); bytes.fill(0); }
          offNode.storage.clear();
          for (const { wire } of ciphertextRows) wire.fill(0);
          ciphertextRows = [];
          const workloads = [seatPaths.empty, seatPaths.recovery, join(f.directory, 'closed-mailbox')];
          const admissions = [f.executor, f.owner, f.agent];
          for (const path of [...workloads, ...admissions]) {
            await rm(path, { recursive: true, force: true });
            await expect(readFile(path)).rejects.toMatchObject({ code: 'ENOENT' });
          }
          return { route: prodKitRecordHash([peerId(haPeer), 'listener-closed']), workload: prodKitRecordHash([subject.runId, 'isolated-volumes-removed']),
            observer: prodKitRecordHash([subject.runId, 'repository-stopped', offNode.storage.size]),
            admissions: prodKitRecordHash([subject.candidate.roles, 'local-seats-removed']), buffersDisposed: true };
        }),
      };
      await check({ result: await runV7ExactRehearsal(plan, ports), subject });
    });
  });
}, profile);

type Manifest = Extract<ReturnType<typeof verifyV7RehearsalManifest>, { ok: true }>['value'];
const checkRefusals = async (evidence: Manifest) => {
  const local = generateKeyPairSync('ed25519');
  const owner = generateKeyPairSync('ed25519');
  const external = generateKeyPairSync('ed25519');
  const plan = { subject: evidence.subject, trust: { local: spki(local.publicKey), haOwner: spki(owner.publicKey), staging: null, hardware: null } };
  const [synthetic, plane, custody, empty, interlock, read, rollback, cleanup] = evidence.synthetic.observations;
  const packet = (body: { kind: string; report: unknown; scope: string; subjectSha256: string; previousSha256: string }, author = local.privateKey) =>
    () => Promise.resolve(observation(body.kind, body.report, { subjectSha256: body.subjectSha256, previousSha256: body.previousSha256 }, author, body.scope));
  const firstRead = vi.fn(packet(read));
  const contain = vi.fn(() => Promise.resolve(true));
  const ports: Parameters<typeof runV7ExactRehearsal>[1] = { now: () => now, contain, synthetic: packet(synthetic), planeRecovery: packet(plane),
    customerRecovery: packet(custody), empty: packet(empty), haInterlock: packet(interlock, owner.privateKey), firstRead,
    rollback: packet(rollback), cleanup: packet(cleanup) };
  expect(await runV7ExactRehearsal(plan, ports)).toMatchObject({ ok: true });
  expect(firstRead).toHaveBeenCalledTimes(1);
  expect(firstRead).toHaveBeenCalledWith(expect.objectContaining({ previousSha256: prodKitRecordHash(interlock) }), interlock.report);
  expect(contain).not.toHaveBeenCalled();
  firstRead.mockClear();
  for (const [step, overrides] of [
    ['synthetic', { synthetic: packet(synthetic, external.privateKey) }],
    ['synthetic', { synthetic: packet({ ...synthetic, scope: 'actual hardware' }) }],
    ['synthetic', { synthetic: packet({ ...synthetic, subjectSha256: id() }) }],
    ['synthetic', { synthetic: packet({ ...synthetic, report: { ...synthetic.report,
      platform: { ...synthetic.report.platform, imageIds: { ...synthetic.report.platform.imageIds, plane: image.backup } } } }) }],
    ['synthetic', { synthetic: packet({ ...synthetic, report: { ...synthetic.report,
      capacity: { ...synthetic.report.capacity, peakWithBackupMiB: 641 } } }) }],
    ['planeRecovery', { planeRecovery: packet({ ...plane, report: { ...plane.report, readyHostColdRestoreMs: 1_800_000 } }) }],
    ['empty', { empty: packet({ ...empty, report: { ...empty.report, receipts: empty.report.receipts.slice(0, 2) } }) }],
    ['empty', { empty: packet({ ...empty, previousSha256: id() }) }],
    ['haInterlock', { haInterlock: packet(interlock) }],
    ['haInterlock', { haInterlock: packet({ ...interlock, report: { ...interlock.report, expiresAt: now } }, owner.privateKey) }],
  ] as const) {
    contain.mockClear();
    expect(await runV7ExactRehearsal(plan, { ...ports, ...overrides })).toEqual({ ok: false, error: { step, containment: 'confirmed' } });
    expect(contain).toHaveBeenCalledTimes(1);
    expect(firstRead).not.toHaveBeenCalled();
  }
  let readInterlock = false;
  let samplesAfterInterlock = 0;
  expect(await runV7ExactRehearsal(plan, { ...ports, now: () => readInterlock && samplesAfterInterlock++ > 0 ? interlock.report.expiresAt : now,
    haInterlock: () => { readInterlock = true; return packet(interlock, owner.privateKey)(); } }))
    .toEqual({ ok: false, error: { step: 'firstRead', containment: 'confirmed' } });
  expect(await runV7ExactRehearsal(plan, { ...ports, synthetic: packet(synthetic, external.privateKey), contain: () => {
    throw new Error('Local fixture containment unavailable');
  } })).toEqual({ ok: false, error: { step: 'synthetic', containment: 'unconfirmed' } });
  expect(await runV7ExactRehearsal({ ...plan, trust: { ...plan.trust, hardware: spki(external.publicKey) } }, ports))
    .toEqual({ ok: false, error: { step: 'preflight', containment: 'not needed' } });
  expect(firstRead).not.toHaveBeenCalled();
};

describe('Z17D exact malicious-plane rehearsal', () => {
  it('binds local kit, off-node recovery, fresh authority, and one pinned HA effect without claiming staging or hardware', () => runFixture(async ({ result, subject }) => {
    const { manifest, manifestSha256 } = fixtureValue(result);
    expect(prodKitHash(manifest)).toBe(manifestSha256);
    const pinned = { subject, manifestSha256, now };
    const evidence = fixtureValue(verifyV7RehearsalManifest(manifest, pinned));
    expect(evidence).toMatchObject({ staging: 'not qualified', hardware: 'not qualified', synthetic: { scope: 'synthetic/preflight' } });
    expect(evidence.synthetic.observations.map(({ kind }) => kind)).toEqual(['synthetic', 'planeRecovery', 'customerRecovery', 'empty',
      'haInterlock', 'firstRead', 'rollback', 'cleanup']);
    const { format, ...rest } = evidence;
    for (const wire of [v7CanonicalBytes({ ...rest, format, capture: 'forbidden' }), Buffer.concat([manifest, Buffer.from('\n')]), Buffer.alloc(17 * 1024)]) {
      expect(verifyV7RehearsalManifest(wire, { ...pinned, manifestSha256: prodKitHash(wire) }).ok).toBe(false);
    }
    expect(verifyV7RehearsalManifest(manifest, { ...pinned, now: now + 9 * 60 * 60_000 }).ok).toBe(false);
    expect(verifyV7RehearsalManifest(manifest, { ...pinned, subject: { ...evidence.subject, runId: randomUUID() } }).ok).toBe(false);
    expect(verifyV7RehearsalManifest(manifest, { ...pinned, manifestSha256: id() }).ok).toBe(false);
    await checkRefusals(evidence);
  }), 120_000);
});
