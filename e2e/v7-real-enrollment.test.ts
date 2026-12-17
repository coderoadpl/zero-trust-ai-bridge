import { createDecipheriv, createHash, generateKeyPairSync, randomBytes, randomUUID, sign, verify, type KeyObject } from 'node:crypto';

import { describe, expect, it } from 'vitest';
import { z } from 'zod';

import { openV7DataKey } from '../adapters/crypto/v7-hpke.ts';
import { runV7InstalledRole, type V7MacosProvider } from '../adapters/crypto/v7-installed-role.ts';
import { encodeV7StoredVersion, maxV7StaticValueBytes, parseV7StoredVersion, v7HeaderBytes, v7HpkeSuite, v7RecipientInfo, v7SigningBytes } from '../core/contract/v7-record.ts';
import { parseV7Wire, v7CanonicalBytes, v7MaxWireBytes, v7Protocol } from '../core/contract/v7-wire.ts';
import type { Result } from '../core/domain/result.ts';

const now = 1_800_000_000_000;
const interval = { issuedAt: now - 1_000, expiresAt: now + 90_000 };
const roleNames = ['owner-signer-reviewer', 'requester', 'outbound-executor'] as const;
const [ownerRole, agentRole, executorRole] = roleNames;
type Role = typeof roleNames[number];
type NativeOperation = Parameters<V7MacosProvider['perform']>[0];
const roleKeys = {
  [ownerRole]: ['owner-signing', 'owner-review'], [agentRole]: ['agent-signing', 'agent-reply'],
  [executorRole]: ['executor-signing', 'executor-recipient'],
} as const;
const digest = (value: Uint8Array) => createHash('sha256').update(value).digest('base64url');
const randomDigest = () => digest(randomBytes(32));
const preimage = (kind: string, tenant: string, body: unknown) => v7CanonicalBytes([v7Protocol, kind, tenant, body]);
const b64 = (bytes: Uint8Array) => Buffer.from(bytes).toString('base64url');
const b64decode = (value: string) => Buffer.from(value, 'base64url');
const decode = (input: Uint8Array) => Buffer.from(input).toString('utf8');
const pub = z.strictObject({ spki: z.string(), kid: z.string() });
const pin = pub.extend({ id: z.string() });
const fixedSign = { dsaEncoding: 'ieee-p1363' } as const;

function value<T>(result: Result<T, unknown>): T {
  if (result.ok) return result.value;
  throw new Error('Expected success');
}

function makeKey() {
  const { privateKey: key, publicKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const der = publicKey.export({ type: 'spki', format: 'der' });
  const publicPin = { spki: b64(der), kid: digest(der) };
  return { key, publicKey, publicPin, pin: { ...publicPin, id: `${randomUUID()}.${publicPin.kid}` } };
}

type Key = ReturnType<typeof makeKey>;
const signBytes = (key: KeyObject, payload: Uint8Array) => sign('sha256', payload, { key, ...fixedSign });
const signed = <T>(key: Key, kind: string, tenant: string, body: T) => ({ body, signature: b64(signBytes(key.key, preimage(kind, tenant, body))) });
const validateSignature = (key: Key, payload: Uint8Array, sig: string) =>
  verify('sha256', payload, { key: key.publicKey, ...fixedSign }, b64decode(sig));

function fixture() {
  const root = makeKey();
  const recovery = makeKey();
  const publisher = makeKey();
  const tenant = randomUUID();
  const epoch = 5;
  const resource = { tenantId: tenant, poolId: randomUUID(), secretId: randomUUID(), version: 1, type: 'static', writeEpoch: epoch, suite: v7HpkeSuite } as const;
  const effect = { origin: 'https://owner-ha.example', peer: randomDigest(), method: 'GET', path: '/api/', projection: 'bounded-status' } as const;
  const member = (role: Role, uid: number) => {
    const signing = makeKey();
    const recipient = makeKey();
    const issuer = makeKey();
    const enrollmentRecipient = makeKey();
    const binding = { installationId: randomUUID(), deviceId: randomUUID(), uid, accessGroup: `TEAM.io.ztab.v7.${role}` };
    const artifact = { platform: 'macos-arm64' as const, abi: 'ztab-v7-installed-role-1' as const, sequence: 10,
      host: randomDigest(), bridge: randomDigest(), module: randomDigest() };
    const seat = {
      role, principal: randomUUID(), binding, artifact, ...interval,
      issuer: issuer.pin.kid, floors: { signing: 'hardware-required', recipient: 'hardware-required' } as const,
      keys: z.strictObject({ signing: pin, recipient: pin }).nullable().parse({ signing: signing.pin, recipient: recipient.pin }),
    };
    return { seat, signing, recipient, issuer, enrollmentRecipient };
  };
  const members = { [ownerRole]: member(ownerRole, 601), [agentRole]: member(agentRole, 602), [executorRole]: member(executorRole, 603) };
  const manifest = {
    tenant, epoch, ...interval, resource, effect, publisher: publisher.publicPin,
    seats: { [ownerRole]: members[ownerRole].seat, [agentRole]: members[agentRole].seat, [executorRole]: members[executorRole].seat },
    issuers: roleNames.map((role) => ({ role, signing: members[role].issuer.publicPin, enrollmentRecipient: members[role].enrollmentRecipient.publicPin })),
    recovery: { disconnectedSeat: randomUUID(), recipient: recovery.publicPin },
  };

  function install(role: Role) {
    const local = members[role];
    const { principal, binding, artifact, floors } = local.seat;
    const manifestDoc = signed(root, 'installed-manifest', tenant, manifest);
    const manifestDigest = digest(preimage('installed-manifest', tenant, manifest));
    const checkpoint = { tenant, epoch, ...interval, manifest: manifestDigest, clockFloor: now - 100 };
    const trust = { tenant, epoch, manifest: manifestDigest, root: root.publicPin, role, installationId: binding.installationId,
      checkpoint: digest(preimage('installed-checkpoint', tenant, checkpoint)), clockFloor: now - 100 };
    const certDoc = signed(local.issuer, 'installed-certificate', tenant, { ...local.seat, tenant, epoch });
    const releaseDoc = signed(publisher, 'installed-release', tenant, { role, tenant, principal, binding, artifact, floors });
    const admission = { manifest: manifestDoc, certificate: certDoc, release: releaseDoc };
    const observed = { role, binding, artifact };
    const snapshot = {
      trust: () => trust,
      admission: () => admission,
      current: () => signed(root, 'installed-checkpoint', tenant, checkpoint),
      observed: (): unknown => observed,
      now: () => now,
    };
    const trace: NativeOperation[] = [];
    const opened: Uint8Array[] = [];
    const signedInputs: Uint8Array[] = [];
    const previews: string[] = [];
    const capturedInputs: Uint8Array[] = [];
    const slots = new Map<string, Key>();
    if (local.seat.keys !== null) {
      slots.set(local.signing.pin.id, local.signing);
      slots.set(local.recipient.pin.id, local.recipient);
    }
    let source = Uint8Array.from(Buffer.from('synthetic-attended-input'));
    let inspect: (operation: NativeOperation, publicOutput: unknown) => unknown = (_operation, output) => output;
    let response: unknown = true;
    const purposeFor = (key: Key) => key === local.signing ? roleKeys[role][0] : roleKeys[role][1];
    const hardware: V7MacosProvider = {
      snapshot: () => ({ trust: v7CanonicalBytes(snapshot.trust()), admission: v7CanonicalBytes(snapshot.admission()),
        current: v7CanonicalBytes(snapshot.current()), observed: snapshot.observed(), now: snapshot.now() }),
      readProtectedInput(maximum, deadline) {
        expect(maximum).toBe(maxV7StaticValueBytes);
        expect(deadline).toBeGreaterThan(now);
        capturedInputs.push(source);
        return source;
      },
      confirmReview(review, deadline) {
        expect(deadline).toBeGreaterThan(now);
        previews.push(decode(review));
        return response;
      },
      async perform(operation) {
        trace.push(operation);
        expect(operation.binding).toEqual(binding);
        expect(operation.scope.tenantId).toBe(tenant);
        expect(operation.scope.floor).toBe('hardware-required');
        const { purpose } = operation.scope;
        if (operation.operation === 'create') {
          const generated = purpose === roleKeys[role][0] ? local.signing : local.recipient;
          if (slots.has(generated.pin.id)) return { ok: false, error: 'operation_refused' };
          slots.set(generated.pin.id, generated);
          return inspect(operation, { ok: true, value: { ...generated.pin, binding, scope: operation.scope, provenance: 'secure-enclave' } });
        }
        const chosen = slots.get(operation.id);
        if (chosen === undefined || purposeFor(chosen) !== purpose) return { ok: false, error: 'lost_handle' };
        if (operation.operation === 'describe') {
          return inspect(operation, { ok: true, value: { ...chosen.pin, binding, scope: operation.scope, provenance: 'secure-enclave' } });
        }
        if (operation.operation === 'sign') {
          signedInputs.push(Uint8Array.from(operation.bytes));
          return inspect(operation, { ok: true, value: signBytes(chosen.key, operation.bytes) });
        }
        const { input } = operation;
        const clear = await openV7DataKey(chosen, input.info, input.aad, { enc: b64(input.enc), wrappedKey: b64(input.wrappedKey) });
        if (clear === undefined) throw new Error('Invalid synthetic HPKE proof');
        opened.push(clear);
        return inspect(operation, { ok: true, value: clear });
      },
    };
    return {
      local, checkpoint, trust, certDoc, releaseDoc, admission, observed, snapshot, hardware, slots, trace, opened, signedInputs, previews, capturedInputs,
      setInput: (bytes: Uint8Array<ArrayBuffer>) => { source = bytes; },
      setInspect: (next: typeof inspect) => { inspect = next; }, setConfirmation: (next: unknown) => { response = next; },
    };
  }
  const request = {
    tenant, epoch, issuedAt: now - 1_000, expiresAt: now + 20_000,
    source: members[agentRole].seat.principal, audience: members[agentRole].seat.principal,
    reviewer: members[ownerRole].seat.principal, executor: members[executorRole].seat.principal,
    nonce: randomDigest(), resource, effect,
  };
  const review = (body: typeof request, requester = members[agentRole].signing) => signed(members[executorRole].signing, 'installed-review', tenant,
    { request: body, intentSignature: signed(requester, 'installed-intent', tenant, body).signature });
  return { tenant, epoch, root, publisher, recovery, resource, effect, manifest, members, install, request, review };
}

type Fixture = ReturnType<typeof fixture>;
type Seat = ReturnType<Fixture['install']>;
const run = (seat: Seat, command: unknown) => runV7InstalledRole(v7CanonicalBytes(command), seat.hardware);
const enroll = { command: 'enroll' };
const expectRefused = async (seat: Seat, command: unknown = enroll) => {
  expect(await run(seat, command)).toEqual({ ok: false, error: 'refused' });
  expect(seat.trace).toEqual([]);
  expect(seat.capturedInputs).toEqual([]);
  expect(seat.previews).toEqual([]);
};

const outputArtifact = z.strictObject({ status: z.literal('sealed'), artifact: z.string() });
const signedData = z.strictObject({ body: z.unknown(), signature: z.string() });
const offer = z.strictObject({ proof: z.strictObject({ signing: pin, recipient: pin, nonce: z.string(), role: z.string(),
  principal: z.string(), binding: z.unknown(), artifact: z.unknown(), floors: z.unknown(), expiresAt: z.number() }), signature: z.string() });
async function readSealed<T>(output: unknown, key: Key, kind: string, tenant: string, schema: z.ZodType<T>) {
  const data = b64decode(outputArtifact.parse(output).artifact);
  const header = { format: 7, kind, tenant, recipient: key.pin.kid };
  const envelope = value(parseV7Wire(z.strictObject({ header: z.unknown(), enc: z.string(), wrappedKey: z.string() }), data));
  expect(envelope.header).toEqual(header);
  const opened = await openV7DataKey(key, preimage(kind, tenant, key.pin.kid), v7CanonicalBytes(header), envelope);
  if (opened === undefined) throw new Error('Expected sealed role output');
  try {
    return value(parseV7Wire(schema, opened));
  } finally {
    opened.fill(0);
  }
}

const verifyWiped = (buffers: Uint8Array[]) => {
  expect(buffers.length).toBeGreaterThan(0);
  expect(buffers.every((bytes) => bytes.every((byte) => byte === 0))).toBe(true);
};

async function checkStored(valueBytes: Uint8Array, f: Fixture, recipient: Key, index: 0 | 1) {
  const rec = value(parseV7StoredVersion(valueBytes));
  expect(rec.body.header).toEqual(f.resource);
  expect(validateSignature(f.members[ownerRole].signing, v7SigningBytes(rec.body), rec.signature)).toBe(true);
  const aad = v7HeaderBytes(rec.body.header);
  const key = await openV7DataKey(recipient, v7RecipientInfo(f.tenant, recipient.pin.kid), aad, rec.body.recipients[index]);
  if (!key) throw new Error('Expected recipient-wrapped data key');
  try {
    const ciphertext = b64decode(rec.body.sealedValue);
    const nonce = b64decode(rec.body.nonce);
    const cipher = createDecipheriv('aes-256-gcm', key, nonce).setAAD(aad).setAuthTag(ciphertext.subarray(-16));
    expect(Buffer.concat([cipher.update(ciphertext.subarray(0, -16)), cipher.final()]).toString()).toBe('synthetic-attended-input');
  } finally {
    key.fill(0);
  }
  return rec;
}

classifyInstalledRole();

function classifyInstalledRole() {
  describe('attended installed role state machine, synthetic native port only', () => {
    it('authenticates each role and proves two independent keys with one-use context across restart', async () => {
      const f = fixture();
      for (const role of roleNames) {
        const first = f.install(role);
        const restarted = f.install(role);
        for (const installation of [first, restarted]) {
          expect(await run(installation, enroll)).toEqual({ ok: true, value: { status: 'enrolled' } });
          expect(installation.trace.filter(({ operation }) => operation === 'sign').map(({ scope }) => scope.purpose)).toEqual([roleKeys[role][0]]);
          expect(installation.trace.filter(({ operation }) => operation === 'open').map(({ scope }) => scope.purpose)).toEqual([roleKeys[role][1]]);
          expect(installation.trace.every(({ operation }) => operation !== 'create')).toBe(true);
          verifyWiped(installation.opened);
          expect(installation.signedInputs.map(decode)).toEqual([expect.stringContaining(installation.local.signing.pin.spki)]);
          expect(installation.signedInputs.map(decode)).toEqual([expect.stringContaining(installation.local.recipient.pin.spki)]);
          expect(installation.signedInputs.map(decode)).toEqual([expect.stringContaining(f.tenant)]);
        }
        expect(first.signedInputs).not.toEqual(restarted.signedInputs);
      }
    });

    it('prepares two scoped keys only with an independent provisioning grant, returning a sealed signed offer', async () => {
      const f = fixture();
      const member = f.members[executorRole];
      member.seat.keys = null;
      const unprovisioned = f.install(executorRole);
      await expectRefused(unprovisioned);
      const prepared = value(await run(unprovisioned, { command: 'prepare' }));
      const payload = await readSealed(prepared, member.enrollmentRecipient, 'installed-enrollment-offer', f.tenant, offer);
      expect(payload.proof.signing).toEqual(member.signing.pin);
      expect(payload.proof.recipient).toEqual(member.recipient.pin);
      expect(payload.proof.expiresAt).toBe(now + 60_000);
      expect(validateSignature(member.signing, preimage('installed-possession', f.tenant, payload.proof), payload.signature)).toBe(true);
      expect(JSON.stringify(prepared)).not.toContain(member.recipient.pin.id);
      expect(unprovisioned.trace.filter(({ operation }) => operation === 'create').map(({ scope }) => scope.purpose)).toEqual(roleKeys[executorRole]);
      verifyWiped(unprovisioned.opened);
      expect(await run(unprovisioned, { command: 'prepare' })).toEqual({ ok: false, error: 'stopped' });
      expect(unprovisioned.slots.size).toBe(2);
      member.seat.keys = { signing: member.signing.pin, recipient: member.recipient.pin };
      const admitted = f.install(executorRole);
      await expectRefused(admitted, { command: 'prepare' });
      expect(await run(admitted, enroll)).toEqual({ ok: true, value: { status: 'enrolled' } });
    });

    it('seals bounded mutable input to only executor and offline recovery and wipes it without raw output', async () => {
      const f = fixture();
      const keyholder = f.install(ownerRole);
      const output = value(await run(keyholder, { command: 'seal-static', header: f.resource }));
      const bytes = b64decode(outputArtifact.parse(output).artifact);
      expect(JSON.stringify(output)).not.toContain('synthetic-attended-input');
      expect(decode(bytes)).not.toContain('synthetic-attended-input');
      await checkStored(bytes, f, f.members[executorRole].recipient, 0);
      await checkStored(bytes, f, f.recovery, 1);
      verifyWiped(keyholder.capturedInputs);
      verifyWiped(keyholder.opened);
      const inspector = f.install(executorRole);
      expect(await run(inspector, { command: 'inspect-static', record: decode(bytes) })).toEqual({ ok: true, value: { status: 'verified' } });
      expect(inspector.trace.filter(({ operation }) => operation === 'open')).toHaveLength(1);
    });

    it('keeps canonical owner review and requester signing tied to exact audience, peer, identities and deadline', async () => {
      const f = fixture();
      const requester = f.install(agentRole);
      const submitted = value(await run(requester, { command: 'request', request: f.request }));
      const executor = f.members[executorRole];
      const intent = await readSealed(submitted, executor.recipient, 'installed-intent', f.tenant, signedData);
      expect(intent.body).toEqual(f.request);
      expect(validateSignature(requester.local.signing, preimage('installed-intent', f.tenant, f.request), intent.signature)).toBe(true);
      const owner = f.install(ownerRole);
      const review = f.review(f.request);
      const result = value(await run(owner, { command: 'review', review }));
      const display = { ...f.request, review: digest(preimage('installed-review', f.tenant, review.body)) };
      expect(owner.previews).toEqual([decode(v7CanonicalBytes(display))]);
      const approval = await readSealed(result, executor.recipient, 'installed-decision', f.tenant, signedData);
      expect(approval.body).toEqual({ ...display, choice: 'approve', decidedAt: now });
      expect(validateSignature(owner.local.signing, preimage('installed-decision', f.tenant, approval.body), approval.signature)).toBe(true);
      expect(JSON.stringify(result)).not.toContain(f.effect.origin);
    });

    it('rejects unknown, redirected-shaped, A1 and recovery commands and noncanonical input before inspecting hardware', async () => {
      const f = fixture();
      const seat = f.install(ownerRole);
      for (const command of [
        { command: 'trial-extract' }, { command: 'export-to-file' }, { command: 'fixture-enroll' }, { command: 'recover' },
        { command: 'enroll', bearer: 'copy' }, { command: 'enroll', handle: seat.local.signing.pin.id },
        { command: 'seal-static', header: f.resource, stdin: 'synthetic-secret' },
        { command: 'seal-static', header: f.resource, clipboard: 'synthetic-secret' },
        { command: 'seal-static', header: f.resource, environment: 'synthetic-secret' },
        { command: 'seal-static', header: f.resource, argv: 'synthetic-secret' },
        { command: 'seal-static', header: { ...f.resource, version: 2 } },
        { command: 'legacy-a1-update' }, { command: 'owner-seed' },
      ]) await expectRefused(seat, command);
      for (const malformed of [null, '{}', new Uint8Array(v7MaxWireBytes + 1), Buffer.from('{"command":"enroll", "command":"enroll"}'), Buffer.from('{ "command":"enroll"}')]) {
        expect(await runV7InstalledRole(malformed, seat.hardware)).toEqual({ ok: false, error: 'refused' });
      }
      expect(seat.trace).toEqual([]);
    });

    it('refuses cross-principal signing, review, read and updates before private operations', async () => {
      const f = fixture();
      const owner = f.install(ownerRole);
      const agent = f.install(agentRole);
      const executor = f.install(executorRole);
      const stored = value(await run(owner, { command: 'seal-static', header: f.resource }));
      const bytes = b64decode(outputArtifact.parse(stored).artifact);
      const parsed = value(parseV7StoredVersion(bytes));
      await expectRefused(agent, { command: 'seal-static', header: f.resource });
      await expectRefused(agent, { command: 'inspect-static', record: decode(bytes) });
      await expectRefused(executor, { command: 'request', request: f.request });
      await expectRefused(executor, { command: 'review', review: f.review(f.request) });
      await expectRefused(executor, { command: 'inspect-static', record: '{"kind":"a1"}' });
      for (const mismatch of [
        { ...parsed.body, header: { ...f.resource, poolId: randomUUID() } },
        { ...parsed.body, signerKid: agent.local.signing.pin.kid },
        { ...parsed.body, recipients: [{ ...parsed.body.recipients[0], kid: agent.local.recipient.pin.kid }, parsed.body.recipients[1]] as const },
        { ...parsed.body, recipients: [parsed.body.recipients[0], { ...parsed.body.recipients[1], kid: agent.local.recipient.pin.kid }] as const },
      ]) {
        const body = { ...mismatch, recipients: [mismatch.recipients[0], mismatch.recipients[1]] } satisfies typeof parsed.body;
        const record = encodeV7StoredVersion({ ...parsed, body, signature: b64(signBytes(owner.local.signing.key, v7SigningBytes(body))) });
        await expectRefused(executor, { command: 'inspect-static', record: decode(record) });
      }
      const forgery = encodeV7StoredVersion({ ...parsed, signature: b64(signBytes(agent.local.signing.key, v7SigningBytes(parsed.body))) });
      await expectRefused(executor, { command: 'inspect-static', record: decode(forgery) });
    });

    it('refuses a correctly signed newer publisher release without a new independent exact approval', async () => {
      const f = fixture();
      const installed = f.install(ownerRole);
      const currentRelease = installed.releaseDoc.body;
      const updated = { ...currentRelease, artifact: { ...currentRelease.artifact, sequence: 11, module: randomDigest() } };
      installed.snapshot.admission = () => ({ ...installed.admission, release: signed(f.publisher, 'installed-release', f.tenant, updated) });
      await expectRefused(installed);
      const forged = f.install(ownerRole);
      const fakePublisher = makeKey();
      forged.snapshot.admission = () => ({ ...forged.admission, release: signed(fakePublisher, 'installed-release', f.tenant, forged.releaseDoc.body) });
      await expectRefused(forged);
    });

    it('rejects different trust roots, replayed checkpoints, unapproved issuers, copied targets and Linux sign-only', async () => {
      const f = fixture();
      const tamperers: Array<(seat: Seat) => void> = [
        (seat) => { seat.trust.root = makeKey().publicPin; },
        (seat) => { seat.trust.manifest = randomDigest(); },
        (seat) => { seat.trust.installationId = randomUUID(); },
        (seat) => { seat.checkpoint.epoch--; },
        (seat) => { seat.checkpoint.tenant = randomUUID(); },
        (seat) => { seat.checkpoint.manifest = randomDigest(); },
        (seat) => { seat.checkpoint.expiresAt = now; },
        (seat) => { seat.checkpoint.issuedAt = now + 1; },
        (seat) => { seat.checkpoint.clockFloor--; },
        (seat) => { seat.checkpoint.clockFloor = now + 1; },
        (seat) => { seat.snapshot.current = () => signed(makeKey(), 'installed-checkpoint', f.tenant, seat.checkpoint); },
        (seat) => { seat.observed.binding = { ...seat.observed.binding, uid: 699 }; },
        (seat) => { seat.observed.binding = { ...seat.observed.binding, deviceId: randomUUID() }; },
        (seat) => { seat.observed.artifact = { ...seat.observed.artifact, host: randomDigest() }; },
        (seat) => { seat.observed.artifact = { ...seat.observed.artifact, bridge: randomDigest() }; },
        (seat) => { seat.observed.role = agentRole; },
        (seat) => { seat.snapshot.observed = () => ({ ...seat.observed, artifact: { ...seat.observed.artifact, platform: 'linux-tpm-sign-only' } }); },
        (seat) => { seat.snapshot.admission = () => ({ ...seat.admission, certificate: signed(makeKey(), 'installed-certificate', f.tenant, seat.certDoc.body) }); },
        (seat) => { seat.snapshot.admission = () => ({ ...seat.admission, certificate: signed(seat.local.issuer, 'installed-certificate', f.tenant, { ...seat.certDoc.body, role: agentRole }) }); },
      ];
      for (const tamper of tamperers) {
        const seat = f.install(ownerRole);
        tamper(seat);
        await expectRefused(seat);
      }
    });

    it('refuses root-signed inventory that loses its issuer allowlist or reuses identities and keys', async () => {
      const cases: Array<(f: Fixture) => void> = [
        (f) => { f.manifest.issuers = f.manifest.issuers.filter(({ role }) => role !== ownerRole); },
        (f) => { f.manifest.seats[agentRole].principal = f.manifest.seats[ownerRole].principal; },
        (f) => { f.manifest.recovery.disconnectedSeat = f.manifest.seats[ownerRole].principal; },
        (f) => { f.manifest.recovery.recipient = f.members[executorRole].recipient.publicPin; },
        (f) => { f.manifest.seats[ownerRole].keys = { signing: f.members[ownerRole].signing.pin,
          recipient: { ...f.members[ownerRole].recipient.pin, spki: f.members[agentRole].recipient.pin.spki } }; },
        (f) => { f.manifest.seats[ownerRole].keys = { signing: f.members[ownerRole].signing.pin,
          recipient: { ...f.members[ownerRole].recipient.pin, kid: randomDigest() } }; },
      ];
      for (const change of cases) {
        const f = fixture();
        change(f);
        await expectRefused(f.install(ownerRole));
      }
    });

    it('checks independent pair fingerprints and rejects lost, locked or downgraded custody before protected input', async () => {
      const f = fixture();
      const command = { command: 'seal-static', header: f.resource };
      const lost = f.install(ownerRole);
      lost.slots.clear();
      expect(await run(lost, command)).toEqual({ ok: false, error: 'stopped' });
      expect(lost.trace.map(({ operation }) => operation)).toEqual(['describe']);
      const locked = f.install(ownerRole);
      locked.setInspect(() => ({ ok: false, error: 'operation_refused' }));
      expect(await run(locked, command)).toEqual({ ok: false, error: 'stopped' });
      const downgraded = f.install(ownerRole);
      const nativeEvidence = z.strictObject({ ok: z.literal(true), value: z.looseObject({ id: z.string() }) });
      downgraded.setInspect((_operation, output) => {
        const found = nativeEvidence.parse(output).value;
        return { ok: true, value: { ...found, provenance: 'os-keystore-wrapped' } };
      });
      expect(await run(downgraded, command)).toEqual({ ok: false, error: 'stopped' });
      const mismatched = f.install(ownerRole);
      mismatched.setInspect((operation, output) => {
        if (operation.operation !== 'describe') return output;
        const found = nativeEvidence.parse(output).value;
        return { ok: true, value: { ...found, spki: f.members[agentRole].signing.pin.spki } };
      });
      expect(await run(mismatched, command)).toEqual({ ok: false, error: 'stopped' });
      const noPossession = f.install(ownerRole);
      noPossession.setInspect((operation, output) => operation.operation === 'open' ? { ok: true, value: new Uint8Array(32) } : output);
      expect(await run(noPossession, command)).toEqual({ ok: false, error: 'stopped' });
      expect(noPossession.signedInputs).toEqual([]);
      const wrongSigner = f.install(ownerRole);
      wrongSigner.setInspect((operation, output) => operation.operation === 'sign' ? { ok: true, value: signBytes(f.members[agentRole].signing.key, operation.bytes) } : output);
      expect(await run(wrongSigner, command)).toEqual({ ok: false, error: 'stopped' });
      for (const refused of [lost, locked, downgraded, mismatched, noPossession, wrongSigner]) expect(refused.capturedInputs).toEqual([]);
    });

    it('checks current authority again immediately before custody use and after input or review', async () => {
      const f = fixture();
      const wentStale = f.install(ownerRole);
      wentStale.snapshot.now = () => wentStale.trace.length > 0 ? now - 1 : now;
      expect(await run(wentStale, enroll)).toEqual({ ok: false, error: 'stopped' });
      expect(wentStale.trace.map(({ operation }) => operation)).toEqual(['describe']);
      const changed = f.install(ownerRole);
      changed.setInspect((_operation, output) => { changed.checkpoint.epoch++; return output; });
      expect(await run(changed, enroll)).toEqual({ ok: false, error: 'stopped' });
      expect(changed.trace).toHaveLength(1);
      const expiredInput = f.install(ownerRole);
      expiredInput.snapshot.now = () => expiredInput.capturedInputs.length ? now + 60_000 : now;
      expect(await run(expiredInput, { command: 'seal-static', header: f.resource })).toEqual({ ok: false, error: 'stopped' });
      verifyWiped(expiredInput.capturedInputs);
      expect(expiredInput.signedInputs).toHaveLength(1);
      const expiredReview = f.install(ownerRole);
      expiredReview.snapshot.now = () => expiredReview.previews.length ? f.request.expiresAt : now;
      expect(await run(expiredReview, { command: 'review', review: f.review(f.request) })).toEqual({ ok: false, error: 'stopped' });
      expect(expiredReview.signedInputs).toHaveLength(1);
      const sameRevision = f.install(ownerRole);
      sameRevision.setInspect((_operation, output) => { sameRevision.checkpoint.expiresAt++; return output; });
      expect(await run(sameRevision, enroll)).toEqual({ ok: false, error: 'stopped' });
    });

    it('rejects a wrong review signature or modified intent and wipes rejected input on all paths', async () => {
      const f = fixture();
      const wrongSignature = f.install(ownerRole);
      await expectRefused(wrongSignature, { command: 'review', review: signed(f.members[agentRole].signing, 'installed-review', f.tenant, f.review(f.request).body) });
      await expectRefused(wrongSignature, { command: 'review', review: f.review(f.request, f.members[executorRole].signing) });
      const mutated = f.install(agentRole);
      for (const request of [
        { ...f.request, tenant: randomUUID() }, { ...f.request, epoch: f.epoch + 1 },
        { ...f.request, resource: { ...f.resource, secretId: randomUUID() } },
        { ...f.request, effect: { ...f.effect, peer: randomDigest() } },
        { ...f.request, source: randomUUID() }, { ...f.request, audience: randomUUID() },
        { ...f.request, executor: randomUUID() }, { ...f.request, reviewer: randomUUID() },
        { ...f.request, issuedAt: now + 1 }, { ...f.request, expiresAt: now }, { ...f.request, expiresAt: now + 61_000 },
      ]) await expectRefused(mutated, { command: 'request', request });
      const cancelled = f.install(ownerRole);
      cancelled.setConfirmation(false);
      expect(await run(cancelled, { command: 'review', review: f.review(f.request) })).toEqual({ ok: false, error: 'stopped' });
      expect(cancelled.signedInputs).toHaveLength(1);
      for (const source of [new Uint8Array(), new Uint8Array(maxV7StaticValueBytes + 1).fill(85), new Uint8Array([32]), new Uint8Array([255])]) {
        const seat = f.install(ownerRole);
        seat.setInput(source);
        expect(await run(seat, { command: 'seal-static', header: f.resource })).toEqual({ ok: false, error: 'stopped' });
        verifyWiped(seat.capturedInputs);
      }
    });
  });
}
