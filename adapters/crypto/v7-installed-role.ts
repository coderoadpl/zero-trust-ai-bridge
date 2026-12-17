import { createCipheriv, createHash, createPublicKey, randomBytes, timingSafeEqual, verify, type KeyObject } from 'node:crypto';

import { z } from 'zod';

import { v7DriveSetupApprovalBytes, v7DriveSetupCurrent, v7DriveSetupFresh, v7DriveSetupReview } from '#core/contract/v7-drive-setup.ts';
import { parseV7OAuthRecord, v7OAuthGenerationMatches, v7OAuthSigningBytes, type V7OAuthGenerationAuthority } from '#core/contract/v7-oauth.ts';
import {
  encodeV7StoredVersion, maxV7StaticValueBytes, parseV7StoredVersion, v7HeaderBytes, v7RecipientInfo, v7SigningBytes,
  v7StaticHeaderSchema, type V7StaticHeader, type V7StoredVersion,
} from '#core/contract/v7-record.ts';
import { parseV7Wire, v7Base64url, v7CanonicalBytes, v7DigestSchema, v7MaxWireBytes, v7Protocol } from '#core/contract/v7-wire.ts';
import { uuidSchema } from '#core/domain/primitives.ts';
import { err, ok, type Result } from '#core/domain/result.ts';

import { sealV7DataKey } from './v7-hpke.ts';
import { createMacosV7KeyStore, type SecureEnclaveProvider } from './v7-key-store/macos/backend.ts';
import type { V7HandlePurpose, V7HpkePurpose, V7KeyHandle, V7KeyScope, V7SigningPurpose } from './v7-key-store/port.ts';

const roles = z.enum(['owner-signer-reviewer', 'requester', 'outbound-executor']);
const profiles = Object.freeze({
  'owner-signer-reviewer': { signing: 'owner-signing', recipient: 'owner-review' },
  requester: { signing: 'agent-signing', recipient: 'agent-reply' },
  'outbound-executor': { signing: 'executor-signing', recipient: 'executor-recipient' },
} as const);
const time = z.int().positive();
const validity = { issuedAt: time, expiresAt: time };
const digest = v7DigestSchema;
const signature = v7Base64url(64);
const bytes = z.instanceof(Uint8Array);
const wire = bytes.refine((value) => value.byteLength <= v7MaxWireBytes);
const publicPin = z.strictObject({ spki: v7Base64url(91), kid: digest });
const keyPin = publicPin.extend({ id: z.templateLiteral([uuidSchema, '.', digest]) });
const keyPair = z.strictObject({ signing: keyPin, recipient: keyPin });
const binding = z.strictObject({
  installationId: uuidSchema, deviceId: z.uuid().lowercase(), uid: z.int().positive().max(0xffff_fffe),
  accessGroup: z.string().max(128).regex(/^[A-Za-z0-9]+\.[A-Za-z0-9.-]+$/u),
});
const artifact = z.strictObject({
  platform: z.literal('macos-arm64'), abi: z.literal('ztab-v7-installed-role-1'),
  sequence: time, host: digest, bridge: digest, module: digest,
});
const seatContext = {
  role: roles, principal: uuidSchema, binding, artifact,
  floors: z.strictObject({ signing: z.literal('hardware-required'), recipient: z.literal('hardware-required') }),
};
const seat = z.strictObject({ ...seatContext, issuer: digest, keys: keyPair.nullable(), ...validity });
const issuer = z.strictObject({ role: roles, signing: publicPin, enrollmentRecipient: publicPin });
const authority = { tenant: uuidSchema, epoch: time };
const endpoint = z.strictObject({
  origin: z.string().max(253).regex(/^https:\/\/[a-z0-9][a-z0-9.-]*[a-z0-9]$/u),
  peer: digest, method: z.literal('GET'), path: z.literal('/api/'), projection: z.literal('bounded-status'),
});
const manifest = z.strictObject({
  ...authority, ...validity, publisher: publicPin,
  seats: z.strictObject({ 'owner-signer-reviewer': seat, requester: seat, 'outbound-executor': seat }),
  issuers: z.array(issuer).min(1).max(3),
  recovery: z.strictObject({ disconnectedSeat: uuidSchema, recipient: publicPin }),
  resource: v7StaticHeaderSchema, effect: endpoint,
});
const certificate = z.strictObject({ ...authority, ...seat.shape });
const release = z.strictObject({ ...seatContext, tenant: uuidSchema });
const signed = <T>(body: z.ZodType<T>) => z.strictObject({ body, signature });
const admissionSchema = z.strictObject({ manifest: signed(manifest), certificate: signed(certificate), release: signed(release) });
const checkpoint = z.strictObject({ ...authority, ...validity, manifest: digest, clockFloor: time });
const trustSchema = z.strictObject({ ...authority, root: publicPin, manifest: digest, checkpoint: digest, role: roles, installationId: uuidSchema, clockFloor: time });
const hostSchema = z.strictObject({ role: roles, artifact, binding });
const snapshotSchema = z.strictObject({ trust: wire, admission: wire, current: wire, observed: hostSchema, now: time });
const request = z.strictObject({
  ...authority, ...validity, source: uuidSchema, reviewer: uuidSchema, executor: uuidSchema, audience: uuidSchema,
  nonce: digest, resource: v7StaticHeaderSchema, effect: endpoint,
});
const reviewSchema = z.strictObject({ request, intentSignature: signature });
const commandSchema = z.discriminatedUnion('command', [
  z.strictObject({ command: z.literal('enroll') }),
  z.strictObject({ command: z.literal('prepare') }),
  z.strictObject({ command: z.literal('seal-static'), header: v7StaticHeaderSchema }),
  z.strictObject({ command: z.literal('inspect-static'), record: z.string().max(v7MaxWireBytes) }),
  z.strictObject({ command: z.literal('request'), request }),
  z.strictObject({ command: z.literal('review'), review: signed(reviewSchema) }),
]);

type PublicPin = z.infer<typeof publicPin>;
type Seat = z.infer<typeof seat>;
type Snapshot = z.infer<typeof snapshotSchema>;
type Command = z.infer<typeof commandSchema>;
type Request = z.infer<typeof request>;
type Trust = z.infer<typeof trustSchema>;
type Checkpoint = z.infer<typeof checkpoint>;
type Authority = ReturnType<typeof resolveAuthority>;
type KeyStore = ReturnType<typeof createMacosV7KeyStore>;
type Pair = { signing: V7KeyHandle<V7SigningPurpose>; recipient: V7KeyHandle<V7HpkePurpose> };
type Failure = 'refused' | 'stopped';
type Output = { status: 'enrolled' | 'verified' } | { status: 'sealed'; artifact: string };

export type V7MacosProvider = SecureEnclaveProvider & Readonly<{
  snapshot(): unknown;
  readProtectedInput(maximum: number, deadline: number): unknown;
  confirmReview(canonical: Uint8Array, deadline: number): unknown;
}>;

const preimage = (kind: string, tenant: string, body: unknown) => v7CanonicalBytes([v7Protocol, kind, tenant, body]);
const hash = (value: Uint8Array) => createHash('sha256').update(value).digest('base64url');
const encoded = (value: Uint8Array) => Buffer.from(value.buffer, value.byteOffset, value.byteLength).toString('base64url');
const equal = (left: unknown, right: unknown) => encoded(v7CanonicalBytes(left)) === encoded(v7CanonicalBytes(right));
const fresh = ({ issuedAt, expiresAt }: { issuedAt: number; expiresAt: number }, now: number) => issuedAt <= now && now < expiresAt;
const refused = () => err('refused' as const);
const stopped = () => err('stopped' as const);

function requireValue<T>(result: Result<T, unknown>): T {
  if (!result.ok) throw new Error('Pilot boundary refused');
  return result.value;
}

function requireThat(condition: unknown): asserts condition {
  if (!condition) throw new Error('Pilot boundary refused');
}

const parse = <T>(schema: z.ZodType<T>, value: Uint8Array) => requireValue(parseV7Wire(schema, value));
const readPublic = ({ spki, kid }: PublicPin) => {
  const der = Buffer.from(spki, 'base64url');
  const key = createPublicKey({ key: der, format: 'der', type: 'spki' });
  requireThat(key.asymmetricKeyDetails?.namedCurve === 'prime256v1' && key.export({ type: 'spki', format: 'der' }).equals(der) && hash(der) === kid);
  return key;
};
const verifyBytes = (key: KeyObject, payload: Uint8Array, sig: Uint8Array) =>
  verify('sha256', payload, { key, dsaEncoding: 'ieee-p1363' }, sig);
const authentic = (key: KeyObject, kind: string, tenant: string, record: { body: unknown; signature: string }) =>
  verifyBytes(key, preimage(kind, tenant, record.body), Buffer.from(record.signature, 'base64url'));

const validateInventory = (body: z.infer<typeof manifest>, root: PublicPin, now: number) => {
  const seats = Object.entries(body.seats);
  const principals = seats.map(([, member]) => member.principal);
  requireThat(new Set([...principals, body.recovery.disconnectedSeat]).size === 4);
  requireThat(new Set(seats.map(([, member]) => member.binding.installationId)).size === 3);
  requireThat(new Set(seats.map(([, member]) => `${member.binding.deviceId}/${member.binding.uid}`)).size === 3);
  requireThat(new Set(seats.map(([, member]) => member.binding.accessGroup)).size === 3);
  const keys = [root, body.publisher, body.recovery.recipient];
  for (const grant of body.issuers) keys.push(grant.signing, grant.enrollmentRecipient);
  for (const [role, member] of seats) {
    requireThat(member.role === role && fresh(member, now));
    requireThat(body.issuers.some((grant) => grant.role === member.role && grant.signing.kid === member.issuer));
    if (member.keys !== null) {
      for (const pin of [member.keys.signing, member.keys.recipient]) {
        requireThat(pin.id.endsWith(`.${pin.kid}`));
        keys.push(pin);
      }
    }
  }
  requireThat(new Set(keys.map(({ kid }) => kid)).size === keys.length);
  for (const pin of keys) readPublic(pin);
};

const checkCurrent = (current: Uint8Array, trust: Trust, root: KeyObject, now: number): Checkpoint => {
  const record = parse(signed(checkpoint), current);
  const body = record.body;
  requireThat(authentic(root, 'installed-checkpoint', trust.tenant, record));
  requireThat(body.tenant === trust.tenant && body.epoch === trust.epoch && body.manifest === trust.manifest);
  requireThat(body.clockFloor >= trust.clockFloor && now >= body.clockFloor && fresh(body, now) && body.expiresAt - body.issuedAt <= 24 * 60 * 60_000);
  requireThat(hash(preimage('installed-checkpoint', trust.tenant, body)) === trust.checkpoint);
  return body;
};

function resolveAuthority(snapshot: Snapshot) {
  const trust = parse(trustSchema, snapshot.trust);
  const root = readPublic(trust.root);
  const { manifest: document, certificate: cert, release: publisherRelease } = parse(admissionSchema, snapshot.admission);
  const { tenant, epoch } = trust;
  const body = document.body;
  const local = body.seats[trust.role];
  const { role, principal, binding: installed, artifact: build, floors } = local;
  requireThat(body.tenant === tenant && body.epoch === epoch && body.resource.tenantId === tenant && body.resource.writeEpoch === epoch);
  requireThat(fresh(body, snapshot.now) && authentic(root, 'installed-manifest', tenant, document));
  requireThat(hash(preimage('installed-manifest', tenant, body)) === trust.manifest);
  const current = checkCurrent(snapshot.current, trust, root, snapshot.now);
  validateInventory(body, trust.root, snapshot.now);
  const approvedIssuer = body.issuers.find((entry) => entry.role === role && entry.signing.kid === local.issuer);
  requireThat(approvedIssuer !== undefined);
  requireThat(equal(cert.body, { ...local, tenant, epoch }) && authentic(readPublic(approvedIssuer.signing), 'installed-certificate', tenant, cert));
  requireThat(equal(publisherRelease.body, { role, principal, binding: installed, artifact: build, floors, tenant }));
  requireThat(authentic(readPublic(body.publisher), 'installed-release', tenant, publisherRelease));
  requireThat(installed.installationId === trust.installationId);
  requireThat(equal(snapshot.observed, { role, binding: installed, artifact: build }));
  return { trust, root, body, local, approvedIssuer, current };
}

const activeKeys = (member: Seat) => {
  requireThat(member.keys !== null);
  return member.keys;
};

const checkRequest = ({ body }: Authority, intent: Request, now: number) => {
  const issuerSeat = body.seats.requester;
  const target = body.seats['outbound-executor'];
  const owner = body.seats['owner-signer-reviewer'];
  activeKeys(issuerSeat);
  activeKeys(target);
  activeKeys(owner);
  requireThat(intent.tenant === body.tenant && intent.epoch === body.epoch && equal(intent.resource, body.resource) && equal(intent.effect, body.effect));
  requireThat(intent.source === issuerSeat.principal && intent.audience === issuerSeat.principal && intent.executor === target.principal && intent.reviewer === owner.principal);
  requireThat(fresh(intent, now) && intent.expiresAt <= Math.min(body.expiresAt, issuerSeat.expiresAt, target.expiresAt, owner.expiresAt, intent.issuedAt + 60_000));
};

const checkStored = ({ body, local }: Authority, record: V7StoredVersion) => {
  const signer = activeKeys(body.seats['owner-signer-reviewer']).signing;
  const recipient = activeKeys(local).recipient;
  const { body: stored, signature: proof } = record;
  requireThat(equal(stored.header, body.resource) && stored.signerKid === signer.kid && stored.recipients[0].kid === recipient.kid &&
    stored.recipients[1].kid === body.recovery.recipient.kid && verifyBytes(readPublic(signer), v7SigningBytes(stored), Buffer.from(proof, 'base64url')));
};

function checkCommand(authority: Authority, command: Command, now: number) {
  const { body, local } = authority;
  if (command.command === 'prepare') {
    requireThat(local.keys === null);
    return;
  }
  activeKeys(local);
  switch (command.command) {
    case 'enroll': return;
    case 'seal-static':
      requireThat(local.role === 'owner-signer-reviewer' && equal(command.header, body.resource));
      activeKeys(body.seats['outbound-executor']);
      return;
    case 'inspect-static':
      requireThat(local.role === 'outbound-executor');
      checkStored(authority, requireValue(parseV7StoredVersion(Buffer.from(command.record, 'utf8'))));
      return;
    case 'request':
      requireThat(local.role === 'requester');
      checkRequest(authority, command.request, now);
      return;
    case 'review': {
      requireThat(local.role === 'owner-signer-reviewer');
      const intent = command.review.body;
      checkRequest(authority, intent.request, now);
      requireThat(authentic(readPublic(activeKeys(body.seats.requester).signing), 'installed-intent', body.tenant,
        { body: intent.request, signature: intent.intentSignature }));
      requireThat(authentic(readPublic(activeKeys(body.seats['outbound-executor']).signing), 'installed-review', body.tenant, command.review));
    }
  }
}

const choosePair = async (store: KeyStore, local: Seat, scopes: Scopes, live: () => number): Promise<Pair> => {
  const select = async <P extends V7HandlePurpose>(scope: V7KeyScope<P>, pin: z.infer<typeof keyPin> | undefined) => {
    live();
    const found = pin === undefined ? requireValue(await store.create(scope)) : requireValue(await store.describe(pin.id, scope));
    const { id, spki, kid } = found;
    requireThat(found.assurance === 'hardware-backed' && found.purpose === scope.purpose);
    if (pin !== undefined) requireThat(equal(pin, { id, spki, kid }));
    return found;
  };
  const signing = await select(scopes.signing, local.keys?.signing);
  const recipient = await select(scopes.recipient, local.keys?.recipient);
  requireThat(signing.kid !== recipient.kid);
  return { signing, recipient };
};

type Scopes = { signing: V7KeyScope<V7SigningPurpose>; recipient: V7KeyScope<V7HpkePurpose> };

const checkedSign = async (store: KeyStore, pair: Pair, scopes: Scopes, live: () => number, payload: Uint8Array) => {
  live();
  const signedBytes = requireValue(await store.sign(pair.signing.id, scopes.signing, payload));
  live();
  requireThat(verifyBytes(readPublic(pair.signing), payload, signedBytes));
  return encoded(signedBytes);
};

const provePair = async (store: KeyStore, pair: Pair, scopes: Scopes, live: () => number, local: Seat, deadline: number) => {
  const tenant = scopes.signing.tenantId;
  const nonce = encoded(randomBytes(32));
  const proof = {
    nonce, role: local.role, principal: local.principal, binding: local.binding, artifact: local.artifact, floors: local.floors,
    signing: { id: pair.signing.id, spki: pair.signing.spki, kid: pair.signing.kid },
    recipient: { id: pair.recipient.id, spki: pair.recipient.spki, kid: pair.recipient.kid },
    expiresAt: Math.min(live() + 60_000, deadline),
  };
  const checkDeadline = () => {
    const now = live();
    requireThat(now < proof.expiresAt);
    return now;
  };
  const secret = randomBytes(32);
  try {
    const aad = v7CanonicalBytes(proof);
    const info = preimage('installed-possession-recipient', tenant, pair.recipient.kid);
    const sealed = await sealV7DataKey(readPublic(pair.recipient), info, aad, secret);
    checkDeadline();
    const opened = requireValue(await store.open(pair.recipient.id, scopes.recipient, { ...sealed, aad, info }));
    try {
      requireThat(timingSafeEqual(opened, secret));
      const pop = await checkedSign(store, pair, scopes, checkDeadline, preimage('installed-possession', tenant, proof));
      return { proof, signature: pop };
    } finally {
      opened.fill(0);
    }
  } finally {
    secret.fill(0);
  }
};

const sealMessage = async (kind: string, tenant: string, recipient: PublicPin, payload: unknown) => {
  const header = { format: 7, kind, tenant, recipient: recipient.kid };
  const clear = v7CanonicalBytes(payload);
  try {
    const sealed = await sealV7DataKey(readPublic(recipient), preimage(kind, tenant, recipient.kid), v7CanonicalBytes(header), clear);
    return encoded(v7CanonicalBytes({ header, ...sealed }));
  } finally {
    clear.fill(0);
  }
};

const sealStatic = async (provider: V7MacosProvider, auth: Authority, header: V7StaticHeader,
  live: () => number, deadline: number, signer: (payload: Uint8Array) => Promise<string>) => {
  const executor = activeKeys(auth.body.seats['outbound-executor']).recipient;
  const recovery = auth.body.recovery.recipient;
  const size = maxV7StaticValueBytes;
  const key = randomBytes(32);
  let clear: Uint8Array | undefined;
  try {
    clear = bytes.parse(provider.readProtectedInput(size, deadline));
    requireThat(live() < deadline);
    requireThat(clear.byteLength > 0 && clear.byteLength <= size && clear.every((byte) => byte > 32 && byte < 127));
    const nonce = randomBytes(12);
    const aad = v7HeaderBytes(header);
    const cipher = createCipheriv('aes-256-gcm', key, nonce).setAAD(aad);
    const ciphertext = Buffer.concat([cipher.update(clear), cipher.final(), cipher.getAuthTag()]);
    const wrap = async <P extends 'executor-recipient' | 'recovery-recipient'>(purpose: P, recipient: PublicPin) => ({
      purpose, kid: recipient.kid, ...await sealV7DataKey(readPublic(recipient), v7RecipientInfo(header.tenantId, recipient.kid), aad, key),
    });
    const body: V7StoredVersion['body'] = {
      header, signerKid: activeKeys(auth.local).signing.kid, nonce: encoded(nonce), sealedValue: encoded(ciphertext),
      recipients: [await wrap('executor-recipient', executor), await wrap('recovery-recipient', recovery)],
    };
    const proof = await signer(v7SigningBytes(body));
    return encoded(encodeV7StoredVersion({ format: 7, kind: 'stored-version', body, signature: proof }));
  } finally {
    clear?.fill(0);
    key.fill(0);
  }
};

function keepCurrent(provider: V7MacosProvider, initial: Snapshot, auth: Authority, check: (now: number) => void) {
  let last = initial.now;
  const pins = hash(initial.trust);
  const candidate = hash(initial.admission);
  return () => {
    const snapshot = snapshotSchema.parse(provider.snapshot());
    requireThat(snapshot.now >= last && hash(snapshot.trust) === pins && hash(snapshot.admission) === candidate && equal(snapshot.observed, initial.observed));
    checkCurrent(snapshot.current, auth.trust, auth.root, snapshot.now);
    requireThat(fresh(auth.body, snapshot.now) && fresh(auth.local, snapshot.now));
    check(snapshot.now);
    last = snapshot.now;
    return last;
  };
}

async function openInstalledSeat(provider: V7MacosProvider, initial: Snapshot, auth: Authority, check: (now: number) => void) {
  const { local, body } = auth;
  const profile = profiles[local.role];
  const scopes: Scopes = {
    signing: { tenantId: body.tenant, purpose: profile.signing, floor: local.floors.signing },
    recipient: { tenantId: body.tenant, purpose: profile.recipient, floor: local.floors.recipient },
  };
  const deadline = Math.min(local.expiresAt, body.expiresAt, auth.current.expiresAt, initial.now + 60_000);
  const refresh = keepCurrent(provider, initial, auth, check);
  const live = () => {
    const now = refresh();
    requireThat(now < deadline);
    return now;
  };
  const store = createMacosV7KeyStore(local.binding, {
    perform: (operation) => {
      live();
      return provider.perform(operation);
    },
  });
  const pair = await choosePair(store, local, scopes, live);
  const possession = await provePair(store, pair, scopes, live, local, deadline);
  return { deadline, live, possession, sign: (payload: Uint8Array) => checkedSign(store, pair, scopes, live, payload) };
}

type OAuthSeat = {
  authority: V7OAuthGenerationAuthority;
  ownerPrincipal: string;
  ownerInstallation: string;
  executorKid: string;
  recoveryKid: string;
};

export async function prepareV7InstalledOwnerOAuth(provider: V7MacosProvider, pins: OAuthSeat, requireAttempt: () => void) {
  try {
    const expected = structuredClone(pins);
    const { authority, ownerPrincipal, ownerInstallation, executorKid, recoveryKid } = expected;
    const initial = snapshotSchema.parse(provider.snapshot());
    const auth = resolveAuthority(initial);
    const { body, local } = auth;
    const executor = body.seats['outbound-executor'];
    const executorKeys = activeKeys(executor);
    requireThat(local.role === 'owner-signer-reviewer' && local.principal === ownerPrincipal && local.binding.installationId === ownerInstallation);
    requireThat(body.tenant === authority.tenantId && body.resource.poolId === authority.poolId && body.epoch === authority.writer.epoch);
    requireThat(activeKeys(local).signing.kid === authority.ownerKid && executor.principal === authority.writer.executorId &&
      executorKeys.signing.kid === authority.writer.signingKid && executorKeys.recipient.kid === executorKid && body.recovery.recipient.kid === recoveryKid);
    const seat = await openInstalledSeat(provider, initial, auth, (now) => {
      requireAttempt();
      requireThat(fresh(executor, now));
    });
    const requireCurrent = () => { requireThat(seat.live() < seat.possession.proof.expiresAt); };
    requireCurrent();
    let used = false;
    const signGeneration = async (candidate: unknown) => {
      try {
        requireThat(!used);
        used = true;
        requireCurrent();
        const record = requireValue(parseV7OAuthRecord(v7CanonicalBytes({
          format: 7, kind: 'oauth-generation', body: candidate, signature: encoded(Buffer.alloc(64)),
        })));
        requireThat(record.kind === 'oauth-generation' && v7OAuthGenerationMatches(record.body, authority, expected));
        const canonical = v7OAuthSigningBytes(record);
        requireThat(provider.confirmReview(Uint8Array.from(canonical), seat.possession.proof.expiresAt) === true);
        requireCurrent();
        const signature = await seat.sign(canonical);
        requireCurrent();
        return ok({ ...record, signature });
      } catch {
        return stopped();
      }
    };
    return ok(Object.freeze({ requireCurrent, signGeneration }));
  } catch {
    return refused();
  }
}

export async function reviewV7InstalledDriveSetup(raw: unknown, provider: V7MacosProvider, readCurrent: () => unknown) {
  try {
    const review = parse(v7DriveSetupReview, wire.parse(raw));
    const { pins } = review;
    const initial = snapshotSchema.parse(provider.snapshot());
    const auth = resolveAuthority(initial);
    const { local, body } = auth;
    requireThat(local.role === 'owner-signer-reviewer');
    const executor = body.seats['outbound-executor'];
    const ownerKeys = activeKeys(local);
    const executorKeys = activeKeys(executor);
    requireThat(equal(pins.owner, {
      installationId: local.binding.installationId, principal: local.principal, signingKid: ownerKeys.signing.kid,
      result: { spki: ownerKeys.recipient.spki, kid: ownerKeys.recipient.kid },
    }));
    requireThat(equal(pins.executor, {
      installationId: executor.binding.installationId, principal: executor.principal, signingKid: executorKeys.signing.kid, recipientKid: executorKeys.recipient.kid,
    }));
    requireThat(equal([pins.tenantId, pins.poolId, pins.epoch], [body.tenant, body.resource.poolId, body.epoch]));
    let last = review.issuedAt;
    const check = (now: number) => {
      const current = v7DriveSetupCurrent.parse(readCurrent());
      requireThat(current.now >= last && equal(current.pins, pins));
      requireThat(v7DriveSetupFresh(review, current.now) && v7DriveSetupFresh(review, now) && fresh(executor, now));
      last = current.now;
    };
    check(initial.now);
    const seat = await openInstalledSeat(provider, initial, auth, check);
    const deadline = Math.min(review.expiresAt, seat.possession.proof.expiresAt);
    const approval = v7DriveSetupApprovalBytes(review);
    requireThat(seat.live() < deadline);
    if (provider.confirmReview(Uint8Array.from(approval), deadline) !== true) return stopped();
    requireThat(seat.live() < deadline);
    const signature = await seat.sign(approval);
    requireThat(seat.live() < deadline);
    return ok(v7CanonicalBytes({ format: 7, kind: 'drive-setup-decision', body: review, signature }));
  } catch {
    return refused();
  }
}

const sealed = (artifactBytes: string) => ok({ status: 'sealed' as const, artifact: artifactBytes });

export async function runV7InstalledRole(rawCommand: unknown, provider: V7MacosProvider): Promise<Result<Output, Failure>> {
  const input = wire.safeParse(rawCommand);
  if (!input.success) return refused();
  const parsed = parseV7Wire(commandSchema, input.data);
  if (!parsed.ok) return refused();
  const command = parsed.value;
  let prepared: { auth: Authority; initial: Snapshot };
  try {
    const initial = snapshotSchema.parse(provider.snapshot());
    const auth = resolveAuthority(initial);
    checkCommand(auth, command, initial.now);
    prepared = { initial, auth };
  } catch {
    return refused();
  }
  try {
    const { auth, initial } = prepared;
    const { body } = auth;
    const tenantId = body.tenant;
    const { deadline, live, possession, sign: signer } = await openInstalledSeat(provider, initial, auth, (now) => { checkCommand(auth, command, now); });
    switch (command.command) {
      case 'enroll': return ok({ status: 'enrolled' });
      case 'inspect-static': return ok({ status: 'verified' });
      case 'prepare': {
        const offer = await sealMessage('installed-enrollment-offer', tenantId, auth.approvedIssuer.enrollmentRecipient, possession);
        requireThat(live() < possession.proof.expiresAt);
        return sealed(offer);
      }
      case 'seal-static': {
        const inputDeadline = Math.min(live() + 60_000, deadline);
        return sealed(await sealStatic(provider, auth, command.header, live, inputDeadline, signer));
      }
      case 'request': {
        const kind = 'installed-intent';
        const requestBody = command.request;
        const sig = await signer(preimage(kind, tenantId, requestBody));
        const encrypted = await sealMessage(kind, tenantId, activeKeys(body.seats['outbound-executor']).recipient, { body: requestBody, signature: sig });
        live();
        return sealed(encrypted);
      }
      case 'review': {
        const decision = { review: hash(preimage('installed-review', tenantId, command.review.body)), ...command.review.body.request };
        live();
        requireThat(provider.confirmReview(v7CanonicalBytes(decision), Math.min(deadline, decision.expiresAt)) === true);
        const kind = 'installed-decision';
        const approval = { ...decision, choice: 'approve', decidedAt: live() };
        const sig = await signer(preimage(kind, tenantId, approval));
        const encrypted = await sealMessage(kind, tenantId, activeKeys(body.seats['outbound-executor']).recipient, { body: approval, signature: sig });
        live();
        return sealed(encrypted);
      }
    }
  } catch {
    return stopped();
  }
}
