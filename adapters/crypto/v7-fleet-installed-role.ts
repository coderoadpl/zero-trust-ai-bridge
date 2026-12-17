import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';

import { z } from 'zod';

import { v7FleetInstalledRole as schemas } from '#core/contract/v7-fleet-installed-role.ts';
import { v7FleetRosterHistorySchema } from '#core/contract/v7-fleet-roster.ts';
import { parseV7Wire, v7CanonicalBytes, v7Protocol } from '#core/contract/v7-wire.ts';
import { err, ok, type Result } from '#core/domain/result.ts';

import { v7Digest, v7PublicKey, v7SignedDigest, v7Verify } from './v7-credentials.ts';
import { sealV7DataKey } from './v7-hpke.ts';
import { createLinuxV7KeyStore, type LinuxTpmProvider } from './v7-key-store/linux/backend.ts';
import { createMacosV7KeyStore, type SecureEnclaveProvider } from './v7-key-store/macos/backend.ts';
import type { V7HandlePurpose, V7KeyHandle, V7KeyScope } from './v7-key-store/port.ts';

type Pins = z.infer<typeof schemas.pins>;
type Seat = z.infer<typeof schemas.certificate>['body'];
type Operation = z.infer<typeof schemas.operation>;
type Native = { platform: 'linux-x64'; keys: LinuxTpmProvider } | { platform: 'macos-arm64'; keys: SecureEnclaveProvider };
type Sources = Readonly<{
  native: Native;
  readHost(): unknown;
  readInstaller(): unknown;
  observeRoster(nonce: string): Promise<unknown>;
}>;

type SelectedRoster = { device: string; grant: string };
const profiles = {
  'outbound-executor': { signing: 'executor-signing', recipient: 'executor-recipient' },
  'device-requester': { signing: 'agent-signing', recipient: 'agent-reply' },
} as const;
const observation = z.strictObject({ history: z.instanceof(Uint8Array), current: z.instanceof(Uint8Array) });
const enrollment = z.strictObject({ certificate: z.instanceof(Uint8Array), release: z.instanceof(Uint8Array) });
const encode = (value: Uint8Array) => Buffer.from(value).toString('base64url');
const hash = (value: Uint8Array) => createHash('sha256').update(value).digest('base64url');
const equal = (left: unknown, right: unknown) => encode(v7CanonicalBytes(left)) === encode(v7CanonicalBytes(right));
const fresh = ({ issuedAt, expiresAt }: { issuedAt: number; expiresAt: number }, now: number) => issuedAt <= now && now < expiresAt;
const makeNonce = () => encode(randomBytes(32));
const refused = () => err('refused' as const);
const stopped = () => err('stopped' as const);

function requireThat(condition: unknown): asserts condition {
  if (!condition) throw new Error('Fleet role boundary refused');
}

const value = <T>(result: Result<T, unknown>) => {
  requireThat(result.ok);
  return result.value;
};
const decode = <T>(schema: z.ZodType<T>, bytes: Uint8Array) => value(parseV7Wire(schema, bytes));

function checkIsolation(pins: Pins, seat: Seat) {
  const { identity } = pins;
  const seats = [...Object.values(pins.reserved), { ...identity, uid: identity.binding.uid, keyFingerprints: [seat.signing.kid, seat.recipient.kid] }];
  requireThat(new Set(seats.map(({ principal }) => principal)).size === seats.length);
  requireThat(new Set(seats.map(({ installation }) => installation)).size === seats.length);
  requireThat(new Set(seats.map(({ uid }) => uid)).size === seats.length);
  const custody = seats.flatMap((entry) => Object.values(entry.custody));
  requireThat(new Set(custody).size === custody.length);
  const fingerprints = seats.flatMap((entry) => entry.keyFingerprints);
  requireThat(new Set(fingerprints).size === fingerprints.length);
  const independent = [pins.issuer, pins.publisher, pins.rosterOwner, pins.rosterWitness, seat.signing.spki, seat.recipient.spki];
  requireThat(new Set(independent).size === independent.length);
}

function checkEnrollment(pins: Pins, input: unknown, platform: Native['platform']) {
  const { certificate, release } = enrollment.parse(input);
  const cert = decode(schemas.certificate, certificate);
  const published = decode(schemas.release, release);
  const seat = cert.body;
  const { identity, artifact } = pins;
  const { tenant, installation, role, binding } = identity;
  requireThat(platform === binding.platform && artifact.platform === platform);
  requireThat(equal(seat.identity, identity) && equal(seat.artifact, artifact));
  checkIsolation(pins, seat);
  requireThat(seat.issuer === hash(Buffer.from(pins.issuer, 'base64url')) && v7Verify(cert, tenant, 'root-signing', pins.issuer));
  requireThat(equal(published.body, { tenant, installation, role, artifact }) && v7Verify(published, tenant, 'root-signing', pins.publisher));
  requireThat(seat.signing.purpose === profiles[role].signing && seat.recipient.purpose === profiles[role].recipient);
  for (const key of [seat.signing, seat.recipient]) {
    requireThat(key.kid === hash(Buffer.from(key.spki, 'base64url')));
    requireThat(binding.platform === 'linux-x64' ? key.id === key.kid : key.id.endsWith(`.${key.kid}`));
  }
  return seat;
}

function verifyRoster(pins: Pins, seat: Seat, sample: unknown, nonce: string, now: number, target?: string): SelectedRoster[] {
  const { identity, rosterOwner, rosterWitness } = pins;
  const { tenant, installation, principal, role } = identity;
  const { history, current } = observation.parse(sample);
  const { issued, successor } = decode(v7FleetRosterHistorySchema, history);
  const proof = decode(schemas.current, current);
  const { issuance, possession, grants } = issued.body;
  const { scope, owner, executor, devices } = issuance;
  requireThat(scope.tenant === tenant && owner === rosterOwner && fresh(issuance, now));
  requireThat(v7Verify(issued, tenant, 'owner-signing', rosterOwner));
  const head = v7SignedDigest(successor ?? issued);
  const epoch = executor.epoch + ((successor?.body.revision ?? issued.body.revision) - 1);
  requireThat(seat.roster === head && seat.epoch === epoch);
  requireThat(proof.body.tenant === tenant && proof.body.installation === installation && proof.body.nonce === nonce &&
    proof.body.head === head && proof.body.epoch === epoch && fresh(proof.body, now) && proof.body.expiresAt - proof.body.issuedAt <= 5_000 &&
    v7Verify(proof, tenant, 'root-signing', rosterWitness));
  if (successor) {
    requireThat(successor.body.previous === v7SignedDigest(issued) && grants.includes(successor.body.carriedGrant) &&
      v7Verify(successor, tenant, 'owner-signing', rosterOwner));
  }
  const anchor = v7Digest('fleet-roster-issuance', issuance);
  const enrolled = ([[devices[0], possession[0], grants[0]], [devices[1], possession[1], grants[1]]] as const);
  const authorityKeys = [pins.issuer, pins.publisher, rosterWitness];
  requireThat(![executor.signing, executor.recipient, executor.writer, ...devices.flatMap((device) => [device.signing, device.audience])]
    .some((spki) => authorityKeys.includes(spki)));
  const eligible: SelectedRoster[] = [];
  if (role === 'outbound-executor') {
    requireThat(scope.installation === installation && executor.id === principal && executor.signing === seat.signing.spki && executor.recipient === seat.recipient.spki);
  }
  for (const [device, signature, grant] of enrolled) {
    requireThat(v7PublicKey(tenant, 'agent-reply', device.audience) !== undefined &&
      v7Verify({ format: 7, kind: 'fleet-device-enrollment', body: { anchor, device }, signature }, tenant, 'agent-signing', device.signing));
    if (successor && successor.body.carriedGrant !== grant) continue;
    if (target !== undefined && target !== device.id) continue;
    if (device.assurance !== 'hardware-required') continue;
    if (role === 'device-requester' && (device.id !== principal || device.namespace !== installation ||
      device.signing !== seat.signing.spki || device.audience !== seat.recipient.spki)) continue;
    eligible.push({ device: device.id, grant });
  }
  requireThat(eligible.length > 0);
  return eligible;
}

function createGuard(pins: Pins, seat: Seat, sources: Sources) {
  let last = 0;
  function readLocal() {
    const host = schemas.host.parse(sources.readHost());
    const installer = schemas.installer.parse(sources.readInstaller());
    requireThat(equal(host.identity, pins.identity) && host.now >= last && fresh(seat, host.now));
    requireThat(installer.installation === pins.identity.installation && equal(installer.approved, pins.artifact) && equal(installer.running, pins.artifact));
    last = host.now;
    return last;
  }
  const withCurrent = async <T>(device: string | undefined, use: (members: SelectedRoster[]) => T) => {
    readLocal();
    const nonce = makeNonce();
    const current = await sources.observeRoster(nonce);
    return use(verifyRoster(pins, seat, current, nonce, readLocal(), device));
  };
  return { withCurrent, read: (device?: string) => withCurrent(device, (members) => members) };
}

function checkHandle<P extends V7HandlePurpose>(found: Result<V7KeyHandle<P>, unknown>, expected: { id: string; kid: string; spki: string; purpose: P }) {
  const { id, kid, spki, purpose, assurance } = value(found);
  requireThat(assurance === 'hardware-backed' && equal({ id, kid, spki, purpose }, expected));
}

function openMacRole(pins: Pins, seat: Seat, native: SecureEnclaveProvider, guard: ReturnType<typeof createGuard>) {
  const { identity } = pins;
  const { binding, tenant, installation, role } = identity;
  requireThat(binding.platform === 'macos-arm64');
  const scope = <P extends V7HandlePurpose>(purpose: P): V7KeyScope<P> => ({ tenantId: tenant, purpose, floor: seat.floor });
  const signing = scope(seat.signing.purpose);
  const recipient = scope(seat.recipient.purpose);
  const recipientPublic = v7PublicKey(tenant, recipient.purpose, seat.recipient.spki);
  requireThat(recipientPublic !== undefined);
  const seatId = v7Digest('fleet-role-certificate', seat);
  const prove = async (operation?: Operation) => {
    const selected = await guard.read(operation?.device);
    const store = createMacosV7KeyStore({ installationId: installation, deviceId: binding.deviceId, uid: binding.uid, accessGroup: binding.accessGroup }, {
      perform: (request) => guard.withCurrent(operation?.device, () => native.perform(request)),
    });
    checkHandle(await store.describe(seat.signing.id, signing), seat.signing);
    checkHandle(await store.describe(seat.recipient.id, recipient), seat.recipient);
    const statement = { seat: seatId, tenant, installation, role, roster: seat.roster, epoch: seat.epoch,
      device: operation?.device ?? null, grant: selected.find((member) => member.device === operation?.device)?.grant ?? null,
      commitment: operation?.commitment ?? null, nonce: makeNonce() };
    const info = v7CanonicalBytes([v7Protocol, 'fleet-role-recipient-possession', tenant, seat.recipient.kid]);
    const aad = v7CanonicalBytes(statement);
    const challenge = randomBytes(32);
    try {
      const sealed = await sealV7DataKey(recipientPublic.publicKey, info, aad, challenge);
      const opened = value(await store.open(seat.recipient.id, recipient, { ...sealed, aad, info }));
      try {
        requireThat(timingSafeEqual(opened, challenge));
      } finally {
        opened.fill(0);
      }
    } finally {
      challenge.fill(0);
    }
    const kind = operation === undefined ? 'fleet-role-startup-possession' : 'fleet-role-operation';
    const signature = value(await store.sign(seat.signing.id, signing, v7CanonicalBytes([v7Protocol, kind, tenant, statement])));
    return guard.withCurrent(operation?.device, () => ({ format: 7 as const, kind, body: statement, signature: encode(signature) }));
  };
  return prove;
}

export async function startV7FleetInstalledRole(rawPins: unknown, rawEnrollment: unknown, sources: Sources) {
  const pins = schemas.pins.safeParse(rawPins);
  if (!pins.success) return refused();
  let seat: Seat;
  const { native } = sources;
  const { binding, installation, tenant, role } = pins.data.identity;
  try {
    seat = checkEnrollment(pins.data, rawEnrollment, native.platform);
  } catch {
    return refused();
  }
  try {
    const guard = createGuard(pins.data, seat, sources);
    if (native.platform === 'linux-x64') {
      requireThat(binding.platform === 'linux-x64');
      const store = createLinuxV7KeyStore({ installationId: installation, deviceId: binding.deviceId, effectiveUid: binding.uid }, native.keys);
      const found = await guard.withCurrent(undefined, () => store.describe(seat.signing.id,
        { tenantId: tenant, purpose: seat.signing.purpose, floor: seat.floor }));
      checkHandle(found, seat.signing);
      return err('recipient-unavailable' as const);
    }
    const prove = openMacRole(pins.data, seat, native.keys, guard);
    await prove();
    let state: 'ready' | 'busy' | 'stopped' = 'ready';
    return ok(Object.freeze({
      async attest(rawOperation: unknown) {
        const input = schemas.operation.safeParse(rawOperation);
        if (!input.success || input.data.role !== role || state === 'busy') return refused();
        if (state === 'stopped') return stopped();
        state = 'busy';
        try {
          const signed = await prove(input.data);
          state = 'ready';
          return ok(signed);
        } catch {
          state = 'stopped';
          return stopped();
        }
      },
    }));
  } catch {
    return stopped();
  }
}
