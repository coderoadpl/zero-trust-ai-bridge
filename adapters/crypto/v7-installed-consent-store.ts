import { createCipheriv, createHash, createPublicKey, randomBytes, randomUUID, verify, type KeyObject } from 'node:crypto';

import { z } from 'zod';

import {
  parseV7OAuthRecord, v7OAuthDigestBytes, v7OAuthGenerationMatches, v7OAuthMaterialAad, v7OAuthMaterialHead,
  v7OAuthRecipientInfo, v7OAuthSigningBytes, type V7OAuthGeneration, type V7OAuthGenerationAuthority, type V7OAuthResult,
} from '#core/contract/v7-oauth.ts';
import { parseV7Wire, v7Base64url, v7CanonicalBytes, v7DigestSchema, v7MaxWireBytes, v7Protocol } from '#core/contract/v7-wire.ts';
import { uuidSchema } from '#core/domain/primitives.ts';
import { err, ok, type Result } from '#core/domain/result.ts';

import { sealV7DataKey } from './v7-hpke.ts';
import { prepareV7InstalledOwnerOAuth, type V7MacosProvider } from './v7-installed-role.ts';
import { isV7FileError, readV7Bytes, replaceV7Bytes, withV7Lock, type V7HeldDirectory } from './v7-local-store.ts';

const digest = v7DigestSchema;
const visible = z.string().min(1).max(256).regex(/^[!-~]+$/u);
const publicPin = z.strictObject({ spki: v7Base64url(91), kid: digest });
const coordinates = z.strictObject({ tenantId: uuidSchema, familyId: uuidSchema, configuration: digest });
const authority = coordinates.omit({ configuration: true }).extend({
  poolId: uuidSchema, generationId: uuidSchema, provider: z.literal('google'), issuer: z.literal('https://accounts.google.com'),
  tokenEndpoint: z.literal('https://oauth2.googleapis.com/token'), clientId: visible, accountSubject: visible,
  scopes: z.tuple([z.literal('https://www.googleapis.com/auth/drive.file')]), audience: digest, ownerKid: digest,
  writer: z.strictObject({ executorId: uuidSchema, signingKid: digest, epoch: z.int().positive() }),
});
const pinsSchema = z.strictObject({
  authority, ownerPrincipal: uuidSchema, ownerInstallation: uuidSchema,
  owner: publicPin, executor: publicPin, recovery: publicPin, independent: publicPin, kit: publicPin, archive: publicPin,
});
const pending = z.strictObject({ kind: z.literal('pending'), attemptId: uuidSchema, deadline: z.number().positive() });
const current = z.strictObject({ kind: z.literal('current'), attemptId: uuidSchema, record: digest });
const pinState = z.discriminatedUnion('kind', [z.strictObject({ kind: z.literal('empty') }), pending, current]);
const localState = z.strictObject({ coordinate: coordinates, issuance: z.union([pending, current]), generation: z.unknown() });
const signed = <K extends string, S extends z.ZodType>(kind: K, body: S) => z.strictObject({
  format: z.literal(7), kind: z.literal(kind), body, signature: v7Base64url(64),
});
const pinProof = signed('oauth-issuance-pin', z.strictObject({ coordinate: coordinates, challenge: digest, state: pinState }));
const offlineKit = signed('oauth-issuance-kit', z.strictObject({ coordinate: coordinates, kitId: uuidSchema }));
const offlineArchive = signed('oauth-issuance-archive', z.strictObject({ kit: digest, issuance: current, generation: z.unknown() }));
const isolated = z.strictObject({ isolated: z.literal(true), ingressOff: z.literal(true), workersOff: z.literal(true) });
const bytes = z.instanceof(Uint8Array);
const stateFile = 'oauth-issuance.json';
const invalid = () => err('invalid' as const);
const suspended = () => err('suspended' as const);
const empty = { kind: 'empty' } as const;

type PinState = z.infer<typeof pinState>;
type Coordinate = z.infer<typeof coordinates>;
type LocalState = z.infer<typeof localState>;
type Pending = z.infer<typeof pending>;
type Current = z.infer<typeof current>;
type Pins = z.infer<typeof pinsSchema>;
type Attempt = { signal: AbortSignal; deadline: number };
type InstalledOwner = Success<Awaited<ReturnType<typeof prepareV7InstalledOwnerOAuth>>>;
type Success<R> = R extends { ok: true; value: infer T } ? T : never;
type PinAuthority = {
  readCurrent(coordinate: Coordinate, challenge: string): Promise<unknown>;
  compareAndSwap(input: { coordinate: Coordinate; expected: PinState; next: Pending | Current; requireLiveAtCommit: () => void }): Promise<unknown>;
};
type Boundaries = {
  pin: PinAuthority;
  confirmIsolatedRestore(): unknown;
};

const encode = (value: Uint8Array) => Buffer.from(value.buffer, value.byteOffset, value.byteLength).toString('base64url');
const hash = (value: Uint8Array) => createHash('sha256').update(value).digest('base64url');
const equal = (a: unknown, b: unknown) => encode(v7CanonicalBytes(a)) === encode(v7CanonicalBytes(b));

function requireThat(condition: unknown): asserts condition {
  if (!condition) throw new Error('Installed OAuth issuance stopped');
}

function value<T>(outcome: Result<T, unknown>): T {
  requireThat(outcome.ok);
  return outcome.value;
}

const publicKey = (pin: z.infer<typeof publicPin>) => {
  const der = Buffer.from(pin.spki, 'base64url');
  const key = createPublicKey({ key: der, type: 'spki', format: 'der' });
  requireThat(key.asymmetricKeyDetails?.namedCurve === 'prime256v1' && key.export({ type: 'spki', format: 'der' }).equals(der) && hash(der) === pin.kid);
  return key;
};
const authentic = (key: KeyObject, payload: Uint8Array, proof: string) =>
  verify('sha256', payload, { key, dsaEncoding: 'ieee-p1363' }, Buffer.from(proof, 'base64url'));
const readProof = <T>(schema: z.ZodType<{ kind: string; body: T; signature: string }>, raw: unknown, key: KeyObject) => {
  const record = value(parseV7Wire(schema, bytes.parse(raw)));
  requireThat(authentic(key, v7CanonicalBytes([v7Protocol, record.kind, record.body]), record.signature));
  return record.body;
};

const recipients = (pins: Pins) => ({ executorKid: pins.executor.kid, recoveryKid: pins.recovery.kid });
const inspectGeneration = (generation: unknown, pins: Pins, signer: KeyObject) => {
  const wire = v7CanonicalBytes(generation);
  const parsed = value(parseV7OAuthRecord(wire));
  requireThat(parsed.kind === 'oauth-generation' && v7OAuthGenerationMatches(parsed.body, pins.authority, recipients(pins)));
  requireThat(authentic(signer, v7OAuthSigningBytes(parsed), parsed.signature));
  return { record: hash(wire), head: v7OAuthMaterialHead(parsed, hash(v7OAuthDigestBytes(parsed))) };
};

const readLocal = async (directory: V7HeldDirectory) => {
  const received = await readV7Bytes(`${directory}/${stateFile}`, v7MaxWireBytes, true).catch((failure: unknown) => {
    if (isV7FileError(failure, 'ENOENT')) return undefined;
    throw failure;
  });
  return received && value(parseV7Wire(localState, value(received)));
};

const publishLocal = async (directory: V7HeldDirectory, expected: LocalState | null, next: LocalState, requireLive: () => void) => {
  value(await replaceV7Bytes(directory, stateFile, v7CanonicalBytes(next), async () => {
    requireThat(equal((await readLocal(directory)) ?? null, expected));
    return ok(true);
  }, () => {
    requireLive();
    return ok(true);
  }));
  const confirmed = await readLocal(directory);
  requireThat(equal(confirmed ?? null, next));
  requireLive();
};

const sealGeneration = async (pins: Pins, clear: Uint8Array, requireLive: () => void): Promise<V7OAuthGeneration['body']> => {
  const header = { ...pins.authority, revision: 1, priorDigest: null } as const;
  const executor = { purpose: 'executor-recipient', kid: pins.executor.kid } as const;
  const recovery = { purpose: 'recovery-recipient', kid: pins.recovery.kid } as const;
  const context = { kind: 'oauth-generation', body: { ...header, material: { recipients: [executor, recovery] } } } satisfies Parameters<typeof v7OAuthMaterialAad>[0];
  const aad = v7OAuthMaterialAad(context);
  requireLive();
  const key = randomBytes(32);
  try {
    const nonce = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', key, nonce).setAAD(aad);
    const sealed = Buffer.concat([cipher.update(clear), cipher.final(), cipher.getAuthTag()]);
    const executorWrap = await sealV7DataKey(publicKey(pins.executor), v7OAuthRecipientInfo(context, executor.kid), aad, key);
    requireLive();
    const recoveryWrap = await sealV7DataKey(publicKey(pins.recovery), v7OAuthRecipientInfo(context, recovery.kid), aad, key);
    return { ...header, material: { nonce: encode(nonce), sealedValue: encode(sealed),
      recipients: [{ ...executor, ...executorWrap }, { ...recovery, ...recoveryWrap }] } };
  } finally {
    key.fill(0);
  }
};

const requireAttempt = ({ signal, deadline }: Attempt) => {
  requireThat(!signal.aborted && performance.now() < deadline);
};

const bindStore = (directory: string, pins: Pins, provider: V7MacosProvider, boundaries: Boundaries) => {
  const owner = publicKey(pins.owner);
  const independent = publicKey(pins.independent);
  const kit = publicKey(pins.kit);
  const archive = publicKey(pins.archive);
  publicKey(pins.executor);
  publicKey(pins.recovery);
  const { tenantId, familyId } = pins.authority;
  const coordinate = Object.freeze({ tenantId, familyId, configuration: hash(v7CanonicalBytes(pins)) });
  const locked = async <T>(work: (held: V7HeldDirectory) => Promise<T>): Promise<V7OAuthResult<T>> => {
    try {
      return ok(value(await withV7Lock(directory, async (held) => ok(await work(held)))));
    } catch {
      return suspended();
    }
  };
  const readPin = async () => {
    const challenge = encode(randomBytes(32));
    const proof = readProof(pinProof, await boundaries.pin.readCurrent(coordinate, challenge), independent);
    requireThat(proof.challenge === challenge && equal(proof.coordinate, coordinate));
    return proof.state;
  };
  const publishPin = async (expected: PinState, next: Pending | Current, requireLiveAtCommit: () => void) => {
    requireLiveAtCommit();
    requireThat(await boundaries.pin.compareAndSwap({ coordinate, expected: structuredClone(expected), next: structuredClone(next), requireLiveAtCommit }) === true);
  };
  const confirmPending = async (held: V7HeldDirectory, expected: LocalState, issuance: Pending, requireLive: () => void) => {
    requireThat(equal(await readPin(), issuance) && equal((await readLocal(held)) ?? null, expected));
    requireLive();
  };
  const stageCurrent = async (held: V7HeldDirectory, expected: LocalState | null, issuance: Current, generation: unknown, requireLive: () => void) => {
    await publishLocal(held, expected, { coordinate, issuance, generation }, requireLive);
  };
  const confirmCurrent = async (held: V7HeldDirectory, issuance: Current, requireLive: () => void) => {
    requireThat(equal(await readPin(), issuance));
    const confirmed = localState.parse(await readLocal(held));
    requireThat(equal(confirmed.coordinate, coordinate) && equal(confirmed.issuance, issuance));
    const verified = inspectGeneration(confirmed.generation, pins, owner);
    requireThat(verified.record === issuance.record);
    requireLive();
    return verified.head;
  };

  const issueOnce = (active: InstalledOwner, reserved: LocalState, issuance: Pending) => {
    let used = false;
    return Object.freeze({
      async issue(approved: V7OAuthGenerationAuthority, refresh: Uint8Array) {
        try {
          if (used) return suspended();
          used = true;
          if (!equal(authority.parse(approved), pins.authority) || !bytes.safeParse(refresh).success || !refresh.length || refresh.length > 16_384) return invalid();
          const requireLive = active.requireCurrent;
          const issued = await locked(async (held) => {
            requireLive();
            requireThat(equal((await readLocal(held)) ?? null, reserved) && equal(await readPin(), issuance));
            const body = await sealGeneration(pins, refresh, requireLive);
            const generation = value(await active.signGeneration(body));
            const checked = inspectGeneration(generation, pins, owner);
            const next = { kind: 'current', attemptId: issuance.attemptId, record: checked.record } as const;
            await stageCurrent(held, reserved, next, generation, requireLive);
            await publishPin(issuance, next, requireLive);
            return confirmCurrent(held, next, requireLive);
          });
          requireLive();
          return issued;
        } catch {
          return suspended();
        } finally {
          if (refresh instanceof Uint8Array) refresh.fill(0);
        }
      },
    });
  };

  const reserve = async (approved: V7OAuthGenerationAuthority, attempt: Attempt) => {
    const checked = authority.safeParse(approved);
    if (!checked.success || !equal(checked.data, pins.authority)) return invalid();
    const bound = Object.freeze({ signal: attempt.signal, deadline: attempt.deadline });
    const reserved = await locked(async (held) => {
      requireAttempt(bound);
      requireThat(await readLocal(held) === undefined && equal(await readPin(), empty));
      const active = value(await prepareV7InstalledOwnerOAuth(provider, { ...pins, ...recipients(pins) }, () => { requireAttempt(bound); }));
      const issuance = pending.parse({ kind: 'pending', attemptId: randomUUID(), deadline: bound.deadline });
      const local = { coordinate, issuance, generation: null };
      await publishLocal(held, null, local, active.requireCurrent);
      await publishPin(empty, issuance, active.requireCurrent);
      await confirmPending(held, local, issuance, active.requireCurrent);
      return { active, local, issuance };
    });
    if (!reserved.ok) return reserved;
    const { active, local, issuance } = reserved.value;
    try {
      active.requireCurrent();
      return ok(issueOnce(active, local, issuance));
    } catch {
      return suspended();
    }
  };

  const restore = (kitWire: unknown, archiveWire: unknown) => locked(async (held) => {
    const requireIsolation = () => { isolated.parse(boundaries.confirmIsolatedRestore()); };
    requireIsolation();
    requireThat(await readLocal(held) === undefined);
    const authenticatedKit = readProof(offlineKit, kitWire, kit);
    const restored = readProof(offlineArchive, archiveWire, archive);
    requireThat(equal(authenticatedKit.coordinate, coordinate) && restored.kit === hash(bytes.parse(kitWire)));
    requireThat(equal(await readPin(), restored.issuance));
    requireThat(inspectGeneration(restored.generation, pins, owner).record === restored.issuance.record);
    await stageCurrent(held, null, restored.issuance, restored.generation, requireIsolation);
    return confirmCurrent(held, restored.issuance, requireIsolation);
  });

  return Object.freeze({ reserve, restore });
};

export const createV7InstalledConsentStore = (directory: string, rawPins: unknown, provider: V7MacosProvider, boundaries: Boundaries) => {
  try {
    const pins = pinsSchema.parse(rawPins);
    const { owner, executor, recovery, independent, kit, archive, authority: approved } = pins;
    const distinct = [owner.kid, executor.kid, recovery.kid, independent.kid, kit.kid, archive.kid, approved.writer.signingKid];
    requireThat(approved.ownerKid === owner.kid && new Set(distinct).size === distinct.length);
    return ok(bindStore(directory, pins, provider, boundaries));
  } catch {
    return invalid();
  }
};
