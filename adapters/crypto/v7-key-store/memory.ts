import { Aes256Gcm, CipherSuite, DhkemP256HkdfSha256, HkdfSha256 } from '@hpke/core';
import { z } from 'zod';

import { v7Base64url } from '#core/contract/v7-wire.ts';
import { uuidSchema } from '#core/domain/primitives.ts';
import { err, ok, type Result } from '#core/domain/result.ts';
import { v7KeyPurposeSchema } from '#core/domain/v7-identity.ts';

const fixtureFloor = 'software-fixture';
const signingPurpose = v7KeyPurposeSchema.extract(['owner-signing', 'agent-signing', 'executor-signing']);
const hpkePurpose = v7KeyPurposeSchema.extract(['owner-review', 'agent-reply', 'executor-recipient']);
const scopeSchema = z.strictObject({
  tenantId: uuidSchema,
  purpose: z.union([signingPurpose, hpkePurpose]),
  floor: z.enum([fixtureFloor, 'hardware-required', 'hardware-signer-with-wrapped-recipient']),
});
const bytesSchema = z.instanceof(Uint8Array);
const hpkeMax = 32 * 1024;
const hpkeContextSchema = bytesSchema.refine((bytes) => bytes.byteLength <= hpkeMax);
const hpkeInputSchema = z.strictObject({
  enc: v7Base64url(65).transform((enc) => Buffer.from(enc, 'base64url')).refine((enc) => enc[0] === 4),
  wrappedKey: v7Base64url(17, hpkeMax + 16).transform((wrappedKey) => Buffer.from(wrappedKey, 'base64url')),
  info: hpkeContextSchema,
  aad: hpkeContextSchema,
});

type Scope = z.infer<typeof scopeSchema>;
type Purpose = Scope['purpose'];
type Scoped<P extends Purpose> = Readonly<Omit<Scope, 'purpose'> & { purpose: P }>;
type Handle<P extends Purpose> = Readonly<{ id: string; purpose: P; spki: string; kid: string; assurance: typeof fixtureFloor }>;
type Entry = Readonly<{ tenantId: string; handle: Handle<Purpose>; pair: CryptoKeyPair }>;

const invalid = () => err('invalid_input' as const);
const wrongScope = () => err('wrong_scope_or_purpose' as const);
const lost = () => err('lost_handle' as const);
const floorRefused = () => err('assurance_floor' as const);
const refused = () => err('operation_refused' as const);
type LookupFailure = ReturnType<typeof invalid | typeof wrongScope | typeof lost | typeof floorRefused>['error'];

const algorithmFor = (purpose: Purpose) => signingPurpose.safeParse(purpose).success ? 'ECDSA' : 'ECDH';

const fixtureScope = (rawScope: unknown) => {
  const scope = scopeSchema.safeParse(rawScope);
  if (!scope.success) return invalid();
  if (scope.data.floor !== fixtureFloor) return floorRefused();
  return ok(scope.data);
};

export const createMemoryV7KeyStore = () => {
  const entries = new Map<string, Entry>();
  const suite = new CipherSuite({ kem: new DhkemP256HkdfSha256(), kdf: new HkdfSha256(), aead: new Aes256Gcm() });

  const lookup = (rawId: unknown, rawScope: unknown, requiredAlgorithm?: 'ECDSA' | 'ECDH') => {
    const id = uuidSchema.safeParse(rawId);
    if (!id.success) return invalid();
    const scope = fixtureScope(rawScope);
    if (!scope.ok) return scope;
    const entry = entries.get(id.data);
    if (entry === undefined) return lost();
    if (entry.tenantId !== scope.value.tenantId || entry.handle.purpose !== scope.value.purpose) return wrongScope();
    const algorithm = algorithmFor(scope.value.purpose);
    if (requiredAlgorithm !== undefined && requiredAlgorithm !== algorithm) return wrongScope();
    if (entry.pair.privateKey.algorithm.name !== algorithm) return wrongScope();
    return ok(entry);
  };

  function create<P extends Purpose>(scope: Scoped<P>): Promise<Result<Handle<P>, Exclude<LookupFailure, 'wrong_scope_or_purpose' | 'lost_handle'> | 'operation_refused'>>;
  async function create(rawScope: unknown) {
    const scope = fixtureScope(rawScope);
    if (!scope.ok) return scope;
    const { purpose, tenantId } = scope.value;
    const name = algorithmFor(purpose);
    try {
      const pair = await crypto.subtle.generateKey({ name, namedCurve: 'P-256' }, false, name === 'ECDSA' ? ['sign'] : ['deriveBits']);
      const der = await crypto.subtle.exportKey('spki', pair.publicKey);
      const digest = await crypto.subtle.digest('SHA-256', der);
      const id = crypto.randomUUID();
      if (entries.has(id)) return refused();
      const handle = Object.freeze({ id, purpose, spki: Buffer.from(der).toString('base64url'), kid: Buffer.from(digest).toString('base64url'), assurance: fixtureFloor });
      entries.set(id, { tenantId, handle, pair });
      return ok(handle);
    } catch {
      return refused();
    }
  }

  function describe<P extends Purpose>(id: string, scope: Scoped<P>): Promise<Result<Handle<P>, LookupFailure>>;
  function describe(id: unknown, scope: unknown) {
    const selected = lookup(id, scope);
    return Promise.resolve(selected.ok ? ok(selected.value.handle) : selected);
  }

  const sign = async (id: string, scope: Scoped<z.infer<typeof signingPurpose>>, bytes: Uint8Array) => {
    const selected = lookup(id, scope, 'ECDSA');
    if (!selected.ok) return selected;
    const input = bytesSchema.safeParse(bytes);
    if (!input.success) return invalid();
    try {
      const signature = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, selected.value.pair.privateKey, Uint8Array.from(input.data));
      return ok(new Uint8Array(signature));
    } catch {
      return refused();
    }
  };

  const open = async (id: string, scope: Scoped<z.infer<typeof hpkePurpose>>, input: Readonly<{
    enc: string; wrappedKey: string; info: Uint8Array; aad: Uint8Array;
  }>) => {
    const selected = lookup(id, scope, 'ECDH');
    if (!selected.ok) return selected;
    const parsed = hpkeInputSchema.safeParse(input);
    if (!parsed.success) return invalid();
    const { enc, wrappedKey, info, aad } = parsed.data;
    try {
      const clear = await suite.open({ recipientKey: selected.value.pair, enc, info: Uint8Array.from(info) }, wrappedKey, Uint8Array.from(aad));
      return ok(new Uint8Array(clear));
    } catch {
      return refused();
    }
  };

  return Object.freeze({ create, describe, sign, open });
};
