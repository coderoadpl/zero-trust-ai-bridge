import { createHash, createPublicKey, verify } from 'node:crypto';

import { z } from 'zod';

import { v7Base64url, v7MaxWireBytes } from '#core/contract/v7-wire.ts';
import { uuidSchema } from '#core/domain/primitives.ts';
import { err, ok, type Result } from '#core/domain/result.ts';
import { v7KeyPurposeSchema } from '#core/domain/v7-identity.ts';

import type { V7HandlePurpose, V7HpkePurpose, V7KeyHandle, V7KeyScope, V7KeyStore, V7KeyStoreFailure } from '../port.ts';

const canonicalUuid = uuidSchema.refine((value) => value === value.toLowerCase());
const digest = v7Base64url(32);
const signingPurpose = v7KeyPurposeSchema.extract(['owner-signing', 'agent-signing', 'executor-signing']);
const hpkePurpose = v7KeyPurposeSchema.extract(['owner-review', 'agent-reply', 'executor-recipient']);
const floor = z.enum(['hardware-required', 'hardware-signer-with-wrapped-recipient']);
const bindingSchema = z.strictObject({
  installationId: canonicalUuid,
  deviceId: digest,
  effectiveUid: z.int().positive().max(0xffff_fffe),
});
const requestedScope = z.strictObject({
  tenantId: canonicalUuid,
  purpose: z.union([signingPurpose, hpkePurpose]),
  floor: z.union([floor, z.literal('software-fixture')]),
});
const signScope = requestedScope.extend({ purpose: signingPurpose, floor });
const requestSchema = z.strictObject({ ...bindingSchema.shape, ...signScope.shape });
const selectionSchema = requestSchema.extend({ id: digest });
const evidenceSchema = selectionSchema.extend({
  provenance: z.literal('tpm2-generated-fixed'),
  spki: v7Base64url(91),
  kid: digest,
});
const signatureSchema = z.strictObject({ evidence: evidenceSchema, signature: v7Base64url(64) });
const failure = z.enum(['invalid_input', 'wrong_scope_or_purpose', 'lost_handle', 'assurance_floor', 'operation_refused']);
const nativeResult = <T>(value: z.ZodType<T>) => z.discriminatedUnion('ok', [
  z.strictObject({ ok: z.literal(true), value }),
  z.strictObject({ ok: z.literal(false), error: failure }),
]);
const p256SpkiPrefix = Buffer.from('3059301306072a8648ce3d020106082a8648ce3d03010703420004', 'hex');
const signBytes = z.instanceof(Uint8Array).refine((bytes) => bytes.byteLength <= v7MaxWireBytes);

export interface LinuxTpmProvider {
  create(request: Readonly<z.infer<typeof requestSchema>>): Promise<Result<z.infer<typeof evidenceSchema>, V7KeyStoreFailure>>;
  describe(request: Readonly<z.infer<typeof selectionSchema>>): Promise<Result<z.infer<typeof evidenceSchema>, V7KeyStoreFailure>>;
  sign(request: Readonly<z.infer<typeof selectionSchema>>, sha256: Uint8Array): Promise<Result<z.infer<typeof signatureSchema>, V7KeyStoreFailure>>;
}

type Request = Readonly<z.infer<typeof requestSchema>>;
type Evidence = z.infer<typeof evidenceSchema>;
const invalid = () => err('invalid_input' as const);
const wrongScope = () => err('wrong_scope_or_purpose' as const);
const refusedFloor = () => err('assurance_floor' as const);
const refused = () => err('operation_refused' as const);

const invoke = async <T>(schema: z.ZodType<T>, operation: () => Promise<unknown>) => {
  try {
    const parsed = nativeResult(schema).safeParse(await operation());
    return parsed.success ? parsed.data : refused();
  } catch {
    return refused();
  }
};

const observe = (request: Request, evidence: Evidence, id = evidence.id) => {
  if (evidence.installationId !== request.installationId || evidence.deviceId !== request.deviceId ||
    evidence.effectiveUid !== request.effectiveUid || evidence.tenantId !== request.tenantId || evidence.purpose !== request.purpose) return wrongScope();
  if (evidence.floor !== request.floor) return refusedFloor();
  if (evidence.id !== id || evidence.kid !== id) return refused();
  try {
    const der = Buffer.from(evidence.spki, 'base64url');
    if (!der.subarray(0, p256SpkiPrefix.length).equals(p256SpkiPrefix)) return refused();
    const publicKey = createPublicKey({ key: der, format: 'der', type: 'spki' });
    if (createHash('sha256').update(der).digest('base64url') !== id) return refused();
    const handle = Object.freeze({ id, purpose: evidence.purpose, spki: evidence.spki, kid: id, assurance: 'hardware-backed' as const });
    return ok({ handle, publicKey });
  } catch {
    return refused();
  }
};

export const createLinuxV7KeyStore = (rawBinding: Readonly<z.infer<typeof bindingSchema>>, provider: LinuxTpmProvider): V7KeyStore => {
  const binding = bindingSchema.safeParse(rawBinding);

  const authorize = (rawScope: unknown, operation: 'key' | 'sign') => {
    const scope = requestedScope.safeParse(rawScope);
    if (!binding.success || !scope.success) return invalid();
    const purpose = signingPurpose.safeParse(scope.data.purpose);
    if (!purpose.success) return operation === 'sign' ? wrongScope() : refusedFloor();
    const { tenantId, floor: requiredFloor } = scope.data;
    if (requiredFloor === 'software-fixture') return refusedFloor();
    return ok(Object.freeze({ ...binding.data, tenantId, floor: requiredFloor, purpose: purpose.data }));
  };

  const select = async (request: Readonly<z.infer<typeof selectionSchema>>) => {
    const evidence = await invoke(evidenceSchema, () => provider.describe(request));
    return evidence.ok ? observe(request, evidence.value, request.id) : evidence;
  };

  function create<P extends V7HandlePurpose>(scope: V7KeyScope<P>): Promise<Result<V7KeyHandle<P>, V7KeyStoreFailure>>;
  async function create(scope: unknown) {
    const request = authorize(scope, 'key');
    if (!request.ok) return request;
    const created = await invoke(evidenceSchema, () => provider.create(request.value));
    if (!created.ok) return created;
    const observed = observe(request.value, created.value);
    return observed.ok ? ok(observed.value.handle) : observed;
  }

  function describe<P extends V7HandlePurpose>(id: string, scope: V7KeyScope<P>): Promise<Result<V7KeyHandle<P>, V7KeyStoreFailure>>;
  async function describe(id: unknown, scope: unknown) {
    const handle = digest.safeParse(id);
    if (!handle.success) return invalid();
    const authorized = authorize(scope, 'key');
    if (!authorized.ok) return authorized;
    const selected = await select(Object.freeze({ ...authorized.value, id: handle.data }));
    return selected.ok ? ok(selected.value.handle) : selected;
  }

  const sign: V7KeyStore['sign'] = async (id, scope, bytes) => {
    const handle = digest.safeParse(id);
    const input = signBytes.safeParse(bytes);
    if (!handle.success || !input.success) return invalid();
    const authorized = authorize(scope, 'sign');
    if (!authorized.ok) return authorized;
    const request = Object.freeze({ ...authorized.value, id: handle.data });
    const snapshot = Buffer.alloc(input.data.byteLength);
    const sha256 = Buffer.alloc(32);
    try {
      snapshot.set(input.data);
      const hashed = createHash('sha256').update(snapshot).digest();
      sha256.set(hashed);
      hashed.fill(0);
      const selected = await select(request);
      if (!selected.ok) return selected;
      const signed = await invoke(signatureSchema, () => provider.sign(request, sha256));
      if (!signed.ok) return signed;
      const observed = observe(request, signed.value.evidence, request.id);
      if (!observed.ok) return observed;
      const signature = Buffer.from(signed.value.signature, 'base64url');
      if (!verify('sha256', snapshot, { key: selected.value.publicKey, dsaEncoding: 'ieee-p1363' }, signature)) return refused();
      return ok(Uint8Array.from(signature));
    } catch {
      return refused();
    } finally {
      sha256.fill(0);
      snapshot.fill(0);
    }
  };

  const open = <P extends V7HpkePurpose>(id: string, scope: V7KeyScope<P>) => {
    const requested = requestedScope.safeParse(scope);
    if (!binding.success || !requested.success || !digest.safeParse(id).success) return Promise.resolve(invalid());
    return Promise.resolve(hpkePurpose.safeParse(requested.data.purpose).success ? refusedFloor() : wrongScope());
  };

  return Object.freeze({ create, describe, sign, open });
};
