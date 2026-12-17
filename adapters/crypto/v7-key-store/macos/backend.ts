import { createHash, createPublicKey, ECDH, verify } from 'node:crypto';

import { z } from 'zod';

import { v7Base64url, v7DigestSchema, v7MaxWireBytes } from '#core/contract/v7-wire.ts';
import { uuidSchema } from '#core/domain/primitives.ts';
import { err, ok, type Result } from '#core/domain/result.ts';
import { v7KeyPurposeSchema } from '#core/domain/v7-identity.ts';

import type { V7HandlePurpose, V7HpkePurpose, V7KeyHandle, V7KeyScope, V7KeyStore, V7KeyStoreFailure } from '../port.ts';

const signingPurpose = v7KeyPurposeSchema.extract(['owner-signing', 'agent-signing', 'executor-signing']);
const hpkePurpose = v7KeyPurposeSchema.extract(['owner-review', 'agent-reply', 'executor-recipient']);
const scopeSchema = z.strictObject({
  tenantId: uuidSchema,
  purpose: z.union([signingPurpose, hpkePurpose]),
  floor: z.enum(['hardware-required', 'hardware-signer-with-wrapped-recipient', 'software-fixture']),
});
const bindingSchema = z.strictObject({
  installationId: uuidSchema,
  deviceId: z.string().regex(/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/u),
  uid: z.int().positive().max(0xffff_fffe),
  accessGroup: z.string().min(1).max(128).regex(/^[A-Za-z0-9]+\.[A-Za-z0-9.-]+$/u),
});
const idSchema = z.templateLiteral([uuidSchema, '.', v7DigestSchema]).refine((id) =>
  uuidSchema.safeParse(id.slice(0, 36)).success && v7DigestSchema.safeParse(id.slice(37)).success);
const evidenceSchema = z.strictObject({
  id: idSchema,
  binding: bindingSchema,
  scope: scopeSchema,
  spki: v7Base64url(91),
  kid: v7DigestSchema,
  provenance: z.enum(['secure-enclave', 'os-keystore-wrapped', 'software-fixture']),
});
const resultSchema = z.discriminatedUnion('ok', [
  z.strictObject({ ok: z.literal(true), value: z.unknown() }),
  z.strictObject({ ok: z.literal(false), error: z.enum(['invalid_input', 'wrong_scope_or_purpose', 'lost_handle', 'assurance_floor', 'operation_refused']) }),
]);
const bytesSchema = z.instanceof(Uint8Array);
const misplacedOutputSchema = z.looseObject({ value: bytesSchema });
const hpkeMax = 32 * 1024;
const hpkeContext = bytesSchema.refine((bytes) => bytes.byteLength <= hpkeMax);
const hpkeSchema = z.strictObject({
  enc: v7Base64url(65).transform((enc) => Buffer.from(enc, 'base64url')).refine((enc) => enc[0] === 4),
  wrappedKey: v7Base64url(17, hpkeMax + 16).transform((wrappedKey) => Buffer.from(wrappedKey, 'base64url')),
  info: hpkeContext.transform((value) => Uint8Array.from(value)),
  aad: hpkeContext.transform((value) => Uint8Array.from(value)),
});

type Binding = Readonly<z.infer<typeof bindingSchema>>;
type Scope = Readonly<z.infer<typeof scopeSchema>>;
type NativeContext = Readonly<{ binding: Binding; scope: Scope }>;
type NativeHandle = Readonly<{ id: string }>;
type HpkeInput = Readonly<{ enc: Uint8Array; wrappedKey: Uint8Array; info: Uint8Array; aad: Uint8Array }>;
type Request = NativeContext & (
  | Readonly<{ operation: 'create' }>
  | (NativeHandle & Readonly<{ operation: 'describe' }>)
  | (NativeHandle & Readonly<{ operation: 'sign'; bytes: Uint8Array }>)
  | (NativeHandle & Readonly<{ operation: 'open'; input: HpkeInput }>)
);

export interface SecureEnclaveProvider {
  perform(request: Request): Promise<unknown>;
}

const invalid = () => err('invalid_input' as const);
const wrongScope = () => err('wrong_scope_or_purpose' as const);
const lost = () => err('lost_handle' as const);
const floorRefused = () => err('assurance_floor' as const);
const refused = () => err('operation_refused' as const);
const wipe = (bytes: Uint8Array) => Uint8Array.prototype.fill.call(bytes, 0);

const parseScope = (rawScope: unknown) => {
  const scope = scopeSchema.safeParse(rawScope);
  if (!scope.success) return invalid();
  if (scope.data.floor === 'software-fixture') return floorRefused();
  return ok(Object.freeze(scope.data));
};

const sameBinding = (left: Binding, right: Binding) => left.installationId === right.installationId &&
  left.deviceId === right.deviceId && left.uid === right.uid && left.accessGroup === right.accessGroup;

const verifyEvidence = ({ binding, scope }: NativeContext, raw: unknown, id?: string) => {
  const parsed = evidenceSchema.safeParse(raw);
  if (!parsed.success) return refused();
  const found = parsed.data;
  if (!sameBinding(binding, found.binding) || found.scope.tenantId !== scope.tenantId || found.scope.purpose !== scope.purpose) return wrongScope();
  if (found.scope.floor !== scope.floor || found.provenance !== 'secure-enclave') return floorRefused();
  if (id !== undefined && id !== found.id) return lost();
  try {
    const der = Buffer.from(found.spki, 'base64url');
    const key = createPublicKey({ key: der, type: 'spki', format: 'der' });
    if (key.asymmetricKeyDetails?.namedCurve !== 'prime256v1' || !key.export({ type: 'spki', format: 'der' }).equals(der)) return refused();
    const kid = createHash('sha256').update(der).digest('base64url');
    if (kid !== found.kid || !found.id.endsWith(`.${kid}`)) return refused();
    return ok({ key, handle: Object.freeze({ id: found.id, purpose: scope.purpose, spki: found.spki, kid, assurance: 'hardware-backed' as const }) });
  } catch {
    return refused();
  }
};

const parseHandle = (id: unknown, rawScope: unknown) => {
  const parsed = idSchema.safeParse(id);
  if (!parsed.success) return invalid();
  const scope = parseScope(rawScope);
  return scope.ok ? ok({ id: parsed.data, scope: scope.value }) : scope;
};

export const createMacosV7KeyStore = (expected: Binding, provider: SecureEnclaveProvider): V7KeyStore => {
  const configured = bindingSchema.safeParse(expected);
  const binding = configured.success ? Object.freeze(configured.data) : undefined;

  const perform = async (request: Request): Promise<Result<unknown, V7KeyStoreFailure>> => {
    try {
      const raw = await provider.perform(Object.freeze(request));
      const result = resultSchema.safeParse(raw);
      if (result.success) return result.data;
      if (request.operation === 'open') {
        const misplaced = misplacedOutputSchema.safeParse(raw);
        if (misplaced.success) wipe(misplaced.data.value);
      }
      return refused();
    } catch {
      return refused();
    }
  };

  const select = async (context: NativeContext, id: string) => {
    const observed = await perform({ ...context, operation: 'describe', id });
    return observed.ok ? verifyEvidence(context, observed.value, id) : observed;
  };

  function create<P extends V7HandlePurpose>(scope: V7KeyScope<P>): Promise<Result<V7KeyHandle<P>, V7KeyStoreFailure>>;
  async function create(rawScope: unknown) {
    if (binding === undefined) return invalid();
    const scope = parseScope(rawScope);
    if (!scope.ok) return scope;
    const context = { binding, scope: scope.value };
    const created = await perform({ ...context, operation: 'create' });
    if (!created.ok) return created;
    const checked = verifyEvidence(context, created.value);
    return checked.ok ? ok(checked.value.handle) : checked;
  }

  function describe<P extends V7HandlePurpose>(id: string, scope: V7KeyScope<P>): Promise<Result<V7KeyHandle<P>, V7KeyStoreFailure>>;
  async function describe(id: unknown, scope: unknown) {
    if (binding === undefined) return invalid();
    const parsed = parseHandle(id, scope);
    if (!parsed.ok) return parsed;
    const handle = await select({ binding, scope: parsed.value.scope }, parsed.value.id);
    return handle.ok ? ok(handle.value.handle) : handle;
  }

  const sign = async (rawId: unknown, scope: unknown, rawBytes: unknown) => {
    if (binding === undefined) return invalid();
    const parsed = parseHandle(rawId, scope);
    if (!parsed.ok) return parsed;
    const { id, scope: keyScope } = parsed.value;
    if (!signingPurpose.safeParse(keyScope.purpose).success) return wrongScope();
    const input = bytesSchema.safeParse(rawBytes);
    if (!input.success || input.data.byteLength > v7MaxWireBytes) return invalid();
    const bytes = Uint8Array.from(input.data);
    try {
      const context = { binding, scope: keyScope };
      const selected = await select(context, id);
      if (!selected.ok) return selected;
      const output = await perform({ ...context, id, operation: 'sign', bytes });
      if (!output.ok) return output;
      const signature = bytesSchema.safeParse(output.value);
      if (!signature.success || signature.data.byteLength !== 64) return refused();
      const copy = Uint8Array.from(signature.data);
      return verify('sha256', bytes, { key: selected.value.key, dsaEncoding: 'ieee-p1363' }, copy) ? ok(copy) : refused();
    } catch {
      return refused();
    } finally {
      bytes.fill(0);
    }
  };

  const open = async (rawId: unknown, scope: V7KeyScope<V7HpkePurpose>, rawInput: unknown) => {
    if (binding === undefined) return invalid();
    const parsed = parseHandle(rawId, scope);
    if (!parsed.ok) return parsed;
    const { id, scope: keyScope } = parsed.value;
    if (!hpkePurpose.safeParse(keyScope.purpose).success) return wrongScope();
    const input = hpkeSchema.safeParse(rawInput);
    if (!input.success) return invalid();
    try {
      ECDH.convertKey(input.data.enc, 'prime256v1');
      const context = { binding, scope: keyScope };
      const selected = await select(context, id);
      if (!selected.ok) return selected;
      const length = input.data.wrappedKey.byteLength - 16;
      const output = await perform({ ...context, id, operation: 'open', input: Object.freeze(input.data) });
      if (!output.ok) return output;
      const clear = bytesSchema.safeParse(output.value);
      if (!clear.success) return refused();
      try {
        return clear.data.byteLength === length ? ok(new Uint8Array(clear.data)) : refused();
      } finally {
        wipe(clear.data);
      }
    } catch {
      return refused();
    } finally {
      input.data.info.fill(0);
      input.data.aad.fill(0);
    }
  };

  return Object.freeze({ create, describe, sign, open });
};
