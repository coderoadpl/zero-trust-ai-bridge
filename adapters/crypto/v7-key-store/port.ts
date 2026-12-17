import type { Result } from '#core/domain/result.ts';
import type { V7KeyPurpose } from '#core/domain/v7-identity.ts';

export type V7SigningPurpose = Extract<V7KeyPurpose, 'owner-signing' | 'agent-signing' | 'executor-signing'>;
export type V7HpkePurpose = Extract<V7KeyPurpose, 'owner-review' | 'agent-reply' | 'executor-recipient'>;
export type V7HandlePurpose = V7SigningPurpose | V7HpkePurpose;
export type V7KeyAssurance = 'software-fixture' | 'os-keystore-wrapped' | 'hardware-backed';
export type V7KeyFloor = 'software-fixture' | 'hardware-required' | 'hardware-signer-with-wrapped-recipient';
export type V7KeyStoreFailure = 'invalid_input' | 'wrong_scope_or_purpose' | 'lost_handle' | 'assurance_floor' | 'operation_refused';

export type V7KeyScope<P extends V7HandlePurpose> = Readonly<{ tenantId: string; purpose: P; floor: V7KeyFloor }>;
export type V7KeyHandle<P extends V7HandlePurpose> = Readonly<{
  id: string;
  purpose: P;
  spki: string;
  kid: string;
  assurance: V7KeyAssurance;
}>;
export type V7HpkeOpen = Readonly<{ enc: string; wrappedKey: string; info: Uint8Array; aad: Uint8Array }>;

type Operation<T> = Promise<Result<T, V7KeyStoreFailure>>;

export interface V7KeyStore {
  create<P extends V7HandlePurpose>(scope: V7KeyScope<P>): Operation<V7KeyHandle<P>>;
  describe<P extends V7HandlePurpose>(id: string, scope: V7KeyScope<P>): Operation<V7KeyHandle<P>>;
  sign<P extends V7SigningPurpose>(id: string, scope: V7KeyScope<P>, bytes: Uint8Array): Operation<Uint8Array>;
  open<P extends V7HpkePurpose>(id: string, scope: V7KeyScope<P>, input: V7HpkeOpen): Operation<Uint8Array>;
}
