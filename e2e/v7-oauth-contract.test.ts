import { createHash, generateKeyPairSync, randomUUID, sign, verify, type KeyObject } from 'node:crypto';
import { describe, expect, it } from 'vitest';

import type { V7OAuthCheckpointStore } from '#adapters/crypto/v7-oauth-checkpoint.ts';
import {
  parseV7OAuthRecord, v7OAuthCheckpointMatches, v7OAuthDigestBytes, v7OAuthGenerationMatches, v7OAuthHeadMatches,
  v7OAuthMaterialAad, v7OAuthMaterialHead, v7OAuthRecipientInfo, v7OAuthSigningBytes, v7OAuthSuccessorMatches,
  type V7OAuthCheckpoint, type V7OAuthFamilyRef, type V7OAuthGeneration, type V7OAuthGenerationAuthority, type V7OAuthHeadRef,
  type V7OAuthRecord, type V7OAuthRefreshLease, type V7OAuthRefreshOutcome, type V7OAuthResult, type V7OAuthSuccessor,
} from '#core/contract/v7-oauth.ts';
import { v7CanonicalBytes } from '#core/contract/v7-wire.ts';
import { err, ok } from '#core/domain/result.ts';
import type { V7OAuthMaterialWriter } from '../apps/executor/src/oauth-v7/material-writer.ts';
import type { V7OAuthGenerationStore } from '../apps/owner/src/oauth-v7/generation-store.ts';

const id = (n: number) => `00000000-0000-4000-8000-${String(n).padStart(12, '0')}`;
const bytes = (length: number, fill = 0) => Buffer.alloc(length, fill).toString('base64url');
const sha256 = (data: Uint8Array) => createHash('sha256').update(data).digest('base64url');
const text = (data: Uint8Array) => Buffer.from(data).toString('utf8');
const kid = (key: KeyObject) => sha256(key.export({ type: 'spki', format: 'der' }));
const keyPair = () => generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
const signature = bytes(64);
const digest = (record: V7OAuthRecord) => sha256(v7OAuthDigestBytes(record));
const headFor = (record: V7OAuthGeneration | V7OAuthSuccessor) => v7OAuthMaterialHead(record, digest(record));
const signed = <T extends V7OAuthRecord>(record: T, key: KeyObject): T => ({
  ...record, signature: sign('sha256', v7OAuthSigningBytes(record), { key, dsaEncoding: 'ieee-p1363' }).toString('base64url'),
});
const verifies = (record: V7OAuthRecord, key: KeyObject) =>
  verify('sha256', v7OAuthSigningBytes(record), { key, dsaEncoding: 'ieee-p1363' }, Buffer.from(record.signature, 'base64url'));
const parse = (input: unknown) => parseV7OAuthRecord(v7CanonicalBytes(input));
const requireValue = <T>(result: V7OAuthResult<T>): T => {
  if (!result.ok) throw new Error(result.error);
  return result.value;
};

const executorWrap = { enc: bytes(65), kid: bytes(32, 4), purpose: 'executor-recipient', wrappedKey: bytes(48) } as const;
const recoveryWrap = { enc: bytes(65), kid: bytes(32, 5), purpose: 'recovery-recipient', wrappedKey: bytes(48) } as const;
const recipients = { executorKid: executorWrap.kid, recoveryKid: recoveryWrap.kid };
const material: V7OAuthGeneration['body']['material'] = {
  nonce: bytes(12), recipients: [executorWrap, recoveryWrap], sealedValue: bytes(17),
};
const writer = { epoch: 2, executorId: id(5), signingKid: bytes(32, 3) };
const generation: V7OAuthGeneration = {
  format: 7, kind: 'oauth-generation', signature,
  body: {
    accountSubject: 'account-01', audience: bytes(32, 1), clientId: 'client-01', familyId: id(3), generationId: id(4),
    issuer: 'https://accounts.google.com', material, ownerKid: bytes(32, 2), poolId: id(2), priorDigest: null,
    provider: 'google', revision: 1, scopes: ['https://www.googleapis.com/auth/drive.file'], tenantId: id(1),
    tokenEndpoint: 'https://oauth2.googleapis.com/token', writer,
  },
};
const approval: V7OAuthGenerationAuthority = {
  tenantId: id(1), poolId: id(2), familyId: id(3), generationId: id(4), provider: 'google',
  issuer: 'https://accounts.google.com', tokenEndpoint: 'https://oauth2.googleapis.com/token', clientId: 'client-01',
  accountSubject: 'account-01', scopes: ['https://www.googleapis.com/auth/drive.file'], audience: bytes(32, 1),
  ownerKid: bytes(32, 2), writer,
};
const successorFor = (head: V7OAuthHeadRef, authority: V7OAuthGenerationAuthority): V7OAuthSuccessor => ({
  format: 7, kind: 'oauth-successor', signature,
  body: {
    familyId: head.familyId, generationDigest: head.generationDigest, generationId: head.generationId,
    material: { ...material, sealedValue: bytes(17, 1) }, priorDigest: head.headDigest,
    revision: head.revision + 1, tenantId: head.tenantId, writer: authority.writer,
  },
});
const checkpointFor = (head: V7OAuthHeadRef, phase: V7OAuthCheckpoint['body']['phase']): V7OAuthCheckpoint => ({
  format: 7, kind: 'oauth-checkpoint', body: { head, phase }, signature,
});
const genHead = headFor(generation);
const successor = successorFor(genHead, approval);
const pending = { attemptId: id(6), kind: 'pending' } as const;
const checkpoint = checkpointFor(headFor(successor), pending);

const checkGeneration = (wire: unknown, approved: V7OAuthGenerationAuthority, pinnedOwner: KeyObject) => {
  const parsed = parse(wire);
  return parsed.ok && parsed.value.kind === 'oauth-generation' &&
    kid(pinnedOwner) === approved.ownerKid && verifies(parsed.value, pinnedOwner) &&
    v7OAuthGenerationMatches(parsed.value.body, approved, recipients);
};
const checkSuccessor = (
  wire: unknown, root: V7OAuthGeneration, head: V7OAuthHeadRef, liveWriter: V7OAuthGenerationAuthority['writer'], pinnedWriter: KeyObject,
) => {
  const parsed = parse(wire);
  return parsed.ok && parsed.value.kind === 'oauth-successor' && kid(pinnedWriter) === liveWriter.signingKid &&
    verifies(parsed.value, pinnedWriter) && v7OAuthSuccessorMatches(root.body, digest(root), head, parsed.value.body, liveWriter);
};

describe('OAuth v7 frozen wire', () => {
  it.each([
    [generation, 'hCpwgB3poMO06LKwYSSorWsSp4DS5Pz86EACgmNubkc'],
    [successor, '0F1rQCWfOeUB9Gu9Wg3RKsw7KffUm0si11Srq_J6ey0'],
    [checkpoint, 'cmY_Vr3W3qaD7OkMA7zQTVynzrkMklekBeYbO0Zt18w'],
  ] as const)('pins canonical signature and digest preimages for $0.kind', (record, expectedDigest) => {
    const body = record.kind === 'oauth-checkpoint'
      ? { head: Object.fromEntries(Object.entries(record.body.head).sort(([a], [b]) => a < b ? -1 : 1)), phase: pending }
      : record.body;
    const literalDomain = `"ztab/v7","${record.kind}"`;
    const literalBody = JSON.stringify(body);
    expect(text(v7OAuthSigningBytes(record))).toBe(`[${literalDomain},"${id(1)}",${literalBody}]`);
    expect(text(v7OAuthDigestBytes(record))).toBe(`[${literalDomain},${literalBody}]`);
    expect(digest(record)).toBe(expectedDigest);
    const pair = keyPair();
    const authenticated = signed(record, pair.privateKey);
    expect(verifies(authenticated, pair.publicKey)).toBe(true);
    expect(digest(authenticated)).toBe(expectedDigest);
    expect(parse(authenticated)).toEqual(ok(authenticated));
  });

  it.each([generation, successor])('binds immutable headers and ordered recipient identities in $kind AAD and HPKE info', (record) => {
    const { material: detached, ...header } = record.body;
    const identities = [{ kid: executorWrap.kid, purpose: executorWrap.purpose }, { kid: recoveryWrap.kid, purpose: recoveryWrap.purpose }];
    expect(text(v7OAuthMaterialAad(record))).toBe(JSON.stringify(['ztab/v7', record.kind, header, identities]));
    for (const wrap of detached.recipients) {
      expect(text(v7OAuthRecipientInfo(record, wrap.kid))).toBe(JSON.stringify([
        'ztab/v7', record.kind, id(1), id(3), id(4), record.body.revision, wrap.kid,
      ]));
    }
    const changed = { ...generation, body: { ...generation.body, audience: bytes(32, 9) } };
    expect(v7OAuthMaterialAad(changed)).not.toEqual(v7OAuthMaterialAad(generation));
    expect(v7OAuthMaterialAad({ ...successor, body: { ...successor.body, priorDigest: bytes(32, 9) } }))
      .not.toEqual(v7OAuthMaterialAad(successor));
  });

  it('rejects noncanonical bytes, malformed UTF-8, and wire over 64 KiB without parser details', () => {
    const wire = text(v7CanonicalBytes(generation));
    for (const bad of [Buffer.from(`${wire}\n`), Buffer.from(JSON.stringify(generation)),
      Buffer.from(wire.replace('"format":7', '"format":7,"format":7')), Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(wire)]),
      Buffer.from([0xc3, 0x28]), Buffer.alloc(64 * 1024 + 1, 0x20)]) {
      expect(parseV7OAuthRecord(bad)).toEqual(err('invalid'));
    }
  });

  it.each([
    { issuer: 'https://accounts.google.com/' }, { tokenEndpoint: 'https://oauth2.googleapis.com/token?extra=1' },
    { provider: 'other' }, { clientId: '' }, { clientId: 'x'.repeat(257) }, { accountSubject: 'non-ascii-é' },
    { accountSubject: 'x\n' }, { revision: 2 }, { priorDigest: bytes(32) }, { poolId: 'not-a-uuid' },
    { scopes: [] }, { scopes: ['z', 'a'] }, { scopes: ['a', 'a'] }, { scopes: ['with space'] }, { scopes: ['a\n'] },
    { scopes: ['a'.repeat(257)] }, { scopes: Array.from({ length: 17 }, (_, n) => `${n}`) },
    { audience: `${bytes(32)}=` }, { ownerKid: `${bytes(32).slice(0, -1)}B` },
    { writer: { ...writer, epoch: 0 } }, { writer: { ...writer, epoch: Number.MAX_SAFE_INTEGER + 1 } },
    { writer: { ...writer, accountSubject: 'extra' } }, { accessToken: 'extra' }, { codeVerifier: 'extra' },
  ].map((patch) => ({ patch, field: Object.keys(patch).join(',') })))('rejects invalid generation $field: $patch', ({ patch }) => {
    expect(parse({ ...generation, body: { ...generation.body, ...patch } })).toEqual(err('invalid'));
  });

  it.each([
    { nonce: bytes(11) }, { nonce: bytes(13) }, { sealedValue: bytes(16) }, { sealedValue: bytes(16_401) },
    { recipients: [recoveryWrap, executorWrap] }, { recipients: [executorWrap] },
    { recipients: [executorWrap, recoveryWrap, { ...executorWrap, purpose: 'agent-recipient' }] },
    { recipients: [executorWrap, { ...recoveryWrap, kid: executorWrap.kid }] },
    { recipients: [{ ...executorWrap, purpose: 'agent-recipient' }, recoveryWrap] },
    { recipients: [{ ...executorWrap, enc: bytes(64) }, recoveryWrap] },
    { recipients: [executorWrap, { ...recoveryWrap, wrappedKey: bytes(49) }] },
    { recipients: [executorWrap, { ...recoveryWrap, extra: true }] }, { refreshToken: 'extra' },
  ].map((patch) => ({ patch, field: Object.keys(patch).join(',') })))('rejects invalid sealed material $field', ({ patch }) => {
    expect(parse({ ...generation, body: { ...generation.body, material: { ...material, ...patch } } })).toEqual(err('invalid'));
  });

  it('accepts inclusive schema limits and rejects unsigned fields at every record boundary', () => {
    const inclusive = { ...generation, body: { ...generation.body, clientId: 'x'.repeat(256), accountSubject: 'y'.repeat(256),
      scopes: Array.from({ length: 16 }, (_, n) => String(n).padStart(2, '0') + 's'.repeat(254)),
      material: { ...material, sealedValue: bytes(16_400) } } };
    expect(parse(inclusive)).toEqual(ok(inclusive));
    for (const envelope of [{ ...generation, format: 8 }, { ...generation, extra: true }, { ...generation, signature: bytes(63) }]) {
      expect(parse(envelope)).toEqual(err('invalid'));
    }
    for (const patch of [{ accountSubject: 'other' }, { clientId: 'other' }, { scopes: ['extra'] }, { audience: bytes(32) },
      { tokenEndpoint: approval.tokenEndpoint }, { issuer: approval.issuer }, { revision: 1 }]) {
      expect(parse({ ...successor, body: { ...successor.body, ...patch } })).toEqual(err('invalid'));
    }
    for (const phase of [{ kind: 'current', attemptId: id(6) }, { kind: 'suspended', attemptId: id(6) },
      { kind: 'pending' }, { kind: 'pending', attemptId: 'bad-uuid' }, { kind: 'other' }]) {
      expect(parse({ ...checkpoint, body: { ...checkpoint.body, phase } })).toEqual(err('invalid'));
    }
    expect(parse(checkpointFor({ ...genHead, headDigest: bytes(32) }, { kind: 'current' }))).toEqual(err('invalid'));
    expect(parse(checkpointFor({ ...genHead, writerEpoch: 0 }, { kind: 'suspended' }))).toEqual(err('invalid'));
  });
});

const changedWriter = [ { executorId: id(9) }, { signingKid: bytes(32, 9) }, { epoch: writer.epoch + 1 } ];
const changedHead = [ { tenantId: id(9) }, { familyId: id(9) }, { generationId: id(9) }, { generationDigest: bytes(32, 9) },
  { revision: 2 }, { headDigest: bytes(32, 9) }, { writerEpoch: writer.epoch + 1 } ];
const signedFixture = () => {
  const owner = keyPair();
  const executor = keyPair();
  const authority: V7OAuthGenerationAuthority = { ...approval, ownerKid: kid(owner.publicKey),
    writer: { ...writer, signingKid: kid(executor.publicKey) } };
  const root = signed({ ...generation, body: { ...generation.body, ...authority } }, owner.privateKey);
  const head = headFor(root);
  return { owner, executor, authority, root, head };
};

describe('OAuth v7 signed authority and lineage', () => {
  it('refuses generation drift even when signed by the pinned owner', () => {
    const { root, owner, authority } = signedFixture();
    expect(checkGeneration(root, authority, owner.publicKey)).toBe(true);
    expect(checkGeneration(root, authority, keyPair().publicKey)).toBe(false);
    expect(checkGeneration({ ...root, signature }, authority, owner.publicKey)).toBe(false);
    const patches: Partial<V7OAuthGeneration['body']>[] = [ { tenantId: id(9) }, { poolId: id(9) }, { familyId: id(9) },
      { generationId: id(9) }, { clientId: 'other' }, { accountSubject: 'other' }, { audience: bytes(32, 9) }, { ownerKid: bytes(32, 9) },
      { scopes: ['another-scope'] }, { scopes: ['a', ...approval.scopes] },
      ...changedWriter.map((patch) => ({ writer: { ...authority.writer, ...patch } })),
      { material: { ...material, recipients: [{ ...executorWrap, kid: bytes(32, 9) }, recoveryWrap] } },
      { material: { ...material, recipients: [executorWrap, { ...recoveryWrap, kid: bytes(32, 9) }] } }];
    for (const patch of patches) {
      const drifted = signed({ ...root, body: { ...root.body, ...patch } }, owner.privateKey);
      expect(parse(drifted)).toEqual(ok(drifted));
      expect(checkGeneration(drifted, authority, owner.publicKey)).toBe(false);
    }
  });

  it('refuses stale predecessors, skips, overflow, forks, and either writer-fence mismatch', () => {
    const { root, head, executor, authority } = signedFixture();
    const unsigned = successorFor(head, authority);
    const next = signed(unsigned, executor.privateKey);
    expect(checkSuccessor(next, root, head, authority.writer, executor.publicKey)).toBe(true);
    expect(checkSuccessor({ ...next, signature }, root, head, authority.writer, executor.publicKey)).toBe(false);
    expect(checkSuccessor(signed(unsigned, keyPair().privateKey), root, head, authority.writer, executor.publicKey)).toBe(false);
    expect(checkSuccessor(next, root, head, authority.writer, keyPair().publicKey)).toBe(false);
    const { material: sealed } = unsigned.body;
    const patches: Partial<V7OAuthSuccessor['body']>[] = [ { priorDigest: bytes(32, 8) }, { priorDigest: bytes(32, 9) },
      { revision: 3 }, { tenantId: id(9) }, { familyId: id(9) }, { generationId: id(9) }, { generationDigest: bytes(32, 9) },
      ...changedWriter.map((patch) => ({ writer: { ...authority.writer, ...patch } })),
      { material: { ...sealed, recipients: [{ ...executorWrap, kid: bytes(32, 9) }, recoveryWrap] } },
      { material: { ...sealed, recipients: [executorWrap, { ...recoveryWrap, kid: bytes(32, 9) }] } }];
    for (const patch of patches) {
      expect(checkSuccessor(signed({ ...unsigned, body: { ...unsigned.body, ...patch } }, executor.privateKey),
        root, head, authority.writer, executor.publicKey)).toBe(false);
    }
    for (const patch of changedWriter) {
      expect(v7OAuthSuccessorMatches(root.body, digest(root), head, next.body, { ...authority.writer, ...patch })).toBe(false);
    }
    for (const patch of [...changedHead, { revision: Number.MAX_SAFE_INTEGER }]) {
      expect(v7OAuthSuccessorMatches(root.body, digest(root), { ...head, ...patch }, next.body, authority.writer)).toBe(false);
    }
    expect(checkSuccessor(next, root, headFor(next), authority.writer, executor.publicKey)).toBe(false);
  });

  it('matches every head coordinate and distinguishes exact pending attempts from other phases', () => {
    expect(v7OAuthHeadMatches(genHead, genHead)).toBe(true);
    for (const patch of changedHead) expect(v7OAuthHeadMatches(genHead, { ...genHead, ...patch })).toBe(false);
    const waiting = checkpointFor(genHead, pending).body;
    const current = checkpointFor(genHead, { kind: 'current' }).body;
    const suspended = checkpointFor(genHead, { kind: 'suspended' }).body;
    expect(v7OAuthCheckpointMatches(waiting, waiting)).toBe(true);
    expect(v7OAuthCheckpointMatches(waiting, { ...waiting, phase: { kind: 'pending', attemptId: id(9) } })).toBe(false);
    expect(v7OAuthCheckpointMatches(waiting, current)).toBe(false);
    expect(v7OAuthCheckpointMatches(current, waiting)).toBe(false);
    expect(v7OAuthCheckpointMatches(suspended, suspended)).toBe(true);
    expect(v7OAuthCheckpointMatches(current, { ...current, head: headFor(successor) })).toBe(false);
  });
});

class IndependentCheckpoint implements V7OAuthCheckpointStore {
  private readonly authority = keyPair();
  private latest: V7OAuthCheckpoint | null = null;
  presented: V7OAuthCheckpoint | null = null;
  failCommit = false;
  failReadBack = false;

  sign(head: V7OAuthHeadRef, phase: V7OAuthCheckpoint['body']['phase']) {
    return signed(checkpointFor(head, phase), this.authority.privateKey);
  }

  private authenticate(record: V7OAuthCheckpoint) {
    const parsed = parse(record);
    return parsed.ok && parsed.value.kind === 'oauth-checkpoint' && verifies(parsed.value, this.authority.publicKey);
  }

  readCurrent(family: V7OAuthFamilyRef): Promise<V7OAuthResult<V7OAuthCheckpoint>> {
    const view = this.presented;
    return Promise.resolve(view && this.latest && this.authenticate(view) && this.same(view, this.latest) &&
      view.body.head.tenantId === family.tenantId && view.body.head.familyId === family.familyId ? ok(view) : err('suspended'));
  }

  private same(a: V7OAuthCheckpoint, b: V7OAuthCheckpoint) {
    return a.signature === b.signature && v7OAuthCheckpointMatches(a.body, b.body);
  }

  compareAndSwap(expected: V7OAuthCheckpoint | null, next: V7OAuthCheckpoint): Promise<V7OAuthResult<void>> {
    if (!this.authenticate(next)) return Promise.resolve(err('invalid'));
    if (expected ? !this.latest || !this.presented || !this.same(expected, this.latest) || !this.same(expected, this.presented)
      : this.latest !== null || this.presented !== null) return Promise.resolve(err('conflict'));
    if (this.failCommit) return Promise.resolve(err('suspended'));
    this.latest = next;
    if (!this.failReadBack) this.presented = next;
    return Promise.resolve(ok(undefined));
  }
}

const custody = () => {
  const { owner, executor, authority } = signedFixture();
  const independent = new IndependentCheckpoint();
  const checkpoints: V7OAuthCheckpointStore = independent;
  let root: V7OAuthGeneration | undefined;
  let stored: V7OAuthGeneration | V7OAuthSuccessor | undefined;
  let cutAfterMaterialCas = false;
  let liveWriter = authority.writer;

  const aligned = (head: V7OAuthHeadRef) => stored !== undefined &&
    verifies(stored, stored.kind === 'oauth-generation' ? owner.publicKey : executor.publicKey) &&
    v7OAuthHeadMatches(head, headFor(stored)) && stored.body.writer.executorId === liveWriter.executorId &&
    stored.body.writer.signingKid === liveWriter.signingKid && stored.body.writer.epoch === liveWriter.epoch;
  const commitAndRead = async (before: V7OAuthCheckpoint | null, after: V7OAuthCheckpoint): Promise<V7OAuthResult<V7OAuthHeadRef>> => {
    const commit = await checkpoints.compareAndSwap(before, after);
    if (!commit.ok) return commit;
    const readBack = await checkpoints.readCurrent(after.body.head);
    return readBack.ok && readBack.value.signature === after.signature && v7OAuthCheckpointMatches(readBack.value.body, after.body) &&
      aligned(readBack.value.body.head) ? ok(after.body.head) : err('suspended');
  };
  const ownerStore: V7OAuthGenerationStore = {
    async issue(approved, refresh) {
      try {
        if (root) return err('conflict');
        const candidate = signed({ ...generation, body: { ...generation.body, ...approved } }, owner.privateKey);
        if (!checkGeneration(candidate, authority, owner.publicKey)) return err('invalid');
        root = candidate;
        stored = root;
        return await commitAndRead(null, independent.sign(headFor(root), { kind: 'current' }));
      } finally {
        refresh.fill(0);
      }
    },
  };
  const restart = (): V7OAuthMaterialWriter => ({
    async begin(expected) {
      const current = await checkpoints.readCurrent(expected);
      if (!current.ok || !aligned(current.value.body.head)) return err('suspended');
      if (current.value.body.phase.kind !== 'current') return err('suspended');
      if (!v7OAuthHeadMatches(current.value.body.head, expected)) return err('conflict');
      const attemptId = randomUUID();
      const reservation = await commitAndRead(current.value, independent.sign(expected, { kind: 'pending', attemptId }));
      return reservation.ok ? ok({ attemptId, head: reservation.value }) : reservation;
    },
    async finish(lease: V7OAuthRefreshLease, outcome: V7OAuthRefreshOutcome) {
      try {
        const current = await checkpoints.readCurrent(lease.head);
        if (!current.ok || !aligned(current.value.body.head) || !root) return err('suspended');
        if (!v7OAuthCheckpointMatches(current.value.body, { head: lease.head, phase: { kind: 'pending', attemptId: lease.attemptId } })) {
          return err('conflict');
        }
        if (outcome.kind === 'ambiguous' || outcome.kind === 'invalid-grant') {
          await commitAndRead(current.value, independent.sign(lease.head, { kind: 'suspended' }));
          return err('suspended');
        }
        let next = lease.head;
        if (outcome.kind === 'replacement') {
          const replacement = signed(successorFor(lease.head, authority), executor.privateKey);
          if (!checkSuccessor(replacement, root, lease.head, liveWriter, executor.publicKey) ||
            !stored || digest(stored) !== lease.head.headDigest) return err('suspended');
          stored = replacement;
          next = headFor(replacement);
          if (cutAfterMaterialCas) return err('suspended');
        }
        const confirmed = await commitAndRead(current.value, independent.sign(next, { kind: 'current' }));
        return confirmed.ok ? confirmed : err('suspended');
      } finally {
        if (outcome.kind === 'replacement') outcome.refresh.fill(0);
      }
    },
  });
  return { ownerStore, authority, independent, checkpoints, restart,
    material: () => stored,
    fork: () => {
      if (stored?.kind !== 'oauth-successor') throw new Error('Expected successor to fork');
      return signed({ ...stored, body: { ...stored.body, material: { ...stored.body.material, sealedValue: bytes(17, 7) } } }, executor.privateKey);
    },
    restore: (record: typeof stored) => { stored = record; },
    loseFence: () => { liveWriter = { ...liveWriter, epoch: liveWriter.epoch + 1 }; },
    cutAfterSeal: () => { cutAfterMaterialCas = true; },
  };
};

describe('OAuth v7 custody port vectors', () => {
  it('publishes genesis, keeps the head on access-only and advances only on a sealed replacement', async () => {
    const { ownerStore, authority, checkpoints, restart, material: readMaterial } = custody();
    const refresh = Uint8Array.of(1, 2, 3);
    const head = requireValue(await ownerStore.issue(authority, refresh));
    expect([...refresh]).toEqual([0, 0, 0]);
    expect(head.revision).toBe(1);
    expect(head.generationDigest).toBe(head.headDigest);
    const genesis = readMaterial();
    expect(genesis).toMatchObject({ kind: 'oauth-generation', body: { audience: authority.audience } });
    const writerPort = restart();
    const first = requireValue(await writerPort.begin(head));
    expect(requireValue(await checkpoints.readCurrent(head)).body.phase).toEqual({ kind: 'pending', attemptId: first.attemptId });
    expect(await writerPort.finish({ ...first, attemptId: id(9) }, { kind: 'access-only' })).toEqual(err('conflict'));
    expect(await writerPort.finish(first, { kind: 'access-only' })).toEqual(ok(head));
    expect(await writerPort.finish(first, { kind: 'access-only' })).toEqual(err('conflict'));
    expect(readMaterial()).toEqual(genesis);
    const second = requireValue(await writerPort.begin(head));
    const replacement = Uint8Array.of(4, 5);
    const next = requireValue(await writerPort.finish(second, { kind: 'replacement', refresh: replacement }));
    expect([...replacement]).toEqual([0, 0]);
    expect(next.headDigest).not.toBe(head.headDigest);
    expect(next).toEqual({ ...head, revision: 2, headDigest: next.headDigest });
    const sealed = readMaterial();
    expect(sealed).toMatchObject({ kind: 'oauth-successor', body: { priorDigest: head.headDigest, generationDigest: head.generationDigest } });
    expect(sealed?.body).not.toHaveProperty('audience');
    expect(requireValue(await checkpoints.readCurrent(next)).body).toEqual({ head: next, phase: { kind: 'current' } });
    expect(await writerPort.begin(head)).toEqual(err('conflict'));
    expect(await writerPort.finish(second, { kind: 'access-only' })).toEqual(err('conflict'));
  });

  it('authorizes exactly one concurrent exchange and refuses to retry it on restart after a lost response', async () => {
    const { ownerStore, authority, restart, checkpoints } = custody();
    const head = requireValue(await ownerStore.issue(authority, Uint8Array.of(1)));
    let exchanges = 0;
    const exchange = async (port: V7OAuthMaterialWriter) => {
      const reserved = await port.begin(head);
      if (reserved.ok) exchanges += 1;
      return reserved;
    };
    const attempts = await Promise.all([exchange(restart()), exchange(restart())]);
    expect(attempts.map(({ ok: allowed }) => allowed).sort()).toEqual([false, true]);
    expect(exchanges).toBe(1);
    expect(requireValue(await checkpoints.readCurrent(head)).body.phase.kind).toBe('pending');
    expect(await exchange(restart())).toEqual(err('suspended'));
    expect(exchanges).toBe(1);
  });

  it.each(['ambiguous', 'invalid-grant'] as const)('suspends rather than reusing old material on %s', async (kind) => {
    const { ownerStore, authority, restart, checkpoints } = custody();
    const head = requireValue(await ownerStore.issue(authority, Uint8Array.of(1)));
    const port = restart();
    expect(await port.finish(requireValue(await port.begin(head)), { kind })).toEqual(err('suspended'));
    expect(requireValue(await checkpoints.readCurrent(head)).body).toEqual({ head, phase: { kind: 'suspended' } });
    expect(await restart().begin(head)).toEqual(err('suspended'));
  });

  it.each(['after sealed CAS', 'before checkpoint commit', 'before checkpoint read-back'] as const)(
    'returns no usable successor on cut %s', async (cut) => {
      const model = custody();
      const head = requireValue(await model.ownerStore.issue(model.authority, Uint8Array.of(1)));
      const port = model.restart();
      const lease = requireValue(await port.begin(head));
      if (cut === 'after sealed CAS') model.cutAfterSeal();
      if (cut === 'before checkpoint commit') model.independent.failCommit = true;
      if (cut === 'before checkpoint read-back') model.independent.failReadBack = true;
      const refresh = Uint8Array.of(4, 5);
      expect(await port.finish(lease, { kind: 'replacement', refresh })).toEqual(err('suspended'));
      expect([...refresh]).toEqual([0, 0]);
      const stored = model.material();
      expect(stored?.body.revision).toBe(2);
      if (!stored) throw new Error('Expected durable sealed successor');
      expect(await model.restart().begin(headFor(stored))).toEqual(err('suspended'));
      expect(await model.restart().begin(head)).toEqual(err('suspended'));
    },
  );

  it('does not issue genesis or reserve a refresh without independent read-back', async () => {
    const interruptedIssue = custody();
    interruptedIssue.independent.failReadBack = true;
    const refresh = Uint8Array.of(1);
    expect(await interruptedIssue.ownerStore.issue(interruptedIssue.authority, refresh)).toEqual(err('suspended'));
    expect([...refresh]).toEqual([0]);
    expect(await interruptedIssue.ownerStore.issue(interruptedIssue.authority, Uint8Array.of(1))).toEqual(err('conflict'));
    const model = custody();
    const head = requireValue(await model.ownerStore.issue(model.authority, Uint8Array.of(1)));
    model.independent.failReadBack = true;
    expect(await model.restart().begin(head)).toEqual(err('suspended'));
    expect(await model.restart().begin(head)).toEqual(err('suspended'));
  });

  it('refuses rollback and fork divergence in both stores and a missing checkpoint for an existing family', async () => {
    const model = custody();
    const head = requireValue(await model.ownerStore.issue(model.authority, Uint8Array.of(1)));
    const genesis = model.material();
    const stale = requireValue(await model.checkpoints.readCurrent(head));
    const port = model.restart();
    const next = requireValue(await port.finish(requireValue(await port.begin(head)), { kind: 'replacement', refresh: Uint8Array.of(2) }));
    const newest = model.material();
    const latest = requireValue(await model.checkpoints.readCurrent(next));
    const fork = model.fork();
    const forkHead = headFor(fork);
    expect(forkHead.headDigest).not.toBe(next.headDigest);
    expect(forkHead).toEqual({ ...next, headDigest: forkHead.headDigest });
    for (const saved of [genesis, fork]) {
      model.restore(saved);
      expect(await model.restart().begin(next)).toEqual(err('suspended'));
    }
    model.restore(newest);
    for (const saved of [stale, null, model.independent.sign(forkHead, { kind: 'current' }),
      custody().independent.sign(next, { kind: 'current' })]) {
      model.independent.presented = saved;
      expect(await model.restart().begin(next)).toEqual(err('suspended'));
    }
    expect(await model.checkpoints.compareAndSwap(null, latest)).toEqual(err('conflict'));
    model.independent.presented = latest;
    expect(await model.checkpoints.compareAndSwap(stale, latest)).toEqual(err('conflict'));
    expect(await model.checkpoints.readCurrent({ ...next, tenantId: id(9) })).toEqual(err('suspended'));
    expect(await model.restart().begin(next)).toMatchObject({ ok: true });
  });

  it('clears a rejected replacement and exposes no new head if the independent writer fence changes', async () => {
    const model = custody();
    const head = requireValue(await model.ownerStore.issue(model.authority, Uint8Array.of(1)));
    const port = model.restart();
    const lease = requireValue(await port.begin(head));
    model.loseFence();
    const refresh = Uint8Array.of(2, 3);
    expect(await port.finish(lease, { kind: 'replacement', refresh })).toEqual(err('suspended'));
    expect([...refresh]).toEqual([0, 0]);
    expect(await model.restart().begin(head)).toEqual(err('suspended'));
    expect(model.material()?.body.revision).toBe(1);
  });
});
