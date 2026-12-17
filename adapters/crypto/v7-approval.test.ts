import { describe, expect, it } from 'vitest';

import { v7ApprovalJournalSchema, v7ApprovalReceiptSchema, v7IntentMs, v7JobIntentSchema, v7OpaqueApprovalSchema, v7ReceiptRecoveryDeadline, v7ReviewMs } from '#core/contract/v7-approval.ts';
import { v7MailRecordSchema } from '#core/contract/v7-mailbox.ts';
import { parseV7Wire, v7CanonicalBytes, v7Protocol } from '#core/contract/v7-wire.ts';
import type { AppError } from '#core/domain/errors.ts';
import type { Result } from '#core/domain/result.ts';

import { admitV7Intent, finishV7Decision, reserveV7Decision, retainV7Receipts } from './v7-approval-journal.ts';
import { openV7Approval, sealV7Approval } from './v7-approval-seal.ts';
import { makeV7ApprovalChallenge, matchesV7Coordinates, v7ApprovalAuthority, v7ApprovalCurrent, v7ApprovalEffectDigest, v7Nonce, verifyV7ApprovalBinding, verifyV7Intent } from './v7-approval.ts';
import { v7Digest, v7PrivateKey, v7ProposalPin, v7PublicKey, v7Sign, v7SignedDigest } from './v7-credentials.ts';
import { certifyV7Device, challengeV7Device, initializeV7Owner, proposeV7Device, proveV7Device } from './v7-enrollment.ts';
import { sealV7DataKey } from './v7-hpke.ts';
import { issueV7Grant, verifyV7OwnerPolicy } from './v7-policy.ts';

const value = <T>(result: Result<T, AppError>) => {
  if (!result.ok) throw new Error(result.error.code);
  return result.value;
};
const now = 1_000_000;
const clock = () => now;
const fixture = async () => {
  const { owner, recoveryKeys } = value(initializeV7Owner(now));
  const { genesis } = owner;
  const tenant = genesis.body.tenantId;
  const enroll = async (role: 'agent' | 'executor') => {
    const device = value(proposeV7Device(genesis, v7SignedDigest(genesis), role, now));
    const pending = value(await challengeV7Device(owner, device.proposal, v7ProposalPin(device.proposal), clock));
    const proof = value(await proveV7Device(device, pending.challenge, clock));
    const certificate = value(certifyV7Device(owner, role, pending, proof, clock, recoveryKeys.signing));
    return { device, certificate };
  };
  const { device: agentDevice, certificate: agent } = await enroll('agent');
  const { device: executorDevice, certificate: executor } = await enroll('executor');
  const roster = { format: 7 as const, kind: 'enrollment-roster' as const, genesis, agent, executor };
  const grant = value(await issueV7Grant(owner, roster, undefined, 'software-fixture', clock));
  const trust = v7ApprovalAuthority(roster, grant);
  const signer = v7PrivateKey(tenant, 'agent-signing', agentDevice.keys.signing, trust.agent.signing);
  const receiver = v7PublicKey(tenant, 'executor-recipient', trust.executor.recipient);
  const recipient = v7PrivateKey(tenant, 'executor-recipient', executorDevice.keys.recipient, trust.executor.recipient);
  const alternate = v7PrivateKey(tenant, 'agent-reply', agentDevice.keys.recipient, trust.agent.recipient);
  const ownerSigner = v7PrivateKey(tenant, 'owner-signing', owner.keys.signing, genesis.body.signing);
  if (!signer || !receiver || !recipient || !alternate || !ownerSigner) throw new Error('Invalid fixed-clock fixture');
  const initial = { ...trust.request, job: v7Nonce(), operation: 'fixture.read', operationVersion: 1, projection: 'numeric-status',
    args: {}, purpose: 'synthetic fixture', issuedAt: now, expiresAt: now + v7IntentMs } as const;
  const intent = v7Sign('job-intent', tenant, initial, signer);
  const executorSigner = v7PrivateKey(tenant, 'executor-signing', executorDevice.keys.signing, trust.executor.signing);
  const reply = v7PublicKey(tenant, 'agent-reply', trust.agent.recipient);
  if (!executorSigner || !reply) throw new Error('Invalid receipt authority');
  return { owner, ownerSigner, roster, grant, trust, signer, receiver, recipient, alternate, initial, intent, tenant, executorSigner, reply };
};

describe('v7 pinned approval primitives', () => {
  it('checks authenticated binding and both signed time windows against the locally computed effect', async () => {
    const { trust, initial, signer, intent, tenant, grant } = await fixture();
    const object = v7Nonce();
    const intentId = v7Nonce();
    const peer = { name: 'fixture.invalid', address: '127.0.0.1', caSha256: v7Nonce(), spki: v7Nonce(), port: 443 } as const;
    const { binding, effect } = makeV7ApprovalChallenge(trust, intent, object, intentId, v7Nonce(), now, peer);
    const expected = { object, intentId, effectDigest: v7ApprovalEffectDigest(effect) };
    for (const change of [{ caSha256: v7Nonce() }, { spki: v7Nonce() }, { port: 8443 }]) {
      expect(verifyV7ApprovalBinding(binding, intent, trust, { ...expected,
        effectDigest: v7ApprovalEffectDigest({ ...effect, peer: { ...peer, ...change } }) }, now))
        .toMatchObject({ error: { code: 'approval_invalid' } });
    }
    expect(v7ApprovalCurrent(trust, now)).toBe(true);
    expect(v7ApprovalCurrent(trust, now - 1)).toBe(false);
    expect(v7ApprovalCurrent(trust, grant.body.header.expiresAt)).toBe(false);
    expect(verifyV7Intent(intent, trust, now - 1)).toEqual({ ok: false, error: { code: 'conflict', message: 'V7 approval input is not yet valid', details: 'delivery-deferred' } });
    expect(verifyV7Intent(intent, trust, now)).toEqual({ ok: true, value: true });
    expect(verifyV7Intent(v7Sign('job-intent', tenant, { ...initial, expiresAt: initial.expiresAt + 1 }, signer), trust, now))
      .toMatchObject({ error: { code: 'approval_invalid' } });
    expect(verifyV7ApprovalBinding(binding, intent, trust, expected, now)).toEqual({ ok: true, value: true });
    expect(verifyV7ApprovalBinding(binding, intent, trust, expected, now - 1)).toEqual({ ok: false, error: { code: 'conflict', message: 'V7 approval input is not yet valid', details: 'delivery-deferred' } });
    for (const changed of [{ grant: v7Nonce() }, { job: v7Nonce() }, { intentId: v7Nonce() }, { intentDigest: v7Nonce() },
      { effectDigest: v7Nonce() }, { stateDigest: v7Nonce() }, { issuedAt: now - 1 }]) {
      expect(verifyV7ApprovalBinding({ ...binding, ...changed }, intent, trust, expected, now))
        .toMatchObject({ error: { code: 'approval_invalid' } });
    }
    expect(verifyV7ApprovalBinding(binding, intent, trust, expected, now + v7ReviewMs))
      .toMatchObject({ error: { code: 'credential_expired' } });
    expect(verifyV7ApprovalBinding({ ...binding, expiresAt: trust.deadline + 1 }, intent, trust, expected, now))
      .toMatchObject({ error: { code: 'approval_invalid' } });
    expect(matchesV7Coordinates({}, { executor: trust.executor.id })).toBe(false);
  });

  it('fails closed at each stage of the sealed record check and rejects an incompatible owner policy copy', async () => {
    const { owner, ownerSigner, roster, grant, trust, signer, receiver, recipient, alternate, intent, tenant } = await fixture();
    const send = async (contents: unknown = intent) => sealV7Approval('intent', tenant, contents, signer, receiver);
    const key = { purpose: 'agent-signing' as const, spki: trust.agent.signing };
    const original = await send();
    const open = (record = original, use = recipient) => openV7Approval(record, 'intent', tenant, v7JobIntentSchema, key, use);
    expect(value(await open())).toEqual(intent);
    expect(await open({ ...original, payload: 'AA' })).toMatchObject({ ok: false });
    expect(await open({ ...original, kind: 'decision' })).toMatchObject({ ok: false });
    expect(await open({ ...original, id: v7Nonce() })).toMatchObject({ ok: false });
    const box = { enc: Buffer.alloc(65).toString('base64url'), wrappedKey: Buffer.alloc(24).toString('base64url') };
    const badKind = (kind: 'decision' | 'intent', wrongKey = false) => v7MailRecordSchema.parse({ ...original, id: v7Digest(kind, box),
      payload: Buffer.from(v7CanonicalBytes(v7Sign(kind, tenant, box, wrongKey ? ownerSigner : signer))).toString('base64url') });
    expect(await open(badKind('decision'))).toMatchObject({ ok: false });
    expect(await open(badKind('intent', true))).toMatchObject({ ok: false });
    expect(await open(original, alternate)).toMatchObject({ ok: false });
    expect(await open(await send({ type: 'approved' }))).toMatchObject({ ok: false });
    expect(await verifyV7OwnerPolicy(owner, roster, grant)).toBe(true);
    expect(await verifyV7OwnerPolicy({ ...owner, keys: { ...owner.keys, recipient: owner.keys.signing } }, roster, grant)).toBe(false);
    expect(await verifyV7OwnerPolicy(owner, roster, { ...grant, signature: Buffer.alloc(64).toString('base64url') })).toBe(false);
    expect(await verifyV7OwnerPolicy(owner, roster, v7Sign('read-grant', tenant, { ...grant.body, ownerReview: box }, ownerSigner))).toBe(false);
  });

  it('exposes equal receipt ciphertext lengths and returns each exact projection to the agent', async () => {
    const { trust, intent, tenant, executorSigner, reply, alternate } = await fixture();
    const lengths = [];
    for (const status of ['healthy', 'degraded'] as const) {
      for (const count of [0, 10_000]) {
        const receipt = v7ApprovalReceiptSchema.parse({ ...trust.request, job: intent.body.job, intentId: v7Nonce(),
          intentDigest: v7SignedDigest(intent), decisionId: v7Nonce(), sequence: 1, previous: null, signedAt: now,
          outcome: { status: 'ok', projection: { status, count } } });
        const record = v7MailRecordSchema.parse(await sealV7Approval('receipt', tenant, receipt, executorSigner, reply));
        const wire = value(parseV7Wire(v7OpaqueApprovalSchema, Buffer.from(record.payload, 'base64url')));
        lengths.push(Buffer.from(wire.body.wrappedKey, 'base64url').byteLength);
        expect(value(await openV7Approval(record, 'receipt', tenant, v7ApprovalReceiptSchema,
          { purpose: 'executor-signing', spki: trust.executor.signing }, alternate))).toEqual(receipt);
      }
    }
    expect(new Set(lengths).size).toBe(1);
  });

  it('rejects authenticated receipts with malformed fixed-size encoding', async () => {
    const { trust, tenant, executorSigner, reply, alternate } = await fixture();
    const kind = 'receipt';
    const info = v7CanonicalBytes([v7Protocol, 'mail', kind, tenant, reply.kid]);
    const aad = v7CanonicalBytes([v7Protocol, 'approval-box', 7]);
    const open = async (plain: Uint8Array) => {
      const box = await sealV7DataKey(reply.publicKey, info, aad, plain);
      const record = v7MailRecordSchema.parse({ format: 7, kind, id: v7Digest(kind, box),
        payload: Buffer.from(v7CanonicalBytes(v7Sign(kind, tenant, box, executorSigner))).toString('base64url') });
      return openV7Approval(record, kind, tenant, v7ApprovalReceiptSchema,
        { purpose: 'executor-signing', spki: trust.executor.signing }, alternate);
    };
    const nonZeroPadding = new Uint8Array(1024);
    nonZeroPadding.set([1, 0x7b, 0x7d, 0, 0x7f]);
    for (const plain of [Uint8Array.of(1), new Uint8Array(1024), new Uint8Array(1024).fill(1), nonZeroPadding]) {
      expect(await open(plain)).toMatchObject({ ok: false });
    }
    await expect(sealV7Approval(kind, tenant, { oversized: 'x'.repeat(1024) }, executorSigner, reply))
      .rejects.toThrow('V7 receipt exceeds fixed capacity');
  });

  it('bounds unexpired recovery without evicting any signed outcome or extending its deadline', async () => {
    const { trust, intent } = await fixture();
    const intentId = v7Nonce();
    const peer = { name: 'fixture.invalid', address: '127.0.0.1', caSha256: v7Nonce(), spki: v7Nonce(), port: 443 } as const;
    const { binding } = makeV7ApprovalChallenge(trust, intent, v7Nonce(), intentId, v7Nonce(), now, peer);
    const mail = { format: 7 as const, id: v7Nonce(), payload: 'AA' };
    const reserved = v7ApprovalJournalSchema.parse({ format: 8, intent: { ...mail, id: intentId, kind: 'intent' },
      job: binding.job, expiresAt: now + v7IntentMs, challenge: { binding, mail: { ...mail, kind: 'challenge' } },
      decision: { id: v7Nonce(), recordDigest: v7Nonce(), phase: 'reserved', receipt: { ...mail, kind: 'receipt' } } });
    const first = value(retainV7Receipts(undefined, reserved, now));
    const [latest] = first;
    if (!latest) throw new Error('Missing sealed receipt');
    const full = [...first, ...Array.from({ length: 3 }, () => ({ ...latest, decisionId: v7Nonce() }))];
    const deadline = v7ReceiptRecoveryDeadline(reserved.expiresAt);
    expect(value(retainV7Receipts(full, reserved, deadline - 1))).toEqual([...full.slice(1), latest]);
    const overflow = { ...reserved, decision: { id: v7Nonce(), recordDigest: v7Nonce(), phase: 'reserved' as const, receipt: latest.receipt } };
    expect(retainV7Receipts(full, overflow, deadline - 1)).toMatchObject({ error: { code: 'conflict' } });
    expect(value(retainV7Receipts(full, overflow, deadline))).toEqual([]);
  });

  it('does not replace a live slot or reuse reserved/finalized quota', () => {
    const intent = v7MailRecordSchema.parse({ format: 7, id: v7Nonce(), kind: 'intent', payload: 'AA' });
    const next = { ...intent, id: v7Nonce() };
    const journal = value(admitV7Intent(undefined, intent, v7Nonce(), now + 1, now));
    const decision = { id: v7Nonce(), recordDigest: v7Nonce(), receipt: { ...intent, kind: 'receipt' as const }, phase: 'reserved' as const };
    expect(admitV7Intent(journal, next, v7Nonce(), now + 1, now)).toMatchObject({ error: { code: 'conflict' } });
    expect(admitV7Intent(journal, next, v7Nonce(), now + 2, now + 1)).toMatchObject({ value: { intent: next } });
    expect(reserveV7Decision(journal, decision)).toMatchObject({ error: { code: 'approval_invalid' } });
    const reserved = { ...journal, decision };
    expect(admitV7Intent(reserved, next, v7Nonce(), now + 2, now + 1)).toMatchObject({ error: { code: 'conflict' } });
    expect(finishV7Decision(journal, decision.id, decision.receipt)).toMatchObject({ error: { code: 'approval_invalid' } });
    expect(finishV7Decision(reserved, v7Nonce(), decision.receipt)).toMatchObject({ error: { code: 'approval_invalid' } });
    const finished = value(finishV7Decision(reserved, decision.id, decision.receipt));
    expect(finishV7Decision(finished, decision.id, decision.receipt)).toMatchObject({ error: { code: 'approval_invalid' } });
    expect(admitV7Intent(finished, next, v7Nonce(), now + 2, now + 1)).toMatchObject({ error: { code: 'conflict' } });
  });
});
