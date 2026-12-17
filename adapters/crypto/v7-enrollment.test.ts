import { randomBytes, randomUUID, timingSafeEqual } from 'node:crypto';

import { beforeAll, describe, expect, it, vi } from 'vitest';

import {
  v7ChallengeSchema, v7GrantSchema, v7ProposalSchema,
  type V7DeviceFixture, type V7Grant, type V7LocalHead, type V7ParticipantRole, type V7Roster,
} from '#core/contract/v7-enrollment.ts';
import { v7SeatSchema } from '#core/contract/v7-seat.ts';
import { parseV7Wire, v7CanonicalBytes, v7Protocol } from '#core/contract/v7-wire.ts';
import { conflict } from '#core/domain/errors.ts';
import { err, ok, type Result } from '#core/domain/result.ts';

import { v7NewKey, v7PrivateKey, v7ProposalPin, v7PublicKey, v7Sign, v7SignedDigest } from './v7-credentials.ts';
import { certifyV7Device, challengeV7Device, initializeV7Owner, proposeV7Device, proveV7Device, verifyV7Genesis, verifyV7Roster } from './v7-enrollment.ts';
import { openV7DataKey, sealV7DataKey } from './v7-hpke.ts';
import { openV7Kit, sealV7Kit } from './v7-kit.ts';
import { acceptV7Head, issueV7Grant, reopenV7Head } from './v7-policy.ts';

vi.mock('node:crypto', { spy: true });

const value = <T>(result: Result<T, unknown>): T => {
  expect(result.ok).toBe(true);
  if (!result.ok) throw new Error('Expected successful v7 result');
  return result.value;
};
const required = <T>(item: T | undefined): T => {
  if (item === undefined) throw new Error('Expected v7 fixture');
  return item;
};
const fingerprint = () => randomBytes(32).toString('base64url');
const now = 1_800_000_000_000;

const anchor = value(initializeV7Owner(now));
const { owner, recoveryKeys } = anchor;
const { genesis } = owner;
const { tenantId } = genesis.body;
const genesisPin = v7SignedDigest(genesis);
const propose = (role: V7ParticipantRole) => value(proposeV7Device(genesis, genesisPin, role, now));
const ownerKey = required(v7PrivateKey(tenantId, 'owner-signing', owner.keys.signing, genesis.body.signing));
const executor = propose('executor');
const agent = propose('agent');
const challenge = async (device: V7DeviceFixture) =>
  value(await challengeV7Device(owner, device.proposal, v7ProposalPin(device.proposal), () => now));
const enroll = async (device: V7DeviceFixture) => {
  const pending = await challenge(device);
  const proof = value(await proveV7Device(device, pending.challenge, () => now));
  return value(certifyV7Device(owner, device.proposal.role, pending, proof, () => now, recoveryKeys.signing));
};
const resign = (body: V7Grant['body']) => v7Sign('read-grant', tenantId, body, ownerKey);
const initial = (grant: V7Grant) => ({ initialPin: v7SignedDigest(grant) });

let roster: V7Roster;
let grant: V7Grant;
let head: V7LocalHead;
beforeAll(async () => {
  roster = { format: 7, kind: 'enrollment-roster', genesis, executor: await enroll(executor), agent: await enroll(agent) };
  grant = value(await issueV7Grant(owner, roster, undefined, 'software-fixture', () => now));
  head = value(await acceptV7Head(executor, roster, grant, () => now, initial(grant)));
});

describe('v7 independent enrollment', () => {
  it('pins genesis out of band and checks the trusted owner keys and interval', () => {
    expect(verifyV7Genesis(genesis, genesisPin, now)).toBe(true);
    expect(proposeV7Device(genesis, fingerprint(), 'executor', now).ok).toBe(false);
    expect(proposeV7Device(genesis, genesisPin, 'executor', genesis.body.expiresAt).ok).toBe(false);
    expect(verifyV7Genesis({ ...genesis, signature: 'A'.repeat(86) }, genesisPin, now)).toBe(false);
  });

  it('requires the complete console-confirmed key pair and rejects cross-tenant proposals', async () => {
    const otherDevice = propose('executor');
    const changed = { ...executor.proposal, recipient: otherDevice.proposal.recipient };
    await expect(challengeV7Device(owner, changed, v7ProposalPin(executor.proposal), () => now)).resolves.toMatchObject({ ok: false });
    const foreign = { ...executor.proposal, tenantId: randomUUID() };
    await expect(challengeV7Device(owner, foreign, v7ProposalPin(foreign), () => now)).resolves.toMatchObject({ ok: false });
    const malformed = { ...executor.proposal, signing: Buffer.alloc(91).toString('base64url') };
    await expect(challengeV7Device(owner, malformed, v7ProposalPin(malformed), () => now)).resolves.toMatchObject({ ok: false });
    const badRecipient = { ...executor.proposal, recipient: malformed.signing };
    await expect(challengeV7Device(owner, badRecipient, v7ProposalPin(badRecipient), () => now)).resolves.toMatchObject({ ok: false });
  });

  it('requires both the authentic challenge signature and distinct private keys', async () => {
    const pending = await challenge(executor);
    const issued = pending.challenge;
    const other = propose('executor');
    const copied = { ...executor, keys: { ...executor.keys, recipient: other.keys.recipient } };
    await expect(proveV7Device(copied, issued, () => now)).resolves.toMatchObject({ ok: false });
    await expect(proveV7Device(agent, issued, () => now)).resolves.toMatchObject({ ok: false });
    const alteredBox = { ...issued.body, box: { ...issued.body.box, wrappedKey: Buffer.alloc(48).toString('base64url') } };
    await expect(proveV7Device(executor, { ...issued, body: alteredBox }, () => now)).resolves.toMatchObject({ ok: false });
    const ownerSignedBadBox = v7Sign('enrollment-challenge', tenantId, alteredBox, ownerKey);
    await expect(proveV7Device(executor, ownerSignedBadBox, () => now)).resolves.toMatchObject({ ok: false });
    await expect(proveV7Device(executor, issued, () => issued.body.context.expiresAt)).resolves.toMatchObject({ ok: false });
  });

  it('rejects a stale challenge, proof replay, guesses and wrong roles even with the signing key', async () => {
    const pending = await challenge(executor);
    const proof = value(await proveV7Device(executor, pending.challenge, () => now));
    expect(certifyV7Device(owner, 'agent', pending, proof, () => now).ok).toBe(false);
    expect(certifyV7Device(owner, 'executor', pending, proof, () => now).ok).toBe(false);
    expect(certifyV7Device(owner, 'executor', pending, proof, () => pending.challenge.body.context.expiresAt, recoveryKeys.signing).ok).toBe(false);
    expect(certifyV7Device(owner, 'executor', await challenge(executor), proof, () => now, recoveryKeys.signing).ok).toBe(false);
    const signKey = required(v7PrivateKey(tenantId, 'executor-signing', executor.keys.signing, executor.proposal.signing));
    const guessed = v7Sign('enrollment-proof', tenantId, { ...proof.body, possession: fingerprint() }, signKey);
    expect(certifyV7Device(owner, 'executor', pending, guessed, () => now, recoveryKeys.signing).ok).toBe(false);
    const changedContext = v7Sign('enrollment-proof', tenantId, { ...proof.body, context: { ...proof.body.context, nonce: fingerprint() } }, signKey);
    expect(certifyV7Device(owner, 'executor', pending, changedContext, () => now, recoveryKeys.signing).ok).toBe(false);
    expect(certifyV7Device(owner, 'executor', pending, { ...proof, signature: 'A'.repeat(86) }, () => now, recoveryKeys.signing).ok).toBe(false);
  });

  it('compares only canonical, signed possession digests using the fixed-size primitive', async () => {
    const pending = await challenge(executor);
    const proof = value(await proveV7Device(executor, pending.challenge, () => now));
    const signKey = required(v7PrivateKey(tenantId, 'executor-signing', executor.keys.signing, executor.proposal.signing));
    const expected = Buffer.from(pending.possession, 'base64url');
    const certify = (candidate: typeof proof, challenge = pending) =>
      certifyV7Device(owner, 'executor', challenge, candidate, () => now, recoveryKeys.signing);
    const sign = (possession: string) => v7Sign('enrollment-proof', tenantId, { ...proof.body, possession }, signKey);
    const comparison = vi.mocked(timingSafeEqual);
    comparison.mockClear();
    expect(certify(proof).ok).toBe(true);
    const refusal = certify({ ...proof, signature: 'A'.repeat(86) });
    expect(refusal).toMatchObject({ ok: false, error: { code: 'forbidden' } });
    const responses = [0, 15, 31].map((index) => {
      const changed = Buffer.from(expected);
      changed.writeUInt8(changed.readUInt8(index) ^ 1, index);
      expect(certify(sign(changed.toString('base64url')))).toEqual(refusal);
      return changed;
    });
    const noncanonical = `${'A'.repeat(42)}B`;
    expect(certify(sign(noncanonical))).toEqual(refusal);
    expect(certify(sign('A'.repeat(42)))).toEqual(refusal);
    expect(certify(proof, { ...pending, possession: noncanonical })).toEqual(refusal);
    expect(comparison.mock.calls).toEqual([expected, ...responses].map((response) => [expected, response]));
  });

  it('rejects swapped role certificates, duplicated keys and wrong certification authorities', () => {
    expect(verifyV7Roster({ ...roster, executor: roster.agent, agent: roster.executor }, genesisPin, now)).toBe(false);
    const badAuthority = v7Sign('participant-certificate', tenantId, roster.executor.body, ownerKey);
    expect(verifyV7Roster({ ...roster, executor: badAuthority }, genesisPin, now)).toBe(false);
    const reused = v7Sign('participant-certificate', tenantId, { ...roster.agent.body,
      proposal: { ...agent.proposal, signing: executor.proposal.signing } }, ownerKey);
    expect(verifyV7Roster({ ...roster, agent: reused }, genesisPin, now)).toBe(false);
  });
});

describe('v7 local read leases and checkpoints', () => {
  it('admits only enrolled devices and keeps the compiled policy sealed to executor and owner review', async () => {
    await expect(acceptV7Head(agent, roster, grant, () => now, initial(grant))).resolves.toMatchObject({ ok: true });
    await expect(acceptV7Head(propose('agent'), roster, grant, () => now, initial(grant))).resolves.toMatchObject({ ok: false });
    await expect(acceptV7Head(propose('executor'), roster, grant, () => now, initial(grant))).resolves.toMatchObject({ ok: false });
    await expect(acceptV7Head({ ...executor, keys: { ...executor.keys, signing: agent.keys.signing } }, roster, grant, () => now, initial(grant)))
      .resolves.toMatchObject({ ok: false });
    expect(JSON.stringify(grant)).not.toContain('fixture.invalid');
    const review = required(v7PrivateKey(tenantId, 'owner-review', owner.keys.recipient, genesis.body.recipient));
    const { header, ownerReview } = grant.body;
    const info = v7CanonicalBytes([v7Protocol, 'read-grant', tenantId, review.kid]);
    const reviewBytes = required(await openV7DataKey(review, info, v7CanonicalBytes(header), ownerReview));
    expect(Buffer.from(reviewBytes).toString()).toContain('https://fixture.invalid');
    const reply = required(v7PrivateKey(tenantId, 'agent-reply', agent.keys.recipient, agent.proposal.recipient));
    await expect(openV7DataKey(reply, info, v7CanonicalBytes(header), ownerReview)).resolves.toBeUndefined();
  });

  it.each(['tenantId', 'executorId', 'executorRecipient', 'agentId', 'agentSigning', 'replyAudience', 'roster', 'profile'] as const)(
    'denies an owner-signed substitution of the %s policy coordinate', async (field) => {
      const swapped = resign({ ...grant.body, header: { ...grant.body.header, [field]: fingerprint() } });
      await expect(acceptV7Head(agent, roster, swapped, () => now, initial(swapped))).resolves.toMatchObject({ ok: false });
    },
  );

  it('rejects stronger hardware requirements, expiry, future issue time and a non-independent initial pin', async () => {
    const hardware = value(await issueV7Grant(owner, roster, undefined, 'hardware-required', () => now));
    await expect(acceptV7Head(executor, roster, hardware, () => now, initial(hardware))).resolves.toMatchObject({ ok: false });
    await expect(acceptV7Head(agent, roster, hardware, () => now, initial(hardware))).resolves.toMatchObject({ ok: false });
    await expect(acceptV7Head(executor, roster, grant, () => grant.body.header.expiresAt, initial(grant)))
      .resolves.toMatchObject({ ok: false, error: { code: 'credential_expired' } });
    await expect(acceptV7Head(executor, roster, grant, () => now - 1, initial(grant))).resolves.toMatchObject({ ok: false });
    await expect(acceptV7Head(executor, roster, grant, () => now, { initialPin: fingerprint() })).resolves.toMatchObject({ ok: false });
    const overlong = resign({ ...grant.body, header: { ...grant.body.header, expiresAt: grant.body.header.expiresAt + 1 } });
    await expect(acceptV7Head(agent, roster, overlong, () => now, initial(overlong))).resolves.toMatchObject({ ok: false });
  });

  it('rejects signed but incompatible policy plaintext and signed ciphertext moved between audiences', async () => {
    const recipient = required(v7PublicKey(tenantId, 'executor-recipient', executor.proposal.recipient));
    const { header, ownerReview } = grant.body;
    const box = await sealV7DataKey(recipient.publicKey, v7CanonicalBytes([v7Protocol, 'read-grant', tenantId, recipient.kid]),
      v7CanonicalBytes(header), v7CanonicalBytes({ origin: 'https://other.invalid' }));
    for (const bad of [resign({ header, ownerReview, executor: box }), resign({ header, ownerReview, executor: ownerReview })]) {
      await expect(acceptV7Head(executor, roster, bad, () => now, initial(bad))).resolves.toMatchObject({ ok: false });
    }
  });

  it('advances only by one linked epoch, never replays or accepts a fork, and rejects clock rollback', async () => {
    const next = value(await issueV7Grant(owner, roster, grant, 'software-fixture', () => now + 1));
    const higher = value(await issueV7Grant(owner, roster, next, 'software-fixture', () => now + 2));
    const fork = value(await issueV7Grant(owner, roster, grant, 'software-fixture', () => now + 1));
    const advanced = value(await acceptV7Head(executor, roster, next, () => now + 1, { previous: head }));
    expect(advanced.grant.body.header.epoch).toBe(2);
    for (const candidate of [grant, next, fork]) {
      await expect(acceptV7Head(executor, roster, candidate, () => now + 2, { previous: advanced }))
        .resolves.toMatchObject({ ok: false, error: { code: 'conflict' } });
    }
    await expect(acceptV7Head(executor, roster, higher, () => now + 2, { previous: head })).resolves.toMatchObject({ ok: false });
    await expect(acceptV7Head(executor, roster, next, () => now + 1, initial(next))).resolves.toMatchObject({ ok: false });
    await expect(reopenV7Head(executor, advanced, () => now)).resolves.toMatchObject({ ok: false, error: { code: 'conflict' } });
    await expect(reopenV7Head(executor, advanced, () => now + 2)).resolves.toMatchObject({ ok: true, value: { head: { clockFloor: now + 2 }, current: true } });
    await expect(issueV7Grant(owner, roster, next, 'software-fixture', () => now)).resolves.toMatchObject({ ok: false });
  });

  it('issues no grant without the owner key, from a foreign, exhausted or forged predecessor, or past its lease', async () => {
    const refused = { ok: false, error: { code: 'forbidden', message: 'Local v7 authority refused' } };
    const issue = (previous: V7Grant | undefined, clock: () => number = () => now + 1) =>
      issueV7Grant(owner, roster, previous, 'software-fixture', clock);
    await expect(issueV7Grant({ ...owner, keys: { ...owner.keys, signing: recoveryKeys.signing } }, roster, undefined, 'software-fixture', () => now))
      .resolves.toMatchObject(refused);
    await expect(issue(resign({ ...grant.body, header: { ...grant.body.header, roster: fingerprint() } }))).resolves.toMatchObject(refused);
    await expect(issue(resign({ ...grant.body, header: { ...grant.body.header, epoch: Number.MAX_SAFE_INTEGER } }))).resolves.toMatchObject(refused);
    await expect(issue({ ...grant, signature: 'A'.repeat(86) })).resolves.toMatchObject(refused);
    let samples = 0;
    await expect(issue(grant, () => (samples++ === 0 ? now + 1 : now + 16 * 60_000)))
      .resolves.toMatchObject({ ok: false, error: { code: 'credential_expired' } });
    expect(samples).toBe(2);
  });

  it('follows skipped epochs only through linked records of the same roster and a safe clock', async () => {
    const next = value(await issueV7Grant(owner, roster, grant, 'software-fixture', () => now + 1));
    const higher = value(await issueV7Grant(owner, roster, next, 'software-fixture', () => now + 2));
    const fork = { ok: false, error: { code: 'conflict', message: 'Local v7 head would roll back or fork' } };
    await expect(acceptV7Head(executor, roster, higher, () => now + 2, { previous: head, readLink: () => Promise.resolve(ok(next)) }))
      .resolves.toMatchObject({ ok: true, value: { grant: { body: { header: { epoch: 3 } } }, clockFloor: now + 2 } });
    await expect(acceptV7Head(executor, roster, higher, () => now + 2, { previous: head, readLink: () => Promise.resolve(ok(grant)) }))
      .resolves.toMatchObject(fork);
    await expect(acceptV7Head(executor, roster, higher, () => now + 2,
      { previous: head, readLink: () => Promise.resolve(err(conflict('Local v7 link is missing'))) }))
      .resolves.toMatchObject({ ok: false, error: { code: 'conflict', message: 'Local v7 link is missing' } });
    await expect(acceptV7Head(executor, roster, next, () => now + 1, { previous: { ...head, roster: { ...roster, agent: roster.executor } } }))
      .resolves.toMatchObject(fork);
    await expect(acceptV7Head(executor, roster, next, () => Number.NaN, { previous: head }))
      .resolves.toMatchObject({ ok: false, error: { code: 'forbidden' } });
    await expect(reopenV7Head(executor, { ...head, grant: { ...grant, signature: 'A'.repeat(86) } }, () => now))
      .resolves.toMatchObject({ ok: false });
  });

  it('reports the observed floor on an expired authenticated policy', async () => {
    const next = value(await issueV7Grant(owner, roster, grant, 'software-fixture', () => now + 1));
    const current = value(await acceptV7Head(executor, roster, next, () => now + 1, { previous: head }));
    await expect(reopenV7Head(executor, current, () => next.body.header.expiresAt)).resolves.toMatchObject({
      ok: true, value: { head: { clockFloor: next.body.header.expiresAt }, current: false },
    });
  });
});

describe('v7 wire and offline kit', () => {
  it('rejects noncanonical, unknown, duplicate, unsupported and malformed records', async () => {
    const pending = await challenge(executor);
    expect(parseV7Wire(v7ChallengeSchema, v7CanonicalBytes(pending.challenge)).ok).toBe(true);
    const canonical = Buffer.from(v7CanonicalBytes(grant)).toString();
    for (const wire of [` ${canonical}`, `{"format":7,${canonical.slice(1)}`, canonical.replace('"format":7', '"format":8'),
      canonical.replace('"format":7', '"format":7,"unknown":0'), '{']) {
      expect(parseV7Wire(v7GrantSchema, Buffer.from(wire)).ok).toBe(false);
    }
    expect(parseV7Wire(v7GrantSchema, Buffer.alloc(65537)).ok).toBe(false);
    const body = { identity: executor, generation: 1, state: { phase: 'proposed' }, clockFloor: now };
    expect(v7SeatSchema.shape.body.safeParse(body).success).toBe(true);
    expect(v7SeatSchema.shape.body.safeParse({ ...body, clockFloor: Number.MAX_SAFE_INTEGER + 1 }).success).toBe(false);
    expect(v7ProposalSchema.safeParse({ ...executor.proposal, recipient: executor.proposal.signing }).success).toBe(false);
  });

  it('requires the independently stored wrapping key and authenticates backup context', () => {
    const { kit, backup } = required(sealV7Kit(genesis, recoveryKeys));
    expect(openV7Kit(genesis, kit, backup)).toEqual(recoveryKeys);
    expect(JSON.stringify(backup)).not.toContain(recoveryKeys.signing);
    expect(openV7Kit(genesis, { ...kit, wrappingKey: fingerprint() }, backup)).toBeUndefined();
    expect(openV7Kit(genesis, kit, { ...backup, genesis: fingerprint() })).toBeUndefined();
    expect(openV7Kit(genesis, kit, { ...backup, nonce: randomBytes(12).toString('base64url') })).toBeUndefined();
    const wrongKeys = required(sealV7Kit(genesis, { ...recoveryKeys, recipient: v7NewKey(tenantId, 'recovery-recipient').priv }));
    expect(openV7Kit(genesis, wrongKeys.kit, wrongKeys.backup)).toBeUndefined();
  });
});
