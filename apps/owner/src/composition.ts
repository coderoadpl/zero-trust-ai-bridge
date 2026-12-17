import { join } from 'node:path';
import { runV7OwnerReview } from './approval/composition.ts';

import {
  v7GenesisSchema, v7GrantSchema, v7KitBackupSchema, v7KitSchema, v7OwnerFixtureSchema, v7ParticipantCertificateSchema,
  v7PendingChallengeSchema, v7ProofSchema, v7ProposalSchema, type V7Assurance, type V7Genesis, type V7OwnerArgs,
  type V7ParticipantRole, type V7OwnerFixture, type V7Roster,
} from '#core/contract/v7-enrollment.ts';
import { v7PrivateKey, v7PublicKey, v7SignedDigest } from '#adapters/crypto/v7-credentials.ts';
import { certifyV7Device, challengeV7Device, initializeV7Owner, v7Refused, v7RosterPin, verifyV7Roster } from '#adapters/crypto/v7-enrollment.ts';
import { openV7Kit, sealV7Kit } from '#adapters/crypto/v7-kit.ts';
import { createV7Directory, readV7Bytes, readV7File, requireV7File, withV7Lock, writeV7BytesExclusive, writeV7File } from '#adapters/crypto/v7-local-store.ts';
import { issueV7Grant } from '#adapters/crypto/v7-policy.ts';
import { v7ConsoleStatus } from '#core/contract/v7-wire.ts';
import { encodeV7StoredVersion, maxV7StaticValueBytes, parseV7StoredVersion, v7TrialStaticHeader, type V7StoredVersion } from '#core/contract/v7-record.ts';
import { v7ObjectId } from '#adapters/crypto/v7-object-id.ts';
import { sealV7StoredVersion, v7StaticConflict } from '#adapters/crypto/v7-record.ts';

const init = async (directory: string, offline: string, clock: () => number) => {
  const created = initializeV7Owner(clock());
  if (!created.ok) return created;
  const { owner, recoveryKeys } = created.value;
  const archive = sealV7Kit(owner.genesis, recoveryKeys);
  if (!archive || !openV7Kit(owner.genesis, archive.kit, archive.backup)) return v7Refused();
  await createV7Directory(directory);
  await createV7Directory(offline);
  await writeV7File(offline, 'kit.json', archive.kit);
  await writeV7File(directory, 'backup.json', archive.backup);
  await writeV7File(directory, 'owner.json', owner);
  await writeV7File(directory, 'genesis.json', owner.genesis);
  return v7ConsoleStatus(`genesis=${v7SignedDigest(owner.genesis)}`);
};

const readKit = async (genesis: V7Genesis, kitFile: string, backupFile: string) => {
  const kit = await requireV7File(kitFile, v7KitSchema);
  if (!kit.ok) return kit;
  const backup = await requireV7File(backupFile, v7KitBackupSchema);
  if (!backup.ok) return backup;
  const keys = openV7Kit(genesis, kit.value, backup.value);
  return keys ? { ok: true as const, value: keys } : v7Refused();
};

const verifyKit = async (genesisFile: string, kitFile: string, backupFile: string) => {
  const genesis = await requireV7File(genesisFile, v7GenesisSchema);
  if (!genesis.ok) return genesis;
  const keys = await readKit(genesis.value, kitFile, backupFile);
  return keys.ok ? v7ConsoleStatus('kit=verified') : keys;
};

const challenge = (directory: string, proposalFile: string, pin: string, clock: () => number) => withV7Lock(directory, async () => {
  const owner = await requireV7File(join(directory, 'owner.json'), v7OwnerFixtureSchema);
  if (!owner.ok) return owner;
  const proposal = await requireV7File(proposalFile, v7ProposalSchema);
  if (!proposal.ok) return proposal;
  const role = proposal.value.role;
  const existing = await readV7File(join(directory, `${role}-certificate.json`), v7ParticipantCertificateSchema);
  if (!existing.ok) return existing;
  if (existing.value) return v7Refused();
  const pending = await challengeV7Device(owner.value, proposal.value, pin, clock);
  if (!pending.ok) return pending;
  await writeV7File(directory, `${role}-pending.json`, pending.value);
  await writeV7File(directory, `${role}-challenge.json`, pending.value.challenge);
  return v7ConsoleStatus(`challenge=${role}`);
});

const certify = (directory: string, role: V7ParticipantRole, proofFile: string, clock: () => number,
  recovery?: { kit: string; backup: string }) => withV7Lock(directory, async () => {
  const owner = await requireV7File(join(directory, 'owner.json'), v7OwnerFixtureSchema);
  if (!owner.ok) return owner;
  const existing = await readV7File(join(directory, `${role}-certificate.json`), v7ParticipantCertificateSchema);
  if (!existing.ok) return existing;
  if (existing.value) return v7Refused();
  const pending = await requireV7File(join(directory, `${role}-pending.json`), v7PendingChallengeSchema);
  if (!pending.ok) return pending;
  const proof = await requireV7File(proofFile, v7ProofSchema);
  if (!proof.ok) return proof;
  const keys = recovery ? await readKit(owner.value.genesis, recovery.kit, recovery.backup) : undefined;
  if (keys && !keys.ok) return keys;
  const certificate = certifyV7Device(owner.value, role, pending.value, proof.value, clock, keys?.value.signing);
  if (!certificate.ok) return certificate;
  await writeV7File(directory, `${role}-certificate.json`, certificate.value);
  return v7ConsoleStatus(`certified=${role}`);
});

const issuerLink = (epoch: number) => `issuer-grant-${epoch}.json`;
const exchangeLink = (epoch: number) => `grant-${epoch}.json`;

const exportGrant = async (directory: string, { roster, grant }: NonNullable<V7OwnerFixture['issuer']>) => {
  await writeV7File(directory, 'roster.json', roster);
  await writeV7File(directory, 'grant.json', grant);
  return v7ConsoleStatus(`roster=${v7RosterPin(roster)} grant=${v7SignedDigest(grant)}`);
};

const exportCurrent = (directory: string) => withV7Lock(directory, async () => {
  const owner = await requireV7File(join(directory, 'owner.json'), v7OwnerFixtureSchema);
  if (!owner.ok) return owner;
  const { issuer } = owner.value;
  if (!issuer) return v7Refused();
  for (let epoch = 1; epoch < issuer.grant.body.header.epoch; epoch += 1) {
    const link = await requireV7File(join(directory, issuerLink(epoch)), v7GrantSchema);
    if (!link.ok) return link;
    await writeV7File(directory, exchangeLink(epoch), link.value);
  }
  return exportGrant(directory, issuer);
});

const issue = (directory: string, assurance: V7Assurance, clock: () => number, profile?: Extract<V7OwnerArgs, ['issue', ...unknown[]]>[3]) => withV7Lock(directory, async () => {
  const owner = await requireV7File(join(directory, 'owner.json'), v7OwnerFixtureSchema);
  if (!owner.ok) return owner;
  const executor = await requireV7File(join(directory, 'executor-certificate.json'), v7ParticipantCertificateSchema);
  if (!executor.ok) return executor;
  const agent = await requireV7File(join(directory, 'agent-certificate.json'), v7ParticipantCertificateSchema);
  if (!agent.ok) return agent;
  const previous = owner.value.issuer?.grant;
  const roster: V7Roster = { format: 7, kind: 'enrollment-roster', genesis: owner.value.genesis, executor: executor.value, agent: agent.value };
  const grant = await issueV7Grant(owner.value, roster, previous, assurance, clock, profile);
  if (!grant.ok) return grant;
  if (previous) await writeV7File(directory, issuerLink(previous.body.header.epoch), previous);
  const issuer = { roster, grant: grant.value };
  await writeV7File(directory, 'owner.json', { ...owner.value, issuer });
  if (previous) await writeV7File(directory, exchangeLink(previous.body.header.epoch), previous);
  return exportGrant(directory, issuer);
});

const exportStaticRecord = async (record: V7StoredVersion, output: string) => {
  await writeV7BytesExclusive(output, encodeV7StoredVersion(record));
  return v7ConsoleStatus(`object=${v7ObjectId(record.body)}`);
};

const exportStatic = (directory: string, output: string) => withV7Lock(directory, async () => {
  const owner = await requireV7File(join(directory, 'owner.json'), v7OwnerFixtureSchema);
  if (!owner.ok) return owner;
  return owner.value.staticRecord ? exportStaticRecord(owner.value.staticRecord, output) : v7Refused();
});

const sealStatic = (directory: string, input: string, output: string, clock: () => number) => withV7Lock(directory, async () => {
  const owner = await requireV7File(join(directory, 'owner.json'), v7OwnerFixtureSchema);
  if (!owner.ok) return owner;
  const { genesis, issuer, keys, staticRecord } = owner.value;
  if (staticRecord) return v7StaticConflict();
  const { tenantId, signing, recovery: recoverySpki } = genesis.body;
  if (!issuer || !verifyV7Roster(issuer.roster, v7SignedDigest(genesis), clock())) return v7Refused();
  const author = v7PrivateKey(tenantId, 'owner-signing', keys.signing, signing);
  const executor = v7PublicKey(tenantId, 'executor-recipient', issuer.roster.executor.body.proposal.recipient);
  const recovery = v7PublicKey(tenantId, 'recovery-recipient', recoverySpki);
  if (!author || !executor || !recovery) return v7Refused();
  const plaintext = await readV7Bytes(input, maxV7StaticValueBytes, true);
  if (!plaintext.ok) return plaintext;
  try {
    const wire = await sealV7StoredVersion(v7TrialStaticHeader(genesis.body), plaintext.value, {
      author: { tenantId, purpose: 'owner-signing', key: author.key },
      executor: { tenantId, purpose: 'executor-recipient', key: executor.key },
      recovery: { tenantId, purpose: 'recovery-recipient', key: recovery.key },
    });
    if (!wire.ok) return wire;
    const record = parseV7StoredVersion(wire.value);
    if (!record.ok) return record;
    await writeV7File(directory, 'owner.json', { ...owner.value, staticRecord: record.value });
    return await exportStaticRecord(record.value, output);
  } finally {
    plaintext.value.fill(0);
  }
});

export const executeV7Owner = (args: V7OwnerArgs, clock: () => number) => {
  switch (args[0]) {
    case 'init': return init(args[1], args[2], clock);
    case 'verify-kit': return verifyKit(args[1], args[2], args[3]);
    case 'challenge': return challenge(args[1], args[2], args[3], clock);
    case 'certify-executor': return certify(args[1], 'executor', args[2], clock, { kit: args[3], backup: args[4] });
    case 'certify-agent': return certify(args[1], 'agent', args[2], clock);
    case 'issue': return issue(args[1], args[2], clock, args[3]);
    case 'export-static': return exportStatic(args[1], args[2]);
    case 'seal-static': return sealStatic(args[1], args[2], args[3], clock);
    case 'review-open':
    case 'review':
    case 'review-decide': return runV7OwnerReview(args, clock);
    case 'export': return exportCurrent(args[1]);
  }
};
