import { z } from 'zod';

import { uuidSchema } from '../domain/primitives.ts';
import { v7DecisionChoiceSchema, type V7ApprovalJournal, type V7ReceiptOutbox } from './v7-approval.ts';
import { v7StoredVersionSchema } from './v7-record.ts';
import { v7Base64url, v7DigestSchema } from './v7-wire.ts';
import { v7CompiledHaRead, v7CompiledRead, v7CompiledStatusRead, v7StatusReadProfileIdSchema } from './v7-scoped-read.ts';

const format = z.literal(7);
const spki = v7Base64url(91);
const pkcs8 = v7Base64url(138);
const time = z.int().positive();
const generation = z.literal(1);
const signature = v7Base64url(64);
const interval = { issuedAt: time, expiresAt: time };
const signed = <Kind extends string, Body extends z.ZodType>(kind: Kind, body: Body) => z.strictObject({
  format, kind: z.literal(kind), body, signature,
});

const v7ParticipantRoleSchema = z.enum(['executor', 'agent']);
const publicPair = { signing: spki, recipient: spki };
const privatePair = z.strictObject({ signing: pkcs8, recipient: pkcs8 });
export const v7ProposalSchema = z.strictObject({
  format, kind: z.literal('enrollment-proposal'), tenantId: uuidSchema, genesis: v7DigestSchema,
  id: uuidSchema, role: v7ParticipantRoleSchema, ...publicPair, assurance: z.literal('software-fixture'),
}).refine(({ signing, recipient }) => signing !== recipient);

export const v7GenesisSchema = signed('enrollment-genesis', z.strictObject({
  tenantId: uuidSchema, generation, root: spki, recovery: spki, ownerId: uuidSchema, ...publicPair,
  authority: z.literal('enroll-agent-and-issue-policy'), ...interval,
  poolId: uuidSchema, secretId: uuidSchema,
}).refine(({ root, recovery, signing, recipient }) => new Set([root, recovery, signing, recipient]).size === 4));

const sealed = (ciphertext: z.ZodType<string>) => z.strictObject({ enc: v7Base64url(65), wrappedKey: ciphertext });
const challengeContext = z.strictObject({
  tenantId: uuidSchema, proposal: v7ProposalSchema, nonce: v7DigestSchema, ...interval,
});
export const v7ChallengeSchema = signed('enrollment-challenge', z.strictObject({
  context: challengeContext, box: sealed(v7Base64url(48)),
}));
export const v7ProofSchema = signed('enrollment-proof', z.strictObject({
  context: challengeContext, challenge: v7DigestSchema, possession: v7DigestSchema,
}));
export const v7ParticipantCertificateSchema = signed('participant-certificate', z.strictObject({
  proposal: v7ProposalSchema, generation, serial: uuidSchema, ...interval,
  allowedPool: uuidSchema.nullable(), authority: z.enum(['execute-read', 'request-read']),
}));
export const v7RosterSchema = z.strictObject({
  format, kind: z.literal('enrollment-roster'), genesis: v7GenesisSchema,
  executor: v7ParticipantCertificateSchema, agent: v7ParticipantCertificateSchema,
});

export { v7CompiledRead };
const batch = v7CompiledRead;
const live = v7CompiledStatusRead;
const ha = v7CompiledHaRead;
const commonPolicy = {
  operationVersion: z.literal(1), method: z.literal('GET'), maximumCalls: z.literal(1),
  authorization: z.literal('bearer'), poolId: uuidSchema, secretId: uuidSchema, staticVersion: z.literal(1),
};
export const v7ReadPolicySchema = z.discriminatedUnion('operation', [
  z.strictObject({ ...commonPolicy, operation: z.literal(batch.operation), origin: z.literal(batch.origin), path: z.literal(batch.path),
    mode: z.literal(batch.mode), fields: z.literal(batch.fields), projection: z.literal(batch.projection) }),
  z.strictObject({ ...commonPolicy, operation: z.literal(live.operation), origin: z.literal(live.origin), path: z.literal(live.path),
    mode: z.literal(live.mode), fields: z.literal(live.fields), projection: z.literal(live.projection) }),
  z.strictObject({ ...commonPolicy, operation: z.literal(ha.operation), origin: z.literal(ha.origin), path: z.literal(ha.path),
    mode: z.literal(ha.mode), fields: z.literal(ha.fields), projection: z.literal(ha.projection) }),
]);

const v7AssuranceSchema = z.enum(['software-fixture', 'hardware-required']);
export const v7GrantSchema = signed('read-grant', z.strictObject({
  header: z.strictObject({
    tenantId: uuidSchema, generation, executorId: uuidSchema, executorRecipient: v7DigestSchema, agentId: uuidSchema,
    agentSigning: v7DigestSchema, replyAudience: v7DigestSchema, roster: v7DigestSchema, profile: v7DigestSchema,
    assurance: v7AssuranceSchema, epoch: time, previous: v7DigestSchema.nullable(), ...interval,
  }), executor: sealed(v7Base64url(17, 2048)), ownerReview: sealed(v7Base64url(17, 2048)),
}));
export const v7OwnerFixtureSchema = z.strictObject({
  format, kind: z.literal('owner-fixture'), genesis: v7GenesisSchema, keys: privatePair,
  staticRecord: v7StoredVersionSchema.nullable(),
  issuer: z.strictObject({ roster: v7RosterSchema, grant: v7GrantSchema }).nullable(),
});
export const v7SeatIdentitySchema = z.strictObject({ genesis: v7GenesisSchema, proposal: v7ProposalSchema, keys: privatePair });
export const v7PendingChallengeSchema = z.strictObject({
  format, kind: z.literal('pending-challenge'), challenge: v7ChallengeSchema, possession: v7DigestSchema,
});
export const v7KitSchema = z.strictObject({
  format, kind: z.literal('synthetic-recovery-kit'), tenantId: uuidSchema, genesis: v7DigestSchema, root: v7DigestSchema,
  wrappingKey: v7DigestSchema,
});
export const v7KitBackupSchema = z.strictObject({
  format, kind: z.literal('synthetic-recovery-backup'), tenantId: uuidSchema, genesis: v7DigestSchema, root: v7DigestSchema,
  nonce: v7Base64url(12), box: v7Base64url(17, 1024),
});

export type V7ParticipantRole = z.infer<typeof v7ParticipantRoleSchema>;
export type V7Proposal = z.infer<typeof v7ProposalSchema>;
export type V7Genesis = z.infer<typeof v7GenesisSchema>;
export type V7ParticipantCertificate = z.infer<typeof v7ParticipantCertificateSchema>;
export type V7Challenge = z.infer<typeof v7ChallengeSchema>;
export type V7Proof = z.infer<typeof v7ProofSchema>;
export type V7Roster = z.infer<typeof v7RosterSchema>;
export type V7Grant = z.infer<typeof v7GrantSchema>;
export type V7Assurance = z.infer<typeof v7AssuranceSchema>;
export interface V7LocalHead {
  roster: V7Roster;
  grant: V7Grant;
  clockFloor: number;
  staticObjectId: string | null;
  approvalJournal?: V7ApprovalJournal;
  receiptOutbox?: V7ReceiptOutbox;
}
export type V7OwnerFixture = z.infer<typeof v7OwnerFixtureSchema>;
export type V7DeviceFixture = z.infer<typeof v7SeatIdentitySchema>;
export type V7PendingChallenge = z.infer<typeof v7PendingChallengeSchema>;
export type V7Kit = z.infer<typeof v7KitSchema>;
export type V7KitBackup = z.infer<typeof v7KitBackupSchema>;
export const v7RecoveryKeysSchema = privatePair;

const localPath = z.string().min(1).max(4096);
export const v7OwnerArgsSchema = z.union([
  z.tuple([z.literal('init'), localPath, localPath]),
  z.tuple([z.literal('verify-kit'), localPath, localPath, localPath]),
  z.tuple([z.literal('challenge'), localPath, localPath, v7DigestSchema]),
  z.tuple([z.literal('certify-executor'), localPath, localPath, localPath, localPath]),
  z.tuple([z.literal('certify-agent'), localPath, localPath]),
  z.tuple([z.literal('issue'), localPath, v7AssuranceSchema, v7StatusReadProfileIdSchema.optional()]),
  z.tuple([z.literal('export'), localPath]),
  z.tuple([z.literal('seal-static'), localPath, localPath, localPath]),
  z.tuple([z.literal('export-static'), localPath, localPath]),
  z.tuple([z.literal('review-open'), localPath, v7DigestSchema, localPath]),
  z.tuple([z.literal('review'), localPath, localPath]),
  z.tuple([z.literal('review-decide'), localPath, localPath, v7DigestSchema, v7DecisionChoiceSchema, localPath]),
]);
export const v7ExecutorArgsSchema = z.union([
  z.tuple([z.literal('self-test')]),
  z.tuple([z.literal('propose'), v7ParticipantRoleSchema, localPath, localPath, v7DigestSchema]),
  z.tuple([z.literal('prove'), localPath, localPath]),
  z.tuple([z.literal('accept'), localPath, localPath, localPath, v7DigestSchema.optional()]),
  z.tuple([z.literal('accept-chain'), localPath, localPath, localPath, localPath]),
  z.tuple([z.literal('open'), localPath]),
  z.tuple([z.literal('pin-static'), localPath, localPath, v7DigestSchema]),
  z.tuple([z.literal('checkpoint'), localPath]),
  z.tuple([z.literal('backup'), localPath, localPath, v7DigestSchema]),
  z.tuple([z.literal('verify-backup'), localPath, v7DigestSchema]),
  z.tuple([z.literal('restore'), localPath, localPath, v7DigestSchema]),
  z.tuple([z.literal('intent'), localPath, localPath, localPath]),
  z.tuple([z.literal('resume-intent'), localPath, localPath]),
  z.tuple([z.literal('receive-intent'), localPath, localPath]),
  z.tuple([z.literal('receive-review'), localPath, localPath, localPath]),
  z.tuple([z.literal('receive-decision'), localPath, localPath, localPath, z.literal('dispatch').optional()]),
  z.tuple([z.literal('receive-receipt'), localPath, localPath]),
  z.tuple([z.literal('receipt-status'), localPath]),
  z.tuple([z.literal('receipt-outbox'), localPath, localPath, v7DigestSchema.optional()]),
]);
export type V7OwnerArgs = z.infer<typeof v7OwnerArgsSchema>;
export type V7ExecutorArgs = Exclude<z.infer<typeof v7ExecutorArgsSchema>, ['self-test']>;
