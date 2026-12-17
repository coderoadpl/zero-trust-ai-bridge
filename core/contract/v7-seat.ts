import { z } from 'zod';

import { v7AgentReceiptHistoryLimit, v7ApprovalJournalSchema, v7ApprovalReceiptSchema, v7IntentExportSchema, v7ReceiptOutboxSchema } from './v7-approval.ts';
import { v7GrantSchema, v7RosterSchema, v7SeatIdentitySchema, type V7LocalHead } from './v7-enrollment.ts';
import { v7Base64url, v7DigestSchema } from './v7-wire.ts';

export const v7SeatFile = 'seat-state.json';
export const v7SeatKind = 'executor-seat-state';
export const v7SeatFormat = 2;
export const v7MaxSeatBytes = 256 * 1024;
export const v7PollRotationSlots = 4;
const positive = z.int().positive();
const digest = v7DigestSchema;
const authority = { roster: v7RosterSchema, grant: v7GrantSchema };
const executor = z.strictObject({ phase: z.literal('executor'), ...authority,
  staticObjectId: digest.nullable(), journal: v7ApprovalJournalSchema.nullable(), outbox: v7ReceiptOutboxSchema,
  pollRotation: z.int().min(0).max(v7PollRotationSlots - 1).optional() });
const agent = z.strictObject({ phase: z.literal('agent'), ...authority,
  active: v7IntentExportSchema.nullable(), lastSigned: v7ApprovalReceiptSchema.nullable(),
  received: z.array(z.strictObject({ digest, deadline: positive })).max(v7AgentReceiptHistoryLimit),
});
const prepared = z.strictObject({ phase: z.literal('agent-export'), before: agent,
  base: z.strictObject({ generation: positive, clockFloor: positive, pin: digest }), preparedAtGeneration: positive,
  target: z.strictObject({ export: v7IntentExportSchema, preparedAt: positive }),
});
const body = z.strictObject({ identity: v7SeatIdentitySchema, generation: positive, clockFloor: positive,
  state: z.discriminatedUnion('phase', [z.strictObject({ phase: z.literal('proposed') }), executor, agent, prepared]),
});
export const v7SeatSchema = z.strictObject({ kind: z.literal(v7SeatKind), format: z.literal(v7SeatFormat), body, signature: v7Base64url(64) });
export type V7SeatBody = z.infer<typeof body>;
export type V7SeatState = V7SeatBody['state'];
export type V7SeatIdentity = V7SeatBody['identity'];
export type V7AgentSeat = z.infer<typeof agent>;
export type V7PreparedSeat = z.infer<typeof prepared>;
export type V7IntentExport = z.infer<typeof v7IntentExportSchema>;

export const seatHead = ({ state, clockFloor }: V7SeatBody): V7LocalHead | undefined => {
  const settled = state.phase === 'agent-export' ? state.before : state;
  if (settled.phase === 'proposed') return undefined;
  const { roster, grant } = settled;
  return { roster, grant, clockFloor,
    staticObjectId: settled.phase === 'executor' ? settled.staticObjectId : null,
    ...(settled.phase === 'executor' ? { receiptOutbox: settled.outbox, ...(settled.journal ? { approvalJournal: settled.journal } : {}) } : {}),
  };
};
