import { z } from 'zod';

import type { JsonValue } from './canonical-json.js';
import { ERROR_CODES } from './errors.js';
import { EncryptedBlobSchema } from './encrypted-blob.js';
import { hashSchema, nullableIsoDateTimeSchema, nonEmptyStringSchema, uuidSchema } from './primitives.js';

export const operationStatusSchema = z.enum([
  'proposed',
  'approved',
  'rejected',
  'executing',
  'executed',
  'failed',
  'undoing',
  'undone',
  'undo_failed',
  'cancelled',
  'expired',
]);

export const operationKindSchema = z.enum(['read', 'write', 'undo']);

export type JsonObject = { readonly [key: string]: JsonValue };

type OperationInputSchema = z.ZodObject;

export interface ConstrainableArg {
  path: string;
  absenceWidens?: boolean;
  absenceWidening?: string;
  advisory?: string;
  containment?: { relation: string; self: 'allowed' | 'denied'; required: boolean };
  mustConstrain?: boolean;
  namedValues?: string[];
}

export const OPERATION_CUSTODIES = ['google', 'secrets'] as const;

export type OperationCustody = (typeof OPERATION_CUSTODIES)[number];

interface OperationMetaBase {
  id: string;
  provider: string;
  version: string;
  title: string;
  scopes: readonly string[];
  input: OperationInputSchema;
  constrainable: readonly ConstrainableArg[];
  idempotent: boolean;
  custody: OperationCustody;
}

export type OperationMeta =
  | (OperationMetaBase & { readOnly: true; riskClass: 'low' | 'medium' })
  | (OperationMetaBase & {
      readOnly: false;
      reversible: true;
      undoReversible: boolean;
      riskClass: 'low' | 'medium' | 'high';
    })
  | (OperationMetaBase & { readOnly: false; reversible: false; riskClass: 'irreversible'; resourceAutoPolicy?: true });

export type ConnectionOperationMeta = OperationMeta & { custody: 'google' };

export type SecretsOperationMeta = OperationMeta & { custody: 'secrets' };

type WithoutCustody<Meta> = Meta extends unknown ? Omit<Meta, 'custody'> : never;

export type OperationMetaWithoutCustody = WithoutCustody<OperationMeta>;

export const withCustody =
  <Custody extends OperationCustody>(custody: Custody) =>
  <Meta extends OperationMetaWithoutCustody>(meta: Meta): Meta & { custody: Custody } => ({ ...meta, custody });

export type PreviewBlock =
  | {
      kind: 'resource';
      role?: string | undefined;
      provider: string;
      id: string;
      title: string;
      titleOrigin?: 'provider' | undefined;
      subtitle?: string | undefined;
      meta: Record<string, string>;
      metaOrigin?: 'provider' | undefined;
    }
  | { kind: 'diff'; label: string; adding: readonly string[]; removing: readonly string[] }
  | { kind: 'count'; label: string; value: number }
  | { kind: 'text'; label: string; value: string }
  | { kind: 'unavailable'; reason: string }
  | { kind: 'group'; blocks: readonly PreviewBlock[] };

export type UntrustedText = { label: string; value: string };

export type OperationPreview = { block: PreviewBlock; untrusted: readonly UntrustedText[] };

type PreviewBlockKindCoverage = { readonly [Kind in PreviewBlock['kind']]: Kind };

const previewBlockKindCoverage = {
  resource: 'resource',
  diff: 'diff',
  count: 'count',
  text: 'text',
  unavailable: 'unavailable',
  group: 'group',
} satisfies PreviewBlockKindCoverage;

export const PREVIEW_BLOCK_KINDS = [
  previewBlockKindCoverage.resource,
  previewBlockKindCoverage.diff,
  previewBlockKindCoverage.count,
  previewBlockKindCoverage.text,
  previewBlockKindCoverage.unavailable,
  previewBlockKindCoverage.group,
] as const satisfies readonly PreviewBlock['kind'][];

const trustedLineSchema = z.string().regex(/^[^\r\n]+$/u);

type PreviewBlockSchema = z.ZodType<PreviewBlock>;

const previewBlockSchema: PreviewBlockSchema = z.lazy(() =>
  z.discriminatedUnion('kind', [
    z.strictObject({
      kind: z.literal('resource'),
      role: trustedLineSchema.optional(),
      provider: trustedLineSchema,
      id: trustedLineSchema,
      title: trustedLineSchema,
      titleOrigin: z.literal('provider').optional(),
      subtitle: trustedLineSchema.optional(),
      meta: z.record(trustedLineSchema, trustedLineSchema),
      metaOrigin: z.literal('provider').optional(),
    }),
    z.strictObject({ kind: z.literal('diff'), label: trustedLineSchema, adding: trustedLineSchema.array(), removing: trustedLineSchema.array() }),
    z.strictObject({ kind: z.literal('count'), label: trustedLineSchema, value: z.number() }),
    z.strictObject({ kind: z.literal('text'), label: trustedLineSchema, value: z.string().max(20_000) }),
    z.strictObject({ kind: z.literal('unavailable'), reason: trustedLineSchema }),
    z.strictObject({ kind: z.literal('group'), blocks: previewBlockSchema.array() }),
  ]),
);

export const operationPreviewSchema = z.strictObject({
  block: previewBlockSchema,
  untrusted: z.strictObject({ label: trustedLineSchema, value: z.string() }).array(),
});

export const OperationErrorSchema = z
  .object({
    code: z.enum(ERROR_CODES),
    message: z.string().min(1),
    providerStatus: z.number().int().positive().optional(),
    details: z.unknown().optional(),
  })
  .strict();

export const OperationRecordSchema = z
  .object({
    id: uuidSchema,
    projectId: uuidSchema.nullable(),
    sequence: z.number().int().positive().nullable(),
    operationId: nonEmptyStringSchema,
    kind: operationKindSchema,
    clientRef: z.string().min(1).max(64).nullable(),
    input: EncryptedBlobSchema.nullable(),
    inputHash: hashSchema,
    status: operationStatusSchema,
    preState: EncryptedBlobSchema.nullable(),
    preStateHash: hashSchema.nullable(),
    preStatePurgedAt: nullableIsoDateTimeSchema,
    preview: EncryptedBlobSchema.nullable(),
    previewedAt: nullableIsoDateTimeSchema,
    resultPreview: EncryptedBlobSchema.nullable(),
    result: EncryptedBlobSchema.nullable(),
    error: OperationErrorSchema.nullable(),
    attempts: z.number().int().nonnegative(),
    undoesOperationId: uuidSchema.nullable(),
    undoneByOperationId: uuidSchema.nullable(),
    boundRegistryVersion: nonEmptyStringSchema.nullable(),
    proposedAt: nullableIsoDateTimeSchema,
    decidedAt: nullableIsoDateTimeSchema,
    startedAt: nullableIsoDateTimeSchema,
    finishedAt: nullableIsoDateTimeSchema,
  })
  .strict()
  .refine((record) => record.kind !== 'read' || record.sequence === null, {
    message: 'read operation records must not carry a sequence',
    path: ['sequence'],
  })
  .refine((record) => (record.kind === 'undo') === (record.undoesOperationId !== null), {
    message: 'undo operation records must be linked exactly when kind is undo',
    path: ['undoesOperationId'],
  });

export type OperationStatus = z.infer<typeof operationStatusSchema>;

export type OperationKind = z.infer<typeof operationKindSchema>;

export type OperationError = z.infer<typeof OperationErrorSchema>;

export type OperationRecord = z.infer<typeof OperationRecordSchema>;
