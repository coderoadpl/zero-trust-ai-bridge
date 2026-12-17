import { z } from 'zod';

const sha256 = z.string().regex(/^[0-9a-f]{64}$/u);

export const checkpointSchema = z.strictObject({
  anchor: z.strictObject({ seq: z.number().int().positive(), hash: sha256 }),
  createdAt: z.iso.datetime(),
  masterKeyKid: z.string().regex(/^sha256:[0-9a-f]{16}$/u),
});

export const checkpointExportInputSchema = z.strictObject({ directory: z.string().min(1).max(4096) });
export const drillControlInputSchema = z.strictObject({ sha256 });
export const drillControlOutputSchema = z.strictObject({ matched: z.literal(true) });

export type AuditCheckpoint = z.output<typeof checkpointSchema>;
export type CheckpointExportInput = z.output<typeof checkpointExportInputSchema>;
export type DrillControlInput = z.output<typeof drillControlInputSchema>;
export type DrillControlOutput = z.output<typeof drillControlOutputSchema>;
