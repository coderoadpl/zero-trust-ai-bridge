import { z } from 'zod';

import { auditVerifyOutputSchema, type AuditVerifyOutput } from './routes.js';

export const auditAnchorLine = (head: AuditVerifyOutput): string => `${JSON.stringify(head)}\n`;

const auditRestoreMarkerSchema = auditVerifyOutputSchema
  .pick({ seq: true, hash: true })
  .extend({
    kind: z.literal('restore'),
    at: z.iso.datetime(),
    from: z.string().min(1),
    forced: z.boolean(),
    unsignedManifest: z.literal(true).optional(),
  })
  .strict();

export type AuditRestoreMarker = z.output<typeof auditRestoreMarkerSchema>;

export const auditRestoreMarkerLine = (marker: AuditRestoreMarker): string => `${JSON.stringify(marker)}\n`;

export const parseAuditAnchorHistory = (contents: string): {
  anchors: readonly AuditVerifyOutput[];
  anchorsSinceLastRestore: readonly AuditVerifyOutput[];
  last: AuditVerifyOutput | null;
  hasRestoreMarker: boolean;
} => {
  const anchors: AuditVerifyOutput[] = [];
  let anchorsSinceLastRestore: AuditVerifyOutput[] = [];
  let hasRestoreMarker = false;
  for (const line of contents.split('\n')) {
    if (line.trim() === '') continue;
    try {
      const value: unknown = JSON.parse(line);
      if (auditRestoreMarkerSchema.safeParse(value).success) {
        hasRestoreMarker = true;
        anchorsSinceLastRestore = [];
        continue;
      }
      const anchor = auditVerifyOutputSchema.safeParse(value);
      if (anchor.success) {
        anchors.push(anchor.data);
        anchorsSinceLastRestore.push(anchor.data);
        continue;
      }
    } catch {
      continue;
    }
  }
  return { anchors, anchorsSinceLastRestore, last: anchors.at(-1) ?? null, hasRestoreMarker };
};

export const parseLastAuditAnchor = (contents: string): AuditVerifyOutput | null => {
  return parseAuditAnchorHistory(contents).last;
};

export const anchorRegressionMessage = (anchor: AuditVerifyOutput): string =>
  `audit chain head regressed: anchor seq=${String(anchor.seq)} hash=${anchor.hash}`;

export const anchorContradicted = (anchor: AuditVerifyOutput, head: AuditVerifyOutput): boolean => {
  if (anchor.seq > 0 && head.seq < anchor.seq) return true;
  if (anchor.seq > 0 && head.seq === anchor.seq && head.hash !== anchor.hash) return true;
  if (anchor.seq > 0 && head.seq > anchor.seq && head.hashAtSeq !== undefined) return head.hashAtSeq !== anchor.hash;
  return false;
};
