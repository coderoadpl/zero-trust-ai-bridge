import { z } from 'zod';

const gmailSnapshotSchema = z.object({
  id: z.string(), threadId: z.string(), labelIds: z.string().array(), historyId: z.string().optional(),
});

const driveSnapshotSchema = z.object({
  id: z.string(), name: z.string(), parents: z.string().array(), trashed: z.boolean(),
  explicitlyTrashed: z.boolean().optional(), version: z.string().optional(),
});

const sameSet = (left: readonly string[], right: readonly string[]): boolean =>
  left.length === right.length && [...left].sort().every((item, index) => item === [...right].sort()[index]);

export const gmailRestored = (before: unknown, after: unknown): boolean => {
  const left = gmailSnapshotSchema.safeParse(before);
  const right = gmailSnapshotSchema.safeParse(after);
  return left.success && right.success && left.data.id === right.data.id &&
    left.data.threadId === right.data.threadId && sameSet(left.data.labelIds, right.data.labelIds);
};

export const driveRestored = (before: unknown, after: unknown): boolean => {
  const left = driveSnapshotSchema.safeParse(before);
  const right = driveSnapshotSchema.safeParse(after);
  return left.success && right.success && left.data.id === right.data.id && left.data.name === right.data.name &&
    left.data.trashed === right.data.trashed && sameSet(left.data.parents, right.data.parents);
};

export const idStable = (snapshots: readonly unknown[]): 'yes' | 'no' | 'inconclusive' => {
  const ids = snapshots.map((snapshot) => z.object({ id: z.string() }).safeParse(snapshot));
  if (ids.length < 2 || ids.some((item) => !item.success)) return 'inconclusive';
  const first = ids[0];
  if (first?.success !== true) return 'inconclusive';
  return ids.every((item) => item.success && item.data.id === first.data.id) ? 'yes' : 'no';
};

export const historyChanged = (before: unknown, after: unknown): 'yes' | 'no' | 'inconclusive' => {
  const schema = z.object({ historyId: z.string() });
  const left = schema.safeParse(before);
  const right = schema.safeParse(after);
  if (!left.success || !right.success) return 'inconclusive';
  return left.data.historyId === right.data.historyId ? 'no' : 'yes';
};

export const sharingInherited = (shared: readonly (boolean | null)[]): 'yes' | 'no' | 'inconclusive' => {
  if (shared.length !== 3 || shared.some((item) => item === null) || shared[0] !== true) return 'inconclusive';
  return shared[1] === true && shared[2] === true ? 'yes' : 'no';
};

export const expiryBracket = (observations: readonly { at: string; expired: boolean }[]): { after: string; by: string } | null => {
  const sorted = [...observations].sort((a, b) => a.at.localeCompare(b.at));
  const firstDead = sorted.findIndex((item) => item.expired);
  if (firstDead < 1) return null;
  const previous = sorted[firstDead - 1];
  const current = sorted[firstDead];
  return previous === undefined || current === undefined ? null : { after: previous.at, by: current.at };
};
