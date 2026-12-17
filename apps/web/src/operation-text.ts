import { z } from 'zod';

import type { OperationsCatalogOutput, ProjectGetOutput } from '#core/contract/index.js';
import { operationPreviewSchema, type OperationPreview, type PreviewBlock } from '#core/domain/index.js';

export type OperationRecord = ProjectGetOutput['operations'][number];

type DiffBlock = Extract<PreviewBlock, { kind: 'diff' }>;

export type ChangeTense = 'planned' | 'done' | 'reverted';

export const parsedPreview = (value: unknown): OperationPreview | null => {
  const parsed = operationPreviewSchema.safeParse(value);
  return parsed.success ? parsed.data : null;
};

export const flattenedBlocks = (block: PreviewBlock): readonly PreviewBlock[] => (block.kind === 'group' ? block.blocks.flatMap(flattenedBlocks) : [block]);

export const catalogTitle = (catalog: OperationsCatalogOutput, operationId: string): string =>
  catalog.find((operation) => operation.id === operationId)?.title ?? operationId;

export const isIrreversible = (catalog: OperationsCatalogOutput, operationId: string): boolean =>
  catalog.find((operation) => operation.id === operationId)?.riskClass === 'irreversible';

const thing = (block: DiffBlock, count: number): string => {
  const noun = block.label.toLowerCase().replace(/s$/u, '');
  return count === 1 ? noun : `${noun}s`;
};

export const changeTense = (status: OperationRecord['status']): ChangeTense => {
  if (status === 'executed') return 'done';
  if (status === 'undone') return 'reverted';
  return 'planned';
};

const upperFirst = (text: string): string => `${text.charAt(0).toUpperCase()}${text.slice(1)}`;

const systemLabelNames: Readonly<Record<string, string>> = {
  INBOX: 'Inbox',
  STARRED: 'Starred',
  IMPORTANT: 'Important',
  SPAM: 'Spam',
  TRASH: 'Trash',
  UNREAD: 'Unread',
  SENT: 'Sent',
  DRAFT: 'Draft',
};

const labelName = (id: string): string => systemLabelNames[id] ?? id;

export const labelListText = (value: string): string =>
  value
    .split(',')
    .map((label) => labelName(label.trim()))
    .join(', ');

const unread = 'UNREAD';

interface ChangeWords {
  add: string;
  remove: string;
  addBack: string;
  read: string;
  unread: string;
}

const plannedWords: ChangeWords = { add: 'add', remove: 'remove', addBack: 'add', read: 'mark as read', unread: 'mark as unread' };
const doneWords: ChangeWords = { add: 'added', remove: 'removed', addBack: 'added', read: 'marked as read', unread: 'marked as unread' };

const clauses = (block: DiffBlock, adding: readonly string[], removing: readonly string[], words: ChangeWords, back: boolean): string[] => {
  const labels = block.label.toLowerCase() === 'labels';
  const plainAdding = labels ? adding.filter((label) => label !== unread) : adding;
  const plainRemoving = labels ? removing.filter((label) => label !== unread) : removing;
  const named = (values: readonly string[]) => values.map(labelName).join(', ');
  return [
    ...(plainAdding.length === 0 ? [] : [`${back ? words.addBack : words.add} ${thing(block, plainAdding.length)} ${named(plainAdding)}${back ? ' back' : ''}`]),
    ...(plainRemoving.length === 0 ? [] : [`${words.remove} ${thing(block, plainRemoving.length)} ${named(plainRemoving)}`]),
    ...(labels && adding.includes(unread) ? [words.unread] : []),
    ...(labels && removing.includes(unread) ? [words.read] : []),
  ];
};

const joined = (parts: readonly string[], separator: string): string => upperFirst(parts.join(separator));

export const undoSentence = (block: DiffBlock): string =>
  block.adding.length === 0 && block.removing.length === 0
    ? `revert a ${thing(block, 1)} change`
    : clauses(block, block.removing, block.adding, { ...plannedWords, read: 'mark it read again', unread: 'mark it unread again' }, true).join(' and ');

export const diffSentence = (block: DiffBlock, tense: ChangeTense): string => {
  if (block.adding.length === 0 && block.removing.length === 0) return `No ${thing(block, 1)} change`;
  if (tense === 'reverted') return joined(clauses(block, block.removing, block.adding, { ...doneWords, read: 'marked as read again', unread: 'marked as unread again' }, true), ', ');
  return tense === 'done' ? joined(clauses(block, block.adding, block.removing, doneWords, false), ', ') : joined(clauses(block, block.adding, block.removing, plannedWords, false), ' and ');
};

export const undonePassive = (block: DiffBlock): string => {
  const labels = block.label.toLowerCase() === 'labels';
  const plainAdding = labels ? block.adding.filter((label) => label !== unread) : block.adding;
  const plainRemoving = labels ? block.removing.filter((label) => label !== unread) : block.removing;
  const named = (values: readonly string[]) => values.map(labelName).join(', ');
  const were = (count: number) => (count === 1 ? 'was' : 'were');
  const parts = [
    ...(plainAdding.length === 0 ? [] : [`${thing(block, plainAdding.length)} ${named(plainAdding)} ${were(plainAdding.length)} removed`]),
    ...(plainRemoving.length === 0 ? [] : [`${thing(block, plainRemoving.length)} ${named(plainRemoving)} ${were(plainRemoving.length)} added back`]),
    ...(labels && block.adding.includes(unread) ? ['it was marked as read again'] : []),
    ...(labels && block.removing.includes(unread) ? ['it was marked as unread again'] : []),
  ];
  return parts.length <= 1 ? parts.join('') : `${parts.slice(0, -1).join(', ')} and ${String(parts.at(-1))}`;
};

const httpInputSchema = z.looseObject({
  pool: z.string(),
  secret: z.string(),
  method: z.string(),
  host: z.string(),
  path: z.string(),
});

export type HttpCall = z.output<typeof httpInputSchema>;

export const httpCallOf = (operation: Pick<OperationRecord, 'operationId' | 'input'>): HttpCall | null => {
  if (operation.operationId !== 'http.request') return null;
  const parsed = httpInputSchema.safeParse(operation.input);
  return parsed.success ? parsed.data : null;
};

const recipientsSchema = z.looseObject({ to: z.string().array() });

export const recipientsOf = (operation: Pick<OperationRecord, 'input'>): readonly string[] => recipientsSchema.safeParse(operation.input).data?.to ?? [];

const labelChangeSchema = z.looseObject({ addLabelIds: z.string().array().default([]), removeLabelIds: z.string().array().default([]) });

export const labelChangeOf = (operation: Pick<OperationRecord, 'operationId' | 'input'>): { adding: readonly string[]; removing: readonly string[] } | null => {
  if (operation.operationId !== 'gmail.messages.modify') return null;
  const parsed = labelChangeSchema.safeParse(operation.input);
  if (!parsed.success || (parsed.data.addLabelIds.length === 0 && parsed.data.removeLabelIds.length === 0)) return null;
  return { adding: parsed.data.addLabelIds, removing: parsed.data.removeLabelIds };
};

export interface TextPart {
  text: string;
  origin: 'bridge' | 'agent' | 'provider';
}

export const mergedParts = (parts: readonly TextPart[]): TextPart[] =>
  parts.reduce<TextPart[]>((merged, part) => {
    const last = merged.at(-1);
    if (last?.origin === part.origin) return [...merged.slice(0, -1), { text: `${last.text}${part.text}`, origin: part.origin }];
    return [...merged, part];
  }, []);

export const partsText = (parts: readonly TextPart[]): string => parts.map((part) => part.text).join('');

export const irreversibleEffect = (operation: OperationRecord, catalog: OperationsCatalogOutput): readonly TextPart[] => {
  const call = httpCallOf(operation);
  if (call !== null) return [{ text: `calls ${call.method} ${call.host}`, origin: 'bridge' }];
  const recipients = recipientsOf(operation);
  if (operation.operationId === 'gmail.messages.send' && recipients.length > 0) {
    return [
      { text: 'sends an email to ', origin: 'bridge' },
      { text: recipients.join(', '), origin: 'agent' },
    ];
  }
  return [{ text: catalogTitle(catalog, operation.operationId).toLowerCase(), origin: 'bridge' }];
};

const failureDetailsSchema = z.looseObject({ requestSent: z.boolean() });

export const nothingChanged = (operation: Pick<OperationRecord, 'status' | 'error'>): boolean =>
  operation.status === 'failed' && failureDetailsSchema.safeParse(operation.error?.details).data?.requestSent === false;

const diffOf = (operation: Pick<OperationRecord, 'preview'>): DiffBlock | null => {
  const preview = parsedPreview(operation.preview);
  const diff = preview === null ? undefined : flattenedBlocks(preview.block).find((block) => block.kind === 'diff');
  return diff?.kind === 'diff' ? diff : null;
};

export const changesNothing = (operation: Pick<OperationRecord, 'preview'>): boolean => {
  const diff = diffOf(operation);
  return diff !== null && diff.adding.length === 0 && diff.removing.length === 0;
};

export const isWrite = (operation: OperationRecord): boolean => operation.kind === 'write' && operation.undoesOperationId === null;
