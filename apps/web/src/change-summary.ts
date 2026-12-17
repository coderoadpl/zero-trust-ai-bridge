import type { ProjectGetOutput } from '#core/contract/index.js';
import type { PreviewBlock } from '#core/domain/index.js';

import { changesNothing, diffSentence, flattenedBlocks, mergedParts, parsedPreview, partsText, type TextPart } from './operation-text.js';

interface ChangeSummaryLine {
  text: string;
  count: number;
  parts: readonly TextPart[];
}

export interface ChangeSummaryGroup {
  operationId: string;
  total: number;
  unchanged: number;
  lines: readonly ChangeSummaryLine[];
}

const recipientLabels: ReadonlySet<string> = new Set(['To', 'Cc', 'Bcc']);

const summaryLines = (block: PreviewBlock): readonly (readonly TextPart[])[] => {
  if (block.kind === 'diff') return block.adding.length === 0 && block.removing.length === 0 ? [] : [[{ text: diffSentence(block, 'planned'), origin: 'bridge' }]];
  if (block.kind === 'text' && recipientLabels.has(block.label)) {
    return block.value.split(', ').map((address) => [
      { text: `${block.label} `, origin: 'bridge' },
      { text: address, origin: 'agent' },
    ]);
  }
  if (block.kind === 'resource' && block.role !== undefined) {
    const titleOrigin = block.titleOrigin === 'provider' || block.metaOrigin === 'provider' ? 'provider' : 'bridge';
    return [
      mergedParts([
        { text: `${block.role} `, origin: 'bridge' },
        { text: block.title, origin: titleOrigin },
        { text: ` (${block.id})`, origin: 'bridge' },
      ]),
    ];
  }
  return [];
};

const operationSummaryLines = (operation: ProjectGetOutput['operations'][number]): readonly (readonly TextPart[])[] => {
  const preview = parsedPreview(operation.preview);
  if (preview === null) return [];
  const lines = new Map(flattenedBlocks(preview.block).flatMap(summaryLines).map((parts) => [partsText(parts), parts] as const));
  return [...lines.values()];
};

export const changeSummary = (operations: ProjectGetOutput['operations']): readonly ChangeSummaryGroup[] => {
  const groups = new Map<string, { total: number; unchanged: number; lines: Map<string, { count: number; parts: readonly TextPart[] }> }>();
  for (const operation of operations) {
    if (operation.kind !== 'write' || operation.status !== 'proposed') continue;
    const group = groups.get(operation.operationId) ?? { total: 0, unchanged: 0, lines: new Map<string, { count: number; parts: readonly TextPart[] }>() };
    group.total += 1;
    if (changesNothing(operation)) group.unchanged += 1;
    for (const parts of operationSummaryLines(operation)) {
      const text = partsText(parts);
      group.lines.set(text, { count: (group.lines.get(text)?.count ?? 0) + 1, parts });
    }
    groups.set(operation.operationId, group);
  }
  return [...groups].map(([operationId, group]) => ({
    operationId,
    total: group.total,
    unchanged: group.unchanged,
    lines: [...group.lines].map(([text, line]) => ({ text, ...line })).sort((left, right) => right.count - left.count),
  }));
};
