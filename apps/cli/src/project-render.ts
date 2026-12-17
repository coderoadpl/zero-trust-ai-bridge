import { operationPreviewSchema, type UntrustedText } from '#core/domain/index.js';
import type { ProjectGetOutput, ProjectUndoOutput } from '#core/contract/index.js';

import { escaped, providerTextLines, table } from './output.js';

type ProjectOperation = ProjectGetOutput['operations'][number];

const previewLimit = 12;
const condensedLineLimit = 12;
const condensableUntrustedLabels: ReadonlySet<string> = new Set([
  'Body',
  'Proposed content',
  'Current content',
  'Current exported text',
]);

const indented = (value: string): readonly string[] =>
  value.length === 0 ? [] : value.split('\n').map((line) => `  ${line}`);

const trustedLabel = (label: unknown): string => `[${escaped(label)}]`;

const trustedValue = (label: unknown, value: unknown): string => {
  const lines = escaped(value).split('\n');
  return lines.length === 1
    ? `${trustedLabel(label)} ${lines.join('')}`
    : [trustedLabel(label), ...lines.map((line) => `| ${line}`)].join('\n');
};

const stringArray = (value: unknown): readonly string[] =>
  Array.isArray(value) && value.every((item) => typeof item === 'string') ? value : [];

const metaLines = (value: unknown, providerOrigin: boolean): readonly string[] =>
  typeof value !== 'object' || value === null
    ? []
    : Object.entries(value).flatMap(([key, entry]) =>
        providerOrigin ? indented([trustedLabel(key), ...providerTextLines(entry)].join('\n')) : indented(trustedValue(key, entry)),
      );

const renderPreviewBlock = (block: unknown): string => {
  if (typeof block !== 'object' || block === null || !('kind' in block)) return '';
  if (block.kind === 'group' && 'blocks' in block && Array.isArray(block.blocks)) {
    return block.blocks.map(renderPreviewBlock).filter((line) => line.length > 0).join('\n');
  }
  if (block.kind === 'resource' && 'title' in block && 'id' in block) {
    const title = typeof block.title === 'string' ? block.title : escaped(block.title);
    const subtitle = 'subtitle' in block && typeof block.subtitle === 'string' ? ` - ${escaped(block.subtitle)}` : '';
    const providerSubtitle = 'subtitle' in block && typeof block.subtitle === 'string' ? ` - ${block.subtitle}` : '';
    const role = 'role' in block && typeof block.role === 'string' ? `${trustedLabel(block.role)} ` : '';
    const providerTitle = 'titleOrigin' in block && block.titleOrigin === 'provider';
    const providerMeta = 'metaOrigin' in block && block.metaOrigin === 'provider';
    const head = providerTitle ? `${role}id ${escaped(block.id)}` : `${role}${escaped(title)} (${escaped(block.id)})${subtitle}`;
    return [
      ...(providerTitle || providerMeta ? ['PROVIDER TEXT lines start with !'] : []),
      head,
      ...(providerTitle ? providerTextLines(`${title}${providerSubtitle}`) : []),
      ...metaLines('meta' in block ? block.meta : null, providerMeta),
    ].join('\n');
  }
  if (block.kind === 'text' && 'label' in block && 'value' in block) {
    return trustedValue(block.label, block.value);
  }
  if (block.kind === 'diff' && 'label' in block) {
    const adding = stringArray('adding' in block ? block.adding : null);
    const removing = stringArray('removing' in block ? block.removing : null);
    return `${trustedLabel(block.label)} +${adding.map(escaped).join(', ')} -${removing.map(escaped).join(', ')}`;
  }
  if (block.kind === 'count' && 'label' in block && 'value' in block) {
    return `${trustedLabel(block.label)} ${escaped(block.value)}`;
  }
  if (block.kind === 'unavailable' && 'reason' in block) {
    return `${trustedLabel('unavailable')} ${escaped(block.reason)}`;
  }
  return '';
};

const parsedPreview = (preview: unknown) => {
  const parsed = operationPreviewSchema.safeParse(preview);
  return parsed.success ? parsed.data : null;
};

const condensedEntry = (entry: UntrustedText, expand: boolean): boolean =>
  !expand && condensableUntrustedLabels.has(entry.label) && escaped(entry.value).split('\n').length > condensedLineLimit;

const untrustedEntryLines = (entry: UntrustedText, expand: boolean): readonly string[] => {
  const lines = escaped(entry.value).split('\n');
  const visible = condensedEntry(entry, expand) ? lines.slice(0, condensedLineLimit) : lines;
  return [
    `${escaped(entry.label)}:`,
    ...visible.map((line) => `! ${line}`),
    ...(visible.length < lines.length
      ? [`${String(lines.length - visible.length)} more lines hidden; rerun with --all to expand`]
      : []),
  ];
};

const untrustedSection = (entries: readonly UntrustedText[], expand: boolean): readonly string[] =>
  entries.length === 0 ? [] : ['UNTRUSTED AGENT TEXT', ...entries.flatMap((entry) => untrustedEntryLines(entry, expand))];

const operationUntrusted = (operation: ProjectOperation): readonly UntrustedText[] =>
  parsedPreview(operation.preview)?.untrusted ?? [];

const operationTrustedText = (operation: ProjectOperation): string =>
  [parsedPreview(operation.preview), parsedPreview(operation.resultPreview)]
    .flatMap((preview) => (preview === null ? [] : [renderPreviewBlock(preview.block)]))
    .filter((line) => line.length > 0)
    .join('\n');

const sequenceLabel = (operation: ProjectOperation | undefined): string =>
  operation?.sequence === null || operation?.sequence === undefined ? operation?.id ?? 'unknown' : `#${String(operation.sequence)}`;

const operationRole = (operation: ProjectOperation, operations: readonly ProjectOperation[]): string =>
  operation.undoesOperationId === null
    ? escaped(operation.operationId)
    : `undo of ${escaped(sequenceLabel(operations.find((candidate) => candidate.id === operation.undoesOperationId)))}`;

const operationBlock = (operation: ProjectOperation, operations: readonly ProjectOperation[], expand: boolean): readonly string[] => [
  `- ${escaped(operation.id)} ${escaped(operation.status)}${operation.undoesOperationId === null ? '' : ` ${operationRole(operation, operations)}`}`,
  ...indented(operationTrustedText(operation)),
  ...untrustedSection(operationUntrusted(operation), expand).map((line) => `  ${line}`),
];

const operationGroups = (operations: readonly ProjectOperation[]): ReadonlyMap<string, readonly ProjectOperation[]> => {
  const groups = new Map<string, ProjectOperation[]>();
  for (const operation of operations) {
    const key = operation.undoesOperationId === null ? operation.operationId : `undo ${operation.operationId}`;
    groups.set(key, [...(groups.get(key) ?? []), operation]);
  }
  return groups;
};

const groupedPreviewLines = (operations: readonly ProjectOperation[], expand: boolean): readonly string[] =>
  [...operationGroups(operations)].flatMap(([key, group]) => {
    const visible = expand || group.length <= previewLimit ? group : group.slice(0, previewLimit);
    return [
      `${escaped(key)} (${String(group.length)})`,
      ...visible.flatMap((operation) => operationBlock(operation, operations, expand)),
      ...(visible.length < group.length
        ? [`  ${String(group.length - visible.length)} more items hidden; rerun with --all to expand`]
        : []),
    ];
  });

export const previewHidesContent = (value: ProjectGetOutput): boolean =>
  [...operationGroups(value.operations).values()].some((group) => group.length > previewLimit) ||
  value.operations.some((operation) => operationUntrusted(operation).some((entry) => condensedEntry(entry, false)));

const projectUntrusted = (value: ProjectGetOutput): readonly UntrustedText[] => [
  { label: 'name', value: value.project.name },
  ...(value.project.note === null ? [] : [{ label: 'note', value: value.project.note }]),
];

const projectDetail = (value: ProjectGetOutput, withPreview: boolean, expandPreview: boolean): string =>
  [
    table([
      ['id', value.project.id],
      ['status', value.project.status],
      ['operations', String(value.operations.length)],
    ]),
    ...(withPreview ? groupedPreviewLines(value.operations, expandPreview) : []),
    ...(withPreview && !expandPreview && previewHidesContent(value)
      ? ['Parts of this preview are hidden; ztab project approve refuses until you review it with --all and approve with --all']
      : []),
    ...untrustedSection(projectUntrusted(value), true),
  ].join('\n');

export const projectDetailHuman = (value: ProjectGetOutput): string => projectDetail(value, false, true);

export const projectPreviewHuman = (value: ProjectGetOutput, expandPreview = true): string =>
  projectDetail(value, true, expandPreview);

export const projectOperationRows = (value: ProjectGetOutput): string =>
  table(
    value.operations.map((operation) => [
      operation.id,
      `${operation.sequence === null ? '-' : String(operation.sequence)} ${operationRole(operation, value.operations)} ${operation.status}`,
    ]),
  );

export const projectListName = (name: string): string => `agent-named: ${JSON.stringify(escaped(name))}`;

export const projectUndoHuman = (value: ProjectUndoOutput): string =>
  [
    table([
      ['undone', String(value.undone.length)],
      ['skipped', String(value.skipped.length)],
    ]),
    ...value.skipped.map((item) => `- ${escaped(item.operationRecordId)} skipped: ${escaped(item.reason)}`),
  ].join('\n');

export const projectWaitHuman = (value: ProjectGetOutput): string =>
  [
    projectDetailHuman(value),
    ...value.operations.flatMap((operation) =>
      operation.error === null
        ? []
        : [`- ${escaped(operation.id)} ${escaped(operation.operationId)} ${escaped(operation.status)}: ${escaped(operation.error.code)} ${escaped(operation.error.message)}`],
    ),
  ].join('\n');
