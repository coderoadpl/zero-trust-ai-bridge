import { createContext, Fragment, useCallback, useContext, useEffect, useId, useRef, useState, type ReactNode } from 'react';

import type {
  ConnectionsListOutput,
  CredentialsListOutput,
  OperationsCatalogOutput,
  ProjectApproveInput,
  ProjectGetOutput,
  ProjectPreviewOutput,
  ProjectUndoOutput,
} from '#core/contract/index.js';
import type { AppError, OperationPreview, PreviewBlock, Result, UntrustedText } from '#core/domain/index.js';

import { changeSummary, type ChangeSummaryGroup } from './change-summary.js';
import { useLiveChanges, type LiveChange } from './live-panel.js';
import {
  catalogTitle,
  changesNothing,
  changeTense,
  diffSentence,
  flattenedBlocks,
  httpCallOf,
  irreversibleEffect,
  partsText,
  type TextPart,
  isIrreversible,
  isWrite,
  labelListText,
  nothingChanged,
  parsedPreview,
  labelChangeOf,
  recipientsOf,
  undonePassive,
  undoSentence,
  type ChangeTense,
  type OperationRecord,
} from './operation-text.js';
import {
  actionText,
  AgentNote,
  BackLink,
  ConfirmableButton,
  countText,
  errorPanel,
  formatDate,
  formatTime,
  projectStatusClass,
  projectStatusLabel,
  relativeTime,
  TechnicalDetails,
  useNow,
  type AsyncState,
} from './shared.js';

export type ProjectDetailApi = {
  operationsCatalog: (signal?: AbortSignal) => Promise<Result<OperationsCatalogOutput, AppError>>;
  projectGet: (id: string, signal?: AbortSignal) => Promise<Result<ProjectGetOutput, AppError>>;
  projectPreview: (id: string, signal?: AbortSignal) => Promise<Result<ProjectPreviewOutput, AppError>>;
  projectApprove: (id: string, input: ProjectApproveInput, signal?: AbortSignal) => Promise<Result<ProjectGetOutput, AppError>>;
  projectReject: (id: string, signal?: AbortSignal) => Promise<Result<ProjectGetOutput, AppError>>;
  projectUndo: (id: string, signal?: AbortSignal) => Promise<Result<ProjectUndoOutput, AppError>>;
  credentialsList: (signal?: AbortSignal) => Promise<Result<CredentialsListOutput, AppError>>;
  connectionsList: (signal?: AbortSignal) => Promise<Result<ConnectionsListOutput, AppError>>;
};

interface ProjectDetailData {
  detail: ProjectGetOutput;
  catalog: OperationsCatalogOutput;
  credentials: CredentialsListOutput;
  connections: ConnectionsListOutput;
}

const largeBatchSize = 50;
const confirmGuardMs = 400;

const hasMissingPreview = (detail: ProjectGetOutput): boolean =>
  detail.project.status === 'submitted' &&
  detail.operations.some((operation) => operation.kind === 'write' && operation.status === 'proposed' && parsedPreview(operation.preview) === null);

const expectedItems = (detail: ProjectGetOutput): ProjectApproveInput['expectedItems'] =>
  detail.operations
    .filter((operation) => operation.kind === 'write' && operation.status === 'proposed')
    .map((operation) => ({ operationRecordId: operation.id, preStateHash: operation.preStateHash }));

const ranAsAutoCall = (detail: ProjectGetOutput, catalog: OperationsCatalogOutput): boolean => {
  const writes = detail.operations.filter(isWrite);
  const [only] = writes;
  return (
    detail.project.boundExecutionMode === 'auto' &&
    writes.length === 1 &&
    only !== undefined &&
    catalog.find((operation) => operation.id === only.operationId)?.custody === 'secrets'
  );
};

const isReversible = (catalog: OperationsCatalogOutput, operationId: string): boolean =>
  catalog.find((operation) => operation.id === operationId)?.reversible === true;

const undoableItems = (detail: ProjectGetOutput, catalog: OperationsCatalogOutput): readonly OperationRecord[] =>
  detail.operations.filter((operation) => isWrite(operation) && operation.status === 'executed' && isReversible(catalog, operation.operationId));

const connectionText = (connection: ConnectionsListOutput[number] | undefined): string =>
  connection === undefined ? 'unknown account' : `${connection.label} · ${connection.accountEmail}`;

const sentenceCase = (text: string): string => `${text.charAt(0).toUpperCase()}${text.slice(1)}`;

const lowerFirst = (text: string): string => `${text.charAt(0).toLowerCase()}${text.slice(1)}`;

const latestOf = (values: readonly (string | null)[]): string | null =>
  values.filter((value) => value !== null).sort((left, right) => Date.parse(right) - Date.parse(left))[0] ?? null;

const HeadingMarks = createContext(false);

const UntrustedInline = ({ children, title }: { children: ReactNode; title: string }) => {
  const inHeading = useContext(HeadingMarks);
  return (
    <span className="untrusted-name inline-untrusted" data-untrusted="true" title={inHeading ? undefined : title}>
      {children}
    </span>
  );
};

const ProviderInline = ({ children }: { children: ReactNode }) => {
  const inHeading = useContext(HeadingMarks);
  return (
    <span className="provider-origin inline-provider" title={inHeading ? undefined : 'Text from the provider, not checked by the bridge'}>
      {children}
    </span>
  );
};

const MarkedParts = ({ parts }: { parts: readonly TextPart[] }) => (
  <>
    {parts.map((part, index) =>
      part.origin === 'agent' ? (
        <UntrustedInline key={index} title="Written by the agent">
          {part.text}
        </UntrustedInline>
      ) : part.origin === 'provider' ? (
        <ProviderInline key={index}>{part.text}</ProviderInline>
      ) : (
        <Fragment key={index}>{part.text}</Fragment>
      ),
    )}
  </>
);

const titleRecipients = (operation: OperationRecord, blocks: readonly PreviewBlock[]): string | null => {
  if (operation.operationId !== 'gmail.messages.send') return null;
  const to = blocks.find((block) => block.kind === 'text' && block.label === 'To');
  const recipients = to?.kind === 'text' ? to.value : recipientsOf(operation).join(', ');
  return recipients.length === 0 ? null : recipients;
};

const labelWord = (count: number): string => (count === 1 ? 'label' : 'labels');

const LabelChangeTitle = ({ adding, removing }: { adding: readonly string[]; removing: readonly string[] }) => (
  <>
    {adding.length === 0 ? null : (
      <>
        Add {labelWord(adding.length)} <UntrustedInline title="Label chosen by the agent">{adding.join(', ')}</UntrustedInline>
      </>
    )}
    {removing.length === 0 ? null : (
      <>
        {adding.length === 0 ? 'Remove' : ' and remove'} {labelWord(removing.length)}{' '}
        <UntrustedInline title="Label chosen by the agent">{removing.join(', ')}</UntrustedInline>
      </>
    )}
    {adding.length > 0 && removing.length === 0 ? ' to a message' : ' on a message'}
  </>
);

const AlreadyText = ({ operation }: { operation: OperationRecord }) => {
  const labels = labelChangeOf(operation);
  if (labels === null) return null;
  return labels.adding.length > 0 ? (
    <>
      has {labelWord(labels.adding.length)} <UntrustedInline title="Label chosen by the agent">{labels.adding.join(', ')}</UntrustedInline>
    </>
  ) : (
    <>
      has no {labelWord(labels.removing.length)} <UntrustedInline title="Label chosen by the agent">{labels.removing.join(', ')}</UntrustedInline>
    </>
  );
};

const OperationTitle = ({ operation, catalog, tense }: { operation: OperationRecord; catalog: OperationsCatalogOutput; tense: ChangeTense }) => {
  const call = httpCallOf(operation);
  if (call !== null) {
    return (
      <>
        {call.method} {call.host}
        <wbr />
        <UntrustedInline title="Path chosen by the agent">{call.path}</UntrustedInline>
      </>
    );
  }
  const preview = parsedPreview(operation.preview);
  const blocks = preview === null ? [] : flattenedBlocks(preview.block);
  const diff = blocks.find((block) => block.kind === 'diff');
  const subject = blocks.find((block) => block.kind === 'resource' && block.titleOrigin === 'provider');
  if (diff?.kind === 'diff' && diff.adding.length === 0 && diff.removing.length === 0) {
    if (labelChangeOf(operation) === null) {
      return subject?.kind === 'resource' ? (
        <>
          Nothing changes on <ProviderInline>“{subject.title}”</ProviderInline>
        </>
      ) : (
        <>Nothing changes</>
      );
    }
    return (
      <>
        {subject?.kind === 'resource' ? (
          <>
            <ProviderInline>“{subject.title}”</ProviderInline> already
          </>
        ) : (
          'Already'
        )}{' '}
        <AlreadyText operation={operation} />; nothing changes
      </>
    );
  }
  if (diff !== undefined) {
    const from = subject?.kind === 'resource' ? subject.meta['from'] : undefined;
    return (
      <>
        {diffSentence(diff, tense)}
        {subject?.kind === 'resource' ? (
          <>
            {' '}
            {tense === 'planned' && diff.adding.length > 0 && diff.removing.length === 0 ? 'to' : 'on'} <ProviderInline>“{subject.title}”</ProviderInline>
            {from === undefined ? null : (
              <>
                {' '}
                from <ProviderInline>{from}</ProviderInline>
              </>
            )}
          </>
        ) : null}
      </>
    );
  }
  const recipients = titleRecipients(operation, blocks);
  if (recipients !== null) {
    return (
      <>
        Send an email to <UntrustedInline title="Recipients chosen by the agent">{recipients}</UntrustedInline>
      </>
    );
  }
  const labels = preview === null ? labelChangeOf(operation) : null;
  if (labels !== null) return <LabelChangeTitle adding={labels.adding} removing={labels.removing} />;
  return <>{catalogTitle(catalog, operation.operationId)}</>;
};

const placementWords: Readonly<Record<string, string>> = {
  header: 'in a request header',
  query: 'in the URL query',
  basic: 'as basic authentication',
  json_body: 'in the JSON body',
  cookie: 'in a cookie',
};

const providerName = (provider: string): string => (provider === 'drive' ? 'Drive' : provider === 'gmail' ? 'Gmail' : provider);

const metaValue = (key: string, value: string): ReactNode => {
  if (key === 'shared' && value === 'yes') return <span className="warning-badge">yes</span>;
  if (key === 'labels') return labelListText(value);
  if (key === 'date' && Number.isFinite(Date.parse(value))) return <span className="nowrap">{formatDate(new Date(Date.parse(value)).toISOString())}</span>;
  return value;
};

interface PreviewContext {
  waiting: boolean;
  callInTitle: boolean;
  status: OperationRecord['status'];
  delivered: boolean;
  titled: boolean;
  recipientsInTitle: boolean;
  account: { id: string; label: string } | null;
}

const providerThing: Readonly<Record<string, string>> = { gmail: 'Message' };

const originCaption = (provider: string, status: OperationRecord['status']): string => {
  const name = providerName(provider);
  if (status === 'executed') return `From ${name}, before the change`;
  if (status === 'undone') return `From ${name}, before the change (restored by the undo)`;
  const thing = providerThing[provider];
  return thing === undefined ? `From ${name}` : `${thing} in ${name}`;
};

const titledMetaKeys: ReadonlySet<string> = new Set(['from']);

const compactMetaText = (key: string, value: string, waiting: boolean): ReactNode => {
  const label = key === 'labels' ? (waiting ? 'Labels now' : 'Labels') : sentenceCase(key);
  if (key === 'date') {
    return (
      <span className="nowrap">
        {label}: {metaValue(key, value)}
      </span>
    );
  }
  return (
    <>
      {label}: {metaValue(key, value)}
    </>
  );
};

const ResourceView = ({ block, context }: { block: Extract<PreviewBlock, { kind: 'resource' }>; context: PreviewContext }) => {
  if (block.role === 'Secret') {
    const placement = block.meta['placement'];
    const where = placement === undefined ? null : (placementWords[placement] ?? placement);
    const version = context.waiting ? block.meta['currentVersion'] : undefined;
    return (
      <p className="preview-line">
        Uses the secret <strong>{block.title}</strong>
        {where === null || !context.delivered ? '' : `, sent ${where}`}.{where === null || context.delivered ? '' : ` It would have gone ${where}; it was not sent.`}
        {version === undefined ? '' : ` Value version ${version} now; a rotation before you approve changes it.`}
      </p>
    );
  }
  if (block.role === 'Host') return null;
  if (context.account !== null && block.id === context.account.id) return null;
  const providerOrigin = block.titleOrigin === 'provider' || block.metaOrigin === 'provider';
  const meta = Object.entries(block.meta);
  const subtitle = block.subtitle === context.account?.label ? undefined : block.subtitle;
  if (context.titled && block.titleOrigin === 'provider') {
    const rest = meta.filter(([key]) => !titledMetaKeys.has(key));
    return (
      <p className="preview-resource provider-origin compact-resource">
        <span className="origin-caption">{originCaption(block.provider, context.status)}</span>
        {rest.map(([key, value]) => (
          <span key={key}>
            {' · '}
            {compactMetaText(key, value, context.waiting)}
          </span>
        ))}
      </p>
    );
  }
  if (!providerOrigin) {
    return (
      <p className="preview-line">
        {block.role === undefined ? null : <span className="preview-role">{block.role}: </span>}
        <strong>{block.title}</strong>
        {subtitle === undefined ? null : ` · ${subtitle}`}
        {meta.length === 0 ? null : <> · {meta.map(([key, value]) => `${sentenceCase(key)} ${value}`).join(' · ')}</>}
      </p>
    );
  }
  return (
    <article className="preview-resource provider-origin">
      <span className="origin-caption">{originCaption(block.provider, context.status)}</span>
      <h4>
        {block.role === undefined ? null : <span className="preview-role">{block.role}: </span>}
        {block.title}
      </h4>
      {subtitle === undefined ? null : <p className="muted">{subtitle}</p>}
      {meta.length === 0 ? null : (
        <dl className="inline-meta">
          {meta.map(([key, value]) => (
            <div key={key}>
              <dt>{sentenceCase(key)}</dt>
              <dd className={key === 'path' || key === 'parents' ? 'folder-path' : undefined}>{metaValue(key, value)}</dd>
            </div>
          ))}
        </dl>
      )}
    </article>
  );
};

const recipientLabels: ReadonlySet<string> = new Set(['To', 'Cc', 'Bcc']);
const foldedTextLabels: ReadonlySet<string> = new Set(['Method']);

const BlockView = ({ block, context }: { block: PreviewBlock; context: PreviewContext }) => {
  switch (block.kind) {
    case 'resource':
      return <ResourceView block={block} context={context} />;
    case 'diff':
      return null;
    case 'count':
      if (block.label === 'Recipients' || (block.label === 'request body bytes' && block.value === 0)) return null;
      return (
        <p className="preview-line">
          {sentenceCase(block.label)}: {block.value}
        </p>
      );
    case 'text':
      if (foldedTextLabels.has(block.label)) return null;
      if (block.label === 'Warning') return context.waiting ? <p className="inline-warning">{sentenceCase(block.value)}</p> : null;
      if (recipientLabels.has(block.label)) {
        if (block.label === 'To' && context.recipientsInTitle) return null;
        return (
          <p className="preview-line">
            {block.label}: <UntrustedInline title="Recipients chosen by the agent">{block.value}</UntrustedInline>
          </p>
        );
      }
      return (
        <section className="preview-text multiline-fence">
          <h4>{block.label}</h4>
          <pre>{block.value}</pre>
        </section>
      );
    case 'unavailable':
      return <div className="notice stale">This item cannot be checked: {block.reason}</div>;
    default:
      return null;
  }
};

const UntrustedTextBlock = ({ entries: all, callInTitle }: { entries: readonly UntrustedText[]; callInTitle: boolean }) => {
  const entries = callInTitle ? all.filter((entry) => entry.label !== 'Path') : all;
  return entries.length === 0 ? null : (
    <details className="untrusted" aria-label="Untrusted agent text" open>
      <summary>Written by the agent (not verified)</summary>
      {entries.map((entry, index) => (
        <div key={`${entry.label}-${String(index)}`}>
          <strong>{entry.label}</strong>
          <pre>{entry.value}</pre>
        </div>
      ))}
    </details>
  );
};

const requestLine = (blocks: readonly PreviewBlock[]): string | null => {
  const host = blocks.find((block) => block.kind === 'resource' && block.role === 'Host');
  const method = blocks.find((block) => block.kind === 'text' && block.label === 'Method');
  if (host?.kind !== 'resource') return null;
  const scheme = host.meta['scheme'];
  return `Request: ${method?.kind === 'text' ? `${method.value} to ` : 'to '}${host.title}${scheme === undefined ? '' : ` over ${scheme}`}`;
};

const PreviewBody = ({ preview, context }: { preview: OperationPreview; context: PreviewContext }) => {
  const blocks = flattenedBlocks(preview.block);
  const request = context.callInTitle && !context.waiting ? null : requestLine(blocks);
  return (
    <div className="preview-body">
      {request === null ? null : <p className="preview-line">{request}</p>}
      {blocks.map((block, index) => (
        <BlockView key={`${block.kind}-${String(index)}`} block={block} context={context} />
      ))}
      <UntrustedTextBlock entries={preview.untrusted} callInTitle={context.callInTitle && !context.waiting} />
    </div>
  );
};

const itemState = (operation: OperationRecord, catalog: OperationsCatalogOutput, marked: boolean, waiting: boolean): string | null => {
  const irreversible = isIrreversible(catalog, operation.operationId);
  switch (operation.status) {
    case 'proposed':
      return waiting && marked ? 'Will be rejected' : null;
    case 'executed':
      return 'Done';
    case 'undone':
      return 'Undone';
    case 'undoing':
      return 'Being reverted';
    case 'undo_failed':
      return 'Undo failed';
    case 'rejected':
      return irreversible ? 'Not sent, rejected by you' : 'Rejected by you, nothing changed';
    case 'failed':
      return nothingChanged(operation) ? 'Not delivered, nothing changed' : 'Failed';
    case 'cancelled':
      return 'Cancelled';
    case 'expired':
      return 'Expired';
    default:
      return 'Running';
  }
};

const neverSent = (operation: OperationRecord): boolean =>
  operation.status === 'rejected' || operation.status === 'cancelled' || operation.status === 'expired' || nothingChanged(operation);

const errorSentence = (operation: OperationRecord): string | null => {
  if (operation.error === null) return null;
  const call = httpCallOf(operation);
  const reason = nothingChanged(operation) && call !== null && operation.error.message === 'Could not connect to the host' ? `could not connect to ${call.host}` : lowerFirst(operation.error.message);
  return `Failed: ${reason}.`;
};

const OperationCard = ({
  operation,
  catalog,
  waiting,
  marked,
  collapsible,
  collapsed,
  single,
  canReject,
  showError,
  requestId,
  account,
  onToggleReject,
  onToggleExpanded,
}: {
  operation: OperationRecord;
  catalog: OperationsCatalogOutput;
  waiting: boolean;
  marked: boolean;
  collapsible: boolean;
  collapsed: boolean;
  single: boolean;
  canReject: boolean;
  showError: boolean;
  requestId: string | null;
  account: PreviewContext['account'];
  onToggleReject: () => void;
  onToggleExpanded: () => void;
}) => {
  const preview = parsedPreview(operation.preview);
  const proposed = operation.status === 'proposed';
  const warnIrreversible = isIrreversible(catalog, operation.operationId) && proposed && waiting && !marked;
  const state = itemState(operation, catalog, marked, waiting);
  const failure = showError ? errorSentence(operation) : null;
  const blocks = preview === null ? [] : flattenedBlocks(preview.block);
  const diff = blocks.find((block) => block.kind === 'diff');
  const titled = diff !== undefined;
  const result = !single && diff?.kind === 'diff' && (operation.status === 'executed' || operation.status === 'undone') ? `${diffSentence(diff, changeTense(operation.status))}.` : null;
  const recipientsInTitle = titleRecipients(operation, blocks) !== null;
  const unchanged = proposed && changesNothing(operation);
  const classes = ['operation-card', ...(marked ? ['pending-reject'] : []), ...(warnIrreversible ? ['irreversible'] : []), ...(unchanged ? ['no-change'] : [])];
  const technical = [
    ...(requestId === null ? [] : [['Request ID', requestId] as const]),
    ['Record', operation.id] as const,
    ...(operation.preStateHash === null ? [] : [['Pre-state', operation.preStateHash] as const]),
    ...(waiting && operation.previewedAt !== null ? [['Previewed', formatDate(operation.previewedAt)] as const] : []),
  ];
  const stateText = state === null ? null : <span className={marked ? 'status-pill item-marked' : 'item-state'}>{state}</span>;
  const technicalOnly = single && preview === null && result === null && failure === null && !warnIrreversible;
  if (technicalOnly) return <TechnicalDetails items={technical} />;
  return (
    <article className={classes.join(' ')} aria-label={catalogTitle(catalog, operation.operationId)}>
      {single ? null : (
        <header>
          <h3>
            <OperationTitle operation={operation} catalog={catalog} tense={changeTense(operation.status)} />
          </h3>
          <div className="item-side">
            {stateText}
            {waiting && proposed && canReject ? (
              <label className="reject-toggle">
                <input type="checkbox" checked={marked} onChange={onToggleReject} />
                Reject item
              </label>
            ) : null}
            {collapsible ? (
              <button className="disclosure-toggle" type="button" aria-expanded={!collapsed} onClick={onToggleExpanded}>
                {collapsed ? 'Show change' : 'Hide change'}
              </button>
            ) : null}
          </div>
        </header>
      )}
      {warnIrreversible ? <p className="irreversible-band">Cannot be undone: once this runs, the bridge cannot take it back.</p> : null}
      {failure === null ? null : <p className="operation-error">{failure}</p>}
      {collapsed ? null : (
        <>
          {result === null ? null : <p className="result-line">{result}</p>}
          {preview === null ? (
            waiting && proposed && !single ? (
              <p className="muted preview-line">Not checked yet: the bridge will show this change after the check</p>
            ) : null
          ) : (
            <PreviewBody preview={preview} context={{ waiting, callInTitle: single && httpCallOf(operation) !== null, status: operation.status, delivered: !neverSent(operation), titled, recipientsInTitle, account }} />
          )}
          <TechnicalDetails items={technical} />
        </>
      )}
    </article>
  );
};

const groupsByOperation = (operations: readonly OperationRecord[], catalog: OperationsCatalogOutput) => {
  const groups: { operationId: string; operations: OperationRecord[] }[] = [];
  for (const operation of operations) {
    const existing = groups.find((group) => group.operationId === operation.operationId);
    if (existing === undefined) groups.push({ operationId: operation.operationId, operations: [operation] });
    else existing.operations.push(operation);
  }
  return groups.sort((left, right) => Number(isIrreversible(catalog, right.operationId)) - Number(isIrreversible(catalog, left.operationId)));
};

const irreversibleLine = (operations: readonly OperationRecord[], catalog: OperationsCatalogOutput): ReactNode => {
  const items = operations.filter((operation) => isIrreversible(catalog, operation.operationId));
  if (items.length === 0) return null;
  const effects = [...new Map(items.map((operation) => irreversibleEffect(operation, catalog)).map((parts) => [partsText(parts), parts] as const))];
  return (
    <>
      {countText(items.length, 'item cannot', 'items cannot')} be undone:{' '}
      {effects.slice(0, 3).map(([key, parts], index) => (
        <Fragment key={key}>
          {index === 0 ? null : '; '}
          <MarkedParts parts={parts} />
        </Fragment>
      ))}
      {effects.length > 3 ? '; …' : ''}.
    </>
  );
};

const markSources = (operations: readonly OperationRecord[]): string => {
  const providers = [...new Set(operations.map((operation) => operation.operationId.split('.')[0] ?? ''))].filter((provider) => provider === 'gmail' || provider === 'drive');
  return ['written by the agent', ...providers.map((provider) => `read from ${providerName(provider)}`)].join(' or ');
};

const MarkKey = ({ operations }: { operations: readonly OperationRecord[] }) => (
  <p className="muted mark-key">
    <span className="mark-sample">Shaded text</span> was {markSources(operations)}; the bridge did not check it.
  </p>
);

const rejectedTitlesShown = 3;

const RejectedLine = ({ operations, catalog }: { operations: readonly OperationRecord[]; catalog: OperationsCatalogOutput }) => {
  const shown = operations.slice(0, rejectedTitlesShown);
  const rest = operations.length - shown.length;
  return (
    <p className="muted summary-line">
      Will be rejected ({operations.length}):{' '}
      {shown.map((operation, index) => (
        <span key={operation.id}>
          {index === 0 ? null : '; '}
          <OperationTitle operation={operation} catalog={catalog} tense="planned" />
        </span>
      ))}
      {rest === 0 ? null : `; and ${String(rest)} more`}
    </p>
  );
};

const ChangeSummaryView = ({
  groups,
  label,
  irreversible,
  rejected,
  catalog,
  stale,
  footer,
}: {
  groups: readonly ChangeSummaryGroup[];
  label: string;
  irreversible: ReactNode;
  rejected: readonly OperationRecord[];
  catalog: OperationsCatalogOutput;
  stale: boolean;
  footer: ReactNode;
}) => (
  <section className="change-summary" aria-label={label}>
    <h2>{label}</h2>
    {irreversible === null ? null : <p className="irreversible-band">{irreversible}</p>}
    {groups.length === 0 && rejected.length > 0 ? <p className="summary-line">Nothing will run.</p> : null}
    {[...groups]
      .sort((left, right) => Number(isIrreversible(catalog, right.operationId)) - Number(isIrreversible(catalog, left.operationId)))
      .map((group) => (
        <section key={group.operationId}>
          <h3>
            {catalogTitle(catalog, group.operationId)} <span className="muted">· {countText(group.total, 'item', 'items')}</span>
          </h3>
          {group.lines.length === 0 && stale ? <p className="muted summary-line">The bridge will show the change after the check.</p> : null}
          {group.lines.length === 0 ? null : (
            <ul>
              {group.lines.map((line) => (
                <li key={line.text}>
                  {line.count > 1 ? <strong>{line.count}× </strong> : null}
                  <MarkedParts parts={line.parts} />
                </li>
              ))}
            </ul>
          )}
        </section>
      ))}
    {unchangedTotal(groups) === 0 ? null : <p className="muted summary-line">{countText(unchangedTotal(groups), 'item changes', 'items change')} nothing.</p>}
    {rejected.length === 0 ? null : <RejectedLine operations={rejected} catalog={catalog} />}
    {footer}
  </section>
);

const unchangedTotal = (groups: readonly ChangeSummaryGroup[]): number => groups.reduce((sum, group) => sum + group.unchanged, 0);

const armedLabel = (groups: readonly ChangeSummaryGroup[]): string => {
  const unchanged = unchangedTotal(groups);
  const changing = groups.reduce((sum, group) => sum + group.total, 0) - unchanged;
  const head = `Confirm these changes: ${countText(changing, 'item makes', 'items make')} a change`;
  return unchanged === 0 ? head : `${head}, ${String(unchanged)} change nothing`;
};

interface Outcome {
  lead: string;
  rest: string | null;
}

const undoneOutcome = (writes: readonly OperationRecord[]): string => {
  const [only] = writes;
  const preview = only === undefined || writes.length !== 1 ? null : parsedPreview(only.preview);
  const diff = preview === null ? undefined : flattenedBlocks(preview.block).find((block) => block.kind === 'diff');
  if (only === undefined || diff?.kind !== 'diff' || (diff.adding.length === 0 && diff.removing.length === 0)) {
    return writes.length === 1 ? 'Undone: the change was reverted.' : `Undone: all ${String(writes.length)} changes were reverted.`;
  }
  return `Undone: ${undonePassive(diff)}, so ${only.operationId.startsWith('gmail.') ? 'the message' : 'it'} is back as it was.`;
};

const outcomeSentence = (detail: ProjectGetOutput, catalog: OperationsCatalogOutput, undoArmed: boolean): Outcome => {
  const writes = detail.operations.filter(isWrite);
  const failed = writes.filter((operation) => operation.status === 'failed');
  const rejected = writes.filter((operation) => operation.status === 'rejected').length;
  const ran = writes.length - rejected;
  switch (detail.project.status) {
    case 'executed': {
      const undoable = undoableItems(detail, catalog).length > 0;
      const head =
        rejected > 0
          ? `Done: ${countText(ran, 'change was', 'changes were')} made; ${String(rejected)} ${rejected === 1 ? 'was' : 'were'} rejected by you.`
          : writes.length === 1
            ? 'Done: the change was made.'
            : `Done: all ${String(writes.length)} changes were made.`;
      return { lead: undoArmed ? head : `${head} ${undoable ? 'You can undo it below.' : 'The bridge cannot undo it.'}`, rest: null };
    }
    case 'failed':
    case 'partially_failed': {
      const [first] = failed;
      const reason = first === undefined ? null : errorSentence(first);
      const scope = failed.length === ran ? 'It failed' : `${String(failed.length)} of ${String(ran)} items failed`;
      return {
        lead: `${scope}${reason === null ? '.' : `: ${lowerFirst(reason.replace(/^Failed: /u, ''))}`}`,
        rest: `${rejected > 0 ? `${countText(rejected, 'item was', 'items were')} rejected by you. ` : ''}${first !== undefined && nothingChanged(first) ? 'Nothing was changed. ' : ''}Check the cause, then ask the agent to try again.`,
      };
    }
    case 'rejected':
      return { lead: 'You rejected this request. Nothing was changed.', rest: null };
    case 'undone':
      return { lead: undoneOutcome(writes), rest: null };
    case 'partially_undone':
      return { lead: 'Partly undone: some changes were reverted, the others stay.', rest: null };
    case 'cancelled':
      return { lead: 'The agent withdrew this request before you decided. Nothing was changed.', rest: null };
    case 'expired':
      return { lead: 'This request expired before you decided. Nothing was changed.', rest: null };
    case 'draft':
      return { lead: 'The agent has not sent this request for approval yet.', rest: null };
    default:
      return { lead: 'Approved. The bridge is running it now.', rest: null };
  }
};

const endedStatuses: ReadonlySet<string> = new Set(['rejected', 'undone', 'partially_undone', 'cancelled', 'expired']);

const outcomeClass = (status: ProjectGetOutput['project']['status']): string => {
  if (status === 'failed' || status === 'partially_failed') return 'outcome-bar failed';
  if (status === 'executed') return 'outcome-bar done';
  return endedStatuses.has(status) ? 'outcome-bar ended' : 'outcome-bar';
};

const OutcomeText = ({ outcome }: { outcome: Outcome }) => (
  <p className="outcome-sentence">
    <span className="outcome-lead">{outcome.lead}</span>
    {outcome.rest === null ? null : <span className="outcome-rest"> {outcome.rest}</span>}
  </p>
);

const revertList = (items: readonly OperationRecord[]): string => {
  const sentences = items.map((operation) => {
    const preview = parsedPreview(operation.preview);
    const diff = preview === null ? undefined : flattenedBlocks(preview.block).find((block) => block.kind === 'diff');
    return diff?.kind === 'diff' ? undoSentence(diff) : `revert ${operation.operationId}`;
  });
  const effects = [...new Set(sentences)].join('; ');
  return items.length === 1 ? `Undo will ${effects}.` : `Undo will revert ${String(items.length)} changes: ${effects}.`;
};

const sameDay = (previous: string | undefined, current: string): boolean =>
  previous !== undefined && new Date(previous).toDateString() === new Date(current).toDateString();

const Timeline = ({ detail }: { detail: ProjectGetOutput }) => {
  const writes = detail.operations.filter(isWrite);
  const undos = detail.operations.filter((operation) => operation.undoesOperationId !== null);
  const waiting = detail.project.status === 'submitted';
  const candidates: readonly (readonly [string, string | null])[] = [
    ['Submitted', detail.project.submittedAt],
    ...(waiting
      ? []
      : [
          [detail.project.status === 'rejected' ? 'Rejected' : 'Approved', latestOf([detail.project.decidedAt, ...writes.map((operation) => operation.decidedAt)])] as const,
          ...(detail.project.status === 'rejected'
            ? []
            : [['Finished', latestOf([detail.project.finishedAt, ...writes.map((operation) => operation.finishedAt)])] as const]),
          ['Undone', latestOf(undos.map((operation) => operation.finishedAt))] as const,
        ]),
  ];
  const steps = candidates.flatMap(([label, at]) => (at === null ? [] : [{ label, at }]));
  return steps.length === 0 ? null : (
    <p className="timeline">
      {steps.map((step, index) => (
        <Fragment key={step.label}>
          {index === 0 ? null : (
            <span className="timeline-sep" aria-hidden="true">
              {' · '}
            </span>
          )}
          <span className="timeline-step">
            {step.label} <time dateTime={step.at}>{sameDay(steps[index - 1]?.at, step.at) ? formatTime(step.at) : formatDate(step.at)}</time>
          </span>
        </Fragment>
      ))}
    </p>
  );
};

const dayMs = 86_400_000;

const ExpiryNote = ({ expiresAt }: { expiresAt: string | null }) => {
  const nowMs = useNow(60_000);
  if (expiresAt === null) return null;
  const left = Date.parse(expiresAt) - nowMs;
  return (
    <time className={left < dayMs ? 'expiry-note soon' : 'expiry-note'} dateTime={expiresAt} title={formatDate(expiresAt)}>
      {left > 0 ? `expires ${relativeTime(expiresAt, nowMs)}` : 'expired'}
    </time>
  );
};

const changeKey = (operation: OperationRecord): string => {
  if (changesNothing(operation)) return '';
  const preview = parsedPreview(operation.preview);
  const diff = preview === null ? undefined : flattenedBlocks(preview.block).find((block) => block.kind === 'diff');
  return diff?.kind === 'diff' ? diffSentence(diff, 'planned') : 'Not checked yet';
};

const changingLast = (operations: readonly OperationRecord[]): OperationRecord[] => [...operations].sort((left, right) => Number(changesNothing(left)) - Number(changesNothing(right)));

const changeKinds = (operations: readonly OperationRecord[]): { key: string; operations: OperationRecord[] }[] => {
  const kinds = new Map<string, OperationRecord[]>();
  for (const operation of operations) kinds.set(changeKey(operation), [...(kinds.get(changeKey(operation)) ?? []), operation]);
  return [...kinds]
    .map(([key, items]) => ({ key, operations: items }))
    .sort((left, right) => Number(left.key === '') - Number(right.key === '') || right.operations.length - left.operations.length);
};

const plainTitle = (operation: OperationRecord): string | null => {
  const call = httpCallOf(operation);
  if (call !== null) return `${call.method} ${call.host}${call.path}`;
  const preview = parsedPreview(operation.preview);
  const diff = preview === null ? undefined : flattenedBlocks(preview.block).find((block) => block.kind === 'diff');
  return diff?.kind === 'diff' ? diffSentence(diff, 'planned') : null;
};

const agentNameShown = (name: string, operation: OperationRecord | undefined): boolean => {
  if (operation === undefined) return true;
  const call = httpCallOf(operation);
  if (call !== null && name === `ztab call ${call.pool}/${call.secret}`) return false;
  return name.trim().toLowerCase() !== (plainTitle(operation) ?? '').toLowerCase();
};

type DetailContext = [Result<OperationsCatalogOutput, AppError>, Result<CredentialsListOutput, AppError>, Result<ConnectionsListOutput, AppError>];

export const ProjectDetail = ({ client, id, navigate }: { client: ProjectDetailApi; id: string; navigate: (to: string) => void }) => {
  const [state, setState] = useState<AsyncState<ProjectDetailData>>({ kind: 'loading' });
  const [selectedRejects, setSelectedRejects] = useState<ReadonlySet<string>>(new Set());
  const [actionMessage, setActionMessage] = useState<string | null>(null);
  const [toggledOperations, setToggledOperations] = useState<ReadonlySet<string>>(new Set());
  const [approvalArmed, setApprovalArmed] = useState(false);
  const [rejectArmed, setRejectArmed] = useState(false);
  const [undoArmed, setUndoArmed] = useState(false);
  const staleNoticeId = useId();

  const latest = useRef(0);
  const context = useRef<Promise<DetailContext> | null>(null);
  const approveButton = useRef<HTMLButtonElement>(null);
  const cancelButton = useRef<HTMLButtonElement>(null);
  const approvalBar = useRef<HTMLElement>(null);
  const armedAt = useRef(0);
  const wasArmed = useRef(false);

  useEffect(() => {
    if (approvalArmed) {
      cancelButton.current?.focus();
    } else if (wasArmed.current) {
      const focused = document.activeElement;
      if (focused === null || focused === document.body || approvalBar.current?.contains(focused) === true) approveButton.current?.focus();
    }
    wasArmed.current = approvalArmed;
  }, [approvalArmed]);

  const loadProject = useCallback(
    (options: { signal?: AbortSignal; live: boolean }) => {
      const { signal } = options;
      latest.current += 1;
      const issued = latest.current;
      if (!options.live || context.current === null) {
        context.current = Promise.all([client.operationsCatalog(signal), client.credentialsList(signal), client.connectionsList(signal)]);
      }
      return Promise.all([client.projectGet(id, signal), context.current]).then(([result, [catalog, credentials, connections]]) => {
        if (signal?.aborted === true || issued !== latest.current) return;
        const failure = (error: AppError) => {
          setState((current) => (options.live && current.kind !== 'loading' && current.kind !== 'error' ? current : { kind: 'error', error }));
        };
        if (!result.ok) {
          failure(result.error);
          return;
        }
        if (!catalog.ok) {
          failure(catalog.error);
          return;
        }
        setState(
          result.value.operations.length === 0
            ? { kind: 'empty' }
            : {
                kind: 'ready',
                value: {
                  detail: result.value,
                  catalog: catalog.value,
                  credentials: credentials.ok ? credentials.value : [],
                  connections: connections.ok ? connections.value : [],
                },
              },
        );
      });
    },
    [client, id],
  );

  useEffect(() => {
    const controller = new AbortController();
    setState({ kind: 'loading' });
    setSelectedRejects(new Set());
    setToggledOperations(new Set());
    setActionMessage(null);
    setApprovalArmed(false);
    setRejectArmed(false);
    setUndoArmed(false);
    void loadProject({ signal: controller.signal, live: false });
    return () => {
      controller.abort();
    };
  }, [loadProject]);

  useLiveChanges(
    useCallback(
      (change: LiveChange) => {
        if (!change.all && !change.projectIds.has(id)) return;
        void loadProject({ live: true });
      },
      [id, loadProject],
    ),
  );

  const data = state.kind === 'ready' ? state.value : null;
  const detail = data?.detail ?? null;
  const catalog = data?.catalog ?? [];
  const waiting = detail?.project.status === 'submitted';
  const stale = detail === null ? false : hasMissingPreview(detail);
  const approvableOperations = detail?.operations.filter((operation) => operation.kind === 'write' && operation.status === 'proposed') ?? [];
  const approvalTotal = approvableOperations.length;
  const rejectingTotal = selectedRejects.size;
  const approvingTotal = Math.max(approvalTotal - rejectingTotal, 0);
  const largeBatch = detail === null ? false : detail.operations.length > largeBatchSize;
  const writes = detail?.operations.filter(isWrite) ?? [];
  const reads = detail?.operations.filter((operation) => operation.kind === 'read') ?? [];
  const single = writes.length === 1 && !largeBatch;
  const [singleWrite] = writes;
  const operationGroups = groupsByOperation(writes, catalog);
  const kindSamples = new Set(
    largeBatch
      ? operationGroups.flatMap((group) =>
          changeKinds(group.operations)
            .filter((kind) => kind.key !== '')
            .flatMap((kind) => kind.operations.slice(0, 1).map((operation) => operation.id)),
        )
      : [],
  );
  const backToCalls = data !== null && ranAsAutoCall(data.detail, data.catalog);

  const replaceDetail = (value: ProjectGetOutput) => {
    latest.current += 1;
    setState((current) => (current.kind === 'ready' ? { kind: 'ready', value: { ...current.value, detail: value } } : current));
  };

  const disarmApproval = () => {
    setApprovalArmed(false);
    setActionMessage(null);
  };

  const refreshPreview = () => {
    setActionMessage('Checking what this changes…');
    void client.projectPreview(id).then((result) => {
      if (!result.ok) {
        setActionMessage(actionText(result.error));
        return;
      }
      replaceDetail(result.value);
      setApprovalArmed(false);
      setActionMessage(null);
    });
  };

  const approve = () => {
    if (detail === null || detail.project.projectHash === null) {
      setActionMessage('Project hash is not available yet.');
      return;
    }
    if (largeBatch && !approvalArmed) {
      armedAt.current = Date.now();
      setApprovalArmed(true);
      return;
    }
    if (approvalArmed && Date.now() - armedAt.current < confirmGuardMs) return;
    const input: ProjectApproveInput = {
      expectedProjectHash: detail.project.projectHash,
      expectedItems: expectedItems(detail),
      ...(selectedRejects.size === 0 ? {} : { rejectItemIds: [...selectedRejects] }),
    };
    setActionMessage('Sending approval…');
    void client.projectApprove(id, input).then((result) => {
      if (!result.ok) {
        setActionMessage(actionText(result.error));
        return;
      }
      replaceDetail(result.value);
      setApprovalArmed(false);
      setActionMessage('Approval submitted');
    });
  };

  const reject = () => {
    setRejectArmed(false);
    setActionMessage('Rejecting…');
    void client.projectReject(id).then((result) => {
      if (!result.ok) {
        setActionMessage(actionText(result.error));
        return;
      }
      replaceDetail(result.value);
      setActionMessage('Rejected');
    });
  };

  const undo = () => {
    setUndoArmed(false);
    setActionMessage('Requesting undo…');
    void client.projectUndo(id).then((result) => {
      if (!result.ok) {
        setActionMessage(actionText(result.error));
        return;
      }
      setActionMessage(`Undo requested for ${countText(result.value.undone.length, 'item', 'items')}`);
      void loadProject({ live: false });
    });
  };

  const setRejects = (next: ReadonlySet<string>) => {
    setSelectedRejects(next);
    if (approvalArmed) disarmApproval();
  };

  const toggleReject = (operationRecordId: string) => {
    const next = new Set(selectedRejects);
    if (next.has(operationRecordId)) next.delete(operationRecordId);
    else next.add(operationRecordId);
    setRejects(next);
  };

  const toggleDisclosure = (operationRecordId: string) => {
    setToggledOperations((current) => {
      const next = new Set(current);
      if (next.has(operationRecordId)) next.delete(operationRecordId);
      else next.add(operationRecordId);
      return next;
    });
  };

  const credentialName = data === null || detail === null ? '' : (data.credentials.find((credential) => credential.id === detail.project.credentialId)?.name ?? 'unknown agent');
  const connectionId = detail?.project.connectionId ?? null;
  const account = data === null || connectionId === null ? null : connectionText(data.connections.find((connection) => connection.id === connectionId));
  const approveLabel =
    rejectingTotal === 0 ? (approvalTotal <= 1 ? 'Approve' : `Approve all ${String(approvalTotal)}`) : `Approve ${String(approvingTotal)} · reject ${String(rejectingTotal)}`;
  const rejectsEverything = approvalTotal > 0 && approvingTotal === 0;
  const summary = detail === null || !waiting ? [] : changeSummary(detail.operations.filter((operation) => !selectedRejects.has(operation.id)));
  const irreversible = irreversibleLine(
    approvableOperations.filter((operation) => !selectedRejects.has(operation.id)),
    catalog,
  );
  const rejected = approvableOperations.filter((operation) => selectedRejects.has(operation.id));
  const checkedAt = latestOf(approvableOperations.map((operation) => operation.previewedAt));
  const markedIn = (operations: readonly OperationRecord[]) => operations.filter((operation) => operation.status === 'proposed').every((operation) => selectedRejects.has(operation.id));
  const markAll = (operations: readonly OperationRecord[], marked: boolean) => {
    const next = new Set(selectedRejects);
    for (const operation of operations) {
      if (operation.status !== 'proposed') continue;
      if (marked) next.add(operation.id);
      else next.delete(operation.id);
    }
    setRejects(next);
  };
  const card = (operation: OperationRecord) => {
    const marked = selectedRejects.has(operation.id);
    const startsExpanded = largeBatch ? kindSamples.has(operation.id) : !marked;
    return (
      <OperationCard
        key={operation.id}
        operation={operation}
        catalog={catalog}
        waiting={waiting}
        marked={marked}
        collapsible={largeBatch || marked}
        collapsed={(largeBatch || marked) && startsExpanded === toggledOperations.has(operation.id)}
        single={single}
        canReject={approvalTotal > 1}
        showError={writes.length > 1}
        requestId={single ? (detail?.project.id ?? null) : null}
        account={accountRef}
        onToggleReject={() => {
          toggleReject(operation.id);
        }}
        onToggleExpanded={() => {
          toggleDisclosure(operation.id);
        }}
      />
    );
  };
  const accountRef = data === null || connectionId === null ? null : { id: connectionId, label: data.connections.find((connection) => connection.id === connectionId)?.label ?? '' };
  const undoable = detail === null || waiting ? [] : undoableItems(detail, catalog);

  return (
    <section className="content detail">
      <BackLink label={backToCalls ? 'Call log' : 'Requests'} onBack={() => {
        navigate(backToCalls ? '/calls' : '/projects');
      }} />
      {state.kind === 'loading' ? <div className="notice loading">Loading request…</div> : null}
      {state.kind === 'empty' ? <div className="notice empty">This request has no items yet.</div> : null}
      {state.kind === 'error' ? errorPanel(state.error) : null}
      {detail === null ? null : (
        <>
          <div className="project-heading">
            {single && singleWrite !== undefined ? (
              <h1 className="quiet-marks">
                <HeadingMarks.Provider value>
                  <OperationTitle operation={singleWrite} catalog={catalog} tense={singleWrite.status === 'undone' ? 'done' : changeTense(singleWrite.status)} />
                </HeadingMarks.Provider>
              </h1>
            ) : (
              <h1 className="untrusted-name" data-untrusted="true" title="Title written by the agent">
                {detail.project.name}
              </h1>
            )}
            <div className="heading-status">
              <span className={projectStatusClass(detail.project.status)}>{projectStatusLabel(detail.project.status)}</span>
              {waiting ? <ExpiryNote expiresAt={detail.project.expiresAt} /> : null}
              {single && agentNameShown(detail.project.name, singleWrite) ? (
                <p className="agent-title">
                  Named by the agent:{' '}
                  <span className="untrusted-name" data-untrusted="true">
                    {detail.project.name}
                  </span>
                </p>
              ) : single ? null : (
                <p className="agent-title">Title written by the agent</p>
              )}
            </div>
            <MarkKey operations={writes} />
            <dl className="project-origin">
              <div>
                <dt>Requested by</dt>
                <dd>{credentialName}</dd>
              </div>
              {account === null ? null : (
                <div>
                  <dt>Account</dt>
                  <dd>{account}</dd>
                </div>
              )}
            </dl>
            <Timeline detail={detail} />
            {single ? null : <TechnicalDetails items={[['Request ID', detail.project.id]]} />}
          </div>
          <AgentNote note={detail.project.note} />
          {stale ? (
            <section className="notice stale" id={staleNoticeId}>
              <h2>Not checked yet</h2>
              <p>The bridge has not checked what this request will change. Check what this changes, then approve.</p>
            </section>
          ) : null}
          {waiting ? (
            <>
              <ChangeSummaryView
                groups={summary}
                label={approvalArmed ? armedLabel(summary) : 'What approving does'}
                irreversible={irreversible}
                rejected={rejected}
                catalog={catalog}
                stale={stale}
                footer={
                  stale || checkedAt === null ? null : (
                    <p className="muted checked-line">
                      Checked {formatTime(checkedAt)} ·{' '}
                      <button type="button" className="text-link" onClick={refreshPreview}>
                        Check again
                      </button>
                    </p>
                  )
                }
              />
              <section ref={approvalBar} className={approvalArmed ? 'approval-bar approval-bar--armed' : 'approval-bar'} aria-label="Approval actions">
                <div className="actions">
                  {stale ? (
                    <button type="button" className="primary" onClick={refreshPreview}>
                      Check what this changes
                    </button>
                  ) : null}
                  {approvalArmed ? (
                    <>
                      <button ref={cancelButton} type="button" className="secondary" onClick={disarmApproval}>
                        Cancel
                      </button>
                      <button type="button" className="primary" onClick={approve}>
                        Confirm: {lowerFirst(approveLabel)}
                      </button>
                    </>
                  ) : rejectsEverything && rejectingTotal > 0 ? (
                    <ConfirmableButton
                      label={`Reject all ${String(approvalTotal)}`}
                      confirmLabel={`Confirm: reject all ${String(approvalTotal)}`}
                      armed={rejectArmed}
                      consequence="Rejects every item. Nothing runs."
                      onArm={() => {
                        setRejectArmed(true);
                      }}
                      onConfirm={reject}
                      onCancel={() => {
                        setRejectArmed(false);
                      }}
                    />
                  ) : stale ? (
                    <button type="button" className="secondary" disabled aria-describedby={staleNoticeId}>
                      {approveLabel}
                    </button>
                  ) : (
                    <button ref={approveButton} type="button" className="primary" onClick={approve}>
                      {approveLabel}
                    </button>
                  )}
                  {approvalArmed || rejectingTotal === 0 ? null : (
                    <button
                      type="button"
                      className="text-link"
                      onClick={() => {
                        setRejects(new Set());
                      }}
                    >
                      Clear marks
                    </button>
                  )}
                  {approvalArmed || (rejectsEverything && rejectingTotal > 0) ? null : (
                    <ConfirmableButton
                      label="Reject request"
                      armed={rejectArmed}
                      consequence="Rejects every item. Nothing runs."
                      onArm={() => {
                        setRejectArmed(true);
                      }}
                      onConfirm={reject}
                      onCancel={() => {
                        setRejectArmed(false);
                      }}
                    />
                  )}
                </div>
              </section>
            </>
          ) : (
            <section className={outcomeClass(detail.project.status)} aria-label="Outcome">
              <OutcomeText outcome={outcomeSentence(detail, catalog, undoArmed)} />
              {undoable.length === 0 ? null : (
                <div className="actions">
                  <ConfirmableButton
                    label={undoable.length === 1 ? 'Undo this change' : `Undo these ${String(undoable.length)} changes`}
                    confirmLabel="Undo now"
                    cancelLabel="Keep the change"
                    tone="neutral"
                    notice="plain"
                    armed={undoArmed}
                    consequence={revertList(undoable)}
                    onArm={() => {
                      setUndoArmed(true);
                    }}
                    onConfirm={undo}
                    onCancel={() => {
                      setUndoArmed(false);
                    }}
                  />
                </div>
              )}
            </section>
          )}
          {actionMessage === null ? null : (
            <p className="action-message" aria-live="polite">
              {actionMessage}
            </p>
          )}
          <div className="operation-list">
            {operationGroups.map((group) => (
              <section className="operation-group" key={group.operationId} aria-label={`${catalogTitle(catalog, group.operationId)} items`}>
                {single ? null : (
                  <h2 className="operation-group-heading">
                    {catalogTitle(catalog, group.operationId)} <span className="count">{countText(group.operations.length, 'item', 'items')}</span>
                  </h2>
                )}
                {largeBatch
                  ? changeKinds(group.operations).map((kind) =>
                      kind.key === '' ? (
                        <details className="change-kind change-kind--none" key="none">
                          <summary>{countText(kind.operations.length, 'item changes', 'items change')} nothing</summary>
                          {kind.operations.map(card)}
                        </details>
                      ) : (
                        <section className="change-kind" key={kind.key} aria-label={kind.key}>
                          <div className="change-kind-heading">
                            <h3>
                              {kind.key} <span className="count">{countText(kind.operations.length, 'item', 'items')}</span>
                            </h3>
                            {waiting && approvalTotal > 1 && kind.operations.some((operation) => operation.status === 'proposed') ? (
                              <label className="reject-toggle">
                                <input
                                  type="checkbox"
                                  checked={markedIn(kind.operations)}
                                  onChange={(event) => {
                                    markAll(kind.operations, event.currentTarget.checked);
                                  }}
                                />
                                Reject these {kind.operations.length}
                              </label>
                            ) : null}
                          </div>
                          {kind.operations.map(card)}
                        </section>
                      ),
                    )
                  : changingLast(group.operations).map(card)}
              </section>
            ))}
            {reads.length === 0 ? null : (
              <p className="muted read-line">
                The bridge read {countText(reads.length, 'item', 'items')} before making the change; nothing to undo.
              </p>
            )}
          </div>
        </>
      )}
    </section>
  );
};
