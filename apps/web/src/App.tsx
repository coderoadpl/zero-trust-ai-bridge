import { useCallback, useEffect, useId, useMemo, useRef, useState, type ReactNode } from 'react';
import { z } from 'zod';

import type {
  ConnectionsListOutput,
  CredentialIssueInput,
  CredentialIssueOutput,
  CredentialRevokeOutput,
  CredentialsListOutput,
  OperationsCatalogOutput,
  OwnerSessionCreateOutput,
  OwnerSessionsListOutput,
  OwnerSessionsRevokeAllOutput,
  OwnerWhoamiOutput,
  ProjectApproveInput,
  ProjectGetOutput,
  ProjectPreviewOutput,
  ProjectUndoOutput,
  ProjectsListOutput,
  SecretPoolsListOutput,
  SecretPublic,
} from '#core/contract/index.js';
import { CONTAINMENT_WAIVER_KEY, projectStatusSchema, type AppError, type Result } from '#core/domain/index.js';

import { api } from './api.js';
import { CallLog } from './call-log.js';
import { CallView } from './call-view.js';
import { LiveChangesProvider, LiveStatus, useLiveReleaseRefresh, useLiveUpdates, useWaitingProjects, type LiveApi } from './live-panel.js';
import { appHref, appRoutePath } from './paths.js';
import { ProjectDetail } from './project-detail.js';
import { defaultListFilter, ProjectList, type ListFilter } from './project-list.js';
import type { ReleaseApi } from './release-form.js';
import { PendingReleaseRows, ReleasesPage, usePendingReleases, useReleaseDetails, type PendingReleasesState } from './releases-page.js';
import { SecretsPage, type SecretsApi } from './secrets-page.js';
import {
  actionText,
  ConfirmableButton,
  copyText,
  countText,
  errorPanel,
  FieldNotes,
  fieldNoteIds,
  formatDate,
  HeadingCount,
  RelativeTime,
  useNow,
  type AsyncState,
  type SessionCheck,
} from './shared.js';
import { Shell, useSessionClock, type NavKey } from './shell.js';
import './style.css';

export type ApprovalApi = {
  operationsCatalog: (signal?: AbortSignal) => Promise<Result<OperationsCatalogOutput, AppError>>;
  projectsList: (signal?: AbortSignal) => Promise<Result<ProjectsListOutput, AppError>>;
  projectGet: (id: string, signal?: AbortSignal) => Promise<Result<ProjectGetOutput, AppError>>;
  projectPreview: (id: string, signal?: AbortSignal) => Promise<Result<ProjectPreviewOutput, AppError>>;
  projectApprove: (id: string, input: ProjectApproveInput, signal?: AbortSignal) => Promise<Result<ProjectGetOutput, AppError>>;
  projectReject: (id: string, signal?: AbortSignal) => Promise<Result<ProjectGetOutput, AppError>>;
  projectUndo: (id: string, signal?: AbortSignal) => Promise<Result<ProjectUndoOutput, AppError>>;
  credentialsList: (signal?: AbortSignal) => Promise<Result<CredentialsListOutput, AppError>>;
  credentialIssue: (input: CredentialIssueInput, signal?: AbortSignal) => Promise<Result<CredentialIssueOutput, AppError>>;
  credentialRevoke: (id: string, signal?: AbortSignal) => Promise<Result<CredentialRevokeOutput, AppError>>;
  connectionsList: (signal?: AbortSignal) => Promise<Result<ConnectionsListOutput, AppError>>;
  ownerWhoami: (signal?: AbortSignal) => Promise<Result<OwnerWhoamiOutput, AppError>>;
  ownerSessionCreate: (input: { ownerToken: string }, signal?: AbortSignal) => Promise<Result<OwnerSessionCreateOutput, AppError>>;
  ownerSessionDelete: (signal?: AbortSignal) => Promise<Result<{ revoked: boolean }, AppError>>;
  ownerSessionsList: (signal?: AbortSignal) => Promise<Result<OwnerSessionsListOutput, AppError>>;
  ownerSessionsRevokeAll: (signal?: AbortSignal) => Promise<Result<OwnerSessionsRevokeAllOutput, AppError>>;
} & SecretsApi &
  ReleaseApi &
  LiveApi;

type Route =
  | { view: 'list'; status: ListFilter }
  | { view: 'detail'; id: string }
  | { view: 'call'; id: string; record: string | null }
  | { view: 'calls' }
  | { view: 'admin' }
  | { view: 'secrets'; openRelease: string | null }
  | { view: 'releases' };

type AuthState =
  | { kind: 'checking' }
  | { kind: 'signedOut'; ownerAuth: OwnerWhoamiOutput['ownerAuth']; message: string | null }
  | { kind: 'signedIn'; sessionExpiresAt: string | null }
  | { kind: 'error'; error: AppError };

const defaultClient: ApprovalApi = api;

const nonContainmentConstraintKinds = ['exact', 'one_of', 'pattern', 'range'] as const;
const constraintKinds = [...nonContainmentConstraintKinds, 'within'] as const;

const parseRoute = (): Route => {
  const url = new URL(window.location.href);
  const path = appRoutePath(url.pathname);
  if (path === '/admin') return { view: 'admin' };
  if (path === '/secrets') return { view: 'secrets', openRelease: z.uuid().safeParse(url.searchParams.get('release')).data ?? null };
  if (path === '/releases') return { view: 'releases' };
  if (path === '/calls') return { view: 'calls' };
  const callMatch = /^\/calls\/([^/]+)$/u.exec(path);
  if (callMatch?.[1] !== undefined) return { view: 'call', id: decodeURIComponent(callMatch[1]), record: z.uuid().safeParse(url.searchParams.get('record')).data ?? null };
  const detailMatch = /^\/projects\/([^/]+)$/u.exec(path);
  if (detailMatch?.[1] !== undefined) return { view: 'detail', id: decodeURIComponent(detailMatch[1]) };
  const requested = url.searchParams.get('status');
  if (requested === 'all') return { view: 'list', status: 'all' };
  const parsedStatus = projectStatusSchema.safeParse(requested);
  return { view: 'list', status: parsedStatus.success ? parsedStatus.data : defaultListFilter };
};

const navKeyOf = (route: Route): NavKey => {
  if (route.view === 'calls' || route.view === 'call') return 'calls';
  if (route.view === 'admin' || route.view === 'secrets' || route.view === 'releases') return route.view;
  return 'requests';
};

const isUnauthorized = (error: AppError): boolean => error.code === 'unauthorized';

const connectionStatusClass = (status: ConnectionsListOutput[number]['status']): string =>
  `status-pill status-${status.replaceAll('_', '-')}`;

type CatalogItem = OperationsCatalogOutput[number];
type ConstraintKind = (typeof constraintKinds)[number];
type ConstrainablePath = CatalogItem['constrainable'][number];
type GrantConstraint = CredentialsListOutput[number]['grants'][number]['constraints'][string];

const pathLabels: Readonly<Record<string, string>> = {
  addLabelIds: 'Labels it may add',
  removeLabelIds: 'Labels it may remove',
  labelIds: 'Labels',
  id: 'ID',
  q: 'Search',
  maxResults: 'Results per call',
  includeSpamTrash: 'Include spam and trash',
  host: 'Hosts',
  method: 'Method',
  pool: 'Pool',
  secret: 'Secret',
  path: 'Path',
  port: 'Port',
  to: 'Recipients',
  parentId: 'Folder',
  fileId: 'File',
  name: 'Name',
  mimeType: 'File type',
};

const idLabels: readonly (readonly [string, string])[] = [
  ['gmail.messages.', 'Message ID'],
  ['gmail.threads.', 'Thread ID'],
];

const pathLabel = (path: string, operationId: string): string => {
  const idLabel = path === 'id' ? idLabels.find(([prefix]) => operationId.startsWith(prefix))?.[1] : undefined;
  return idLabel ?? pathLabels[path] ?? path.replace(/([a-z])([A-Z])/gu, '$1 $2').replace(/^./u, (first) => first.toUpperCase());
};

const orList = (values: readonly unknown[]): string => {
  const words = values.map(String);
  return words.length <= 1 ? words.join('') : `${words.slice(0, -1).join(', ')} or ${String(words.at(-1))}`;
};

const matchesAnything = (path: string, regex: string): boolean => regex === '.*' || (path === 'path' && regex === '/.*');

const constraintSentence = (path: string, constraint: GrantConstraint, operationId: string): ReactNode => {
  const suffix = constraint.required === true ? '; the agent has to say which one' : '';
  const label = pathLabel(path, operationId);
  if (constraint.kind === 'exact') return `${label}: ${String(constraint.value)}${suffix}`;
  if (constraint.kind === 'one_of') return `${label}: ${orList(constraint.values)}${suffix}`;
  if (constraint.kind === 'pattern') {
    return matchesAnything(path, constraint.regex) ? (
      `${label}: any${suffix}`
    ) : (
      <>
        {label}: matching <code className="pattern">{constraint.regex}</code>
        {suffix}
      </>
    );
  }
  if (constraint.kind === 'within') return `${label}: inside ${constraint.roots.join(', ')}${constraint.allowShared ? ', shared folders allowed' : ''}${suffix}`;
  const range =
    constraint.min === undefined
      ? `at most ${String(constraint.max)}`
      : constraint.max === undefined
        ? `at least ${String(constraint.min)}`
        : `${String(constraint.min)} to ${String(constraint.max)}`;
  return `${label}: ${range}${suffix}`;
};

interface ConstraintDraft {
  enabled: boolean;
  kind: ConstraintKind;
  value: string;
  required: boolean;
  allowShared: boolean;
}

interface CredentialFormState {
  name: string;
  connectionId: string;
  executionMode: CredentialIssueInput['executionMode'];
  selectedOperationIds: ReadonlySet<string>;
  constraints: Record<string, Record<string, ConstraintDraft>>;
  wholeDriveOperationIds: ReadonlySet<string>;
  expiresAt: string;
  allowHighRiskAuto: boolean;
}

interface AdminData {
  credentials: CredentialsListOutput;
  connections: ConnectionsListOutput;
  catalog: OperationsCatalogOutput;
  sessions: OwnerSessionsListOutput['sessions'];
  pools: SecretPoolsListOutput;
  secrets: SecretPublic[];
}

const emptyForm = (connectionId = ''): CredentialFormState => ({
  name: '',
  connectionId,
  executionMode: 'approval',
  selectedOperationIds: new Set(),
  constraints: {},
  wholeDriveOperationIds: new Set(),
  expiresAt: '',
  allowHighRiskAuto: false,
});

const defaultConstraintDraft = (path?: ConstrainablePath): ConstraintDraft => ({
  enabled: false,
  kind: path?.containment === undefined ? 'exact' : 'within',
  value: '',
  required: false,
  allowShared: false,
});

const selectedOperations = (catalog: OperationsCatalogOutput, ids: ReadonlySet<string>): CatalogItem[] =>
  catalog.filter((operation) => ids.has(operation.id));

const autoSelection = (form: CredentialFormState, catalog: OperationsCatalogOutput): CatalogItem[] =>
  form.executionMode === 'auto' ? selectedOperations(catalog, form.selectedOperationIds) : [];

const hasHighRiskAutoSelection = (form: CredentialFormState, catalog: OperationsCatalogOutput): boolean =>
  autoSelection(form, catalog).some((operation) => operation.riskClass === 'high' || operation.resourceAutoPolicy === true);

const nonReversibleAutoSelection = (form: CredentialFormState, catalog: OperationsCatalogOutput): CatalogItem | null =>
  autoSelection(form, catalog).find((operation) => !operation.readOnly && operation.reversible !== true && operation.resourceAutoPolicy !== true) ?? null;

const isSecretsOnlySelection = (form: CredentialFormState, catalog: OperationsCatalogOutput): boolean => {
  const selected = selectedOperations(catalog, form.selectedOperationIds);
  return selected.length > 0 && selected.every((operation) => operation.custody === 'secrets');
};

const isMixedCustodySelection = (form: CredentialFormState, catalog: OperationsCatalogOutput): boolean =>
  new Set(selectedOperations(catalog, form.selectedOperationIds).map((operation) => operation.custody)).size > 1;

const unconstrainedMustConstrain = (form: CredentialFormState, catalog: OperationsCatalogOutput): string | null => {
  for (const operation of selectedOperations(catalog, form.selectedOperationIds)) {
    for (const path of operation.constrainable.filter((item) => item.mustConstrain === true)) {
      const draft = form.constraints[operation.id]?.[path.path];
      if (draft?.enabled !== true || !draft.required || draft.value.trim().length === 0) return `${operation.id}: ${path.path}`;
    }
  }
  return null;
};

const highRiskAcknowledgement = (form: CredentialFormState, catalog: OperationsCatalogOutput): string => {
  const selected = autoSelection(form, catalog);
  return [
    ...(selected.some((operation) => operation.riskClass === 'high') ? ['I understand this auto credential grants a high-risk operation.'] : []),
    ...(selected.some((operation) => operation.resourceAutoPolicy === true)
      ? ['I understand this auto credential makes outbound calls without my approval through every secret whose policy is auto.']
      : []),
  ].join(' ');
};

const modeReason = (form: CredentialFormState, catalog: OperationsCatalogOutput): string | null => {
  const nonReversible = nonReversibleAutoSelection(form, catalog);
  return nonReversible === null
    ? null
    : `${nonReversible.title} cannot run without asking you first: the bridge could not undo it. Switch to Ask me first, or untick ${nonReversible.title}.`;
};

type FormProblem = 'mode' | 'custody' | 'highRisk' | 'name' | 'connection' | 'operations' | 'constraint';

const liveProblems: ReadonlySet<FormProblem> = new Set(['mode', 'custody', 'highRisk', 'constraint']);

const formProblems = (form: CredentialFormState, catalog: OperationsCatalogOutput): ReadonlyMap<FormProblem, string> => {
  const problems = new Map<FormProblem, string>();
  const mode = modeReason(form, catalog);
  if (mode !== null) problems.set('mode', mode);
  if (form.name.trim().length === 0) problems.set('name', 'Credential name is required.');
  if (form.connectionId.length === 0 && !isSecretsOnlySelection(form, catalog) && !isMixedCustodySelection(form, catalog)) problems.set('connection', 'Choose a connection.');
  if (form.selectedOperationIds.size === 0) problems.set('operations', 'Choose at least one operation.');
  if (isMixedCustodySelection(form, catalog)) problems.set('custody', 'Google operations and secret calls cannot share a credential. Issue one credential for each.');
  if (hasHighRiskAutoSelection(form, catalog) && !form.allowHighRiskAuto) problems.set('highRisk', 'High-risk auto grants require the acknowledgement checkbox.');
  const unconstrained = unconstrainedMustConstrain(form, catalog);
  if (unconstrained !== null) problems.set('constraint', `${unconstrained} must be constrained, with Required checked.`);
  return problems;
};

const parseRangeBound = (value: string): number | undefined => {
  const trimmed = value.trim();
  if (trimmed.length === 0) return undefined;
  const parsed = Number(trimmed);
  return Number.isFinite(parsed) ? parsed : undefined;
};

const parseRoots = (value: string): string[] =>
  value
    .split(/[,\n]/u)
    .map((root) => root.trim())
    .filter((root) => root.length > 0);

const pickedValues = (draft: ConstraintDraft | undefined): readonly string[] =>
  draft?.enabled === true && (draft.kind === 'exact' || draft.kind === 'one_of')
    ? draft.value
        .split(',')
        .map((value) => value.trim())
        .filter((value) => value.length > 0)
    : [];

const withPick = (draft: ConstraintDraft, choice: string, checked: boolean): ConstraintDraft => {
  const others = pickedValues(draft).filter((value) => value !== choice);
  const next = checked ? [...others, choice] : others;
  return { ...draft, enabled: true, required: true, kind: next.length > 1 ? 'one_of' : 'exact', value: next.join(', ') };
};

interface SecretChoices {
  pools: SecretPoolsListOutput;
  secrets: readonly SecretPublic[];
}

const pickerChoices = (operation: CatalogItem, path: string, choices: SecretChoices, poolDraft: ConstraintDraft | undefined): readonly string[] | null => {
  if (operation.custody !== 'secrets') return null;
  if (path === 'pool') return choices.pools.map((pool) => pool.name);
  if (path !== 'secret') return null;
  const pools = pickedValues(poolDraft);
  const names = choices.secrets
    .filter((secret) => secret.revokedAt === null && (pools.length === 0 || pools.includes(secret.pool)))
    .map((secret) => secret.name);
  return [...new Set(names)].sort();
};

const buildConstraint = (draft: ConstraintDraft): CredentialIssueInput['grants'][number]['constraints'][string] | null => {
  const required = draft.required ? { required: true } : {};
  if (!draft.enabled) return null;
  if (draft.kind === 'exact') return { ...required, kind: 'exact', value: draft.value };
  if (draft.kind === 'one_of') {
    return {
      ...required,
      kind: 'one_of',
      values: draft.value
        .split(',')
        .map((value) => value.trim())
        .filter((value) => value.length > 0),
    };
  }
  if (draft.kind === 'pattern') return { ...required, kind: 'pattern', regex: draft.value };
  if (draft.kind === 'within') return { ...required, kind: 'within', roots: parseRoots(draft.value), allowShared: draft.allowShared };
  const [minValue = '', maxValue = ''] = draft.value.split('..', 2);
  return { ...required, kind: 'range', min: parseRangeBound(minValue), max: parseRangeBound(maxValue) };
};

const buildCredentialInput = (form: CredentialFormState, catalog: OperationsCatalogOutput): CredentialIssueInput => ({
  name: form.name.trim(),
  ...(isSecretsOnlySelection(form, catalog) ? {} : { connectionId: form.connectionId }),
  executionMode: form.executionMode,
  grants: selectedOperations(catalog, form.selectedOperationIds).map((operation) => {
    const constraints: CredentialIssueInput['grants'][number]['constraints'] = {};
    for (const path of operation.constrainable.map((item) => item.path)) {
      const draft = form.constraints[operation.id]?.[path] ?? defaultConstraintDraft();
      const constraint = buildConstraint(draft);
      if (constraint !== null) constraints[path] = constraint;
    }
    return {
      operationId: operation.id,
      constraints,
      ...(form.wholeDriveOperationIds.has(operation.id) ? { [CONTAINMENT_WAIVER_KEY]: true } : {}),
    };
  }),
  ...(form.expiresAt.length === 0 ? {} : { expiresAt: new Date(form.expiresAt).toISOString() }),
  ...(hasHighRiskAutoSelection(form, catalog) ? { allowHighRiskAuto: form.allowHighRiskAuto } : {}),
});

const detailValue = (details: unknown, key: string): unknown =>
  typeof details === 'object' && details !== null ? Reflect.get(details, key) : undefined;

const detailString = (details: unknown, key: string): string | null => {
  const value = detailValue(details, key);
  return typeof value === 'string' ? value : null;
};

const containmentOperation = (operation: CatalogItem): boolean => operation.constrainable.some((path) => path.containment !== undefined);

type FormIssue = { operationId: string | null; path: string | null; field: 'connection' | 'operation' | 'constraint'; message: string };

const issueErrorMessages = (error: AppError | null): readonly FormIssue[] => {
  if (error === null) return [];
  const reason = detailString(error.details, 'reason');
  const operationId = detailString(error.details, 'operationId');
  const path = detailString(error.details, 'path');
  if (reason === 'containment_required' || reason === 'non_canonical_root') {
    const canonical = detailString(error.details, 'canonicalId');
    return [{ operationId, path, field: 'constraint', message: canonical === null ? error.message : `${error.message}: ${canonical}` }];
  }
  const provider = detailString(error.details, 'provider');
  const providers = detailValue(error.details, 'providers');
  if (operationId !== null && provider !== null && Array.isArray(providers)) {
    const providerList = providers.filter((value): value is string => typeof value === 'string').join(', ');
    return [
      { operationId: null, path: null, field: 'connection', message: `${provider} is not available on this connection (${providerList}).` },
      { operationId, path: null, field: 'operation', message: error.message },
    ];
  }
  return [];
};

const issueMessagesFor = (
  issues: readonly FormIssue[],
  operationId: string,
  path: string | null,
  field: FormIssue['field'],
): readonly string[] =>
  issues
    .filter((issue) => issue.field === field && (issue.operationId === null || issue.operationId === operationId) && issue.path === path)
    .map((issue) => issue.message);

const connectionText = (connection: ConnectionsListOutput[number] | undefined, connectionId: string | null): ReactNode => {
  if (connectionId === null) return <span className="muted">Not needed</span>;
  return connection === undefined ? 'unknown account' : `${connection.label} · ${connection.accountEmail}`;
};

const firstUsableConnectionId = (connections: ConnectionsListOutput): string =>
  connections.find((connection) => connection.status === 'active')?.id ?? '';

const scopeLabels: Readonly<Record<string, string>> = {
  'https://www.googleapis.com/auth/gmail.readonly': 'Gmail: read',
  'https://www.googleapis.com/auth/gmail.modify': 'Gmail: modify',
  'https://www.googleapis.com/auth/gmail.send': 'Gmail: send',
  'https://www.googleapis.com/auth/drive': 'Drive: full',
  'https://www.googleapis.com/auth/drive.readonly': 'Drive: read',
  'https://www.googleapis.com/auth/userinfo.email': 'Account email',
};

const scopeLabel = (scope: string): string => scopeLabels[scope] ?? scope.replace('https://www.googleapis.com/auth/', '');

const decidableCount = (pending: PendingReleasesState, stale: number): number | null => (pending.kind === 'ready' ? Math.max(pending.value.length - stale, 0) : null);

const tokenRejectedMessage = 'That owner token was not accepted. Paste the whole token again.';

const sessionExpiredMessage = 'Session expired. Sign in again.';

const changeLostMessage = 'Session expired before your last change was saved. Sign in, then do it again.';

const CommandWords = ({ text }: { text: string }) =>
  text.split(/(\s+)/u).map((part, index) => (/^\s+$/u.test(part) ? part : <span key={`${String(index)}-${part}`} className="command-word">{part}</span>));

const SignInScreen = ({
  client,
  ownerAuth,
  message,
  onSignedIn,
  onOwnerReady,
}: {
  client: ApprovalApi;
  ownerAuth: OwnerWhoamiOutput['ownerAuth'];
  message: string | null;
  onSignedIn: (session: OwnerSessionCreateOutput) => void;
  onOwnerReady: (whoami: OwnerWhoamiOutput) => void;
}) => {
  const [ownerToken, setOwnerToken] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [shown, setShown] = useState(false);
  const [attempt, setAttempt] = useState(0);
  const [setupNote, setSetupNote] = useState<string | null>(null);
  const inputRef = useRef<HTMLInputElement>(null);
  const id = useId();

  useEffect(() => {
    if (attempt === 0) return;
    inputRef.current?.focus();
    inputRef.current?.select();
  }, [attempt]);

  const reject = (text: string) => {
    setError(text);
    setAttempt((count) => count + 1);
  };

  const submit = () => {
    if (ownerToken.trim().length === 0) {
      reject('Paste the owner token first.');
      return;
    }
    setBusy(true);
    setError(null);
    void client.ownerSessionCreate({ ownerToken }).then((result) => {
      setBusy(false);
      if (!result.ok) {
        reject(result.error.code === 'validation' || result.error.code === 'unauthorized' ? tokenRejectedMessage : actionText(result.error));
        return;
      }
      setOwnerToken('');
      onSignedIn(result.value);
    });
  };

  const continueToSignIn = () => {
    setBusy(true);
    setSetupNote(null);
    void client.ownerWhoami().then((result) => {
      setBusy(false);
      if (!result.ok) {
        setSetupNote(actionText(result.error));
        return;
      }
      if (result.value.ownerAuth === 'not_initialised') {
        setSetupNote('The bridge has no owner yet. Run the command above first.');
        return;
      }
      onOwnerReady(result.value);
    });
  };

  if (ownerAuth === 'not_initialised') {
    return (
      <main className="auth-shell">
        <section className="signin-panel">
          <p className="eyebrow">Zero-trust AI bridge</p>
          <h1>Set up the owner first</h1>
          <p>When the bridge started, it printed the path of a setup-code file in its log. On the bridge host, run:</p>
          <pre className="command-block">
            <CommandWords text={'ztab owner init \\\n  --setup-code-file <setup-file> \\\n  --owner-token-file <token-file>'} />
          </pre>
          <p>
            For <code>&lt;setup-file&gt;</code>, use the path from the bridge log. For <code>&lt;token-file&gt;</code>, pick a new file: the command saves your owner
            token there (it starts with <code>ztabo_</code>).
          </p>
          <p>When it has run, continue to sign in.</p>
          <button type="button" className="primary" disabled={busy} onClick={continueToSignIn}>
            {busy ? 'Checking…' : 'Continue to sign in'}
          </button>
          {setupNote === null ? null : (
            <p className="inline-error" role="status">
              {setupNote}
            </p>
          )}
        </section>
      </main>
    );
  }

  return (
    <main className="auth-shell">
      <section className="signin-panel">
        <p className="eyebrow">Zero-trust AI bridge</p>
        <h1>Sign in</h1>
        {message === null ? null : (
          <p className="notice info" role="status">
            {message}
          </p>
        )}
        <form
          noValidate
          onSubmit={(event) => {
            event.preventDefault();
            submit();
          }}
        >
          <div className="field">
            <label htmlFor={id}>Owner token</label>
            <div className="token-input">
              <input
                ref={inputRef}
                id={id}
                type={shown ? 'text' : 'password'}
                autoComplete="off"
                autoFocus
                spellCheck={false}
                aria-invalid={error === null ? undefined : true}
                aria-describedby={fieldNoteIds(id, 'hint', error)}
                value={ownerToken}
                onChange={(event) => {
                  setOwnerToken(event.currentTarget.value);
                }}
              />
              <button
                type="button"
                className="secondary"
                aria-pressed={shown}
                onClick={() => {
                  setShown((value) => !value);
                }}
              >
                {shown ? 'Hide' : 'Show'}
              </button>
            </div>
            <FieldNotes
              id={id}
              hint={
                <>
                  Starts with <code>ztabo_</code>. Paste it from your password manager or from the owner token file.
                </>
              }
              error={error}
            />
          </div>
          <button type="submit" className="primary" disabled={busy}>
            {busy ? 'Signing in…' : 'Sign in'}
          </button>
          <p className="field-hint signin-recovery">
            Lost the token? Stop the bridge, run <code>pnpm run owner:reset</code> on the bridge host, start it again and set up the owner.
          </p>
        </form>
      </section>
    </main>
  );
};

const grantTitle = (catalog: OperationsCatalogOutput, operationId: string): string => catalog.find((operation) => operation.id === operationId)?.title ?? operationId;

const sameName = (left: string, right: string): boolean => left.trim().toLowerCase() === right.trim().toLowerCase();

const CredentialCard = ({
  credential,
  connections,
  catalog,
  highlighted,
  revokeArmed,
  onArmRevoke,
  onConfirmRevoke,
  onCancelRevoke,
  navigate,
}: {
  credential: CredentialsListOutput[number];
  connections: ConnectionsListOutput;
  catalog: OperationsCatalogOutput;
  highlighted: boolean;
  revokeArmed: boolean;
  onArmRevoke: () => void;
  onConfirmRevoke: () => void;
  onCancelRevoke: () => void;
  navigate: (to: string) => void;
}) => {
  const revoked = credential.revokedAt !== null;
  const releaseGrants = credential.releaseGrants ?? [];
  const device = releaseGrants.length > 0;
  return (
    <article className={['admin-card', revoked ? 'revoked' : '', highlighted ? 'just-issued' : ''].join(' ').trim()} aria-label={credential.name}>
      <header>
        <div className="card-name">
          <h3>{credential.name}</h3>
          {device ? <span className="kind-label">Device</span> : null}
        </div>
        <div className="card-tags">
          {device && credential.grants.length === 0 ? null : (
            <span className={credential.executionMode === 'auto' ? 'status-pill mode-auto' : 'status-pill'}>
              {credential.executionMode === 'auto' ? 'Runs without asking' : 'Asks you first'}
            </span>
          )}
        </div>
      </header>
      <dl className="admin-meta credential-meta">
        <div className="credential-connection">
          <dt>Connection</dt>
          <dd>{connectionText(connections.find((connection) => connection.id === credential.connectionId), credential.connectionId)}</dd>
        </div>
        <div>
          <dt>Expires</dt>
          <dd>{formatDate(credential.expiresAt, 'Never')}</dd>
        </div>
        <div>
          <dt>Issued</dt>
          <dd>{formatDate(credential.createdAt)}</dd>
        </div>
      </dl>
      {credential.grants.length === 0 && releaseGrants.length === 0 ? <p className="muted">Grants nothing yet.</p> : null}
      {credential.grants.length === 0 ? null : (
        <div className="grant-list">
          {credential.grants.map((grant) => {
            const constraints = Object.entries(grant.constraints);
            return (
              <section key={grant.operationId} className="grant-summary">
                <h4 title={grant.operationId}>{grantTitle(catalog, grant.operationId)}</h4>
                {constraints.length === 0 ? (
                  <p className="muted">No extra limits</p>
                ) : (
                  <ul className="plain-list">
                    {constraints.map(([path, constraint]) => (
                      <li key={path}>{constraintSentence(path, constraint, grant.operationId)}</li>
                    ))}
                  </ul>
                )}
              </section>
            );
          })}
        </div>
      )}
      {releaseGrants.length === 0 ? null : (
        <section className="grant-summary">
          <h4>May release</h4>
          <ul className="plain-list">
            {releaseGrants.map((grant) => (
              <li key={grant.profileId}>
                {grant.profile}: {grant.mode === 'lease' ? 'one approval opens a time window' : 'asks you every time'} · up to {grant.releasesPerDay}/day
                {grant.leaseUntil !== null && Date.parse(grant.leaseUntil) > Date.now() ? ` · window open until ${formatDate(grant.leaseUntil)}` : ''}
              </li>
            ))}
          </ul>
          <a
            className="grant-manage"
            href={appHref('/releases')}
            onClick={(event) => {
              event.preventDefault();
              navigate('/releases');
            }}
          >
            Manage on the Releases page
          </a>
        </section>
      )}
      <div className="actions card-footer">
        <span className="muted id-line">ID {credential.id}</span>
        {revoked ? (
          <span className="muted">Revoked {formatDate(credential.revokedAt)}</span>
        ) : (
          <ConfirmableButton
            label="Revoke"
            confirmLabel="Confirm revoke"
            armed={revokeArmed}
            consequence="The agent using it is refused from now on. This cannot be undone."
            onArm={onArmRevoke}
            onConfirm={onConfirmRevoke}
            onCancel={onCancelRevoke}
          />
        )}
      </div>
    </article>
  );
};

const CredentialList = ({
  credentials,
  connections,
  catalog,
  highlightedId,
  pendingRevoke,
  revokeMessage,
  formOpen,
  onOpenForm,
  onRevoke,
  onCancelRevoke,
  navigate,
  form,
}: {
  credentials: CredentialsListOutput;
  connections: ConnectionsListOutput;
  catalog: OperationsCatalogOutput;
  highlightedId: string | null;
  pendingRevoke: string | null;
  revokeMessage: { credentialId: string; text: string } | null;
  formOpen: boolean;
  onOpenForm: () => void;
  onRevoke: (credentialId: string) => void;
  onCancelRevoke: () => void;
  navigate: (to: string) => void;
  form: ReactNode;
}) => {
  const active = credentials.filter((credential) => credential.revokedAt === null);
  const revoked = credentials.filter((credential) => credential.revokedAt !== null);
  const card = (credential: CredentialsListOutput[number]) => (
    <CredentialCard
      key={credential.id}
      credential={credential}
      connections={connections}
      catalog={catalog}
      highlighted={credential.id === highlightedId}
      revokeArmed={pendingRevoke === credential.id}
      onArmRevoke={() => {
        onRevoke(credential.id);
      }}
      onConfirmRevoke={() => {
        onRevoke(credential.id);
      }}
      onCancelRevoke={onCancelRevoke}
      navigate={navigate}
    />
  );
  return (
    <section className="admin-section" aria-label="Agent credentials" id="credentials">
      <div className="content-heading">
        <div className="heading-line">
          <h2>Agent credentials</h2>
          <HeadingCount>{countText(active.length, 'active', 'active')}</HeadingCount>
        </div>
        {formOpen ? null : (
          <button type="button" className="primary" onClick={onOpenForm}>
            Issue credential
          </button>
        )}
      </div>
      {credentials.length === 0 ? <div className="notice empty">No credentials yet. Issue the first one.</div> : null}
      {form}
      {revokeMessage === null ? null : (
        <p className="inline-revoke-message" aria-live="polite">
          {revokeMessage.text}
        </p>
      )}
      <div className="admin-list">{[...active].sort((left, right) => Number(right.id === highlightedId) - Number(left.id === highlightedId)).map(card)}</div>
      {revoked.length === 0 ? null : (
        <details className="revoked-group">
          <summary>Revoked ({revoked.length})</summary>
          <div className="admin-list">{revoked.map(card)}</div>
        </details>
      )}
    </section>
  );
};

const NoConnectionText = () => (
  <>
    No Google account connected. Run <code>ztab google connect --label &lt;name&gt;</code> on the bridge host. Secret calls need no connection.
  </>
);

const ConnectionList = ({ connections }: { connections: ConnectionsListOutput }) => {
  const reconnectProviders = [
    ...new Set(connections.filter((connection) => connection.status === 'needs_reconnect').flatMap((connection) => connection.providers)),
  ];
  const reconnectProviderText = reconnectProviders.join(', ');
  return (
    <section className="admin-section" aria-label="Google connections" id="google-connections">
      <div className="heading-line">
        <h2>Google connections</h2>
        <HeadingCount>{countText(connections.length, 'connection', 'connections')}</HeadingCount>
      </div>
      {connections.length === 0 ? (
        <div className="notice empty">
          <NoConnectionText />
        </div>
      ) : null}
      {reconnectProviders.length === 0 ? null : (
        <section className="notice stale" id="reconnect-instructions">
          <h3>Connection needs reconnect</h3>
          <p>
            {reconnectProviderText} provider access needs a fresh consent. Run <code>ztab google reconnect &lt;connection-id&gt;</code> on
            the bridge host, then return here after the browser consent flow completes.
          </p>
        </section>
      )}
      <div className="admin-list">
        {connections.map((connection) => (
          <article className="admin-card" key={connection.id}>
            <header>
              <div>
                <h3>{connection.label}</h3>
                <p className="muted">{connection.accountEmail}</p>
              </div>
              <span className={connectionStatusClass(connection.status)}>{connection.status === 'active' ? 'Active' : 'Needs reconnect'}</span>
            </header>
            {connection.status === 'needs_reconnect' ? (
              <p className="needs-reconnect">
                Needs reconnect for {connection.providers.join(', ')}. <a href="#reconnect-instructions">View reconnect instructions</a>.
              </p>
            ) : null}
            <dl className="admin-meta">
              <div>
                <dt>Created</dt>
                <dd>{formatDate(connection.createdAt)}</dd>
              </div>
              <div>
                <dt>Last refreshed</dt>
                <dd>{formatDate(connection.lastRefreshedAt)}</dd>
              </div>
              <div>
                <dt>Last used</dt>
                <dd>{formatDate(connection.lastUsedAt)}</dd>
              </div>
            </dl>
            <p className="scope-line" aria-label={`Granted scopes for ${connection.label}`}>
              Access: {connection.grantedScopes.map(scopeLabel).join(' · ')}
            </p>
            <p className="muted id-line">ID {connection.id}</p>
          </article>
        ))}
      </div>
    </section>
  );
};

type OwnerSession = OwnerSessionsListOutput['sessions'][number];

const sessionEnd = (session: Pick<OwnerSession, 'idleExpiresAt' | 'absoluteExpiresAt'>): string =>
  Date.parse(session.idleExpiresAt) <= Date.parse(session.absoluteExpiresAt) ? session.idleExpiresAt : session.absoluteExpiresAt;

const signedInText = (value: string): string => new Date(value).toLocaleString(undefined, { day: 'numeric', month: 'short', hour: 'numeric', minute: '2-digit' });

const SessionList = ({
  sessions,
  message,
  onRevokeAll,
}: {
  sessions: OwnerSessionsListOutput['sessions'];
  message: string | null;
  onRevokeAll: () => void;
}) => {
  const [armed, setArmed] = useState(false);
  const headingRef = useRef<HTMLHeadingElement>(null);
  const nowMs = useNow(30_000);
  const clock = useSessionClock();
  const ordered = [...sessions].sort((left, right) => Number(right.current) - Number(left.current));

  useEffect(() => {
    if (window.location.hash !== '#sessions') return;
    headingRef.current?.focus();
  }, []);

  return (
    <section className="admin-section" id="sessions" aria-label="Your sessions">
      <div className="content-heading">
        <div>
          <div className="heading-line">
            <h2 ref={headingRef} tabIndex={-1}>
              Your sessions
            </h2>
            <HeadingCount>{`${String(sessions.length)} signed in`}</HeadingCount>
          </div>
          <p className="muted">Each row is a browser signed in as owner.</p>
        </div>
        <div className={armed ? 'actions session-actions armed' : 'actions session-actions'}>
          <ConfirmableButton
            label="Sign out everywhere"
            armed={armed}
            disabled={sessions.length === 0}
            consequence={`Signs out all ${countText(sessions.length, 'browser session', 'browser sessions')}, including this one. You will need to sign in again.`}
            onArm={() => {
              setArmed(true);
            }}
            onConfirm={() => {
              setArmed(false);
              onRevokeAll();
            }}
            onCancel={() => {
              setArmed(false);
            }}
          />
        </div>
      </div>
      {message === null ? null : (
        <p className="action-message" aria-live="polite">
          {message}
        </p>
      )}
      {sessions.length === 0 ? <div className="notice empty">No browser sessions are active.</div> : null}
      {sessions.length === 0 ? null : (
        <div className="session-table owner-sessions" role="table" aria-label="Owner sessions">
          <div role="row">
            <span role="columnheader">Signed in</span>
            <span role="columnheader">IP address</span>
            <span role="columnheader">Last seen</span>
            <span role="columnheader">Ends if unused</span>
          </div>
          {ordered.map((session) => (
            <div role="row" key={`${session.idPrefix}-${session.createdAt}-${session.peer}`} title={`Session ${session.idPrefix}`}>
              <span role="cell" className="session-id">
                <span>
                  <span className="phone-only">Signed in </span>
                  <time dateTime={session.createdAt} title={formatDate(session.createdAt)}>
                    {signedInText(session.createdAt)}
                  </time>
                </span>
                {session.current ? <span className="status-pill">This browser</span> : null}
              </span>
              <span role="cell" className="session-peer">
                <span className="phone-only">from </span>
                {session.peer}
              </span>
              <span role="cell" className="session-seen">
                <span className="phone-only">· seen </span>
                <RelativeTime value={session.lastSeenAt} nowMs={nowMs} pastOnly />
              </span>
              <span role="cell" className="session-ends">
                <span className="phone-only">· ends </span>
                {session.current && clock !== null ? (
                  clock.state === 'countdown' ? (
                    <time dateTime={clock.endsAt} title={formatDate(clock.endsAt)}>
                      {clock.text.replace(/^ends /u, '')}
                    </time>
                  ) : (
                    clock.text
                  )
                ) : (
                  <RelativeTime value={sessionEnd(session)} nowMs={nowMs} />
                )}
              </span>
            </div>
          ))}
        </div>
      )}
    </section>
  );
};

const constraintKindLabels: Readonly<Record<ConstraintKind, string>> = {
  exact: 'Exactly',
  one_of: 'One of',
  pattern: 'Matching a pattern',
  range: 'Within a range',
  within: 'Inside folders',
};

const ConstraintEditor = ({
  operationId,
  path,
  draft,
  messages,
  choices,
  onChange,
}: {
  operationId: string;
  path: ConstrainablePath;
  draft: ConstraintDraft;
  messages: readonly string[];
  choices: readonly string[] | null;
  onChange: (draft: ConstraintDraft) => void;
}) => {
  const kindOptions = path.containment === undefined ? nonContainmentConstraintKinds : constraintKinds;
  const valueLabel = draft.kind === 'within' ? 'Root ids' : 'Allowed values';
  const valuePlaceholder =
    draft.kind === 'range' ? 'e.g. 1..100' : draft.kind === 'one_of' ? 'e.g. INBOX, UNREAD' : draft.kind === 'within' ? 'e.g. folder-id, another-folder-id' : '';
  const toggle = (
    <label className="checkbox-row">
      <input
        type="checkbox"
        checked={draft.enabled}
        onChange={(event) => {
          onChange({ ...draft, enabled: event.currentTarget.checked });
        }}
      />
      Limit {pathLabel(path.path, operationId).toLowerCase()}
    </label>
  );
  return (
    <fieldset className={draft.enabled ? 'constraint-row' : 'constraint-row off'}>
      <legend className={draft.enabled ? undefined : 'visually-hidden'}>{pathLabel(path.path, operationId)}</legend>
      {toggle}
      {draft.enabled ? (
        <>
          <label>
            Rule
            <select
              value={draft.kind}
              onChange={(event) => {
                const parsed = kindOptions.find((kind) => kind === event.currentTarget.value) ?? kindOptions[0];
                onChange({ ...draft, kind: parsed });
              }}
            >
              {kindOptions.map((kind) => (
                <option key={kind} value={kind}>
                  {constraintKindLabels[kind]}
                </option>
              ))}
            </select>
          </label>
          <label>
            {valueLabel}
            <input
              type="text"
              value={draft.value}
              placeholder={valuePlaceholder}
              onChange={(event) => {
                onChange({ ...draft, value: event.currentTarget.value });
              }}
            />
          </label>
          <label className="checkbox-row">
            <input
              type="checkbox"
              checked={draft.required}
              onChange={(event) => {
                onChange({ ...draft, required: event.currentTarget.checked });
              }}
            />
            Agent must include it
          </label>
          {path.containment === undefined ? null : (
            <label className="checkbox-row allow-shared-toggle">
              <input
                type="checkbox"
                checked={draft.allowShared}
                disabled={draft.kind !== 'within'}
                onChange={(event) => {
                  onChange({ ...draft, allowShared: event.currentTarget.checked });
                }}
              />
              Allow shared folders
              <span>Undo can move or trash a file, but it cannot un-disclose content already visible to collaborators.</span>
            </label>
          )}
        </>
      ) : null}
      {draft.enabled && path.absenceWidens === true && !draft.required ? (
        <p className="inline-warning">{path.absenceWidening ?? `${path.path} constrained without required can widen scope.`}</p>
      ) : null}
      {messages.map((message) => (
        <p className="inline-warning" key={message}>
          {message}
        </p>
      ))}
      {choices === null ? null : (
        <fieldset className="value-picker">
          <legend>Pick {path.path} names</legend>
          {choices.length === 0 ? <p className="muted">No {path.path} exists yet.</p> : null}
          {choices.map((choice) => (
            <label className="checkbox-row" key={choice}>
              <input
                type="checkbox"
                checked={pickedValues(draft).includes(choice)}
                onChange={(event) => {
                  onChange(withPick(draft, choice, event.currentTarget.checked));
                }}
              />
              {choice}
            </label>
          ))}
        </fieldset>
      )}
      {path.mustConstrain === true ? <p className="muted">The bridge requires this argument to be constrained with Required checked.</p> : null}
      {path.advisory === undefined ? null : <p className="advisory-marker">Advisory only: {path.advisory}</p>}
    </fieldset>
  );
};

const serviceGroups: readonly { label: string; matches: (operation: CatalogItem) => boolean }[] = [
  { label: 'Gmail', matches: (operation) => operation.provider === 'gmail' },
  { label: 'Drive', matches: (operation) => operation.provider === 'drive' },
  { label: 'Calls with a stored secret', matches: (operation) => operation.custody === 'secrets' },
];

const riskTag = (operation: CatalogItem): { text: string; danger: boolean } => {
  if (operation.readOnly) return { text: 'Read', danger: false };
  if (operation.reversible === true) return { text: 'Can be undone', danger: false };
  return { text: 'Cannot be undone', danger: true };
};

const ProblemNote = ({ id, text }: { id: string; text: string | null | undefined }) =>
  text === null || text === undefined ? null : (
    <span className="field-error" id={id} role="alert">
      {text}
    </span>
  );

const CredentialCreationForm = ({
  catalog,
  connections,
  secretChoices,
  activeNames,
  form,
  showValidation,
  attempt,
  issueError,
  message,
  onChange,
  onSubmit,
  onClose,
  focusName,
}: {
  catalog: OperationsCatalogOutput;
  connections: ConnectionsListOutput;
  secretChoices: SecretChoices;
  activeNames: readonly string[];
  form: CredentialFormState;
  showValidation: boolean;
  attempt: number;
  issueError: AppError | null;
  message: string | null;
  onChange: (form: CredentialFormState) => void;
  onSubmit: () => void;
  onClose: (() => void) | null;
  focusName: boolean;
}) => {
  const nameRef = useRef<HTMLInputElement>(null);
  const formRef = useRef<HTMLFormElement>(null);
  useEffect(() => {
    if (focusName) nameRef.current?.focus();
  }, [focusName]);
  useEffect(() => {
    if (attempt === 0) return;
    const invalid = formRef.current?.querySelector<HTMLElement>('[aria-invalid="true"]');
    (invalid instanceof HTMLFieldSetElement ? invalid.querySelector<HTMLElement>('input') : invalid)?.focus();
  }, [attempt]);
  const problems = formProblems(form, catalog);
  const shown = (problem: FormProblem): string | null => (liveProblems.has(problem) || showValidation ? (problems.get(problem) ?? null) : null);
  const modeProblem = problems.get('mode') ?? null;
  const offending = nonReversibleAutoSelection(form, catalog);
  const highRiskAuto = hasHighRiskAutoSelection(form, catalog);
  const secretsOnly = isSecretsOnlySelection(form, catalog);
  const issueErrors = issueErrorMessages(issueError);
  const modeId = useId();
  const duplicate = form.name.trim().length > 0 && activeNames.some((name) => sameName(name, form.name));
  const updateConstraint = (operationId: string, path: string, draft: ConstraintDraft) => {
    onChange({
      ...form,
      constraints: {
        ...form.constraints,
        [operationId]: {
          ...(form.constraints[operationId] ?? {}),
          [path]: draft,
        },
      },
    });
  };
  const toggleWholeDrive = (operationId: string, checked: boolean) => {
    const next = new Set(form.wholeDriveOperationIds);
    if (checked) next.add(operationId);
    else next.delete(operationId);
    onChange({ ...form, wholeDriveOperationIds: next });
  };
  const grouped = serviceGroups
    .map((group) => ({ label: group.label, operations: catalog.filter(group.matches) }))
    .filter((group) => group.operations.length > 0);
  const ungrouped = catalog.filter((operation) => !serviceGroups.some((group) => group.matches(operation)));
  const editorFor = (operation: CatalogItem) => (
    <div className="constraint-editor">
      {issueMessagesFor(issueErrors, operation.id, null, 'operation').map((issue) => (
        <p className="field-error" key={issue}>
          {issue}
        </p>
      ))}
      {containmentOperation(operation) ? (
        <label className="checkbox-row whole-drive-toggle">
          <input
            type="checkbox"
            checked={form.wholeDriveOperationIds.has(operation.id)}
            onChange={(event) => {
              toggleWholeDrive(operation.id, event.currentTarget.checked);
            }}
          />
          Whole Drive
          <span>This waives folder containment for this grant and audits the broader Drive authority.</span>
        </label>
      ) : null}
      {operation.constrainable.length === 0 ? (
        <p className="muted">This operation has no constrainable paths.</p>
      ) : (
        operation.constrainable.map((path, index) => (
          <ConstraintEditor
            operationId={operation.id}
            key={`${operation.id}-${path.path}-${String(index)}`}
            path={path}
            draft={form.constraints[operation.id]?.[path.path] ?? defaultConstraintDraft(path)}
            messages={issueMessagesFor(issueErrors, operation.id, path.path, 'constraint')}
            choices={pickerChoices(operation, path.path, secretChoices, form.constraints[operation.id]?.['pool'])}
            onChange={(draft) => {
              updateConstraint(operation.id, path.path, draft);
            }}
          />
        ))
      )}
    </div>
  );
  const bottomProblem = shown('custody') ?? shown('highRisk') ?? shown('constraint');
  return (
    <section className="admin-section" aria-label="Issue credential form">
      <div className="content-heading">
        <h2>Issue a credential</h2>
        {onClose === null ? null : (
          <button type="button" className="secondary" onClick={onClose}>
            Close
          </button>
        )}
      </div>
      <form
        ref={formRef}
        className="credential-form"
        noValidate
        onSubmit={(event) => {
          event.preventDefault();
          onSubmit();
        }}
      >
        <div className="field">
          <label htmlFor={`${modeId}-name`}>Name</label>
          <input
            ref={nameRef}
            id={`${modeId}-name`}
            type="text"
            aria-invalid={shown('name') === null ? undefined : true}
            aria-describedby={[shown('name') === null ? null : `${modeId}-name-error`, duplicate ? `${modeId}-name-same` : null].filter((part) => part !== null).join(' ') || undefined}
            value={form.name}
            onChange={(event) => {
              onChange({ ...form, name: event.currentTarget.value });
            }}
          />
          <ProblemNote id={`${modeId}-name-error`} text={shown('name')} />
          {duplicate ? (
            <span className="field-hint name-warning" id={`${modeId}-name-same`}>
              An active credential is already called {form.name.trim()}. You can still issue this one.
            </span>
          ) : null}
        </div>
        <div className="field">
          <label htmlFor={`${modeId}-connection`}>Connection</label>
          <select
            id={`${modeId}-connection`}
            value={form.connectionId}
            disabled={secretsOnly}
            aria-invalid={shown('connection') === null ? undefined : true}
            aria-describedby={`${modeId}-connection-hint`}
            onChange={(event) => {
              onChange({ ...form, connectionId: event.currentTarget.value });
            }}
          >
            <option value="">Choose a connection</option>
            {connections.map((connection) => (
              <option key={connection.id} value={connection.id}>
                {connection.label} · {connection.accountEmail}
                {connection.status === 'active' ? '' : ` (${connection.status.replaceAll('_', ' ')})`}
              </option>
            ))}
          </select>
          <span className="field-hint" id={`${modeId}-connection-hint`}>
            Needed only for Gmail and Drive. To add a Google account, see <a href="#google-connections">Google connections</a> below.
          </span>
          <ProblemNote id={`${modeId}-connection-error`} text={shown('connection')} />
          {issueErrors
            .filter((issue) => issue.field === 'connection')
            .map((issue) => (
              <span className="field-error" key={issue.message}>
                {issue.message}
              </span>
            ))}
        </div>
        {secretsOnly ? <p className="muted">Secret calls need no Google connection; none is sent.</p> : null}
        <div className="field">
          <label htmlFor={modeId}>Mode</label>
          <select
            id={modeId}
            value={form.executionMode}
            aria-invalid={modeProblem === null ? undefined : true}
            aria-describedby={fieldNoteIds(modeId, 'hint', modeProblem)}
            onChange={(event) => {
              onChange({ ...form, executionMode: event.currentTarget.value === 'auto' ? 'auto' : 'approval' });
            }}
          >
            <option value="approval">Ask me first (recommended)</option>
            <option value="auto">Run without asking</option>
          </select>
          <FieldNotes
            id={modeId}
            hint={
              form.executionMode === 'auto'
                ? 'The agent acts at once. Allowed: reads, changes you can undo, and calls through a stored secret whose approval policy is automatic.'
                : 'Every request waits on the approval page until you decide.'
            }
            error={modeProblem}
          />
          {modeProblem === null ? null : (
            <button
              type="button"
              className="secondary"
              onClick={() => {
                onChange({ ...form, executionMode: 'approval' });
              }}
            >
              Switch to Ask me first
            </button>
          )}
        </div>
        <div className="field">
          <label htmlFor={`${modeId}-expiry`}>Expiry</label>
          <input
            id={`${modeId}-expiry`}
            type="datetime-local"
            aria-describedby={fieldNoteIds(`${modeId}-expiry`, 'hint', null)}
            value={form.expiresAt}
            onChange={(event) => {
              onChange({ ...form, expiresAt: event.currentTarget.value });
            }}
          />
          <FieldNotes id={`${modeId}-expiry`} hint="Optional. Leave empty for no expiry." />
        </div>
        <fieldset className="operation-picker" aria-invalid={shown('operations') === null ? undefined : true} aria-describedby={shown('operations') === null ? undefined : `${modeId}-operations-error`}>
          <legend>What the agent may do</legend>
          <ProblemNote id={`${modeId}-operations-error`} text={shown('operations')} />
          {[...grouped, ...(ungrouped.length === 0 ? [] : [{ label: 'Other', operations: ungrouped }])].map((group) => (
            <div className="operation-service" key={group.label}>
              <h3>{group.label}</h3>
              {group.operations.map((operation) => {
                const risk = riskTag(operation);
                const picked = form.selectedOperationIds.has(operation.id);
                return (
                  <div className="operation-entry" key={operation.id}>
                    <label className={offending?.id === operation.id ? 'operation-choice offending' : 'operation-choice'} title={operation.id}>
                      <input
                        type="checkbox"
                        checked={picked}
                        onChange={(event) => {
                          const selectedIds = new Set(form.selectedOperationIds);
                          if (event.currentTarget.checked) selectedIds.add(operation.id);
                          else selectedIds.delete(operation.id);
                          onChange({ ...form, selectedOperationIds: selectedIds });
                        }}
                      />
                      <span>
                        <strong>{operation.title}</strong>
                        <small>
                          <span className={risk.danger ? 'risk-tag danger' : 'risk-tag'}>{risk.text}</span>
                          {offending?.id === operation.id ? <span className="field-error"> · Needs Ask me first</span> : null}
                        </small>
                      </span>
                    </label>
                    {picked ? editorFor(operation) : null}
                  </div>
                );
              })}
            </div>
          ))}
        </fieldset>
        {highRiskAuto ? (
          <label className="checkbox-row warning-check">
            <input
              type="checkbox"
              checked={form.allowHighRiskAuto}
              aria-invalid={shown('highRisk') === null ? undefined : true}
              onChange={(event) => {
                onChange({ ...form, allowHighRiskAuto: event.currentTarget.checked });
              }}
            />
            {highRiskAcknowledgement(form, catalog)}
          </label>
        ) : null}
        {message === null ? null : (
          <p className="action-message" aria-live="polite">
            {message}
          </p>
        )}
        <div className="actions">
          <button type="submit" className="primary">
            Issue credential
          </button>
        </div>
        {bottomProblem === null ? null : (
          <p className="inline-error" role="alert">
            {bottomProblem}
          </p>
        )}
      </form>
    </section>
  );
};

const TokenPanel = ({
  issued,
  message,
  onCopy,
  onDone,
}: {
  issued: CredentialIssueOutput;
  message: string | null;
  onCopy: (token: string) => void;
  onDone: () => void;
}) => (
  <section className="secret-once" aria-label="One-time secret">
    <h2>Token for {issued.credential.name}</h2>
    <p>Credential issued. Give this token to the agent as its ztab token (ZTAB_TOKEN). This token will not be shown again.</p>
    <input className="secret-token" type="text" readOnly value={issued.token} aria-label="One-time token" />
    <div className="actions">
      <button
        type="button"
        className="secondary"
        onClick={() => {
          onCopy(issued.token);
        }}
      >
        Copy
      </button>
      <button type="button" className="primary" onClick={onDone}>
        Done, I saved it
      </button>
    </div>
    {message === null ? null : (
      <p className="action-message" aria-live="polite">
        {message}
      </p>
    )}
    {issued.warnings.length === 0 ? null : (
      <ul>
        {issued.warnings.map((warning, index) => (
          <li key={`${warning.operationId}-${warning.path}-${String(index)}`}>{warning.message}</li>
        ))}
      </ul>
    )}
  </section>
);

const AdminDashboard = ({
  client,
  onSignedOut,
  onSessionSeen,
  navigate,
}: {
  client: ApprovalApi;
  onSignedOut: (message: string | null) => void;
  onSessionSeen: (session: OwnerSession) => void;
  navigate: (to: string) => void;
}) => {
  const [state, setState] = useState<AsyncState<AdminData>>({ kind: 'loading' });
  const [form, setForm] = useState<CredentialFormState>(() => emptyForm());
  const [attempt, setAttempt] = useState(0);
  const [formOpen, setFormOpen] = useState<boolean | null>(null);
  const [issued, setIssued] = useState<CredentialIssueOutput | null>(null);
  const [issueError, setIssueError] = useState<AppError | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const [copyMessage, setCopyMessage] = useState<string | null>(null);
  const [pendingRevoke, setPendingRevoke] = useState<string | null>(null);
  const [revokeMessage, setRevokeMessage] = useState<{ credentialId: string; text: string } | null>(null);
  const [sessionMessage, setSessionMessage] = useState<string | null>(null);

  const load = useCallback(
    (signal?: AbortSignal) =>
      Promise.all([
        client.credentialsList(signal),
        client.connectionsList(signal),
        client.operationsCatalog(signal),
        client.ownerSessionsList(signal),
        client.secretPoolsList(signal),
        client.secretsList(signal),
      ]).then(([credentials, connections, catalog, sessions, pools, secrets]) => {
        if (signal?.aborted) return;
        if (!credentials.ok) {
          setState({ kind: 'error', error: credentials.error });
          return;
        }
        if (!connections.ok) {
          setState({ kind: 'error', error: connections.error });
          return;
        }
        if (!catalog.ok) {
          setState({ kind: 'error', error: catalog.error });
          return;
        }
        if (!sessions.ok) {
          setState({ kind: 'error', error: sessions.error });
          return;
        }
        setState({
          kind: 'ready',
          value: {
            credentials: credentials.value,
            connections: connections.value,
            catalog: catalog.value,
            sessions: sessions.value.sessions,
            pools: pools.ok ? pools.value : [],
            secrets: secrets.ok ? secrets.value : [],
          },
        });
        const current = sessions.value.sessions.find((session) => session.current);
        if (current !== undefined) onSessionSeen(current);
        setForm((existing) => (existing.connectionId.length === 0 ? { ...existing, connectionId: firstUsableConnectionId(connections.value) } : existing));
      }),
    [client, onSessionSeen],
  );

  useEffect(() => {
    const controller = new AbortController();
    setState({ kind: 'loading' });
    void load(controller.signal);
    return () => {
      controller.abort();
    };
  }, [load]);

  const data = state.kind === 'ready' ? state.value : null;
  const showForm = formOpen ?? (data !== null && data.credentials.length === 0);

  const issue = () => {
    if (data === null) return;
    if (formProblems(form, data.catalog).size > 0) {
      setAttempt((count) => count + 1);
      return;
    }
    setMessage('Issuing credential…');
    void client.credentialIssue(buildCredentialInput(form, data.catalog)).then((result) => {
      if (!result.ok) {
        setIssueError(result.error);
        setMessage(actionText(result.error));
        return;
      }
      setIssueError(null);
      setIssued(result.value);
      setMessage(null);
      setCopyMessage(null);
      setPendingRevoke(null);
      setRevokeMessage(null);
      setFormOpen(false);
      setState({ kind: 'ready', value: { ...data, credentials: [...data.credentials, result.value.credential] } });
      setForm(emptyForm(result.value.credential.connectionId ?? undefined));
      setAttempt(0);
      window.scrollTo({ top: 0 });
    });
  };

  const revoke = (credentialId: string) => {
    if (pendingRevoke !== credentialId) {
      setPendingRevoke(credentialId);
      setRevokeMessage(null);
      return;
    }
    setRevokeMessage({ credentialId, text: 'Revoking credential…' });
    void client.credentialRevoke(credentialId).then((result) => {
      if (!result.ok) {
        setRevokeMessage({ credentialId, text: actionText(result.error) });
        return;
      }
      setPendingRevoke(null);
      setIssued(null);
      setRevokeMessage({ credentialId, text: 'Credential revoked. Issue a new credential to change grants or constraints.' });
      if (data !== null) {
        setState({
          kind: 'ready',
          value: {
            ...data,
            credentials: data.credentials.map((credential) => (credential.id === result.value.credential.id ? result.value.credential : credential)),
          },
        });
      }
    });
  };

  const copySecret = (token: string) => {
    void copyText(token).then((outcome) => {
      setCopyMessage(
        outcome === 'copied' ? 'Secret copied' : outcome === 'failed' ? 'Copy failed' : 'Copy is unavailable over an insecure origin; select the token above manually.',
      );
    });
  };

  const revokeAllSessions = () => {
    setSessionMessage('Signing out sessions…');
    void client.ownerSessionsRevokeAll().then((result) => {
      if (!result.ok) {
        setSessionMessage(actionText(result.error));
        return;
      }
      onSignedOut('Signed out everywhere.');
    });
  };

  const heading = (
    <div className="detail-heading">
      <div>
        <h1>Credentials</h1>
        <p className="muted">
          Agent credentials, Google connections and{' '}
          <a
            href="#sessions"
            onClick={(event) => {
              event.preventDefault();
              navigate('/admin#sessions');
            }}
          >
            your sessions
          </a>
          . To change what an agent may do, revoke its credential and issue a new one.
        </p>
      </div>
    </div>
  );

  return (
    <section className="content admin-page">
      {state.kind === 'loading' ? <div className="notice loading">Loading credentials and connections…</div> : null}
      {state.kind === 'error' ? (
        <>
          {heading}
          {errorPanel(state.error)}
        </>
      ) : null}
      {data === null ? null : (
        <>
          {heading}
          {issued === null ? null : (
            <TokenPanel
              issued={issued}
              message={copyMessage}
              onCopy={copySecret}
              onDone={() => {
                setIssued(null);
              }}
            />
          )}
          <CredentialList
            credentials={data.credentials}
            connections={data.connections}
            catalog={data.catalog}
            highlightedId={issued?.credential.id ?? null}
            pendingRevoke={pendingRevoke}
            revokeMessage={revokeMessage}
            formOpen={showForm}
            onOpenForm={() => {
              setFormOpen(true);
            }}
            onRevoke={revoke}
            onCancelRevoke={() => {
              setPendingRevoke(null);
              setRevokeMessage(null);
            }}
            navigate={navigate}
            form={
              showForm ? (
                <CredentialCreationForm
                  catalog={data.catalog}
                  connections={data.connections}
                  secretChoices={{ pools: data.pools, secrets: data.secrets }}
                  form={form}
                  activeNames={data.credentials.filter((credential) => credential.revokedAt === null).map((credential) => credential.name)}
                  attempt={attempt}
                  showValidation={attempt > 0}
                  issueError={issueError}
                  message={message}
                  focusName={formOpen === true}
                  onChange={(next) => {
                    setForm(next);
                  }}
                  onSubmit={issue}
                  onClose={
                    data.credentials.length === 0
                      ? null
                      : () => {
                          setFormOpen(false);
                        }
                  }
                />
              ) : null
            }
          />
          <ConnectionList connections={data.connections} />
          <SessionList sessions={data.sessions} message={sessionMessage} onRevokeAll={revokeAllSessions} />
        </>
      )}
    </section>
  );
};

export const App = ({ client = defaultClient }: { client?: ApprovalApi }) => {
  const [route, setRoute] = useState<Route>(() => parseRoute());
  const [auth, setAuth] = useState<AuthState>({ kind: 'checking' });
  const navigate = useCallback((to: string) => {
    window.history.pushState(null, '', appHref(to));
    setRoute(parseRoute());
    const hash = window.location.hash.slice(1);
    if (hash.length > 0) document.getElementById(hash)?.querySelector<HTMLElement>('h2')?.focus();
  }, []);

  useEffect(() => {
    const onPopState = () => {
      setRoute(parseRoute());
    };
    window.addEventListener('popstate', onPopState);
    return () => {
      window.removeEventListener('popstate', onPopState);
    };
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    void client.ownerWhoami(controller.signal).then((result) => {
      if (controller.signal.aborted) return;
      if (!result.ok) {
        if (isUnauthorized(result.error)) {
          setAuth({ kind: 'signedOut', ownerAuth: 'initialised', message: sessionExpiredMessage });
          return;
        }
        setAuth({ kind: 'error', error: result.error });
        return;
      }
      if (result.value.actor === 'owner') {
        setAuth({ kind: 'signedIn', sessionExpiresAt: result.value.sessionExpiresAt ?? null });
        return;
      }
      setAuth({ kind: 'signedOut', ownerAuth: result.value.ownerAuth, message: null });
    });
    return () => {
      controller.abort();
    };
  }, [client]);

  const signedOut = useCallback((message: string | null) => {
    setAuth({ kind: 'signedOut', ownerAuth: 'initialised', message });
  }, []);

  const sessionSeen = useCallback((session: OwnerSession) => {
    setAuth((current) => (current.kind === 'signedIn' ? { kind: 'signedIn', sessionExpiresAt: sessionEnd(session) } : current));
  }, []);

  const checkSession = useCallback(
    (): Promise<SessionCheck> =>
      client.ownerWhoami().then((result): SessionCheck => {
        if (!result.ok && !isUnauthorized(result.error)) return { kind: 'failed' };
        if (!result.ok || result.value.actor !== 'owner') {
          signedOut(sessionExpiredMessage);
          return { kind: 'signedOut' };
        }
        const sessionExpiresAt = result.value.sessionExpiresAt ?? null;
        setAuth((current) => (current.kind === 'signedIn' ? { kind: 'signedIn', sessionExpiresAt } : current));
        return { kind: 'alive', sessionExpiresAt };
      }),
    [client, signedOut],
  );

  const refreshSession = useCallback(() => {
    void checkSession();
  }, [checkSession]);

  const interceptWith = useCallback(
    async <T,>(result: Promise<Result<T, AppError>>, expiredMessage: string): Promise<Result<T, AppError>> => {
      const resolved = await result;
      if (!resolved.ok && isUnauthorized(resolved.error)) signedOut(expiredMessage);
      return resolved;
    },
    [signedOut],
  );

  const intercept = useCallback(<T,>(result: Promise<Result<T, AppError>>): Promise<Result<T, AppError>> => interceptWith(result, sessionExpiredMessage), [interceptWith]);

  const mutate = useCallback(
    async <T,>(result: Promise<Result<T, AppError>>): Promise<Result<T, AppError>> => {
      const resolved = await interceptWith(result, changeLostMessage);
      if (resolved.ok) refreshSession();
      return resolved;
    },
    [interceptWith, refreshSession],
  );

  const signedIn = auth.kind === 'signedIn';
  const routeSeen = useRef<Route | null>(null);
  useEffect(() => {
    if (!signedIn) {
      routeSeen.current = null;
      return;
    }
    if (routeSeen.current !== null && routeSeen.current !== route) refreshSession();
    routeSeen.current = route;
  }, [refreshSession, route, signedIn]);

  useEffect(() => {
    if (!signedIn) return undefined;
    const onVisible = () => {
      if (document.visibilityState === 'visible') refreshSession();
    };
    document.addEventListener('visibilitychange', onVisible);
    return () => {
      document.removeEventListener('visibilitychange', onVisible);
    };
  }, [refreshSession, signedIn]);

  const sessionClient = useMemo<ApprovalApi>(
    () => ({
      operationsCatalog: (signal) => intercept(client.operationsCatalog(signal)),
      projectsList: (signal) => intercept(client.projectsList(signal)),
      projectGet: (id, signal) => intercept(client.projectGet(id, signal)),
      projectPreview: (id, signal) => mutate(client.projectPreview(id, signal)),
      projectApprove: (id, input, signal) =>
        mutate(signal === undefined ? client.projectApprove(id, input) : client.projectApprove(id, input, signal)),
      projectReject: (id, signal) => mutate(client.projectReject(id, signal)),
      projectUndo: (id, signal) => mutate(client.projectUndo(id, signal)),
      credentialsList: (signal) => intercept(client.credentialsList(signal)),
      credentialIssue: (input, signal) =>
        mutate(signal === undefined ? client.credentialIssue(input) : client.credentialIssue(input, signal)),
      credentialRevoke: (id, signal) =>
        mutate(signal === undefined ? client.credentialRevoke(id) : client.credentialRevoke(id, signal)),
      connectionsList: (signal) => intercept(client.connectionsList(signal)),
      ownerWhoami: (signal) => client.ownerWhoami(signal),
      ownerSessionCreate: (input, signal) => client.ownerSessionCreate(input, signal),
      ownerSessionDelete: (signal) => client.ownerSessionDelete(signal),
      ownerSessionsList: (signal) => intercept(client.ownerSessionsList(signal)),
      ownerSessionsRevokeAll: (signal) => intercept(client.ownerSessionsRevokeAll(signal)),
      secretPoolsList: (signal) => intercept(client.secretPoolsList(signal)),
      secretPoolCreate: (input, signal) => mutate(client.secretPoolCreate(input, signal)),
      secretPoolDelete: (id, signal) => mutate(client.secretPoolDelete(id, signal)),
      secretsList: (signal) => intercept(client.secretsList(signal)),
      secretCreate: (input, signal) => mutate(client.secretCreate(input, signal)),
      secretUpdate: (id, input, signal) => mutate(client.secretUpdate(id, input, signal)),
      secretRotate: (id, input, signal) => mutate(client.secretRotate(id, input, signal)),
      secretRollback: (id, signal) => mutate(client.secretRollback(id, signal)),
      secretRevoke: (id, signal) => mutate(client.secretRevoke(id, signal)),
      secretUsage: (id, input, signal) => intercept(client.secretUsage(id, input, signal)),
      releaseProfilesList: (signal) => intercept(client.releaseProfilesList(signal)),
      releaseProfileCreate: (input, signal) => mutate(client.releaseProfileCreate(input, signal)),
      releaseProfileUpdate: (id, input, signal) => mutate(client.releaseProfileUpdate(id, input, signal)),
      releaseGrantEndLease: (profileId, credentialId, signal) => mutate(client.releaseGrantEndLease(profileId, credentialId, signal)),
      releaseGrantPut: (profileId, credentialId, input, signal) => mutate(client.releaseGrantPut(profileId, credentialId, input, signal)),
      releasesList: (input, signal) => intercept(client.releasesList(input, signal)),
      releaseGet: (id, signal) => intercept(client.releaseGet(id, signal)),
      releaseApprove: (id, input, signal) => mutate(client.releaseApprove(id, input, signal)),
      releaseReject: (id, signal) => mutate(client.releaseReject(id, signal)),
      ownerEvents: (signal) => intercept(client.ownerEvents(signal)),
    }),
    [client, intercept, mutate],
  );

  const signOut = useCallback(() => {
    void client.ownerSessionDelete().finally(() => {
      signedOut(null);
    });
  }, [client, signedOut]);

  const live = useLiveUpdates({ client: sessionClient, enabled: signedIn, navigate });
  const pending = usePendingReleases(sessionClient, signedIn, route);
  const waitingProjects = useWaitingProjects(sessionClient, signedIn, live.changes);
  useLiveReleaseRefresh(live.changes, pending.liveRefresh);
  const releaseDetails = useReleaseDetails(sessionClient, live.itemBudget, pending.state);
  const decidableReleases = decidableCount(pending.state, releaseDetails.stale);
  const { forget: forgetReleaseDetails } = releaseDetails;
  const { refresh: refreshPending } = pending;
  const refreshReleases = useCallback(() => {
    forgetReleaseDetails();
    refreshPending();
  }, [forgetReleaseDetails, refreshPending]);
  const sessionEndsAt = auth.kind === 'signedIn' ? auth.sessionExpiresAt : null;

  const content = useMemo((): ReactNode => {
    switch (route.view) {
      case 'admin':
        return <AdminDashboard client={sessionClient} onSignedOut={signedOut} onSessionSeen={sessionSeen} navigate={navigate} />;
      case 'calls':
        return <CallLog client={sessionClient} budget={live.itemBudget} navigate={navigate} />;
      case 'call':
        return <CallView client={sessionClient} id={route.id} record={route.record} navigate={navigate} />;
      case 'secrets':
        return <SecretsPage client={sessionClient} navigate={navigate} openRelease={route.openRelease} />;
      case 'releases':
        return <ReleasesPage client={sessionClient} details={releaseDetails} pending={pending.state} onDecided={pending.refresh} onRefresh={refreshReleases} navigate={navigate} />;
      case 'list':
        return (
          <ProjectList
            client={sessionClient}
            status={route.status}
            navigate={navigate}
            waitingReleases={decidableReleases ?? 0}
            releaseQueue={<PendingReleaseRows client={sessionClient} details={releaseDetails} pending={pending.state} onDecided={pending.refresh} navigate={navigate} />}
          />
        );
      default:
        return <ProjectDetail client={sessionClient} id={route.id} navigate={navigate} />;
    }
  }, [decidableReleases, live.itemBudget, navigate, pending.refresh, pending.state, refreshReleases, releaseDetails, route, sessionClient, sessionSeen, signedOut]);

  if (auth.kind === 'checking') {
    return (
      <main className="auth-shell">
        <div className="notice loading">Checking session…</div>
      </main>
    );
  }
  if (auth.kind === 'error') {
    return <main className="auth-shell">{errorPanel(auth.error)}</main>;
  }
  if (auth.kind === 'signedOut') {
    return (
      <SignInScreen
        client={client}
        ownerAuth={auth.ownerAuth}
        message={auth.message}
        onSignedIn={(session) => {
          setAuth({ kind: 'signedIn', sessionExpiresAt: session.sessionExpiresAt });
        }}
        onOwnerReady={(whoami) => {
          setAuth(
            whoami.actor === 'owner'
              ? { kind: 'signedIn', sessionExpiresAt: whoami.sessionExpiresAt ?? null }
              : { kind: 'signedOut', ownerAuth: whoami.ownerAuth, message: null },
          );
        }}
      />
    );
  }

  return (
    <Shell
      active={navKeyOf(route)}
      navigate={navigate}
      sessionExpiresAt={sessionEndsAt}
      onSignOut={signOut}
      onCheckSession={checkSession}
      waitingReleases={decidableReleases ?? 0}
      live={<LiveStatus mode={live.mode} waitingProjects={waitingProjects} waitingReleases={decidableReleases} />}
    >
      <LiveChangesProvider value={live.changes}>{content}</LiveChangesProvider>
    </Shell>
  );
};

