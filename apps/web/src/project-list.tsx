import { useCallback, useEffect, useRef, useState, type ReactNode } from 'react';

import type { CredentialsListOutput, ProjectChangeKind, ProjectsListOutput } from '#core/contract/index.js';
import { projectStatusSchema, type AppError, type ProjectStatus, type Result } from '#core/domain/index.js';

import { isAutoCall } from './call-log.js';
import { NotifyToggle, touchesProjects, useLiveChanges, type LiveChange } from './live-panel.js';
import { appHref } from './paths.js';
import { countText, errorPanel, formatDate, HeadingCount, isOwnerUnreachable, projectHref, projectStatusClass, projectStatusLabel, relativeTime, useNow, type AsyncState } from './shared.js';

export type ProjectListApi = {
  projectsList: (signal?: AbortSignal) => Promise<Result<ProjectsListOutput, AppError>>;
  credentialsList: (signal?: AbortSignal) => Promise<Result<CredentialsListOutput, AppError>>;
};

export type ListFilter = ProjectStatus | 'all';

export const defaultListFilter: ListFilter = 'submitted';

const otherProjectStatuses = projectStatusSchema.options.filter((status) => status !== defaultListFilter);

const listHref = (status: ListFilter): string => (status === defaultListFilter ? '/projects' : `/projects?status=${status}`);

const listHeading = (status: ListFilter): string => {
  if (status === defaultListFilter) return 'Waiting for your decision';
  if (status === 'all') return 'All requests';
  return `${projectStatusLabel(status)} requests`;
};

interface ListData {
  projects: ProjectsListOutput;
  credentials: CredentialsListOutput;
}

type Row = ProjectsListOutput[number];

type SecretCall = NonNullable<Row['secretCall']>;

const isDefaultCallName = (project: Row): project is Row & { secretCall: SecretCall } =>
  project.secretCall !== null && project.name === `ztab call ${project.secretCall.pool}/${project.secretCall.secret}`;

const CallTarget = ({ call }: { call: SecretCall }) => (
  <span className="nowrap-token">
    {call.method ?? 'call'} {call.host ?? ''}
    {call.path === null ? null : (
      <code className="untrusted-name inline-untrusted" data-untrusted="true" title="Path chosen by the agent">
        {call.path}
      </code>
    )}
  </span>
);

const AgentTitle = ({ name, inline = false }: { name: string; inline?: boolean }) => (
  <strong className={inline ? 'untrusted-name inline-untrusted' : 'untrusted-name'} data-untrusted="true" title="Title written by the agent">
    {name}
  </strong>
);

const RowTitle = ({ project }: { project: Row }) => (
  <span className="row-title">
    {project.secretCall === null ? (
      <AgentTitle name={project.name} />
    ) : (
      <strong>
        <CallTarget call={project.secretCall} />
      </strong>
    )}
  </span>
);

const serviceNames: Readonly<Record<string, string>> = { gmail: 'Gmail', drive: 'Drive', http: 'API call' };

const serviceName = (provider: string): string => serviceNames[provider] ?? `${provider.charAt(0).toUpperCase()}${provider.slice(1)}`;

const changeText = (changes: readonly ProjectChangeKind[]): string => {
  const services = [...new Set(changes.map((change) => serviceName(change.provider)))].join(', ');
  const total = changes.reduce((sum, change) => sum + change.count, 0);
  const [only] = changes;
  const kinds = changes.length === 1 && only !== undefined ? `${only.title} · ${countText(total, 'change', 'changes')}` : `${countText(total, 'change', 'changes')}: ${changes.map((change) => change.title).join(', ')}`;
  return `${services} · ${kinds}`;
};

const lastingCount = (changes: readonly ProjectChangeKind[]): number => changes.filter((change) => !change.reversible).reduce((sum, change) => sum + change.count, 0);

const hasLastingChange = (project: Row): boolean => lastingCount(project.changes ?? []) > 0;

const undoText = (changes: readonly ProjectChangeKind[]): { marker: string | null; tail: string | null } => {
  const total = changes.reduce((sum, change) => sum + change.count, 0);
  const lasting = lastingCount(changes);
  if (lasting === 0) return { marker: null, tail: 'can be undone' };
  return { marker: lasting === total ? 'Cannot be undone' : `${String(lasting)} of ${String(total)} cannot be undone`, tail: null };
};

const riskyFirst = (projects: readonly Row[]): Row[] => [...projects].sort((left, right) => Number(hasLastingChange(right)) - Number(hasLastingChange(left)));

const RowSummary = ({ project, credentials }: { project: Row; credentials: CredentialsListOutput }) => {
  const agent = credentials.find((credential) => credential.id === project.credentialId)?.name ?? 'unknown agent';
  const call = project.secretCall;
  const changes = project.changes ?? [];
  const undo = changes.length === 0 ? null : undoText(changes);
  const parts = [
    ...(changes.length === 0 || call !== null ? [] : [changeText(changes)]),
    ...(undo?.tail === null || undo === null ? [] : [undo.tail]),
    agent,
    ...(call === null ? [] : [call.secret]),
  ];
  return (
    <small className="row-summary">
      {undo?.marker === null || undo === null ? null : (
        <>
          <span className="row-irreversible">{undo.marker}</span>
          {' · '}
        </>
      )}
      {parts.join(' · ')}
      {call === null || isDefaultCallName(project) ? null : (
        <>
          {' · '}
          <AgentTitle name={project.name} inline />
        </>
      )}
    </small>
  );
};

const AgentTitleKey = () => (
  <p className="muted mark-key">
    <strong className="untrusted-name">Agent title</strong> and <code className="untrusted-name inline-untrusted">/agent/path</code> are written by the agent; the bridge did not check
    them.
  </p>
);

const waitingText = (at: string, nowMs: number): string => {
  const ago = relativeTime(at, nowMs);
  return ago.endsWith(' ago') ? `waiting ${ago.slice(0, -' ago'.length)}` : 'just arrived';
};

const RowTime = ({ at, waiting, nowMs }: { at: string | null; waiting: boolean; nowMs: number }) => {
  if (at === null) return <time>{formatDate(at)}</time>;
  return waiting ? (
    <time dateTime={at} title={formatDate(at)}>
      {waitingText(at, nowMs)}
    </time>
  ) : (
    <time dateTime={at}>{formatDate(at)}</time>
  );
};

export const ProjectList = ({
  client,
  status,
  navigate,
  releaseQueue,
  waitingReleases,
}: {
  client: ProjectListApi;
  status: ListFilter;
  navigate: (to: string) => void;
  releaseQueue: ReactNode;
  waitingReleases: number;
}) => {
  const [state, setState] = useState<AsyncState<ListData>>({ kind: 'loading' });
  const latest = useRef(0);
  const knownCredentials = useRef<CredentialsListOutput>([]);

  const show = useCallback((projects: Result<ProjectsListOutput, AppError>, options: { issued: number; signal?: AbortSignal; live: boolean }) => {
    if (options.signal?.aborted === true || options.issued !== latest.current) return;
    if (!projects.ok) {
      const { error } = projects;
      setState((current) => (options.live && (current.kind === 'ready' || current.kind === 'empty') ? current : { kind: 'error', error }));
      return;
    }
    setState(projects.value.length === 0 ? { kind: 'empty' } : { kind: 'ready', value: { projects: projects.value, credentials: knownCredentials.current } });
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    latest.current += 1;
    const issued = latest.current;
    setState({ kind: 'loading' });
    void Promise.all([client.projectsList(controller.signal), client.credentialsList(controller.signal)]).then(([projects, credentials]) => {
      if (credentials.ok && !controller.signal.aborted) knownCredentials.current = credentials.value;
      show(projects, { issued, signal: controller.signal, live: false });
    });
    return () => {
      controller.abort();
    };
  }, [client, show]);

  useLiveChanges(
    useCallback(
      (change: LiveChange) => {
        if (!touchesProjects(change)) return;
        latest.current += 1;
        const issued = latest.current;
        void change.projects().then((projects) => {
          show(projects, { issued, live: true });
        });
      },
      [show],
    ),
  );

  const listed = state.kind === 'ready' ? state.value.projects.filter((project) => !isAutoCall(project)) : [];
  const credentials = state.kind === 'ready' ? state.value.credentials : [];
  const autoCallCount = state.kind === 'ready' ? state.value.projects.length - listed.length : 0;
  const projects = status === 'all' ? listed : status === defaultListFilter ? riskyFirst(listed.filter((project) => project.status === status)) : listed.filter((project) => project.status === status);
  const loaded = state.kind === 'ready' || state.kind === 'empty';
  const waitingView = status === defaultListFilter;
  const countFor = (filter: ListFilter): number => (filter === 'all' ? listed.length : listed.filter((project) => project.status === filter).length);
  const go = (to: string) => (event: { preventDefault: () => void }) => {
    event.preventDefault();
    navigate(to);
  };
  const [allStatuses, setAllStatuses] = useState(false);
  const nowMs = useNow(60_000);
  const railStatuses = otherProjectStatuses.filter((other) => allStatuses || !loaded || status === other || countFor(other) > 0);
  const hiddenStatuses = otherProjectStatuses.length - railStatuses.length;
  const selectActive = status !== defaultListFilter && status !== 'all';

  if (state.kind === 'error' && isOwnerUnreachable(state.error)) {
    return <section className="content">{errorPanel(state.error)}</section>;
  }

  return (
    <section className="page-grid list-page">
      <aside className="filters" aria-label="Project status filters">
        {[
          { status: defaultListFilter, label: 'Waiting for you' },
          { status: 'all' as const, label: 'All' },
        ].map((filter) => (
          <a key={filter.status} href={appHref(listHref(filter.status))} className={status === filter.status ? 'active' : ''} onClick={go(listHref(filter.status))}>
            {filter.label}
            {loaded ? <span className="filter-count"> {countFor(filter.status)}</span> : null}
          </a>
        ))}
        {listed.length === 0 ? null : (
          <>
            <div className="filter-more">
              {railStatuses.map((other) => (
                <a
                  key={other}
                  href={appHref(listHref(other))}
                  className={[status === other ? 'active' : '', loaded && countFor(other) === 0 ? 'empty' : ''].join(' ').trim()}
                  onClick={go(listHref(other))}
                >
                  {projectStatusLabel(other)}
                  {loaded ? <span className="filter-count"> {countFor(other)}</span> : null}
                </a>
              ))}
              {hiddenStatuses === 0 && !allStatuses ? null : (
                <button
                  type="button"
                  className="text-link filter-toggle"
                  aria-expanded={allStatuses}
                  onClick={() => {
                    setAllStatuses((shown) => !shown);
                  }}
                >
                  {allStatuses ? 'Hide empty statuses' : 'Show all statuses'}
                </button>
              )}
            </div>
            {waitingView ? null : (
              <label className={selectActive ? 'filter-select active' : 'filter-select'}>
                Status
                <select
                  value={selectActive ? status : ''}
                  onChange={(event) => {
                    const picked = projectStatusSchema.safeParse(event.currentTarget.value);
                    navigate(listHref(picked.success ? picked.data : defaultListFilter));
                  }}
                >
                  <option value="">More statuses</option>
                  {otherProjectStatuses.map((other) => (
                    <option key={other} value={other}>
                      {projectStatusLabel(other)}
                      {loaded ? ` (${String(countFor(other))})` : ''}
                    </option>
                  ))}
                </select>
              </label>
            )}
          </>
        )}
      </aside>
      <section className="content">
        {state.kind === 'loading' ? (
          <div className="notice loading">Loading requests…</div>
        ) : (
          <>
            <div className="page-heading">
              <div className="heading-line">
                <h1>{listHeading(status)}</h1>
                {loaded && !waitingView ? <HeadingCount>{String(projects.length)}</HeadingCount> : null}
              </div>
              {autoCallCount === 0 || !(waitingView || status === 'all') ? null : (
                <p className="call-log-pointer">
                  {countText(autoCallCount, 'call', 'calls')} ran on their own without asking you; they are in the{' '}
                  <a href={appHref('/calls')} onClick={go('/calls')}>
                    call log
                  </a>
                  .
                </p>
              )}
              {waitingView || waitingReleases === 0 ? null : (
                <p className="call-log-pointer">
                  {countText(waitingReleases, 'device release is', 'device releases are')} waiting on the{' '}
                  <a href={appHref('/releases')} onClick={go('/releases')}>
                    Releases page
                  </a>
                  .
                </p>
              )}
              {waitingView ? <NotifyToggle /> : null}
            </div>
            {waitingView ? releaseQueue : null}
            {state.kind === 'error' ? errorPanel(state.error) : null}
            {loaded && listed.length === 0 && autoCallCount === 0 ? (
              <div className="notice empty">
                Requests from your agents and devices appear here. Connect an agent first:{' '}
                <a href={appHref('/admin')} onClick={go('/admin')}>
                  issue an agent credential
                </a>
                .
              </div>
            ) : null}
            {loaded && projects.length === 0 && !(listed.length === 0 && autoCallCount === 0) ? (
              <div className="notice empty">{waitingView ? 'Nothing is waiting for your decision.' : 'No requests with this status.'}</div>
            ) : null}
            {projects.length > 0 ? (
              <div className="project-list">
                {waitingView ? (
                  <div className="heading-line list-heading">
                    <h2>Agent requests</h2>
                    <HeadingCount>{`${String(projects.length)} waiting`}</HeadingCount>
                  </div>
                ) : null}
                <AgentTitleKey />
                {projects.map((project) => (
                  <a key={project.id} href={appHref(projectHref(project.id))} className="project-row" onClick={go(projectHref(project.id))}>
                    <span className="row-main">
                      <RowTitle project={project} />
                      <RowSummary project={project} credentials={credentials} />
                    </span>
                    <span className="row-side">
                      {waitingView ? null : <span className={projectStatusClass(project.status)}>{projectStatusLabel(project.status)}</span>}
                      <RowTime at={project.submittedAt ?? project.createdAt} waiting={waitingView} nowMs={nowMs} />
                    </span>
                  </a>
                ))}
              </div>
            ) : null}
          </>
        )}
      </section>
    </section>
  );
};
