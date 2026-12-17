import { Fragment, useCallback, useEffect, useRef, useState } from 'react';

import type { CredentialsListOutput, ProjectGetOutput, ProjectSecretCall, ProjectsListOutput } from '#core/contract/index.js';
import type { AppError, ProjectStatus, Result } from '#core/domain/index.js';

import { callOutcome, markOpenedFromLog, RecoveryLine, type CallTone } from './call-view.js';
import type { ReadBudget } from './live-loader.js';
import { touchesProjects, useLiveChanges, type LiveChange } from './live-panel.js';
import { appHref } from './paths.js';
import { callHref, countText, errorPanel, formatDay, formatSeconds, formatTime, HeadingCount, RelativeTime, useNow, type AsyncState } from './shared.js';

export type CallLogApi = {
  projectsList: (signal?: AbortSignal) => Promise<Result<ProjectsListOutput, AppError>>;
  credentialsList: (signal?: AbortSignal) => Promise<Result<CredentialsListOutput, AppError>>;
  projectGet: (id: string, signal?: AbortSignal) => Promise<Result<ProjectGetOutput, AppError>>;
};

type ListedProject = ProjectsListOutput[number];

interface AutoCall {
  id: string;
  status: ProjectStatus;
  at: string | null;
  call: ProjectSecretCall;
  tone: CallTone;
}

interface CallGroup {
  key: string;
  secretRef: string;
  credentialName: string;
  calls: readonly AutoCall[];
  lastAt: string | null;
  failureCause: string | null;
}

interface CallLogData {
  groups: readonly CallGroup[];
  total: number;
}

const firstPage = 20;

const bottomHideAfter = 10;

interface LogPlace {
  open: string | null;
  shown: number;
  allCalls: boolean;
  row: string | null;
}

const placeFromUrl = (): LogPlace => {
  const params = new URLSearchParams(window.location.search);
  const shown = Number.parseInt(params.get('shown') ?? '', 10);
  return {
    open: params.get('open'),
    shown: Number.isInteger(shown) && shown > firstPage ? shown : firstPage,
    allCalls: params.get('calls') === 'all',
    row: params.get('row'),
  };
};

const placePath = (place: LogPlace): string => {
  const params = new URLSearchParams();
  if (place.open !== null) {
    params.set('open', place.open);
    if (place.shown > firstPage) params.set('shown', String(place.shown));
    if (place.allCalls) params.set('calls', 'all');
    if (place.row !== null) params.set('row', place.row);
  }
  const query = params.toString();
  return query.length === 0 ? '/calls' : `/calls?${query}`;
};


export const isAutoCall = (project: ListedProject): boolean => project.boundExecutionMode === 'auto' && project.secretCall !== null;

const callTime = (project: ListedProject): string | null => project.finishedAt ?? project.startedAt ?? project.submittedAt ?? project.createdAt;

const newestFirst = (left: AutoCall, right: AutoCall): number => (right.at ?? '').localeCompare(left.at ?? '');

const credentialLabel = (credentials: CredentialsListOutput, credentialId: string): string =>
  credentials.find((credential) => credential.id === credentialId)?.name ?? 'unknown agent';

const isProblem = (call: AutoCall): boolean => call.tone === 'refused' || call.tone === 'failed';

const problemCount = (group: Pick<CallGroup, 'calls'>): number => group.calls.filter(isProblem).length;

const callGroups = (projects: ProjectsListOutput, credentials: CredentialsListOutput): CallGroup[] => {
  const groups = new Map<string, { secretRef: string; credentialName: string; calls: AutoCall[] }>();
  for (const project of projects) {
    if (project.boundExecutionMode !== 'auto' || project.secretCall === null) continue;
    const secretRef = `${project.secretCall.pool}/${project.secretCall.secret}`;
    const key = `${secretRef} ${project.credentialId}`;
    const group = groups.get(key) ?? { secretRef, credentialName: credentialLabel(credentials, project.credentialId), calls: [] };
    group.calls.push({ id: project.id, status: project.status, at: callTime(project), call: project.secretCall, tone: callOutcome(project.status, project.secretCall.upstreamStatus).tone });
    groups.set(key, group);
  }
  return [...groups.entries()]
    .map(([key, group]) => {
      const calls = [...group.calls].sort(newestFirst);
      return { key, ...group, calls, lastAt: calls[0]?.at ?? null, failureCause: null };
    })
    .sort((left, right) => Number(problemCount(right) > 0) - Number(problemCount(left) > 0) || (right.lastAt ?? '').localeCompare(left.lastAt ?? ''));
};

const causeOf = (detail: ProjectGetOutput, host: string | null): string | null => {
  const error = detail.operations.find((operation) => operation.error !== null)?.error;
  if (error === undefined || error === null) return null;
  if (error.message === 'Could not connect to the host' && host !== null) return `could not connect to ${host}`;
  return `${error.message.charAt(0).toLowerCase()}${error.message.slice(1)}`;
};

const failedCallOf = (group: CallGroup): AutoCall | undefined => group.calls.find((call) => call.tone === 'failed');

type KnownCauses = Map<string, string | null>;

const withKnownCauses = (groups: readonly CallGroup[], causes: KnownCauses): CallGroup[] =>
  groups.map((group) => {
    const failed = failedCallOf(group);
    return failed === undefined ? group : { ...group, failureCause: causes.get(failed.id) ?? null };
  });

const readFailureCauses = async (client: CallLogApi, budget: ReadBudget, groups: readonly CallGroup[], causes: KnownCauses, signal: AbortSignal): Promise<void> => {
  await Promise.all(
    groups.map(async (group) => {
      const failed = failedCallOf(group);
      if (failed === undefined || causes.has(failed.id) || !budget.take(1)) return;
      const detail = await client.projectGet(failed.id, signal);
      if (detail.ok) causes.set(failed.id, causeOf(detail.value, failed.call.host));
    }),
  );
};

const breakdown = (group: CallGroup): readonly { tone: CallTone; text: string }[] => {
  const ok = group.calls.filter((call) => call.tone === 'ok').length;
  const refused = group.calls.filter((call) => call.tone === 'refused');
  const failed = group.calls.filter((call) => call.tone === 'failed').length;
  const running = group.calls.filter((call) => call.tone === 'waiting').length;
  const codes = [...new Set(refused.map((call) => call.call.upstreamStatus))].map((code) => `HTTP ${String(code)}`).join(', ');
  return [
    ...(ok === 0 ? [] : [{ tone: 'ok' as const, text: `${String(ok)} ok` }]),
    ...(refused.length === 0 ? [] : [{ tone: 'refused' as const, text: `${String(refused.length)} refused by host · ${codes}` }]),
    ...(failed === 0 ? [] : [{ tone: 'failed' as const, text: `${String(failed)} failed${group.failureCause === null ? '' : ` · ${group.failureCause}`}` }]),
    ...(running === 0 ? [] : [{ tone: 'waiting' as const, text: `${String(running)} running` }]),
  ];
};

const sharedHost = (calls: readonly AutoCall[]): string | null => {
  const hosts = new Set(calls.map((call) => call.call.host));
  const [only] = hosts;
  return hosts.size === 1 && only !== undefined ? only : null;
};

const minuteOf = (at: string | null): string | null => (at === null ? null : formatTime(at));

const sharesMinute = (calls: readonly AutoCall[], index: number): boolean => {
  const own = minuteOf(calls[index]?.at ?? null);
  return own !== null && (minuteOf(calls[index - 1]?.at ?? null) === own || minuteOf(calls[index + 1]?.at ?? null) === own);
};

const BreakablePath = ({ path }: { path: string }) => (
  <>
    {path.split(/(?<=[/._])/u).map((part, index) => (
      <Fragment key={index}>
        {part}
        {/[/._]$/u.test(part) ? <wbr /> : null}
      </Fragment>
    ))}
  </>
);

const CallRow = ({ call, hostShown, seconds, onOpen }: { call: AutoCall; hostShown: boolean; seconds: boolean; onOpen: (call: AutoCall) => void }) => (
  <li>
    <a
      id={`call-row-${call.id}`}
      href={appHref(callHref(call.id))}
      className={hostShown ? 'call-row' : 'call-row call-row--method-only'}
      onClick={(event) => {
        event.preventDefault();
        onOpen(call);
      }}
    >
      <time className="call-time" dateTime={call.at ?? undefined}>
        {call.at === null ? '—' : seconds ? formatSeconds(call.at) : formatTime(call.at)}
      </time>
      <span className={hostShown ? 'call-target' : 'call-target method-only'}>
        {call.call.method ?? 'call'}
        {hostShown ? ` ${call.call.host ?? ''}` : null}
      </span>
      {call.call.path === null ? (
        <span className="call-path" aria-hidden="true" />
      ) : (
        <code className="untrusted-name call-path" data-untrusted="true" title="Path chosen by the agent">
          <BreakablePath path={call.call.path} />
        </code>
      )}
      {call.tone === 'ok' ? (
        <span className="call-code" aria-hidden="true" />
      ) : (
        <span className={`call-code ${call.tone}`}>{call.tone === 'refused' ? `HTTP ${String(call.call.upstreamStatus)}` : call.tone === 'failed' ? 'failed' : 'running'}</span>
      )}
      <span className="call-chevron" aria-hidden="true">
        ›
      </span>
    </a>
  </li>
);

const byDay = (calls: readonly AutoCall[]): readonly { day: string; calls: AutoCall[] }[] => {
  const days: { day: string; calls: AutoCall[] }[] = [];
  for (const call of calls) {
    const day = call.at === null ? 'Unknown day' : formatDay(call.at);
    const last = days.at(-1);
    if (last?.day === day) last.calls.push(call);
    else days.push({ day, calls: [call] });
  }
  return days;
};

interface GroupPlace {
  open: boolean;
  shown: number;
  allCalls: boolean;
}

const CallGroupView = ({
  group,
  nowMs,
  initial,
  onPlace,
  onShow,
  onOpenCall,
  navigate,
}: {
  group: CallGroup;
  nowMs: number;
  initial: GroupPlace | null;
  onPlace: (place: GroupPlace) => void;
  onShow: () => void;
  onOpenCall: (call: AutoCall, place: GroupPlace) => void;
  navigate: (to: string) => void;
}) => {
  const problems = problemCount(group);
  const mixed = problems > 0 && problems < group.calls.length;
  const [open, setOpen] = useState(initial?.open ?? false);
  const [onlyProblems, setOnlyProblems] = useState(mixed && initial?.allCalls !== true);
  const [limit, setLimit] = useState(initial?.shown ?? firstPage);
  const filtered = onlyProblems ? group.calls.filter(isProblem) : group.calls;
  const shown = filtered.slice(0, limit);
  const remaining = filtered.length - shown.length;
  const host = sharedHost(group.calls);
  const place = (next: Partial<GroupPlace>): GroupPlace => ({ open, shown: limit, allCalls: mixed && !onlyProblems, ...next });
  const change = (next: Partial<GroupPlace>) => {
    if (next.open !== undefined) setOpen(next.open);
    if (next.shown !== undefined) setLimit(next.shown);
    if (next.allCalls !== undefined) setOnlyProblems(mixed && !next.allCalls);
    onPlace(place(next));
  };
  const hide = () => {
    change({ open: false, shown: firstPage });
  };
  const [newest] = group.calls;
  const hostRefused = newest?.tone === 'refused' && (newest.call.upstreamStatus === 401 || newest.call.upstreamStatus === 403);
  const unreachable = newest?.tone === 'failed' && group.failureCause?.startsWith('could not connect') === true ? host : null;
  return (
    <article className="call-group" aria-label={`${group.secretRef} by ${group.credentialName}`}>
      <header>
        <h2>{group.secretRef}</h2>
        <p className="muted">
          by {group.credentialName}
          {host === null ? null : ` · to ${host}`}
          {group.lastAt === null ? null : (
            <>
              {' · last call '}
              <RelativeTime value={group.lastAt} nowMs={nowMs} />
            </>
          )}
        </p>
      </header>
      <div className="call-outcome-line">
        <ul className="call-breakdown" aria-label="Outcomes">
          {breakdown(group).map((item) => (
            <li key={item.tone} className={`call-code ${item.tone}`}>
              {item.text}
            </li>
          ))}
        </ul>
        <button
          type="button"
          className="link-button call-toggle"
          aria-expanded={open}
          onClick={() => {
            if (open) {
              hide();
              return;
            }
            change({ open: true });
            onShow();
          }}
        >
          {open ? 'Hide calls' : group.calls.length === 1 ? 'Show the call' : `Show calls (${String(group.calls.length)})`}
        </button>
        {hostRefused ? <RecoveryLine kind="refused" secretRef={group.secretRef} navigate={navigate} /> : null}
        {unreachable === null ? null : <RecoveryLine kind="unreachable" host={unreachable} navigate={navigate} />}
      </div>
      {open ? (
        <div className="call-list">
          {mixed ? (
            <div className="call-list-tools">
              <label className="checkbox-row">
                <input
                  type="checkbox"
                  checked={onlyProblems}
                  onChange={(event) => {
                    change({ allCalls: !event.currentTarget.checked, shown: firstPage });
                  }}
                />
                Only problems
              </label>
            </div>
          ) : null}
          {byDay(shown).map((day) => (
            <section key={day.day} aria-label={day.day}>
              <h3 className="call-day">{day.day}</h3>
              <ol>
                {day.calls.map((call, index) => (
                  <CallRow
                    key={call.id}
                    call={call}
                    hostShown={host === null}
                    seconds={sharesMinute(day.calls, index)}
                    onOpen={(opened) => {
                      onOpenCall(opened, place({}));
                    }}
                  />
                ))}
              </ol>
            </section>
          ))}
          {remaining > 0 || shown.length > bottomHideAfter ? (
            <div className="call-list-tools">
              {remaining > 0 ? (
                <p className="call-more">
                  Showing {shown.length} of {filtered.length} ·{' '}
                  <button
                    type="button"
                    className="text-link"
                    onClick={() => {
                      change({ shown: limit + firstPage });
                    }}
                  >
                    Show {Math.min(firstPage, remaining)} more
                  </button>
                </p>
              ) : null}
              {shown.length > bottomHideAfter ? (
                <button type="button" className="link-button call-toggle tools-end" onClick={hide}>
                  Hide calls
                </button>
              ) : null}
            </div>
          ) : null}
        </div>
      ) : null}
    </article>
  );
};

export const CallLog = ({ client, budget, navigate }: { client: CallLogApi; budget: ReadBudget; navigate: (to: string) => void }) => {
  const [state, setState] = useState<AsyncState<CallLogData>>({ kind: 'loading' });
  const nowMs = useNow(60_000);
  const [startPlace] = useState(placeFromUrl);
  const restored = useRef(false);

  const keepPlace = (key: string, place: GroupPlace, row: string | null = null) => {
    const path = placePath(place.open ? { open: key, shown: place.shown, allCalls: place.allCalls, row } : { open: null, shown: firstPage, allCalls: false, row: null });
    window.history.replaceState(null, '', appHref(path));
  };

  const openCall = (key: string, call: AutoCall, place: GroupPlace) => {
    keepPlace(key, place, call.id);
    markOpenedFromLog(call.id);
    navigate(callHref(call.id));
  };

  useEffect(() => {
    if (state.kind !== 'ready' || restored.current || startPlace.row === null) return;
    restored.current = true;
    document.getElementById(`call-row-${startPlace.row}`)?.focus();
  }, [state, startPlace.row]);

  const latest = useRef(0);
  const newestProjects = useRef<ProjectsListOutput | null>(null);
  const names = useRef<CredentialsListOutput>([]);
  const causes = useRef<KnownCauses>(new Map());
  const lifetime = useRef(new AbortController());

  const show = useCallback(() => {
    if (newestProjects.current === null) return;
    const groups = callGroups(newestProjects.current, names.current);
    const total = groups.reduce((sum, group) => sum + group.calls.length, 0);
    setState(total === 0 ? { kind: 'empty' } : { kind: 'ready', value: { groups: withKnownCauses(groups, causes.current), total } });
  }, []);

  const load = useCallback(
    (live: boolean, readProjects: () => Promise<Result<ProjectsListOutput, AppError>>, readNames: (() => Promise<Result<CredentialsListOutput, AppError>>) | null, signal: AbortSignal) => {
      latest.current += 1;
      const issued = latest.current;
      return Promise.all([readProjects(), readNames?.() ?? null]).then(([projects, credentials]) => {
        if (signal.aborted) return;
        if (credentials?.ok === true) names.current = credentials.value;
        const newest = issued === latest.current;
        if (!projects.ok) {
          if (!newest) return;
          const { error } = projects;
          setState((shown) => (live && shown.kind !== 'loading' && shown.kind !== 'error' ? shown : { kind: 'error', error }));
          return;
        }
        if (newest) newestProjects.current = projects.value;
        if (live) {
          if (newest) show();
          return;
        }
        if (!newest) show();
        const groups = callGroups(newestProjects.current ?? projects.value, names.current);
        void readFailureCauses(client, budget, groups, causes.current, signal).then(() => {
          if (!signal.aborted) show();
        });
      });
    },
    [budget, client, show],
  );

  useEffect(() => {
    const controller = new AbortController();
    lifetime.current = controller;
    newestProjects.current = null;
    causes.current = new Map();
    setState({ kind: 'loading' });
    void load(
      false,
      () => client.projectsList(controller.signal),
      () => client.credentialsList(controller.signal),
      controller.signal,
    );
    return () => {
      controller.abort();
    };
  }, [client, load]);

  useLiveChanges(
    useCallback(
      (change: LiveChange) => {
        if (touchesProjects(change)) void load(true, change.projects, null, lifetime.current.signal);
      },
      [load],
    ),
  );

  const readCauseOf = (group: CallGroup) => {
    const { signal } = lifetime.current;
    void readFailureCauses(client, budget, [group], causes.current, signal).then(() => {
      if (signal.aborted) return;
      setState((shown) => (shown.kind === 'ready' ? { kind: 'ready', value: { ...shown.value, groups: withKnownCauses(shown.value.groups, causes.current) } } : shown));
    });
  };

  return (
    <section className="content call-log">
      <div className="page-heading">
        <div className="heading-line">
          <h1>Call log</h1>
          {state.kind === 'ready' ? <HeadingCount>{countText(state.value.total, 'call', 'calls')}</HeadingCount> : null}
        </div>
        <p className="muted">Calls your agents made with your secrets without asking you first. Open one to see what was sent and what came back.</p>
      </div>
      {state.kind === 'loading' ? <div className="notice loading">Loading calls…</div> : null}
      {state.kind === 'error' ? errorPanel(state.error) : null}
      {state.kind === 'empty' ? (
        <div className="notice empty">
          No agent has used a secret on its own yet. Agents you{' '}
          <a
            href={appHref('/admin')}
            onClick={(event) => {
              event.preventDefault();
              navigate('/admin');
            }}
          >
            allow to run without approval
          </a>{' '}
          show up here.
        </div>
      ) : null}
      {state.kind === 'ready' ? (
        <div className="call-groups">
          {state.value.groups.map((group) => (
            <CallGroupView
              key={group.key}
              group={group}
              nowMs={nowMs}
              initial={startPlace.open === group.key ? { open: true, shown: startPlace.shown, allCalls: startPlace.allCalls } : null}
              onPlace={(place) => {
                keepPlace(group.key, place);
              }}
              onShow={() => {
                readCauseOf(group);
              }}
              onOpenCall={(call, place) => {
                openCall(group.key, call, place);
              }}
              navigate={navigate}
            />
          ))}
        </div>
      ) : null}
    </section>
  );
};
