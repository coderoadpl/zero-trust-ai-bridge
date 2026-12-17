import { createContext, useCallback, useContext, useEffect, useId, useMemo, useRef, useState } from 'react';

import { EVENT_STREAM_CLIENT, type CredentialsListOutput, type ProjectGetOutput, type ProjectsListOutput, type ReleaseDetailOutput, type StreamEvent } from '#core/contract/index.js';
import type { AppError, Result } from '#core/domain/index.js';

import { createReadBudget, createReloadScheduler, LIVE_ITEM_READS_PER_MINUTE, LIVE_RELOAD_WINDOW_MS, sharedRead, type LiveMark, type LiveMarks, type ReadBudget } from './live-loader.js';
import { startLiveUpdates, type LiveMode, type StatusStreamEvent } from './live-updates.js';
import { browserNotifier, disableNotifications, enableNotifications, notifyToggleState, projectNotification, releaseNotification, type Notifier, type NotifyToggleState } from './notify.js';
import './live-panel.css';

export type LiveApi = {
  ownerEvents: (signal?: AbortSignal) => Promise<Result<AsyncIterable<StreamEvent>, AppError>>;
};

type LiveClient = LiveApi & {
  projectsList: (signal?: AbortSignal) => Promise<Result<ProjectsListOutput, AppError>>;
  projectGet: (id: string, signal?: AbortSignal) => Promise<Result<ProjectGetOutput, AppError>>;
  credentialsList: (signal?: AbortSignal) => Promise<Result<CredentialsListOutput, AppError>>;
  releaseGet: (id: string, signal?: AbortSignal) => Promise<Result<ReleaseDetailOutput, AppError>>;
};

export type LiveChange = LiveMarks & { projects: () => Promise<Result<ProjectsListOutput, AppError>> };

export const touchesProjects = (change: LiveChange): boolean => change.all || change.projectIds.size > 0;

type LiveListener = (change: LiveChange) => void;

interface LiveChangeSource {
  subscribe: (listener: LiveListener) => () => void;
}

const inertSource: LiveChangeSource = { subscribe: () => () => undefined };

const LiveChangesContext = createContext<LiveChangeSource>(inertSource);

export const LiveChangesProvider = LiveChangesContext.Provider;

const createLiveBus = () => {
  const listeners = new Set<LiveListener>();
  const source: LiveChangeSource = {
    subscribe: (listener) => {
      listeners.add(listener);
      return () => {
        listeners.delete(listener);
      };
    },
  };
  const emit = (change: LiveChange) => {
    for (const listener of [...listeners]) listener(change);
  };
  return { source, emit };
};

const useLiveChangeListener = (source: LiveChangeSource, listener: LiveListener): void => {
  useEffect(() => source.subscribe(listener), [source, listener]);
};

export const useLiveChanges = (listener: LiveListener): void => {
  useLiveChangeListener(useContext(LiveChangesContext), listener);
};

const markOf = (event: StatusStreamEvent): LiveMark =>
  event.name === 'project.status' ? { kind: 'project', id: event.data.projectId } : { kind: 'release', id: event.data.releaseId };

const projectPath = (id: string): string => `/projects/${encodeURIComponent(id)}`;

interface NotifyReads {
  client: LiveClient;
  budget: ReadBudget;
  namesBudget: ReadBudget;
  names: Map<string, string>;
  namesLoading: Promise<void> | null;
}

const createNotifyReads = (client: LiveClient, budget: ReadBudget): NotifyReads => ({
  client,
  budget,
  namesBudget: createReadBudget({ limit: 1, windowMs: 60_000 }),
  names: new Map(),
  namesLoading: null,
});

const credentialNameOf = async (reads: NotifyReads, credentialId: string): Promise<string> => {
  if (!reads.names.has(credentialId) && reads.namesLoading === null && (reads.namesBudget.take(1) || reads.budget.take(1))) {
    reads.namesLoading = reads.client.credentialsList().then((credentials) => {
      if (credentials.ok) for (const credential of credentials.value) reads.names.set(credential.id, credential.name);
      reads.namesLoading = null;
    });
  }
  if (reads.namesLoading !== null) await reads.namesLoading;
  return reads.names.get(credentialId) ?? credentialId;
};

const notifyFor = async (event: StatusStreamEvent, reads: NotifyReads, notifier: Notifier, navigate: (to: string) => void): Promise<void> => {
  if (!notifier.allowed() || !notifier.hidden()) return;
  const { client, budget } = reads;
  if (event.name === 'project.status') {
    if (event.data.status !== 'submitted' || !budget.take(1)) return;
    const detail = await client.projectGet(event.data.projectId);
    if (!detail.ok || detail.value.project.status !== 'submitted') return;
    const waiting = detail.value.operations.filter((operation) => operation.kind === 'write' && operation.status === 'proposed').length;
    if (waiting === 0) return;
    const { id, credentialId } = detail.value.project;
    const credentialName = await credentialNameOf(reads, credentialId);
    notifier.show(projectNotification({ projectId: id, credentialName, waiting }), () => {
      navigate(projectPath(id));
    });
    return;
  }
  if (event.data.status !== 'pending' || !budget.take(1)) return;
  const detail = await client.releaseGet(event.data.releaseId);
  if (!detail.ok || detail.value.release.status !== 'pending') return;
  const { id, credential, profile } = detail.value.release;
  notifier.show(releaseNotification({ releaseId: id, credentialName: credential.name, profileName: profile.name }), () => {
    navigate('/releases');
  });
};

export const useLiveUpdates = ({
  client,
  enabled,
  navigate,
  notifier = browserNotifier,
}: {
  client: LiveClient;
  enabled: boolean;
  navigate: (to: string) => void;
  notifier?: Notifier;
}): { mode: LiveMode; changes: LiveChangeSource; itemBudget: ReadBudget } => {
  const [mode, setMode] = useState<LiveMode>('polling');
  const bus = useMemo(createLiveBus, []);
  const itemBudget = useMemo(() => createReadBudget({ limit: LIVE_ITEM_READS_PER_MINUTE, windowMs: 60_000 }), []);

  useEffect(() => {
    if (!enabled) return undefined;
    const scheduler = createReloadScheduler({
      windowMs: LIVE_RELOAD_WINDOW_MS,
      flush: (marks) => {
        bus.emit({ ...marks, projects: sharedRead(() => client.projectsList()) });
      },
    });
    const reads = createNotifyReads(client, itemBudget);
    const handle = startLiveUpdates({
      open: (signal) => client.ownerEvents(signal),
      onStatusEvent: (event) => {
        scheduler.mark(markOf(event));
      },
      onNotify: (event) => {
        void notifyFor(event, reads, notifier, navigate);
      },
      onReadAll: () => {
        scheduler.mark({ kind: 'all' });
      },
      onMode: setMode,
      isVisible: () => document.visibilityState === 'visible',
    });
    const onVisibility = () => {
      if (document.visibilityState === 'visible') handle.becameVisible();
    };
    document.addEventListener('visibilitychange', onVisibility);
    return () => {
      document.removeEventListener('visibilitychange', onVisibility);
      handle.stop();
      scheduler.stop();
    };
  }, [bus, client, enabled, itemBudget, navigate, notifier]);

  return { mode, changes: bus.source, itemBudget };
};

export const useWaitingProjects = (client: Pick<LiveClient, 'projectsList'>, enabled: boolean, changes: LiveChangeSource): number | null => {
  const [waiting, setWaiting] = useState<number | null>(null);
  const latest = useRef(0);

  const load = useCallback((read: () => Promise<Result<ProjectsListOutput, AppError>>, signal?: AbortSignal) => {
    latest.current += 1;
    const issued = latest.current;
    return read().then((result) => {
      if (signal?.aborted === true || issued !== latest.current || !result.ok) return;
      setWaiting(result.value.filter((project) => project.status === 'submitted').length);
    });
  }, []);

  useEffect(() => {
    if (!enabled) return undefined;
    const controller = new AbortController();
    void load(() => client.projectsList(controller.signal), controller.signal);
    return () => {
      controller.abort();
    };
  }, [client, enabled, load]);

  useLiveChangeListener(
    changes,
    useCallback(
      (change: LiveChange) => {
        if (enabled && touchesProjects(change)) void load(change.projects);
      },
      [enabled, load],
    ),
  );

  return enabled ? waiting : null;
};

export const useLiveReleaseRefresh = (changes: LiveChangeSource, refresh: () => void): void => {
  useLiveChangeListener(
    changes,
    useCallback(
      (change: LiveChange) => {
        if (change.all || change.releases) refresh();
      },
      [refresh],
    ),
  );
};

const toggleNotes: Readonly<Record<Exclude<NotifyToggleState, 'on' | 'off'>, string>> = {
  blocked: 'blocked by this browser',
  unsupported: 'not supported by this browser',
};

export const NotifyToggle = () => {
  const [state, setState] = useState<NotifyToggleState>(notifyToggleState);

  const change = (checked: boolean) => {
    if (!checked) {
      setState(disableNotifications());
      return;
    }
    void enableNotifications().then(setState);
  };

  return (
    <span className="live-notify">
      <label className="live-notify__toggle">
        <input
          type="checkbox"
          checked={state === 'on'}
          disabled={state === 'unsupported'}
          onChange={(event) => {
            change(event.currentTarget.checked);
          }}
        />
        <span>Notify me in this browser</span>
      </label>
      {state === 'on' || state === 'off' ? null : <small className="live-notify__note">{toggleNotes[state]}</small>}
    </span>
  );
};

const waitingText = (projects: number, releases: number): string =>
  `${String(projects)} ${projects === 1 ? 'project' : 'projects'} and ${String(releases)} ${releases === 1 ? 'release' : 'releases'} wait for approval`;

const PollingStatus = () => {
  const reasonId = useId();
  const seconds = String(EVENT_STREAM_CLIENT.fallbackPollSeconds);
  return (
    <span className="live-polling">
      <span role="status" aria-label="Live updates" className="live-indicator live-indicator--polling">
        <button type="button" className="live-chip" aria-describedby={reasonId}>
          Updates <span className="live-chip-every">every</span> {seconds} s
        </button>
      </span>
      <span id={reasonId} role="tooltip" className="live-reason">
        Live updates from the bridge are paused, so this panel checks for changes every {seconds} s while it is open.
      </span>
    </span>
  );
};

export const LiveStatus = ({ mode, waitingProjects, waitingReleases }: { mode: LiveMode; waitingProjects: number | null; waitingReleases: number | null }) => (
  <div className="live-status">
    {mode === 'live' ? (
      <span role="status" aria-label="Live updates" className="live-indicator live-indicator--live" title="Live updates from the bridge">
        Live
      </span>
    ) : (
      <PollingStatus />
    )}
    {waitingProjects === null || waitingReleases === null ? null : (
      <span className="live-waiting" aria-label={waitingText(waitingProjects, waitingReleases)}>
        {waitingProjects + waitingReleases} waiting for approval
      </span>
    )}
  </div>
);
