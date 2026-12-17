import { Fragment, useCallback, useEffect, useId, useRef, useState, type ReactNode } from 'react';

import type {
  ReleaseDetailOutput,
  ReleaseProfileChangeOutput,
  ReleaseProfileCreateInput,
  ReleaseProfilePublic,
  ReleaseProfileUpdateInput,
  ReleasePublic,
  SecretPublic,
} from '#core/contract/index.js';
import { releaseTargetStartsChild, releaseValueKind, secretReleaseMode, type AppError, type ReleaseProfileWarning, type Result } from '#core/domain/index.js';

import type { ReadBudget } from './live-loader.js';
import { appHref } from './paths.js';
import {
  activeGrants,
  durationText,
  emptyProfileDraft,
  grantModeText,
  grantsAffected,
  missingProfileFields,
  profileConfigFromDraft,
  profileDraftFrom,
  profilePatch,
  releaseTargetKindHelp,
  releaseTargetKindLabels,
  releaseTargetKinds,
  secretLabel,
  targetWords,
  type ProfileConfig,
  type ProfileDraft,
  type ReleaseApi,
} from './release-form.js';
import {
  actionText,
  CheckboxField,
  countText,
  errorPanel,
  FieldNotes,
  fieldNoteIds,
  formatDate,
  formatTime,
  HeadingCount,
  relativeTime,
  secretReleaseHref,
  TextField,
  useNow,
  WarningList,
} from './shared.js';

type LoadState<T> = { kind: 'loading' } | { kind: 'ready'; value: T } | { kind: 'error'; error: AppError };

export type ReleasesApi = ReleaseApi & {
  secretsList: (signal?: AbortSignal) => Promise<Result<SecretPublic[], AppError>>;
};

export type PendingReleasesState = LoadState<ReleasePublic[]>;

const RELEASE_BANNER = 'Approving gives the device the secret value. It cannot be taken back.';
const RELEASE_BANNER_SHORT = 'Approving hands over the value for good.';

export const usePendingReleases = (
  client: Pick<ReleaseApi, 'releasesList'>,
  enabled: boolean,
  routeKey: unknown,
): { state: PendingReleasesState; refresh: () => void; liveRefresh: () => void } => {
  const [state, setState] = useState<PendingReleasesState>({ kind: 'loading' });
  const latest = useRef(0);

  const load = useCallback(
    (signal?: AbortSignal, keepShownOnError = false) => {
      latest.current += 1;
      const issued = latest.current;
      return client.releasesList({ status: 'pending' }, signal).then((result) => {
        if (signal?.aborted === true || issued !== latest.current) return;
        if (result.ok) setState({ kind: 'ready', value: result.value });
        else setState((current) => (keepShownOnError && current.kind === 'ready' ? current : { kind: 'error', error: result.error }));
      });
    },
    [client],
  );

  useEffect(() => {
    if (!enabled) return undefined;
    const controller = new AbortController();
    void load(controller.signal);
    return () => {
      controller.abort();
    };
  }, [enabled, load, routeKey]);

  const refresh = useCallback(() => {
    void load();
  }, [load]);

  const liveRefresh = useCallback(() => {
    void load(undefined, true);
  }, [load]);

  return { state, refresh, liveRefresh };
};

const staleReason = (detail: ReleaseDetailOutput): string | null => {
  if (detail.grant === null) return 'The device no longer has access to this profile.';
  if (detail.profile.deletedAt !== null || detail.profile.configVersion !== detail.release.profileConfigVersion) {
    return 'The profile changed after the request. Ask the device to request again.';
  }
  if (detail.release.claim === null) return 'The details of this request were purged. Ask the device to request again.';
  if (detail.effectiveMode === null) return 'This secret is not released to devices any more.';
  if (!detail.bindingCurrent) return 'The access settings changed after the request. Ask the device to request again.';
  return null;
};

const effectSentence = (detail: ReleaseDetailOutput, openLease: boolean): string => {
  const program = detail.profile.command === null ? targetWords(detail.profile.target) : detail.profile.command.executable;
  const head = `Gives the secret ${detail.release.secret.name} to ${program} on ${detail.release.credential.name}`;
  return detail.leaseWouldOpen !== null && openLease ? `${head}, and lets it fetch again for ${durationText(detail.leaseWouldOpen.seconds)} without asking.` : `${head}, once.`;
};

const approvedText = (detail: ReleaseDetailOutput): string => {
  const head = `Approved ${detail.release.profile.name} for ${detail.release.credential.name}: the device can fetch the value until ${formatTime(detail.release.collectableUntil ?? detail.release.createdAt)}.`;
  const leaseUntil = detail.grant?.leaseUntil ?? null;
  return detail.release.openedLease && leaseUntil !== null ? `${head} It can get it again without asking until ${formatTime(leaseUntil)}.` : head;
};

const ArgChip = ({ value, className, emptyTitle }: { value: string; className: string; emptyTitle: string }) =>
  value === '' ? (
    <code className={`${className} arg-chip--empty`} title={emptyTitle}>
      empty argument
    </code>
  ) : (
    <code className={className}>{value}</code>
  );

const ArgChips = ({ args }: { args: readonly string[] }) => (
  <span className="arg-chips">
    {args.map((value, index) => (
      <Fragment key={`${String(index)}-${value}`}>
        {index === 0 ? null : ' '}
        <ArgChip value={value} className="command-line arg-chip" emptyTitle="Empty argument" />
      </Fragment>
    ))}
  </span>
);

const CommandLine = ({ detail }: { detail: ReleaseDetailOutput }) => {
  const { command } = detail.profile;
  return <span className="arg-chips command-terms">{command === null ? 'no command' : <ArgChips args={[command.executable, ...command.fixedArgs]} />}</span>;
};

const DeviceArgs = ({ claim }: { claim: ReleasePublic['claim'] }) => {
  const deviceArgs = claim?.freeArgs ?? [];
  return deviceArgs.length === 0 ? null : (
    <section aria-label="Arguments added by the device">
      <p className="device-args">
        <span className="device-args-label">Added by the device:</span>{' '}
        <span className="untrusted-args" data-untrusted="true" title="Added by the device">
          {deviceArgs.map((value, index) => (
            <Fragment key={`${String(index)}-${value}`}>
              {index === 0 ? null : ' '}
              <ArgChip value={value} className="untrusted-name inline-untrusted arg-chip" emptyTitle="Empty argument added by the device" />
            </Fragment>
          ))}
        </span>
      </p>
    </section>
  );
};

const modeWords = (detail: ReleaseDetailOutput): string =>
  detail.effectiveMode === null ? 'not released to devices' : grantModeText({ mode: detail.effectiveMode, leaseSeconds: detail.leaseWouldOpen?.seconds ?? detail.grant?.leaseSeconds ?? null });

const DeviceClaims = ({ claim }: { claim: ReleasePublic['claim'] }) =>
  claim === null ? null : (
    <details className="technical-details device-claims" aria-label="Untrusted device claims">
      <summary>
        Device’s own report<span className="claims-scope">: host, folder, CLI version</span> <span className="unverified-tag">not verified</span>
      </summary>
      <div className="untrusted claims-body">
        {[
          ['Host name', claim.hostname],
          ['Working directory', claim.cwd],
          ['CLI version', `${claim.cliVersion} · ${claim.subcommand}`],
        ].map(([label, value]) => (
          <div key={label}>
            <strong>{label}</strong>
            <pre>{value}</pre>
          </div>
        ))}
      </div>
    </details>
  );

type CommandTerms = { executable: string; fixedArgs: readonly string[]; freeArgs: 'none' | 'any'; maxRunSeconds: number | null } | null;

const commandSummary = (command: CommandTerms): ReactNode =>
  command === null ? (
    'no command'
  ) : (
    <>
      <ArgChips args={[command.executable, ...command.fixedArgs]} />
      {' · '}
      {command.freeArgs === 'any' ? 'device may add arguments' : 'no extra arguments'}
      {command.maxRunSeconds === null ? '' : ` · stops after ${durationText(command.maxRunSeconds)}`}
    </>
  );

const TermsList = ({ rows }: { rows: readonly { label: string; value: ReactNode; wide?: boolean; inTitle?: boolean }[] }) => (
  <dl className="admin-meta release-terms">
    {rows.map((row) => (
      <div key={row.label} className={[...(row.wide === true ? ['wide'] : []), ...(row.inTitle === true ? ['in-title'] : [])].join(' ') || undefined}>
        <dt>{row.label}</dt>
        <dd>{row.value}</dd>
      </div>
    ))}
  </dl>
);

type DecisionApi = Pick<ReleaseApi, 'releaseGet' | 'releaseApprove' | 'releaseReject'>;

type DetailState = LoadState<ReleaseDetailOutput> | { kind: 'summary' };

interface LoadedRelease {
  release: ReleasePublic;
  state: DetailState;
}

const withDetail = (details: ReadonlyMap<string, DetailState>, id: string, state: DetailState): ReadonlyMap<string, DetailState> => new Map(details).set(id, state);

export interface ReleaseDetails {
  releases: readonly LoadedRelease[];
  read: (id: string) => void;
  stale: number;
  forget: () => void;
}

export const useReleaseDetails = (client: DecisionApi, budget: ReadBudget, pending: PendingReleasesState): ReleaseDetails => {
  const [details, setDetails] = useState<ReadonlyMap<string, DetailState>>(new Map());
  const [generation, setGeneration] = useState(0);
  const requested = useRef(new Set<string>());
  const lifetime = useRef(new AbortController());

  useEffect(() => {
    const controller = new AbortController();
    lifetime.current = controller;
    requested.current = new Set();
    return () => {
      controller.abort();
    };
  }, []);

  const read = useCallback(
    (id: string) => {
      const { signal } = lifetime.current;
      setDetails((current) => withDetail(current, id, { kind: 'loading' }));
      void client.releaseGet(id, signal).then((result) => {
        if (signal.aborted) return;
        setDetails((current) => withDetail(current, id, result.ok ? { kind: 'ready', value: result.value } : { kind: 'error', error: result.error }));
      });
    },
    [client],
  );

  useEffect(() => {
    if (pending.kind !== 'ready') return;
    for (const { id } of pending.value) {
      if (requested.current.has(id)) continue;
      requested.current.add(id);
      if (budget.take(1)) read(id);
      else setDetails((current) => withDetail(current, id, { kind: 'summary' }));
    }
  }, [budget, pending, read, generation]);

  const forget = useCallback(() => {
    requested.current = new Set();
    setGeneration((current) => current + 1);
  }, []);

  const loaded: readonly LoadedRelease[] = pending.kind === 'ready' ? pending.value.map((release) => ({ release, state: details.get(release.id) ?? { kind: 'loading' } })) : [];
  const isStale = (entry: LoadedRelease): boolean => entry.state.kind === 'ready' && staleReason(entry.state.value) !== null;
  const rank = (entry: LoadedRelease): number => (isStale(entry) ? 1 : 0);
  return { releases: [...loaded].sort((left, right) => rank(left) - rank(right)), read, stale: loaded.filter(isStale).length, forget };
};

const queueCountText = (waiting: number, stale: number): string => {
  const toDecide = `${String(Math.max(waiting - stale, 0))} to decide`;
  return stale === 0 ? toDecide : `${toDecide} · ${String(stale)} no longer valid`;
};

const rejectWith = (client: DecisionApi, releaseId: string, onDecided: (message: string) => void, setMessage: (message: string) => void) => () => {
  setMessage('Rejecting…');
  void client.releaseReject(releaseId).then((result) => {
    if (!result.ok) {
      setMessage(actionText(result.error));
      return;
    }
    onDecided(`Request from ${result.value.credential.name} for ${result.value.profile.name} rejected.`);
  });
};

const useDecision = (client: DecisionApi, detail: ReleaseDetailOutput, onDecided: (message: string) => void, onChanged: () => void) => {
  const [openLease, setOpenLease] = useState(true);
  const [message, setMessage] = useState<string | null>(null);
  const stale = staleReason(detail);
  const offeredLease = stale === null ? detail.leaseWouldOpen : null;
  const reject = rejectWith(client, detail.release.id, onDecided, setMessage);

  const approve = () => {
    setMessage('Sending approval…');
    const input = { expectedReleaseHash: detail.release.bindingHash, ...(offeredLease === null ? {} : { openLease }) };
    void client.releaseApprove(detail.release.id, input).then((result) => {
      if (result.ok) {
        onDecided(approvedText(result.value));
        return;
      }
      if (result.error.code === 'approval_invalid') {
        setMessage('This request changed since it was shown. It is shown again: check it before you approve.');
        onChanged();
        return;
      }
      setMessage(actionText(result.error));
    });
  };

  const approveLabel = offeredLease === null ? 'Approve once' : openLease ? `Approve for ${durationText(offeredLease.seconds)}` : 'Approve once';
  return { stale, offeredLease, openLease, setOpenLease, message, approve, reject, approveLabel };
};

const ActionMessage = ({ message }: { message: string | null }) =>
  message === null ? null : (
    <p className="action-message" aria-live="polite">
      {message}
    </p>
  );

type Decision = ReturnType<typeof useDecision>;

const LeaseChoice = ({ decision, anyArguments }: { decision: Decision; anyArguments: boolean }) =>
  decision.offeredLease === null ? null : (
    <CheckboxField
      label={`Let this device get this secret again without asking for ${durationText(decision.offeredLease.seconds)}${anyArguments ? ', with any arguments' : ''}`}
      checked={decision.openLease}
      onChange={decision.setOpenLease}
    />
  );

const DecisionActions = ({ decision }: { decision: Decision }) => (
  <>
    <ActionMessage message={decision.message} />
    <div className="actions">
      {decision.stale === null ? (
        <>
          <button type="button" className="primary" onClick={decision.approve}>
            {decision.approveLabel}
          </button>
          <button type="button" className="danger" onClick={decision.reject}>
            Reject
          </button>
        </>
      ) : (
        <button type="button" className="secondary" onClick={decision.reject}>
          Dismiss request
        </button>
      )}
    </div>
  </>
);

const DecisionControls = ({ decision, anyArguments }: { decision: Decision; anyArguments: boolean }) => (
  <>
    <LeaseChoice decision={decision} anyArguments={anyArguments} />
    <DecisionActions decision={decision} />
  </>
);

const SUMMARY_NOTE = 'Details not loaded yet. Show them to check this request before you approve.';

const SummaryControls = ({ client, release, onDecided, onShow }: { client: DecisionApi; release: ReleasePublic; onDecided: (message: string) => void; onShow: () => void }) => {
  const [message, setMessage] = useState<string | null>(null);
  const reject = rejectWith(client, release.id, onDecided, setMessage);
  return (
    <>
      <ActionMessage message={message} />
      <div className="actions">
        <button type="button" className="primary" onClick={onShow}>
          Show details
        </button>
        <button type="button" className="danger" onClick={reject}>
          Reject
        </button>
      </div>
    </>
  );
};

const anyArgumentsOf = (detail: ReleaseDetailOutput): boolean => detail.profile.command?.freeArgs === 'any';

const ExpiryTime = ({ value }: { value: string | null }) => {
  const nowMs = useNow(30_000);
  if (value === null) return null;
  return (
    <p className="muted">
      <time dateTime={value} title={formatDate(value)}>
        {Date.parse(value) > nowMs ? `Expires ${relativeTime(value, nowMs)}` : 'Expired'}
      </time>
    </p>
  );
};

const releaseName = (release: ReleasePublic): string => `Release ${release.profile.name} for ${release.credential.name}`;

const CardHeading = ({ release, stale, effect }: { release: ReleasePublic; stale: string | null; effect: string | null }) => (
  <header>
    <div>
      <h3>
        {release.profile.name} for {release.credential.name}
      </h3>
      {stale === null ? null : (
        <p className="stale-reason">
          <span className="status-pill status-expired">Cannot approve</span> {stale}
        </p>
      )}
      {effect === null ? null : <p className="effect-line">{effect}</p>}
    </div>
  </header>
);

const SummaryReleaseCard = ({ client, release, onDecided, onShow }: { client: DecisionApi; release: ReleasePublic; onDecided: (message: string) => void; onShow: () => void }) => (
  <article className="admin-card release-card" aria-label={releaseName(release)}>
    <CardHeading release={release} stale={null} effect={null} />
    <section className="decision-section" aria-label="Trusted labels">
      <h4>What the device asks for</h4>
      <TermsList
        rows={[
          { label: 'Device', value: release.credential.name, inTitle: true },
          { label: 'Profile', value: release.profile.name, inTitle: true },
          { label: 'Secret', value: release.secret.name },
        ]}
      />
    </section>
    <p className="muted">{SUMMARY_NOTE}</p>
    <SummaryControls client={client} release={release} onDecided={onDecided} onShow={onShow} />
    <ExpiryTime value={release.expiresAt} />
  </article>
);

const PendingReleaseCard = ({ client, detail, onDecided, onChanged }: { client: DecisionApi; detail: ReleaseDetailOutput; onDecided: (message: string) => void; onChanged: () => void }) => {
  const decision = useDecision(client, detail, onDecided, onChanged);
  const { release } = detail;
  const stale = decision.stale !== null;
  return (
    <article className={stale ? 'admin-card release-card release-card--stale' : 'admin-card release-card'} aria-label={releaseName(release)}>
      <CardHeading release={release} stale={decision.stale} effect={stale ? null : effectSentence(detail, decision.openLease)} />
      {stale ? <DecisionActions decision={decision} /> : null}
      <section className="decision-section" aria-label="Trusted labels">
        <h4>{stale ? "Request, with today's settings" : 'What you approve'}</h4>
        <TermsList
          rows={[
            { label: 'Device', value: release.credential.name, inTitle: true },
            { label: 'Profile', value: release.profile.name, inTitle: true },
            { label: 'Secret', value: release.secret.name },
            { label: 'Value goes into', value: targetWords(detail.profile.target) },
            { label: 'Command', value: <CommandLine detail={detail} />, wide: true },
            { label: 'Release mode', value: modeWords(detail) },
          ]}
        />
      </section>
      <DeviceArgs claim={release.claim} />
      {stale ? null : (
        <>
          <DecisionControls decision={decision} anyArguments={anyArgumentsOf(detail)} />
          <ExpiryTime value={release.expiresAt} />
          <DeviceClaims claim={release.claim} />
        </>
      )}
      <details className="technical-details">
        <summary>Technical details</summary>
        <section aria-label="Not part of the approval">
          <dl>
            <div>
              <dt>Pool</dt>
              <dd>{release.secret.pool}</dd>
            </div>
            <div>
              <dt>Secret version</dt>
              <dd>version {detail.secret.currentVersion} now; the device gets the version current when it picks the value up</dd>
            </div>
            <div>
              <dt>Requested</dt>
              <dd>{formatDate(release.createdAt)}</dd>
            </div>
            <div>
              <dt>Expires</dt>
              <dd>{formatDate(release.expiresAt)}</dd>
            </div>
          </dl>
        </section>
        <dl>
          <div>
            <dt>Binding hash</dt>
            <dd>
              <code>{release.bindingHash}</code>
            </dd>
          </div>
          <div>
            <dt>Release ID</dt>
            <dd>
              <code>{release.id}</code>
            </dd>
          </div>
        </dl>
      </details>
    </article>
  );
};

const DetailsLink = ({ navigate }: { navigate: (to: string) => void }) => (
  <a
    href={appHref('/releases')}
    onClick={(event) => {
      event.preventDefault();
      navigate('/releases');
    }}
  >
    Details
  </a>
);

const COMMAND_NOTE = 'Check the full command on its card before you approve.';

const runsCommand = (detail: ReleaseDetailOutput): boolean => detail.profile.command !== null || (detail.release.claim?.freeArgs.length ?? 0) > 0;

const commandAsk = (detail: ReleaseDetailOutput): string => {
  const head = `Asks for the secret ${detail.release.secret.name}`;
  return detail.profile.command === null ? `${head}.` : `${head} to run ${detail.profile.command.executable}.`;
};

const CommandReleaseRow = ({ client, release, ask, onDecided, navigate }: { client: DecisionApi; release: ReleasePublic; ask: string; onDecided: (message: string) => void; navigate: (to: string) => void }) => {
  const [message, setMessage] = useState<string | null>(null);
  const reject = rejectWith(client, release.id, onDecided, setMessage);
  return (
    <li className="release-row" aria-label={releaseName(release)}>
      <div className="release-row-main">
        <strong>
          {release.credential.name} · {release.profile.name}
        </strong>
        <p>
          {ask} {COMMAND_NOTE}
        </p>
      </div>
      <div className="release-row-decision">
        <ActionMessage message={message} />
        <div className="actions">
          <button
            type="button"
            className="primary"
            onClick={() => {
              navigate('/releases');
            }}
          >
            Details
          </button>
          <button type="button" className="danger" onClick={reject}>
            Reject
          </button>
        </div>
      </div>
    </li>
  );
};

const PendingReleaseRow = ({
  client,
  detail,
  onDecided,
  onChanged,
  navigate,
}: {
  client: DecisionApi;
  detail: ReleaseDetailOutput;
  onDecided: (message: string) => void;
  onChanged: () => void;
  navigate: (to: string) => void;
}) => {
  const decision = useDecision(client, detail, onDecided, onChanged);
  const { release } = detail;
  if (decision.stale === null && runsCommand(detail)) {
    return <CommandReleaseRow client={client} release={release} ask={commandAsk(detail)} onDecided={onDecided} navigate={navigate} />;
  }
  return (
    <li className={decision.stale === null ? 'release-row' : 'release-row stale'} aria-label={releaseName(release)}>
      <div className="release-row-main">
        <strong>
          {release.credential.name} · {release.profile.name}
        </strong>
        <p>{decision.stale === null ? effectSentence(detail, decision.openLease) : decision.stale}</p>
        <DetailsLink navigate={navigate} />
      </div>
      <div className="release-row-decision">
        <DecisionActions decision={decision} />
      </div>
      {decision.stale === null && decision.offeredLease !== null ? (
        <div className="release-row-lease">
          <LeaseChoice decision={decision} anyArguments={anyArgumentsOf(detail)} />
        </div>
      ) : null}
    </li>
  );
};

const SummaryReleaseRow = ({ client, release, onDecided, onShow }: { client: DecisionApi; release: ReleasePublic; onDecided: (message: string) => void; onShow: () => void }) => (
  <li className="release-row" aria-label={releaseName(release)}>
    <div className="release-row-main">
      <strong>
        {release.credential.name} · {release.profile.name}
      </strong>
      <p>
        Asks for the secret {release.secret.name}. {SUMMARY_NOTE}
      </p>
    </div>
    <div className="release-row-decision">
      <SummaryControls client={client} release={release} onDecided={onDecided} onShow={onShow} />
    </div>
  </li>
);

const ReleaseBanner = () => (
  <p className="release-banner" role="note" aria-label="Release banner">
    <span className="desktop-only">{RELEASE_BANNER}</span>
    <span className="phone-only">{RELEASE_BANNER_SHORT}</span>
  </p>
);

const pendingCount = (pending: PendingReleasesState): number => (pending.kind === 'ready' ? pending.value.length : 0);

export const PendingReleaseRows = ({
  client,
  details,
  pending,
  onDecided,
  navigate,
}: {
  client: DecisionApi;
  details: ReleaseDetails;
  pending: PendingReleasesState;
  onDecided: () => void;
  navigate: (to: string) => void;
}) => {
  const [message, setMessage] = useState<string | null>(null);
  const { releases, read, stale } = details;
  const waiting = pendingCount(pending);
  const decided = (text: string) => {
    setMessage(text);
    onDecided();
  };
  return waiting === 0 && message === null ? null : (
    <section className="release-queue" aria-label="Releases waiting for approval">
      <div className="heading-line">
        <h2>Device releases</h2>
        {waiting === 0 ? null : <HeadingCount>{queueCountText(waiting, stale)}</HeadingCount>}
      </div>
      {message === null ? null : (
        <p className="notice success decided-message" role="status">
          {message}
        </p>
      )}
      {waiting === 0 ? null : (
        <>
          <ReleaseBanner />
          <ul className="release-rows">
            {releases.map(({ release, state }) => {
              const show = () => {
                read(release.id);
              };
              if (state.kind === 'ready') {
                return <PendingReleaseRow key={release.id} client={client} detail={state.value} navigate={navigate} onChanged={show} onDecided={decided} />;
              }
              if (state.kind === 'summary') return <SummaryReleaseRow key={release.id} client={client} release={release} onDecided={decided} onShow={show} />;
              return <li key={release.id}>{state.kind === 'error' ? errorPanel(state.error) : <div className="notice loading">Loading release…</div>}</li>;
            })}
          </ul>
        </>
      )}
    </section>
  );
};

export const PendingReleases = ({
  client,
  details,
  pending,
  onDecided,
  onRefresh,
}: {
  client: DecisionApi;
  details: ReleaseDetails;
  pending: PendingReleasesState;
  onDecided: () => void;
  onRefresh: () => void;
}) => {
  const [message, setMessage] = useState<string | null>(null);
  const { releases, read, stale } = details;
  const waiting = pendingCount(pending);
  const decided = (text: string) => {
    setMessage(text);
    onDecided();
  };
  return (
    <section className="admin-section release-queue" aria-label="Releases waiting for approval">
      <div className="content-heading">
        <div className="heading-line">
          <h2>Waiting for your approval</h2>
          {pending.kind === 'ready' ? <HeadingCount>{queueCountText(waiting, stale)}</HeadingCount> : null}
        </div>
        <button type="button" className="secondary small-button" onClick={onRefresh}>
          Refresh
        </button>
      </div>
      {message === null ? null : (
        <p className="notice success decided-message" role="status">
          {message}
        </p>
      )}
      {waiting === 0 ? null : <ReleaseBanner />}
      {pending.kind === 'loading' ? <div className="notice loading">Loading releases…</div> : null}
      {pending.kind === 'error' ? errorPanel(pending.error) : null}
      {pending.kind === 'ready' && waiting === 0 ? <div className="notice empty">No device is waiting for a secret.</div> : null}
      {waiting > 0 ? (
        <div className="admin-list">
          {releases.map(({ release, state }) => {
            const show = () => {
              read(release.id);
            };
            if (state.kind === 'ready') return <PendingReleaseCard key={release.id} client={client} detail={state.value} onChanged={show} onDecided={decided} />;
            if (state.kind === 'summary') return <SummaryReleaseCard key={release.id} client={client} release={release} onDecided={decided} onShow={show} />;
            return <div key={release.id}>{state.kind === 'error' ? errorPanel(state.error) : <div className="notice loading">Loading release…</div>}</div>;
          })}
        </div>
      ) : null}
    </section>
  );
};

type FieldErrors = { fields: readonly (readonly [string, string])[]; general: string | null } | null;

const errorFor = (errors: FieldErrors, field: string): string | null => errors?.fields.find(([name]) => name === field)?.[1] ?? null;

const fieldErrorProps = (errors: FieldErrors, field: string) => ({ error: errorFor(errors, field), focusOnError: false });

const withoutFields = (errors: FieldErrors, fields: readonly string[]): FieldErrors => {
  if (errors === null) return null;
  const left = errors.fields.filter(([name]) => !fields.includes(name));
  return left.length === 0 ? null : { fields: left, general: null };
};

const errorSummary = (errors: NonNullable<FieldErrors>): string => {
  if (errors.fields.length === 0) return errors.general ?? '';
  return errors.fields.length === 1 ? 'Fix the marked field, then review again.' : `Fix the ${String(errors.fields.length)} marked fields, then review again.`;
};

const SelectWithHelp = ({
  label,
  value,
  options,
  help,
  onChange,
}: {
  label: string;
  value: string;
  options: readonly { value: string; label: string }[];
  help: string;
  onChange: (value: string) => void;
}) => {
  const id = useId();
  return (
    <div className="field">
      <label htmlFor={id}>{label}</label>
      <select
        id={id}
        aria-describedby={fieldNoteIds(id, help, null)}
        value={value}
        onChange={(event) => {
          onChange(event.currentTarget.value);
        }}
      >
        {options.map((option) => (
          <option key={option.value} value={option.value}>
            {option.label}
          </option>
        ))}
      </select>
      <FieldNotes id={id} hint={help} />
    </div>
  );
};

const TargetFields = ({ draft, update, errors }: { draft: ProfileDraft; update: (patch: Partial<ProfileDraft>) => void; errors: FieldErrors }) => (
  <fieldset className="placement-fields">
    <legend>Where the value goes</legend>
    <SelectWithHelp
      label="Target"
      value={draft.targetKind}
      options={releaseTargetKinds.map((kind) => ({ value: kind, label: releaseTargetKindLabels[kind] }))}
      help={releaseTargetKindHelp[draft.targetKind]}
      onChange={(value) => {
        update({ targetKind: releaseTargetKinds.find((kind) => kind === value) ?? 'env' });
      }}
    />
    {draft.targetKind === 'env' ? (
      <TextField
        label="Variable name"
        required
        placeholder="e.g. GH_TOKEN"
        value={draft.envName}
        {...fieldErrorProps(errors, 'envName')}
        onChange={(envName) => {
          update({ envName });
        }}
      />
    ) : null}
    {draft.targetKind === 'file' ? (
      <TextField
        label="Path variable name"
        required
        placeholder="e.g. TOKEN_FILE"
        value={draft.pathEnv}
        {...fieldErrorProps(errors, 'pathEnv')}
        onChange={(pathEnv) => {
          update({ pathEnv });
        }}
      />
    ) : null}
    {draft.targetKind === 'stdin' ? (
      <CheckboxField
        label="Trailing newline after the value"
        checked={draft.trailingNewline}
        onChange={(trailingNewline) => {
          update({ trailingNewline });
        }}
      />
    ) : null}
    {draft.targetKind === 'kubectl_exec_credential' ? (
      <TextField
        label="Credential expiry"
        required
        placeholder="e.g. 5m"
        hint="From 1m to 1h."
        value={draft.expiry}
        {...fieldErrorProps(errors, 'expiry')}
        onChange={(expiry) => {
          update({ expiry });
        }}
      />
    ) : null}
    {draft.targetKind === 'git_credential' ? (
      <>
        <TextField
          label="Git host"
          required
          placeholder="e.g. git.example.com"
          value={draft.gitHost}
          {...fieldErrorProps(errors, 'gitHost')}
          onChange={(gitHost) => {
            update({ gitHost });
          }}
        />
        <TextField
          label="Git username"
          hint="Needed only for a username-and-password secret."
          value={draft.gitUsername}
          onChange={(gitUsername) => {
            update({ gitUsername });
          }}
        />
      </>
    ) : null}
  </fieldset>
);

const extraArgumentsHelp: Readonly<Record<ProfileDraft['freeArgs'], string>> = {
  any: 'The device may add arguments after the fixed ones.',
  none: 'The command always runs with exactly the fixed arguments.',
};

const CommandFields = ({ draft, update, errors }: { draft: ProfileDraft; update: (patch: Partial<ProfileDraft>) => void; errors: FieldErrors }) => (
  <fieldset className="placement-fields command-fields">
    <legend>Command</legend>
    <TextField
      label="Executable"
      required
      placeholder="e.g. /usr/bin/gh"
      hint="The full path of the program the device may run."
      value={draft.executable}
      {...fieldErrorProps(errors, 'executable')}
      onChange={(executable) => {
        update({ executable });
      }}
    />
    <TextField
      label="Fixed arguments"
      multiline
      placeholder={draft.fixedArgsAsJson ? '["api", ""]' : 'issue\nlist'}
      hint={
        draft.fixedArgsAsJson
          ? 'A JSON array of strings, in order, because an argument is empty, blank or spans lines. They always come first.'
          : 'One argument per line, in order, e.g. issue then list. They always come first.'
      }
      value={draft.fixedArgs}
      {...fieldErrorProps(errors, 'fixedArgs')}
      onChange={(fixedArgs) => {
        update({ fixedArgs });
      }}
    />
    <SelectWithHelp
      label="Extra arguments"
      value={draft.freeArgs}
      options={[
        { value: 'none', label: 'Only fixed arguments' },
        { value: 'any', label: 'Allow extra arguments' },
      ]}
      help={extraArgumentsHelp[draft.freeArgs]}
      onChange={(value) => {
        update({ freeArgs: value === 'any' ? 'any' : 'none' });
      }}
    />
    <div className="optional-fields">
      <TextField
        label="Program fingerprint (SHA-256)"
        hint="The device runs the program only if its hash matches; get it with sha256sum <path> on the device."
        value={draft.sha256}
        {...fieldErrorProps(errors, 'sha256')}
        onChange={(sha256) => {
          update({ sha256 });
        }}
      />
      <TextField
        label="Run limit"
        placeholder="e.g. 10m"
        hint="The bridge stops the command after this long, e.g. 30s, 10m, 2h (up to 1d)."
        value={draft.maxRun}
        {...fieldErrorProps(errors, 'maxRun')}
        onChange={(maxRun) => {
          update({ maxRun });
        }}
      />
    </div>
    {draft.targetKind === 'arg' ? (
      <CheckboxField
        label="I accept that the value is visible to every local user of the device through the process list"
        checked={draft.argvAcknowledged}
        onChange={(argvAcknowledged) => {
          update({ argvAcknowledged });
        }}
      />
    ) : null}
  </fieldset>
);

const profileRows = (secret: string, target: Parameters<typeof targetWords>[0], command: CommandTerms) => [
  { label: 'Secret', value: secret },
  { label: 'Value goes into', value: targetWords(target) },
  { label: 'Command', value: commandSummary(command), wide: true },
];

type PinnedCommand = { sha256: string | null; maxRunSeconds: number | null } | null;

const reviewRows = (review: { description: string; command: PinnedCommand; creating: boolean }) => [
  ...(review.description.length === 0 ? [] : [{ label: 'Description', value: review.description, wide: true }]),
  ...(review.command === null
    ? []
    : [
        { label: 'Program fingerprint (SHA-256)', value: review.command.sha256 === null ? 'none' : <code className="fingerprint">{review.command.sha256}</code>, wide: true },
        { label: 'Run limit', value: review.command.maxRunSeconds === null ? 'none' : durationText(review.command.maxRunSeconds) },
      ]),
  ...(review.creating ? [{ label: 'Devices allowed', value: 'none yet. After you confirm, allow a device on Secrets.', wide: true }] : []),
];

interface ReviewedProfile {
  name: string;
  secret: string;
  description: string;
  config: ProfileConfig;
  warnings: ReleaseProfileWarning[];
}

type ProfileReview = ReviewedProfile & ({ kind: 'create'; input: ReleaseProfileCreateInput } | { kind: 'edit'; id: string; patch: ReleaseProfileUpdateInput });

type ProfileFormApi = Pick<ReleaseApi, 'releaseProfileCreate' | 'releaseProfileUpdate'>;

type FormFocus = { target: 'invalid' | 'review' | 'button' | 'first'; seq: number } | null;

const releaseOff = (secret: SecretPublic): boolean => secretReleaseMode(secret) === 'off';

const ProfileForm = ({
  client,
  secrets,
  profile,
  focusOnOpen,
  onSaved,
  onClose,
  navigate,
}: {
  client: ProfileFormApi;
  secrets: readonly SecretPublic[];
  profile: ReleaseProfilePublic | null;
  focusOnOpen: boolean;
  onSaved: () => void;
  onClose: () => void;
  navigate: (to: string) => void;
}) => {
  const usable = secrets.filter((secret) => secret.revokedAt === null);
  const [name, setName] = useState('');
  const [secretId, setSecretId] = useState('');
  const [draft, setDraft] = useState<ProfileDraft>(() => (profile === null ? emptyProfileDraft : profileDraftFrom(profile)));
  const [review, setReview] = useState<ProfileReview | null>(null);
  const [saved, setSaved] = useState<ReleaseProfileChangeOutput['warnings']>([]);
  const [savedProfile, setSavedProfile] = useState<{ name: string; secretId: string; devices: number } | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const [errors, setErrors] = useState<FieldErrors>(null);
  const [focus, setFocus] = useState<FormFocus>(focusOnOpen ? { target: 'first', seq: 0 } : null);
  const formRef = useRef<HTMLFormElement>(null);
  const reviewHeadingRef = useRef<HTMLHeadingElement>(null);
  const reviewButtonRef = useRef<HTMLButtonElement>(null);
  const preferred = usable.find((secret) => !releaseOff(secret)) ?? usable[0];
  const chosenSecretId = profile?.secret.id ?? (secretId.length === 0 ? (preferred?.id ?? '') : secretId);
  const secret = secrets.find((item) => item.id === chosenSecretId);
  const title = profile === null ? 'New release profile' : `Edit ${profile.name}`;
  const formId = useId();

  useEffect(() => {
    if (focus === null) return;
    if (focus.target === 'first') formRef.current?.querySelector<HTMLElement>('input, select, textarea')?.focus();
    if (focus.target === 'invalid') formRef.current?.querySelector<HTMLElement>('[aria-invalid="true"]')?.focus();
    if (focus.target === 'review') reviewHeadingRef.current?.focus();
    if (focus.target === 'button') reviewButtonRef.current?.focus();
  }, [focus]);

  const focusOn = (target: NonNullable<FormFocus>['target']) => {
    setFocus((current) => ({ target, seq: (current?.seq ?? 0) + 1 }));
  };

  const update = (patch: Partial<ProfileDraft>) => {
    setDraft((current) => ({ ...current, ...patch }));
    setReview(null);
    setErrors((current) => withoutFields(current, Object.keys(patch)));
  };

  const fail = (fields: readonly (readonly [string, string])[]) => {
    setErrors({ fields, general: null });
    setMessage(null);
    focusOn('invalid');
  };

  const reviewProfile = () => {
    setSaved([]);
    setSavedProfile(null);
    const missing = [...(profile === null && name.trim().length === 0 ? [['name', 'Enter a profile name.'] as const] : []), ...missingProfileFields(draft)];
    if (missing.length > 0) {
      fail(missing);
      return;
    }
    if (secret === undefined) return;
    const config = profileConfigFromDraft(draft, releaseValueKind(secret.placement));
    if (!config.ok) {
      if (config.field === undefined) {
        setErrors({ fields: [], general: config.message });
        setMessage(null);
        return;
      }
      fail([[config.field, config.message]]);
      return;
    }
    setErrors(null);
    const { warnings, ...fields } = config.value;
    const shown = { secret: secretLabel(secret), description: draft.description.trim(), config: config.value };
    if (profile === null) {
      const description = draft.description.trim();
      setReview({
        kind: 'create',
        name: name.trim(),
        ...shown,
        input: { name: name.trim(), secretId: secret.id, ...fields, ...(description.length === 0 ? {} : { description }) },
        warnings,
      });
    } else {
      const patch = profilePatch(profile, config.value, draft.description);
      if (!patch.ok) {
        setMessage(patch.message);
        return;
      }
      setReview({ kind: 'edit', name: profile.name, ...shown, id: profile.id, patch: patch.value, warnings: [...warnings, ...grantsAffected(profile, patch.value)] });
    }
    setMessage(null);
    focusOn('review');
  };

  const confirm = (pending: ProfileReview) => {
    setReview(null);
    setMessage('Saving profile…');
    const call = pending.kind === 'create' ? client.releaseProfileCreate(pending.input) : client.releaseProfileUpdate(pending.id, pending.patch);
    void call.then((result) => {
      if (!result.ok) {
        setErrors({ fields: [], general: actionText(result.error) });
        setMessage(null);
        return;
      }
      setSaved(result.value.warnings);
      setSavedProfile({ name: result.value.profile.name, secretId: result.value.profile.secret.id, devices: activeGrants(result.value.profile).length });
      setMessage(null);
      if (pending.kind === 'create') {
        setName('');
        setDraft(emptyProfileDraft);
      }
      onSaved();
    });
  };

  return (
    <form
      ref={formRef}
      className="credential-form profile-form"
      aria-label={profile === null ? 'Create release profile' : title}
      onSubmit={(event) => {
        event.preventDefault();
        reviewProfile();
      }}
    >
      <h3>{title}</h3>
      <fieldset className="plain-fieldset">
        {profile === null ? (
          <>
            <TextField
              label="Profile name"
              required
              placeholder="e.g. gh-issues"
              value={name}
              {...fieldErrorProps(errors, 'name')}
              onChange={(next) => {
                setName(next);
                setReview(null);
                setErrors((current) => withoutFields(current, ['name']));
              }}
            />
            <div className="field">
              <label htmlFor={`${formId}-secret`}>Secret</label>
              <select
                id={`${formId}-secret`}
                value={chosenSecretId}
                onChange={(event) => {
                  setSecretId(event.currentTarget.value);
                  setReview(null);
                }}
              >
                {usable.map((item) => (
                  <option key={item.id} value={item.id}>
                    {secretLabel(item)}
                    {releaseOff(item) ? ' (release off — enable on Secrets)' : ''}
                  </option>
                ))}
              </select>
            </div>
          </>
        ) : null}
        <TextField
          label="Description"
          value={draft.description}
          onChange={(description) => {
            update({ description });
          }}
        />
        <TargetFields draft={draft} update={update} errors={errors} />
        {releaseTargetStartsChild({ kind: draft.targetKind }) ? <CommandFields draft={draft} update={update} errors={errors} /> : null}
        {errors === null ? null : (
          <p className="inline-error" role="alert">
            {errorSummary(errors)}
          </p>
        )}
        {message === null ? null : (
          <p className="action-message" aria-live="polite">
            {message}
          </p>
        )}
        {savedProfile === null ? null : (
          <p className="notice success saved-profile" role="status">
            Profile {savedProfile.name} saved.
            {savedProfile.devices > 0 ? null : (
              <>
                {' '}
                Next:{' '}
                <a
                  href={appHref(secretReleaseHref(savedProfile.secretId))}
                  onClick={(event) => {
                    event.preventDefault();
                    navigate(secretReleaseHref(savedProfile.secretId));
                  }}
                >
                  allow a device on Secrets
                </a>
                .
              </>
            )}
          </p>
        )}
        {review === null ? (
          <div className="actions">
            <button ref={reviewButtonRef} type="submit" className="primary">
              Review profile
            </button>
            <button type="button" className="secondary" onClick={onClose}>
              Cancel
            </button>
          </div>
        ) : (
          <>
            <section className="decision-section profile-summary" aria-label="Profile to confirm">
              <h4 ref={reviewHeadingRef} tabIndex={-1} className="review-heading">
                Review {review.name} ({review.secret})
              </h4>
              <TermsList
                rows={[
                  ...profileRows(review.secret, review.config.target, review.config.command),
                  ...reviewRows({ description: review.description, command: review.config.command, creating: review.kind === 'create' }),
                ]}
              />
            </section>
            {review.warnings.length === 0 ? <p className="muted">Nothing to warn about in this profile.</p> : null}
            <WarningList warnings={review.warnings} label="Warnings before you confirm" />
            <div className="actions">
              <button
                type="button"
                className="primary"
                onClick={() => {
                  confirm(review);
                }}
              >
                Confirm profile
              </button>
              <button
                type="button"
                className="secondary"
                onClick={() => {
                  setReview(null);
                  setMessage(null);
                  focusOn('button');
                }}
              >
                Back to editing
              </button>
            </div>
          </>
        )}
      </fieldset>
      <WarningList warnings={saved} label="Saved with warnings" />
    </form>
  );
};

const grantAccessText = (grant: ReleaseProfilePublic['grants'][number]): string => {
  if (grant.leaseLive && grant.leaseUntil !== null) return `can get it without asking until ${formatTime(grant.leaseUntil)}`;
  if (grant.mode === 'lease' && grant.leaseSeconds !== null) return `can get it without asking for ${durationText(grant.leaseSeconds)} after you approve`;
  return 'asks you every time';
};

const grantText = (grant: ReleaseProfilePublic['grants'][number]): string => `${grant.credential}: ${grantAccessText(grant)}, up to ${String(grant.releasesPerDay)} releases a day`;

const ProfileCard = ({
  client,
  profile,
  secrets,
  onSaved,
  navigate,
}: {
  client: ProfileFormApi;
  profile: ReleaseProfilePublic;
  secrets: readonly SecretPublic[];
  onSaved: () => void;
  navigate: (to: string) => void;
}) => {
  const [editing, setEditing] = useState(false);
  const [returnFocus, setReturnFocus] = useState(false);
  const editRef = useRef<HTMLButtonElement>(null);
  const grants = activeGrants(profile);
  const releaseSettings = secretReleaseHref(profile.secret.id);

  useEffect(() => {
    if (returnFocus && !editing) editRef.current?.focus();
  }, [returnFocus, editing]);

  return (
    <article className="admin-card" aria-label={`Profile ${profile.name}`}>
      <header>
        <div>
          <h3>{profile.name}</h3>
          {profile.description.length === 0 ? null : <p className="muted">{profile.description}</p>}
        </div>
      </header>
      <TermsList
        rows={[
          {
            label: 'Devices allowed',
            wide: true,
            value:
              grants.length === 0 ? (
                'none yet'
              ) : (
                <ul className="plain-list" aria-label={`Devices allowed for ${profile.name}`}>
                  {grants.map((grant) => (
                    <li key={grant.credentialId}>{grantText(grant)}</li>
                  ))}
                </ul>
              ),
          },
          ...profileRows(secretLabel(profile.secret), profile.target, profile.command),
        ]}
      />
      {editing ? (
        <ProfileForm
          client={client}
          secrets={secrets}
          profile={profile}
          focusOnOpen
          navigate={navigate}
          onSaved={onSaved}
          onClose={() => {
            setEditing(false);
            setReturnFocus(true);
          }}
        />
      ) : (
        <div className="actions">
          <button
            ref={editRef}
            type="button"
            className="secondary"
            onClick={() => {
              setEditing(true);
              setReturnFocus(false);
            }}
          >
            Edit profile
          </button>
          <a
            className="devices-link"
            href={appHref(releaseSettings)}
            onClick={(event) => {
              event.preventDefault();
              navigate(releaseSettings);
            }}
          >
            {grants.length === 0 ? 'Allow a device on Secrets' : 'Manage devices on Secrets'}
          </a>
        </div>
      )}
    </article>
  );
};

interface ProfilesData {
  profiles: ReleaseProfilePublic[];
  secrets: SecretPublic[];
}

const AddSecretFirst = ({ navigate }: { navigate: (to: string) => void }) => (
  <div className="notice empty">
    Add a secret first: a release profile hands out exactly one secret.{' '}
    <a
      href={appHref('/secrets')}
      onClick={(event) => {
        event.preventDefault();
        navigate('/secrets');
      }}
    >
      Go to Secrets
    </a>
  </div>
);

export const ReleasesPage = ({
  client,
  details,
  pending,
  onDecided,
  onRefresh,
  navigate,
}: {
  client: ReleasesApi;
  details: ReleaseDetails;
  pending: PendingReleasesState;
  onDecided: () => void;
  onRefresh: () => void;
  navigate: (to: string) => void;
}) => {
  const [state, setState] = useState<LoadState<ProfilesData>>({ kind: 'loading' });
  const [formOpen, setFormOpen] = useState<boolean | null>(null);
  const [returnFocus, setReturnFocus] = useState(false);
  const newProfileRef = useRef<HTMLButtonElement>(null);

  const load = useCallback(
    (signal?: AbortSignal) =>
      Promise.all([client.releaseProfilesList(signal), client.secretsList(signal)]).then(([profiles, secrets]) => {
        if (signal?.aborted === true) return;
        if (!profiles.ok) {
          setState({ kind: 'error', error: profiles.error });
          return;
        }
        if (!secrets.ok) {
          setState({ kind: 'error', error: secrets.error });
          return;
        }
        setState({ kind: 'ready', value: { profiles: profiles.value, secrets: secrets.value } });
      }),
    [client],
  );

  useEffect(() => {
    const controller = new AbortController();
    void load(controller.signal);
    return () => {
      controller.abort();
    };
  }, [load]);

  useEffect(() => {
    if (returnFocus && formOpen === false) newProfileRef.current?.focus();
  }, [returnFocus, formOpen]);

  const decided = useCallback(() => {
    onDecided();
    void load();
  }, [load, onDecided]);

  const noSecret = state.kind === 'ready' && !state.value.secrets.some((secret) => secret.revokedAt === null);
  const showForm = state.kind === 'ready' && !noSecret && (formOpen ?? state.value.profiles.length === 0);

  return (
    <section className="content admin-page releases-page">
      <div className="detail-heading">
        <div className="releases-title">
          <h1>Releases</h1>
          <p className="muted page-intro">A release gives one secret value to one device for one command. No page of this app ever shows a value.</p>
          {state.kind === 'ready' && state.value.profiles.length > 0 ? (
            <p className="jump-link">
              <a href="#profiles">Release profiles ({state.value.profiles.length}) ↓</a>
            </p>
          ) : null}
        </div>
      </div>
      <PendingReleases client={client} details={details} pending={pending} onDecided={decided} onRefresh={onRefresh} />
      <section className="admin-section" aria-label="Release profiles" id="profiles">
        <div className="content-heading">
          <div className="heading-line">
            <h2>Release profiles</h2>
            {state.kind === 'ready' ? <HeadingCount>{countText(state.value.profiles.length, 'profile', 'profiles')}</HeadingCount> : null}
          </div>
          {state.kind !== 'ready' || noSecret || showForm ? null : (
            <button
              ref={newProfileRef}
              type="button"
              className="primary"
              onClick={() => {
                setFormOpen(true);
                setReturnFocus(false);
              }}
            >
              New release profile
            </button>
          )}
        </div>
        {state.kind === 'loading' ? <div className="notice loading">Loading profiles…</div> : null}
        {state.kind === 'error' ? errorPanel(state.error) : null}
        {state.kind === 'ready' ? (
          <>
            {noSecret ? <AddSecretFirst navigate={navigate} /> : null}
            {!noSecret && state.value.profiles.length === 0 ? (
              <div className="notice empty">
                No release profile exists yet. A profile names one secret, the command a device may run with it and how the value reaches that command.
              </div>
            ) : null}
            {showForm ? (
              <ProfileForm
                client={client}
                secrets={state.value.secrets}
                profile={null}
                navigate={navigate}
                focusOnOpen={formOpen === true}
                onSaved={() => {
                  setFormOpen(true);
                  void load();
                }}
                onClose={() => {
                  setFormOpen(false);
                  setReturnFocus(true);
                }}
              />
            ) : null}
            <div className="admin-list">
              {state.value.profiles.map((profile) => (
                <ProfileCard
                  key={profile.id}
                  client={client}
                  profile={profile}
                  secrets={state.value.secrets}
                  onSaved={() => {
                    void load();
                  }}
                  navigate={navigate}
                />
              ))}
            </div>
          </>
        ) : null}
      </section>
    </section>
  );
};
