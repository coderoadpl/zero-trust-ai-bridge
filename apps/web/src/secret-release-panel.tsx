import { Fragment, useCallback, useEffect, useId, useRef, useState } from 'react';

import type { ReleaseProfilePublic, ReleasePublic, SecretCreateOutput, SecretPublic, SecretUpdateInput } from '#core/contract/index.js';
import { secretReleaseMode, SecretReleaseModeSchema, type AppError, type Result, type SecretReleaseMode } from '#core/domain/index.js';

import { appHref } from './paths.js';
import { activeGrants, decidedByText, durationText, durationWords, grantModeText, releaseStatusText, targetWords, type ReleaseApi } from './release-form.js';
import {
  actionText,
  copyOutcomeText,
  copyText,
  countText,
  errorPanel,
  formatDate,
  formatTime,
  relativeTime,
  SuccessNotice,
  useNow,
  warningText,
} from './shared.js';

export type SecretReleaseApi = Pick<ReleaseApi, 'releaseProfilesList' | 'releasesList' | 'releaseGrantEndLease' | 'releaseGrantPut'> & {
  secretUpdate: (id: string, input: SecretUpdateInput, signal?: AbortSignal) => Promise<Result<SecretCreateOutput, AppError>>;
};

type LoadState<T> = { kind: 'loading' } | { kind: 'ready'; value: T } | { kind: 'error'; error: AppError };

type Grant = ReleaseProfilePublic['grants'][number];

interface SecretReleaseData {
  profiles: ReleaseProfilePublic[];
  releases: ReleasePublic[];
}

const RECENT_RELEASES = 20;

const COPIES_STAY = 'Devices granted this secret can read its value. Revoking it here does not revoke copies; revoke at the provider.';

const modeRank: Readonly<Record<SecretReleaseMode, number>> = { off: 0, approval: 1, lease: 2 };

const modeLabels: Readonly<Record<SecretReleaseMode, string>> = {
  off: 'Off',
  approval: 'Ask every time',
  lease: 'Lease',
};

const modeEffects: Readonly<Record<SecretReleaseMode, string>> = {
  off: 'No device can get this value, even with a profile and access.',
  approval: 'A device you gave access asks you each time it needs the value.',
  lease: 'One approval opens a time window for devices set to use a lease; they fetch again without asking until it ends. Devices set to ask still ask each time.',
};

const savedTitles: Readonly<Record<SecretReleaseMode, string>> = {
  off: 'Release is off: no device can get this value.',
  approval: 'Saved: devices ask you every time.',
  lease: 'Lease is on.',
};

const leaseLengths: readonly (readonly [number, string])[] = [
  [900, '15 min'],
  [3600, '1 h'],
  [14_400, '4 h'],
  [28_800, '8 h'],
  [86_400, '1 day'],
];

const defaultLeaseSeconds = 3600;

const secretTitle = (secret: SecretPublic): string => `${secret.pool}/${secret.name}`;

const shellSafe = /^[A-Za-z0-9._@%+=:,/-]+$/u;

const shellArg = (value: string): string => (shellSafe.test(value) ? value : `'${value.replaceAll("'", `'\\''`)}'`);

const leaseGrantCommand = (profile: ReleaseProfilePublic, grant: Grant, seconds: number): readonly string[] =>
  ['ztab', 'release', 'grant', profile.name, '--cred', grant.credential, '--mode', 'lease', '--lease', durationText(seconds), '--per-day', String(grant.releasesPerDay)].map(shellArg);

const LeaseCommand = ({ profile, grant, seconds }: { profile: ReleaseProfilePublic; grant: Grant; seconds: number }) => {
  const [copied, setCopied] = useState<string | null>(null);
  const args = leaseGrantCommand(profile, grant, seconds);
  return (
    <>
      <span className="command-copy">
        <code className="command-line command-block">
          {args.map((arg, index) => (
            <Fragment key={`${String(index)}-${arg}`}>
              {index === 0 ? null : ' '}
              <span className="nowrap-token">{arg}</span>
            </Fragment>
          ))}
        </code>
        <button
          type="button"
          className="secondary copy-command"
          aria-label={`Copy the command for ${grant.credential}`}
          onClick={() => {
            void copyText(args.join(' ')).then((outcome) => {
              setCopied(copyOutcomeText(outcome, 'Copied the command', 'command'));
            });
          }}
        >
          Copy
        </button>
      </span>
      {copied === null ? null : (
        <span className="action-message copy-feedback" aria-live="polite">
          {copied}
        </span>
      )}
    </>
  );
};

const LeaseGrantAction = ({ client, profile, grant, onGranted }: { client: SecretReleaseApi; profile: ReleaseProfilePublic; grant: Grant; onGranted: (message: string) => void }) => {
  const [seconds, setSeconds] = useState(defaultLeaseSeconds);
  const [message, setMessage] = useState<string | null>(null);
  const id = useId();
  const grantLease = () => {
    setMessage('Saving…');
    void client.releaseGrantPut(profile.id, grant.credentialId, { mode: 'lease', leaseSeconds: seconds, releasesPerDay: grant.releasesPerDay }).then((result) => {
      if (!result.ok) {
        setMessage(actionText(result.error));
        return;
      }
      setMessage(null);
      onGranted(`${grant.credential} now uses a lease of ${durationWords(seconds)} on ${profile.name}.`);
    });
  };
  return (
    <span className="lease-grant">
      <span className="lease-grant-controls">
        <label htmlFor={`${id}-length`}>Lease length</label>
        <select
          id={`${id}-length`}
          value={seconds}
          onChange={(event) => {
            setSeconds(Number(event.currentTarget.value));
          }}
        >
          {leaseLengths.map(([length, words]) => (
            <option key={length} value={length}>
              {words}
            </option>
          ))}
        </select>
        <button type="button" className="secondary" onClick={grantLease}>
          Let {grant.credential} use the lease ({durationWords(seconds)}, up to {grant.releasesPerDay}/day)
        </button>
      </span>
      {message === null ? null : (
        <span className="action-message" aria-live="polite">
          {message}
        </span>
      )}
      <details className="lease-terminal">
        <summary>Or from a terminal</summary>
        <LeaseCommand profile={profile} grant={grant} seconds={seconds} />
      </details>
    </span>
  );
};

const deviceEffect = (mode: SecretReleaseMode, profile: ReleaseProfilePublic, grant: Grant): string => {
  const who = `${grant.credential} (${profile.name})`;
  if (mode === 'off') return `${who}: can no longer get the value${grant.leaseLive ? '; its live lease ends now' : ''}.`;
  if (mode === 'approval') return `${who}: asks you every time${grant.leaseLive ? '; its live lease ends now' : ''}.`;
  return grant.mode === 'lease' ? `${who}: one approval can open a ${grantModeText(grant)}.` : `${who}: still asks every time; after you confirm, you can let it use the lease.`;
};

interface AskingDevice {
  key: string;
  profile: ReleaseProfilePublic;
  grant: Grant;
}

const deviceKey = (profile: ReleaseProfilePublic, grant: Grant): string => `${profile.id} ${grant.credentialId}`;

const askingDevices = (profiles: readonly ReleaseProfilePublic[]): AskingDevice[] =>
  profiles.flatMap((profile) =>
    activeGrants(profile)
      .filter((grant) => grant.mode !== 'lease')
      .map((grant) => ({ key: deviceKey(profile, grant), profile, grant })),
  );

const DecideLink = ({ navigate }: { navigate: (to: string) => void }) => (
  <a
    className="decide-link"
    href={appHref('/releases')}
    onClick={(event) => {
      event.preventDefault();
      navigate('/releases');
    }}
  >
    Decide in Releases
  </a>
);

const LeaseOffer = ({ client, devices, onGranted }: { client: SecretReleaseApi; devices: readonly AskingDevice[]; onGranted: (message: string) => void }) => (
  <section className="review-block next-step" aria-label="Let it use the lease">
    <h4>Let it use the lease:</h4>
    <ul>
      {devices.map((device) => (
        <li key={device.key}>
          {device.grant.credential} ({device.profile.name})
          <LeaseGrantAction client={client} profile={device.profile} grant={device.grant} onGranted={onGranted} />
        </li>
      ))}
    </ul>
  </section>
);

const ReleaseModeEditor = ({
  client,
  secret,
  profiles,
  savedMode,
  onSaved,
  onChanged,
  onGranted,
}: {
  client: SecretReleaseApi;
  secret: SecretPublic;
  profiles: readonly ReleaseProfilePublic[];
  savedMode: SecretReleaseMode | null;
  onSaved: (mode: SecretReleaseMode | null) => void;
  onChanged: (secret: SecretPublic) => void;
  onGranted: (message: string) => void;
}) => {
  const current = secretReleaseMode(secret);
  const [mode, setMode] = useState<SecretReleaseMode>(current);
  const [review, setReview] = useState<readonly string[] | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const asking = savedMode === 'lease' ? askingDevices(profiles) : [];
  const leasing = profiles.flatMap(activeGrants).filter((grant) => grant.mode === 'lease').length;
  const [focusTarget, setFocusTarget] = useState<'review' | 'button' | 'saved' | null>(null);
  const reviewHeadingRef = useRef<HTMLHeadingElement>(null);
  const reviewButtonRef = useRef<HTMLButtonElement>(null);
  const savedRef = useRef<HTMLElement>(null);
  const id = useId();

  useEffect(() => {
    if (focusTarget === 'review') reviewHeadingRef.current?.focus();
    if (focusTarget === 'button') reviewButtonRef.current?.focus();
    if (focusTarget === 'saved') savedRef.current?.focus();
  }, [focusTarget, review, savedMode, asking.length, leasing]);
  const devices = profiles.flatMap((profile) =>
    activeGrants(profile).map((grant) => ({
      key: deviceKey(profile, grant),
      line: deviceEffect(mode, profile, grant),
    })),
  );

  const reviewMode = () => {
    setMessage('Checking the change…');
    void client.secretUpdate(secret.id, { releaseMode: mode, dryRun: true }).then((result) => {
      if (!result.ok) {
        setMessage(actionText(result.error));
        return;
      }
      setReview(result.value.warnings.map(warningText));
      setMessage(null);
      setFocusTarget('review');
    });
  };

  const confirm = () => {
    setReview(null);
    setMessage('Saving release mode…');
    void client.secretUpdate(secret.id, { releaseMode: mode }).then((result) => {
      if (!result.ok) {
        setMessage(actionText(result.error));
        return;
      }
      setMessage(null);
      onSaved(secretReleaseMode(result.value.secret));
      setFocusTarget('saved');
      onChanged(result.value.secret);
    });
  };

  return (
    <form
      className="credential-form"
      aria-label={`Release mode of ${secretTitle(secret)}`}
      onSubmit={(event) => {
        event.preventDefault();
        reviewMode();
      }}
    >
      <fieldset className="mode-choices">
        <legend>Release mode</legend>
        {SecretReleaseModeSchema.options.map((option) => (
          <label key={option} className="mode-choice">
            <input
              type="radio"
              name={id}
              value={option}
              checked={mode === option}
              aria-describedby={`${id}-${option}`}
              onChange={() => {
                setMode(option);
                setReview(null);
                setMessage(null);
                onSaved(null);
              }}
            />
            <span>
              <span>
                <strong>{modeLabels[option]}</strong>
                {option === current ? <span className="mode-current"> (current)</span> : null}
              </span>
              <span className="field-hint" id={`${id}-${option}`}>
                {modeEffects[option]}
              </span>
            </span>
          </label>
        ))}
      </fieldset>
      {message === null ? null : (
        <p className="action-message" aria-live="polite">
          {message}
        </p>
      )}
      {savedMode === null ? null : savedMode === 'lease' && asking.length > 0 && leasing === 0 ? (
        <section ref={savedRef} className="notice stale lease-saved" tabIndex={-1} aria-label="Lease allowed" aria-live="polite">
          <p className="lease-saved-title">
            Lease allowed for this secret. {countText(asking.length, 'device still asks', 'devices still ask')} every time.
          </p>
          <LeaseOffer client={client} devices={asking} onGranted={onGranted} />
        </section>
      ) : (
        <SuccessNotice ref={savedRef} title={savedTitles[savedMode]}>
          {asking.length === 0 ? null : <LeaseOffer client={client} devices={asking} onGranted={onGranted} />}
        </SuccessNotice>
      )}
      {review === null ? (
        mode === current ? null : (
          <div className="actions">
            <button ref={reviewButtonRef} type="submit" className="primary" disabled={secret.revokedAt !== null}>
              Review release mode
            </button>
          </div>
        )
      ) : (
        <section className="confirm-notice review-block" aria-label="Before you confirm the release mode">
          <h4 ref={reviewHeadingRef} tabIndex={-1}>
            What changes
          </h4>
          <ul>
            {devices.length === 0 ? <li>No device holds a grant for this secret yet.</li> : devices.map((device) => <li key={device.key}>{device.line}</li>)}
            {modeRank[mode] < modeRank[current] ? <li>Lowering the mode ends the leases of this secret and refuses the releases it no longer admits.</li> : null}
            {review.map((line) => (
              <li key={line}>{line}</li>
            ))}
          </ul>
          {mode === 'off' ? null : <p>{COPIES_STAY}</p>}
          <div className="actions">
            <button type="button" className="primary" onClick={confirm}>
              Confirm release mode
            </button>
            <button
              type="button"
              className="secondary"
              onClick={() => {
                setReview(null);
                setMessage(null);
                setFocusTarget('button');
              }}
            >
              Cancel
            </button>
          </div>
        </section>
      )}
    </form>
  );
};

const profileLine = (profile: ReleaseProfilePublic): string => {
  const destination = profile.target.kind === 'env' ? `$${profile.target.name}` : targetWords(profile.target);
  return profile.command === null ? `${profile.name} hands the value over as ${destination}` : `${profile.name} runs ${profile.command.executable} with the value in ${destination}`;
};

const ProfileGrants = ({
  client,
  profile,
  leaseAllowed,
  offeredAbove,
  onEndLease,
  onGranted,
}: {
  client: SecretReleaseApi;
  profile: ReleaseProfilePublic;
  leaseAllowed: boolean;
  offeredAbove: ReadonlySet<string>;
  onEndLease: (grant: Grant) => void;
  onGranted: (message: string) => void;
}) => {
  const grants = activeGrants(profile);
  return (
    <div className="profile-grants" role="group" aria-label={`Profile ${profile.name}`}>
      <p className="profile-line">{profileLine(profile)}</p>
      {grants.length === 0 ? (
        <p className="muted">No device holds a grant for this profile.</p>
      ) : (
        <div className="session-table grant-table" role="table" aria-label={`Grants of ${profile.name}`}>
          <div role="row">
            <span role="columnheader">Device</span>
            <span role="columnheader">Access</span>
            <span role="columnheader">Max per day</span>
            <span role="columnheader">Lease</span>
          </div>
          {grants.map((grant) => (
            <div role="row" key={grant.credentialId}>
              <span role="cell" className="grant-device">
                {grant.credential}
              </span>
              <span role="cell">
                <span className="phone-only">Access: </span>
                {grant.mode === 'lease' ? grantModeText(grant) : 'asks you'}
              </span>
              <span role="cell">
                <span className="phone-only">Max </span>
                {grant.releasesPerDay}
                <span className="phone-only">/day</span>
              </span>
              <span role="cell" className="lease-cell">
                <span className="phone-only">Lease: </span>
                {grant.leaseLive && grant.leaseUntil !== null ? (
                  <>
                    <span className="status-pill status-approved">Lease active</span> until {formatTime(grant.leaseUntil)}
                    <button
                      type="button"
                      className="secondary lease-end"
                      onClick={() => {
                        onEndLease(grant);
                      }}
                    >
                      End lease
                    </button>
                  </>
                ) : grant.mode === 'lease' ? (
                  'no live lease'
                ) : (
                  '—'
                )}
              </span>
              {grant.mode === 'lease' || !leaseAllowed || offeredAbove.has(deviceKey(profile, grant)) ? null : (
                <span role="cell" className="grant-action">
                  <LeaseGrantAction client={client} profile={profile} grant={grant} onGranted={onGranted} />
                </span>
              )}
            </div>
          ))}
        </div>
      )}
    </div>
  );
};

const releaseStatusClass = (status: ReleasePublic['status']): string => {
  if (status === 'pending') return 'status-pill status-pending';
  if (status === 'approved') return 'status-pill status-approved';
  if (status === 'collected') return 'status-pill status-collected';
  return 'status-pill status-ended';
};

const DecidedBy = ({ release, navigate }: { release: ReleasePublic; navigate: (to: string) => void }) => (
  <span role="cell" className="history-who">
    {release.status === 'pending' ? <DecideLink navigate={navigate} /> : decidedByText(release)}
  </span>
);

const HistoryTime = ({ value, nowMs }: { value: string; nowMs: number }) => (
  <time dateTime={value} title={formatDate(value)}>
    {Date.parse(value) > nowMs ? 'just now' : relativeTime(value, nowMs)}
  </time>
);

const RecentReleases = ({ releases, navigate }: { releases: readonly ReleasePublic[]; navigate: (to: string) => void }) => {
  const nowMs = useNow(60_000);
  return releases.length === 0 ? (
    <p className="muted">No device has asked for this secret yet.</p>
  ) : (
    <div className="session-table release-history" role="table" aria-label="Recent requests">
      <div role="row">
        <span role="columnheader">Requested</span>
        <span role="columnheader">Device · profile</span>
        <span role="columnheader">Version</span>
        <span role="columnheader">Status</span>
        <span role="columnheader">Decided by</span>
      </div>
      {releases.map((release) => (
        <div role="row" key={release.id}>
          <div className="history-line">
            <span role="cell" className="history-time">
              <HistoryTime value={release.createdAt} nowMs={nowMs} />
            </span>
            <span role="cell" className="history-device">
              <span className="nowrap-token">
                {release.credential.name}
                {'\u00a0'}·
              </span>{' '}
              {release.profile.name}
            </span>
            <span role="cell" className={release.secretVersion === null ? 'history-version history-version--none' : 'history-version'}>
              {release.secretVersion === null ? '—' : `v${String(release.secretVersion)}`}
            </span>
          </div>
          <div className="history-line">
            <span role="cell" className="history-status">
              <span className={releaseStatusClass(release.status)}>{releaseStatusText[release.status]}</span>
            </span>
            <DecidedBy release={release} navigate={navigate} />
          </div>
        </div>
      ))}
    </div>
  );
};

const loadSecretRelease = async (client: SecretReleaseApi, secretId: string, signal?: AbortSignal): Promise<LoadState<SecretReleaseData>> => {
  const listed = await client.releaseProfilesList(signal);
  if (!listed.ok) return { kind: 'error', error: listed.error };
  const profiles = listed.value.filter((profile) => profile.secret.id === secretId);
  const releases: ReleasePublic[] = [];
  for (const result of await Promise.all(profiles.map((profile) => client.releasesList({ profile: profile.id }, signal)))) {
    if (!result.ok) return { kind: 'error', error: result.error };
    releases.push(...result.value);
  }
  releases.sort((left, right) => Date.parse(right.createdAt) - Date.parse(left.createdAt));
  return { kind: 'ready', value: { profiles, releases: releases.slice(0, RECENT_RELEASES) } };
};

export const SecretReleasePanel = ({
  client,
  secret,
  onChanged,
  onLeasesChanged,
  navigate,
}: {
  client: SecretReleaseApi;
  secret: SecretPublic;
  onChanged: (secret: SecretPublic) => void;
  onLeasesChanged?: () => void;
  navigate: (to: string) => void;
}) => {
  const [state, setState] = useState<LoadState<SecretReleaseData>>({ kind: 'loading' });
  const [message, setMessage] = useState<string | null>(null);
  const [savedMode, setSavedMode] = useState<SecretReleaseMode | null>(null);
  const mode = secretReleaseMode(secret);

  const load = useCallback(
    (signal?: AbortSignal) =>
      loadSecretRelease(client, secret.id, signal).then((next) => {
        if (signal?.aborted !== true) setState(next);
      }),
    [client, secret.id],
  );

  useEffect(() => {
    const controller = new AbortController();
    void load(controller.signal);
    return () => {
      controller.abort();
    };
  }, [load, mode, secret.currentVersion, secret.revokedAt]);

  const granted = useCallback(
    (text: string) => {
      setMessage(text);
      void load();
      onLeasesChanged?.();
    },
    [load, onLeasesChanged],
  );
  const profiles = state.kind === 'ready' ? state.value.profiles : [];
  const offeredAbove = new Set(savedMode === 'lease' ? askingDevices(profiles).map((device) => device.key) : []);

  const endLease = (profile: ReleaseProfilePublic, grant: Grant) => {
    setMessage('Ending lease…');
    void client.releaseGrantEndLease(profile.id, grant.credentialId).then((result) => {
      if (!result.ok) {
        setMessage(actionText(result.error));
        return;
      }
      setMessage(`Lease of ${grant.credential} on ${profile.name} ended.`);
      void load();
      onLeasesChanged?.();
    });
  };

  return (
    <section className="secret-release" aria-label={`Release of ${secretTitle(secret)}`}>
      <ReleaseModeEditor
        client={client}
        secret={secret}
        profiles={profiles}
        savedMode={savedMode}
        onSaved={setSavedMode}
        onChanged={onChanged}
        onGranted={granted}
      />
      {message === null ? null : (
        <p className="action-message" aria-live="polite">
          {message}
        </p>
      )}
      {state.kind === 'loading' ? <div className="notice loading">Loading profiles and releases…</div> : null}
      {state.kind === 'error' ? errorPanel(state.error) : null}
      {state.kind === 'ready' ? (
        <>
          <h4 className="section-heading">Profiles and devices</h4>
          {state.value.profiles.length === 0 ? <p className="muted">No release profile uses this secret. Create one on the Releases page.</p> : null}
          {state.value.profiles.map((profile) => (
            <ProfileGrants
              key={profile.id}
              client={client}
              profile={profile}
              leaseAllowed={mode === 'lease'}
              offeredAbove={offeredAbove}
              onGranted={granted}
              onEndLease={(grant) => {
                endLease(profile, grant);
              }}
            />
          ))}
          <h4 className="section-heading">Recent requests</h4>
          <RecentReleases releases={state.value.releases} navigate={navigate} />
        </>
      ) : null}
    </section>
  );
};
