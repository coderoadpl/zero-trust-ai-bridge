import { createContext, useCallback, useContext, useEffect, useState, type ReactNode } from 'react';

import { appHref } from './paths.js';
import { formatDate, remainingText, useNow, type SessionCheck } from './shared.js';

export type NavKey = 'requests' | 'calls' | 'admin' | 'secrets' | 'releases' | null;

const warningWindowMs = 5 * 60_000;

const navItems: readonly { key: Exclude<NavKey, null>; path: string; label: string; inMenuOnPhone: boolean }[] = [
  { key: 'requests', path: '/projects', label: 'Requests', inMenuOnPhone: false },
  { key: 'calls', path: '/calls', label: 'Call log', inMenuOnPhone: true },
  { key: 'admin', path: '/admin', label: 'Credentials', inMenuOnPhone: true },
  { key: 'secrets', path: '/secrets', label: 'Secrets', inMenuOnPhone: true },
  { key: 'releases', path: '/releases', label: 'Releases', inMenuOnPhone: false },
];

const menuItems = navItems.filter((item) => item.inMenuOnPhone);

const countdownText = (endsAt: string, nowMs: number): string => `You'll be signed out in ${remainingText(endsAt, nowMs)} because of inactivity.`;

const cappedText = (endsAt: string, nowMs: number): string => `Your session hits its time limit in ${remainingText(endsAt, nowMs)}. Sign in again to keep working.`;

const failedText = "Can't reach the bridge to confirm you're still signed in.";

const announcedMinutes = [1, 2, 5] as const;

const announcement = (remainingMs: number): string => {
  const minutes = announcedMinutes.find((limit) => remainingMs <= limit * 60_000) ?? 5;
  return `You'll be signed out within ${String(minutes)} min because of inactivity.`;
};

type BannerState = 'countdown' | 'checking' | 'failed';

type SessionClock = { endsAt: string; state: BannerState; text: string };

const SessionClockContext = createContext<SessionClock | null>(null);

export const useSessionClock = (): SessionClock | null => useContext(SessionClockContext);

const clockText = (endsAt: string, nowMs: number, state: BannerState): string => {
  if (state === 'checking') return 'checking…';
  if (state === 'failed') return 'unconfirmed';
  return `ends in ${remainingText(endsAt, nowMs)}`;
};

const statusText = (state: BannerState, remainingMs: number): string => {
  if (state === 'checking') return 'Checking your session…';
  if (state === 'failed') return failedText;
  return announcement(remainingMs);
};

type Staying = 'idle' | 'extending' | 'capped';

const SessionBanner = ({
  expiresAt,
  nowMs,
  state,
  retrying,
  staying,
  onRetry,
  onStay,
  onSignInAgain,
}: {
  expiresAt: string;
  nowMs: number;
  state: BannerState;
  retrying: boolean;
  staying: Staying;
  onRetry: () => void;
  onStay: () => void;
  onSignInAgain: () => void;
}) => {
  const remaining = Date.parse(expiresAt) - nowMs;
  if (remaining > warningWindowMs) return null;
  const capped = staying === 'capped' && state === 'countdown';
  const shown = capped ? cappedText(expiresAt, nowMs) : state === 'countdown' ? countdownText(expiresAt, nowMs) : statusText(state, remaining);
  return (
    <div className="session-banner">
      <div className="session-banner-inner">
        <p aria-hidden="true">{shown}</p>
        <p className="visually-hidden" role="status" aria-live="polite">
          {capped ? cappedText(expiresAt, nowMs) : statusText(state, remaining)}
        </p>
        {state === 'countdown' && !capped ? (
          <button
            type="button"
            className="primary"
            aria-disabled={staying === 'extending' ? 'true' : undefined}
            onClick={() => {
              if (staying !== 'extending') onStay();
            }}
          >
            {staying === 'extending' ? 'Staying signed in…' : 'Stay signed in'}
          </button>
        ) : null}
        {state === 'failed' || retrying ? (
          <button
            type="button"
            className="secondary"
            aria-disabled={retrying ? 'true' : undefined}
            onClick={() => {
              if (!retrying) onRetry();
            }}
          >
            {retrying ? 'Retrying…' : 'Retry'}
          </button>
        ) : null}
        {capped ? (
          <button type="button" className="primary" onClick={onSignInAgain}>
            Sign in again
          </button>
        ) : null}
        {state === 'failed' ? (
          <button type="button" className="text-link" onClick={onSignInAgain}>
            Sign in again
          </button>
        ) : null}
      </div>
    </div>
  );
};

export const Shell = ({
  children,
  active,
  navigate,
  sessionExpiresAt,
  onSignOut,
  onCheckSession,
  waitingReleases,
  live = null,
}: {
  children: ReactNode;
  active: NavKey;
  navigate: (to: string) => void;
  sessionExpiresAt: string | null;
  onSignOut: () => void;
  onCheckSession: () => Promise<SessionCheck>;
  waitingReleases: number;
  live?: ReactNode;
}) => {
  const [menuOpen, setMenuOpen] = useState(false);
  const nowMs = useNow(sessionExpiresAt !== null && Date.parse(sessionExpiresAt) - Date.now() <= warningWindowMs ? 1000 : 15_000);
  const [checkedEnd, setCheckedEnd] = useState<string | null>(null);
  const [check, setCheck] = useState<'idle' | 'checking' | 'failed'>('idle');
  const [retrying, setRetrying] = useState(false);
  const ended = sessionExpiresAt !== null && Date.parse(sessionExpiresAt) <= nowMs;
  const runCheck = useCallback(() => {
    setCheckedEnd(sessionExpiresAt);
    setCheck('checking');
    void onCheckSession().then((result) => {
      if (result.kind === 'alive') setCheckedEnd(result.sessionExpiresAt);
      setCheck(result.kind === 'failed' ? 'failed' : 'idle');
      setRetrying(false);
    });
  }, [onCheckSession, sessionExpiresAt]);
  const retry = useCallback(() => {
    setRetrying(true);
    runCheck();
  }, [runCheck]);
  const [staying, setStaying] = useState<Staying>('idle');
  const stay = useCallback(() => {
    const before = sessionExpiresAt;
    setStaying('extending');
    // why: whoami answers with the end it read before its own touch, so only a second read shows whether the end moved
    void onCheckSession()
      .then((first) => (first.kind === 'alive' ? onCheckSession() : first))
      .then((second) => {
        const moved = second.kind === 'alive' && second.sessionExpiresAt !== null && before !== null && Date.parse(second.sessionExpiresAt) > Date.parse(before);
        setStaying(second.kind === 'alive' && !moved ? 'capped' : 'idle');
      });
  }, [onCheckSession, sessionExpiresAt]);
  useEffect(() => {
    if (!ended || check === 'checking' || checkedEnd === sessionExpiresAt) return;
    runCheck();
  }, [check, checkedEnd, ended, runCheck, sessionExpiresAt]);
  const bannerState: BannerState = !ended ? 'countdown' : check === 'checking' || checkedEnd !== sessionExpiresAt ? 'checking' : check === 'failed' ? 'failed' : 'countdown';
  const clock: SessionClock | null =
    sessionExpiresAt === null ? null : { endsAt: sessionExpiresAt, state: bannerState, text: clockText(sessionExpiresAt, nowMs, bannerState) };
  const link = (path: string) => ({
    href: appHref(path),
    onClick: (event: { preventDefault: () => void }) => {
      event.preventDefault();
      setMenuOpen(false);
      navigate(path);
    },
  });
  return (
    <main className="app-shell">
      <header className="topbar">
        <a className="brand" aria-label="Zero Trust AI Bridge" {...link('/projects')}>
          <span className="brand-long" aria-hidden="true">
            Zero Trust AI Bridge
          </span>
          <span className="brand-short" aria-hidden="true">
            ztab
          </span>
        </a>
        <nav aria-label="Primary">
          {navItems.map((item) => (
            <a
              key={item.key}
              className={[active === item.key ? 'active' : '', item.inMenuOnPhone ? 'nav-secondary' : ''].join(' ').trim()}
              aria-current={active === item.key ? 'page' : undefined}
              {...link(item.path)}
            >
              {item.label}
              {item.key !== 'releases' || waitingReleases === 0 ? null : (
                <>
                  {' '}
                  <span className="nav-count" aria-label={`${String(waitingReleases)} waiting`}>
                    {waitingReleases}
                  </span>
                </>
              )}
            </a>
          ))}
        </nav>
        {live}
        <button
          type="button"
          className="secondary account-toggle"
          aria-expanded={menuOpen}
          aria-controls="account-menu"
          onClick={() => {
            setMenuOpen((open) => !open);
          }}
        >
          Menu
        </button>
        <div id="account-menu" className={menuOpen ? 'session-status open' : 'session-status'}>
          {menuOpen ? (
            <nav className="menu-nav" aria-label="More pages">
              {menuItems.map((item) => (
                <a key={item.key} className={active === item.key ? 'active' : ''} aria-current={active === item.key ? 'page' : undefined} {...link(item.path)}>
                  {item.label}
                </a>
              ))}
            </nav>
          ) : null}
          {clock === null ? null : (
            <a className="session-link" title={clock.state === 'countdown' ? `Session ends ${formatDate(clock.endsAt)}` : undefined} {...link('/admin#sessions')}>
              {clock.state === 'failed' ? 'Session unconfirmed' : `Signed in · ${clock.text}`}
            </a>
          )}
          <button type="button" className="secondary" onClick={onSignOut}>
            Sign out
          </button>
        </div>
      </header>
      {sessionExpiresAt === null ? null : (
        <SessionBanner
          expiresAt={sessionExpiresAt}
          nowMs={nowMs}
          state={bannerState}
          retrying={retrying}
          staying={staying}
          onRetry={retry}
          onStay={stay}
          onSignInAgain={onSignOut}
        />
      )}
      <SessionClockContext.Provider value={clock}>{children}</SessionClockContext.Provider>
    </main>
  );
};
