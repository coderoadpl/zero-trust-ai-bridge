import { useEffect, useId, useRef, useState, type KeyboardEvent, type ReactNode, type Ref } from 'react';

import { ownerPeerDeniedDetailsSchema } from '#core/contract/index.js';
import type { AppError, ProjectStatus } from '#core/domain/index.js';

export type AsyncState<T> = { kind: 'loading' } | { kind: 'empty' } | { kind: 'ready'; value: T } | { kind: 'error'; error: AppError };

export const projectHref = (id: string): string => `/projects/${encodeURIComponent(id)}`;

export const callHref = (id: string, record: string | null = null): string => `/calls/${encodeURIComponent(id)}${record === null ? '' : `?record=${encodeURIComponent(record)}`}`;

export const secretReleaseHref = (secretId: string): string => `/secrets?release=${encodeURIComponent(secretId)}`;

export const projectStatusClass = (status: ProjectStatus): string => `status-pill status-${status.replaceAll('_', '-')}`;

const projectStatusLabels: Readonly<Record<ProjectStatus, string>> = {
  draft: 'Draft',
  submitted: 'Waiting for you',
  approved: 'Approved',
  partially_approved: 'Partly approved',
  rejected: 'Rejected',
  executing: 'Running',
  executed: 'Done',
  partially_failed: 'Partly failed',
  failed: 'Failed',
  undone: 'Undone',
  partially_undone: 'Partly undone',
  cancelled: 'Cancelled',
  expired: 'Expired',
};

export const projectStatusLabel = (status: ProjectStatus): string => projectStatusLabels[status];

const dateFormat: Intl.DateTimeFormatOptions = { year: 'numeric', month: 'numeric', day: 'numeric', hour: 'numeric', minute: '2-digit' };

export const formatDate = (value: string | null, empty = 'not set'): string => (value === null ? empty : new Date(value).toLocaleString(undefined, dateFormat));

export const formatTime = (value: string): string => new Date(value).toLocaleTimeString(undefined, { hour: 'numeric', minute: '2-digit' });

export const formatSeconds = (value: string): string => new Date(value).toLocaleTimeString(undefined, { hour: 'numeric', minute: '2-digit', second: '2-digit' });

export const formatDay = (value: string): string => new Date(value).toLocaleDateString(undefined, { weekday: 'long', year: 'numeric', month: 'long', day: 'numeric' });

const spanText = (minutes: number): string => {
  if (minutes < 60) return `${String(minutes)} min`;
  if (minutes < 48 * 60) return `${String(Math.round(minutes / 60))} h`;
  return `${String(Math.round(minutes / 1440))} days`;
};

export const remainingText = (endsAt: string, nowMs: number): string => {
  const remainingMs = Date.parse(endsAt) - nowMs;
  return remainingMs < 60_000 ? 'less than 1 min' : spanText(Math.ceil(remainingMs / 60_000));
};

export type SessionCheck = { kind: 'alive'; sessionExpiresAt: string | null } | { kind: 'signedOut' } | { kind: 'failed' };

export const relativeTime = (value: string, nowMs: number): string => {
  const minutes = Math.round((Date.parse(value) - nowMs) / 60_000);
  if (minutes === 0) return Date.parse(value) > nowMs ? 'in less than a minute' : 'just now';
  return minutes > 0 ? `in ${spanText(minutes)}` : `${spanText(-minutes)} ago`;
};

export const useNow = (intervalMs: number): number => {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const timer = window.setInterval(() => {
      setNow(Date.now());
    }, intervalMs);
    return () => {
      window.clearInterval(timer);
    };
  }, [intervalMs]);
  return now;
};

export const RelativeTime = ({ value, nowMs, prefix = '', pastOnly = false }: { value: string; nowMs: number; prefix?: string; pastOnly?: boolean }) => (
  <time dateTime={value} title={formatDate(value)}>
    {prefix}
    {pastOnly && Date.parse(value) > nowMs ? 'just now' : relativeTime(value, nowMs)}
  </time>
);

export const isOwnerUnreachable = (error: AppError): boolean =>
  error.code === 'forbidden' && ownerPeerDeniedDetailsSchema.safeParse(error.details).success;

export const actionText = (error: AppError): string =>
  isOwnerUnreachable(error) ? 'owner surface unreachable from this host' : error.message;

export const errorPanel = (error: AppError) =>
  isOwnerUnreachable(error) ? (
    <section className="notice owner-unreachable" aria-live="polite">
      <h2>Owner surface unreachable from this host</h2>
      <p>
        Owner routes only answer loopback peers unless <code>ZTAB_OWNER_ALLOW_REMOTE=true</code> is set with an
        allowlisted private peer range. Open the app on the bridge host or use a Tailscale-only remote owner setup.
      </p>
    </section>
  ) : (
    <section className="notice error" aria-live="polite">
      <h2>Request failed</h2>
      <p>{actionText(error)}</p>
    </section>
  );

interface ClipboardWriter {
  writeText: (text: string) => Promise<void>;
}

const isClipboardWriter = (value: unknown): value is ClipboardWriter =>
  typeof value === 'object' && value !== null && typeof Reflect.get(value, 'writeText') === 'function';

type CopyOutcome = 'copied' | 'unavailable' | 'failed';

export const copyText = async (text: string): Promise<CopyOutcome> => {
  const clipboard: unknown = Reflect.get(navigator, 'clipboard');
  if (!isClipboardWriter(clipboard)) return 'unavailable';
  return clipboard.writeText(text).then(
    () => 'copied' as const,
    () => 'failed' as const,
  );
};

export const copyOutcomeText = (outcome: CopyOutcome, copied: string, what: string): string =>
  outcome === 'copied' ? copied : outcome === 'failed' ? 'Copy failed' : `Copy is unavailable here; select the ${what} instead.`;

export const HeadingCount = ({ children }: { children: ReactNode }) => <span className="count">{children}</span>;

export const countText = (count: number, one: string, many: string): string => `${String(count)} ${count === 1 ? one : many}`;

const credentialEntry = /([^,]+?) \([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\)/gu;

export const namesInMessage = (message: string): string[] =>
  [...message.slice(message.lastIndexOf(': ') + 2).matchAll(credentialEntry)].map((match) => (match[1] ?? '').trim());

const insecureHost = /^host (\S+) uses http/u;

const warningSentence = (reason: string, message: string): string => {
  switch (reason) {
    case 'query_placement':
      return "The value is sent in the URL, so it can end up in the provider's logs.";
    case 'insecure_transport': {
      const host = insecureHost.exec(message)?.[1];
      return `${host ?? 'A host'} uses plain http, so the value travels unencrypted.`;
    }
    case 'auto_policy':
      return 'Calls are approved automatically: agents that run without asking use this secret without your approval, on the hosts their own access covers. Other agents still ask you.';
    case 'credential_gains_secret':
      return `These agent credentials can use this secret now: ${namesInMessage(message).join(', ')}.`;
    case 'credential_loses_secret':
      return `These agent credentials can no longer use this secret: ${namesInMessage(message).join(', ')}.`;
    case 'credential_gains_host':
      return `These agent credentials can call the new host with this secret now: ${namesInMessage(message).join(', ')}.`;
    case 'argv_visible':
      return 'The value is passed as a command argument, so every local user of the device can see it in the process list.';
    case 'stdout_read':
      return 'The profile prints the value, so every agent on a granted device can read it directly.';
    case 'free_args_any':
      return 'While this device may get the secret without asking, it can run the command with any extra arguments, and you will not see them. When it asks you, you see the arguments it added, as written by the device and not checked.';
    case 'grants_affected':
      return 'This change ends the leases of these devices and refuses their approved releases that were not fetched yet';
    default:
      return message;
  }
};

export type ShownWarning = { reason: string; message: string; credentials?: readonly string[] | undefined };

export const warningText = (warning: ShownWarning): string =>
  `${warningSentence(warning.reason, warning.message)}${warning.credentials === undefined ? '' : `: ${warning.credentials.join(', ')}.`}`;

export const WarningList = ({ warnings, label }: { warnings: readonly ShownWarning[]; label: string }) =>
  warnings.length === 0 ? null : (
    <section className="notice stale secret-warnings" aria-label={label}>
      <h4>{label}</h4>
      <ul>
        {warnings.map((warning, index) => (
          <li key={`${warning.reason}-${String(index)}`}>{warningText(warning)}</li>
        ))}
      </ul>
    </section>
  );

export const useFocusOnError = <T extends HTMLElement>(error: string | null | undefined) => {
  const ref = useRef<T>(null);
  useEffect(() => {
    if (error !== null && error !== undefined) ref.current?.focus();
  }, [error]);
  return ref;
};

export const fieldNoteIds = (id: string, hint: ReactNode, error: string | null | undefined): string | undefined => {
  const ids = [hint === undefined ? null : `${id}-hint`, error === null || error === undefined ? null : `${id}-error`].filter((value) => value !== null);
  return ids.length === 0 ? undefined : ids.join(' ');
};

export const FieldNotes = ({ id, hint, error, hideHintOnError = false }: { id: string; hint?: ReactNode; error?: string | null | undefined; hideHintOnError?: boolean }) => (
  <>
    {hint === undefined || (hideHintOnError && error !== null && error !== undefined) ? null : (
      <span className="field-hint" id={`${id}-hint`}>
        {hint}
      </span>
    )}
    {error === null || error === undefined ? null : (
      <span className="field-error" id={`${id}-error`} role="alert">
        {error}
      </span>
    )}
  </>
);

interface TextFieldProps {
  label: string;
  value: string;
  onChange: (value: string) => void;
  placeholder?: string;
  multiline?: boolean;
  hint?: string;
  error?: string | null;
  inputMode?: 'numeric' | 'text';
  labelHidden?: boolean;
  required?: boolean;
  focusOnError?: boolean;
  hideHintOnError?: boolean;
  onBlur?: () => void;
}

export const TextField = ({
  label,
  value,
  onChange,
  placeholder,
  multiline = false,
  hint,
  error,
  inputMode,
  labelHidden = false,
  required = false,
  focusOnError = true,
  hideHintOnError = false,
  onBlur,
}: TextFieldProps) => {
  const id = useId();
  const inputRef = useFocusOnError<HTMLInputElement>(focusOnError ? error : null);
  const areaRef = useFocusOnError<HTMLTextAreaElement>(focusOnError ? error : null);
  const aria = {
    id,
    'aria-invalid': error === null || error === undefined ? undefined : true,
    'aria-required': required ? true : undefined,
    'aria-describedby': fieldNoteIds(id, hideHintOnError && error !== null && error !== undefined ? undefined : hint, error),
  };
  const labelElement = (
    <label htmlFor={id} className={labelHidden ? 'visually-hidden' : undefined}>
      {label}
    </label>
  );
  return (
    <div className="field">
      {required ? (
        <span className="label-line">
          {labelElement}
          <span className="field-required" aria-hidden="true">
            required
          </span>
        </span>
      ) : (
        labelElement
      )}
      {multiline ? (
        <textarea
          ref={areaRef}
          {...aria}
          value={value}
          placeholder={placeholder}
          rows={3}
          onBlur={onBlur}
          onChange={(event) => {
            onChange(event.currentTarget.value);
          }}
        />
      ) : (
        <input
          ref={inputRef}
          {...aria}
          type="text"
          inputMode={inputMode}
          value={value}
          placeholder={placeholder}
          onChange={(event) => {
            onChange(event.currentTarget.value);
          }}
        />
      )}
      <FieldNotes id={id} hint={hint} error={error} hideHintOnError={hideHintOnError} />
    </div>
  );
};

export const CheckboxField = ({ label, checked, onChange }: { label: string; checked: boolean; onChange: (checked: boolean) => void }) => (
  <label className="checkbox-row">
    <input
      type="checkbox"
      checked={checked}
      onChange={(event) => {
        onChange(event.currentTarget.checked);
      }}
    />
    <span>{label}</span>
  </label>
);

export const AgentNote = ({ note }: { note: string | null }) =>
  note === null ? null : (
    <section className="untrusted project-note" aria-label="Untrusted project note">
      <h4>Note from the agent (not verified)</h4>
      <p className="agent-note-text">{note}</p>
    </section>
  );

export const TechnicalDetails = ({ items }: { items: readonly (readonly [string, string])[] }) => (
  <details className="technical-details">
    <summary>Technical details</summary>
    <dl>
      {items.map(([label, value]) => (
        <div key={label}>
          <dt>{label}</dt>
          <dd>
            <code>{value}</code>
          </dd>
        </div>
      ))}
    </dl>
  </details>
);

export const BackLink = ({ label, onBack }: { label: string; onBack: () => void }) => (
  <button className="back-link" type="button" aria-label={`Back to ${label.toLowerCase()}`} onClick={onBack}>
    <span aria-hidden="true">← </span>
    {label}
  </button>
);

const confirmBoxClass: Readonly<Record<'warning' | 'danger' | 'plain', string>> = {
  warning: 'confirm-notice review-block confirm-box',
  danger: 'confirm-notice confirm-notice--danger review-block confirm-box',
  plain: 'confirm-plain confirm-box',
};

interface ConfirmableButtonProps {
  label: string;
  armed: boolean;
  onArm: () => void;
  onConfirm: () => void;
  onCancel: () => void;
  disabled?: boolean;
  confirmLabel?: string;
  cancelLabel?: string;
  consequence?: ReactNode;
  tone?: 'danger' | 'primary' | 'neutral';
  heading?: string;
  notice?: 'warning' | 'danger' | 'plain';
}

export const ConfirmableButton = ({
  label,
  armed,
  onArm,
  onConfirm,
  onCancel,
  disabled = false,
  confirmLabel,
  cancelLabel = 'Cancel',
  consequence,
  tone = 'danger',
  heading,
  notice = 'warning',
}: ConfirmableButtonProps) => {
  const confirmRef = useRef<HTMLButtonElement>(null);
  const triggerRef = useRef<HTMLButtonElement>(null);
  const cancelled = useRef(false);

  useEffect(() => {
    if (armed) {
      confirmRef.current?.focus();
      return;
    }
    if (cancelled.current) {
      cancelled.current = false;
      triggerRef.current?.focus();
    }
  }, [armed]);

  const cancel = () => {
    cancelled.current = true;
    onCancel();
  };
  const cancelOnEscape = (event: KeyboardEvent<HTMLButtonElement>) => {
    if (event.key === 'Escape') cancel();
  };
  const confirmKey = (event: KeyboardEvent<HTMLButtonElement>) => {
    if (event.repeat && event.key === 'Enter') {
      event.preventDefault();
      return;
    }
    cancelOnEscape(event);
  };

  const buttons = (
    <>
      <button ref={confirmRef} type="button" className={tone === 'danger' ? 'danger confirm' : 'primary'} onClick={onConfirm} onKeyDown={confirmKey}>
        {confirmLabel ?? `Confirm ${label.toLowerCase()}`}
      </button>
      <button type="button" className="secondary" onClick={cancel} onKeyDown={cancelOnEscape}>
        {cancelLabel}
      </button>
    </>
  );

  if (armed && consequence === undefined) return buttons;
  return armed ? (
    <section className={confirmBoxClass[notice]} aria-label={heading}>
      {heading === undefined ? null : <h4>{heading}</h4>}
      <p role="status">{consequence}</p>
      <div className="actions">{buttons}</div>
    </section>
  ) : (
    <button ref={triggerRef} type="button" className={tone === 'primary' ? 'primary' : 'secondary'} onClick={onArm} disabled={disabled}>
      {label}
    </button>
  );
};

export const SuccessNotice = ({ title, children, ref }: { title: string; children?: ReactNode; ref?: Ref<HTMLElement> }) => (
  <section ref={ref} className="notice success" tabIndex={-1} aria-label={title} aria-live="polite">
    <p className="success-title">{title}</p>
    {children}
  </section>
);
