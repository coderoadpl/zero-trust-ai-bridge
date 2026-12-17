import { useCallback, useEffect, useId, useRef, useState, type ReactNode } from 'react';

import type {
  ReleaseProfilePublic,
  SecretCreateInput,
  SecretCreateOutput,
  SecretPoolCreateInput,
  SecretPoolPublic,
  SecretPoolsListOutput,
  SecretPublic,
  SecretRotateInput,
  SecretUpdateInput,
  SecretUsageOutput,
} from '#core/contract/index.js';
import { secretReleaseMode, type AppError, type Result, type SecretPlacement, type SecretReleaseMode } from '#core/domain/index.js';

import {
  defaultPlacementDraft,
  emptySecretValue,
  graceSecondsFrom,
  headerNamesFromText,
  headerSchemeLabels,
  headerSchemes,
  hostRuleLabel,
  hostRulesFromText,
  hostRulesText,
  openRollbackDeadline,
  placementDraftFrom,
  placementFromDraft,
  placementKindLabels,
  placementKinds,
  placementLabel,
  positiveInteger,
  secretValueFor,
  sentAs,
  type Parsed,
  type PlacementDraft,
  type SecretValueDraft,
} from './secret-form.js';
import { appHref } from './paths.js';
import { durationWords } from './release-form.js';
import { SecretReleasePanel, type SecretReleaseApi } from './secret-release-panel.js';
import {
  actionText,
  callHref,
  ConfirmableButton,
  countText,
  errorPanel,
  FieldNotes,
  fieldNoteIds,
  formatDate,
  formatDay,
  formatSeconds,
  formatTime,
  HeadingCount,
  namesInMessage,
  relativeTime,
  TechnicalDetails,
  TextField,
  useFocusOnError,
  useNow,
  WarningList,
  warningText,
} from './shared.js';

type SecretOnly = { secret: SecretPublic };
type SecretWarning = SecretCreateOutput['warnings'][number];
type SecretPatch = Omit<SecretUpdateInput, 'dryRun'>;
type LoadState<T> = { kind: 'loading' } | { kind: 'ready'; value: T } | { kind: 'error'; error: AppError };
type FieldError = { field: string | null; message: string } | null;

export type SecretsApi = {
  secretPoolsList: (signal?: AbortSignal) => Promise<Result<SecretPoolsListOutput, AppError>>;
  secretPoolCreate: (input: SecretPoolCreateInput, signal?: AbortSignal) => Promise<Result<SecretPoolPublic, AppError>>;
  secretPoolDelete: (id: string, signal?: AbortSignal) => Promise<Result<{ pool: SecretPoolPublic }, AppError>>;
  secretsList: (signal?: AbortSignal) => Promise<Result<SecretPublic[], AppError>>;
  secretCreate: (input: SecretCreateInput, signal?: AbortSignal) => Promise<Result<SecretCreateOutput, AppError>>;
  secretUpdate: (id: string, input: SecretUpdateInput, signal?: AbortSignal) => Promise<Result<SecretCreateOutput, AppError>>;
  secretRotate: (id: string, input: SecretRotateInput, signal?: AbortSignal) => Promise<Result<SecretOnly, AppError>>;
  secretRollback: (id: string, signal?: AbortSignal) => Promise<Result<SecretOnly, AppError>>;
  secretRevoke: (id: string, signal?: AbortSignal) => Promise<Result<SecretOnly, AppError>>;
  secretUsage: (id: string, input?: { cursor?: number; limit?: number }, signal?: AbortSignal) => Promise<Result<SecretUsageOutput, AppError>>;
} & SecretReleaseApi;

interface LiveLeases {
  count: number;
  untilBySecret: ReadonlyMap<string, string>;
  devicesBySecret: ReadonlyMap<string, readonly string[]>;
}

interface SecretsData {
  pools: SecretPoolsListOutput;
  secrets: SecretPublic[];
  leases: LiveLeases;
}

const noLeases: LiveLeases = { count: 0, untilBySecret: new Map(), devicesBySecret: new Map() };

const liveLeasesOf = (profiles: readonly ReleaseProfilePublic[]): LiveLeases => {
  const live = profiles.flatMap((profile) =>
    profile.grants.flatMap((grant) =>
      grant.removedAt === null && grant.leaseLive && grant.leaseUntil !== null ? [{ secretId: profile.secret.id, until: grant.leaseUntil, device: grant.credential }] : [],
    ),
  );
  const untilBySecret = new Map<string, string>();
  const devicesBySecret = new Map<string, string[]>();
  for (const lease of live) {
    const known = untilBySecret.get(lease.secretId);
    if (known === undefined || Date.parse(lease.until) > Date.parse(known)) untilBySecret.set(lease.secretId, lease.until);
    devicesBySecret.set(lease.secretId, [...new Set([...(devicesBySecret.get(lease.secretId) ?? []), lease.device])]);
  }
  return { count: live.length, untilBySecret, devicesBySecret };
};

type SecretTab = 'overview' | 'settings' | 'rotate' | 'usage' | 'release';

const secretTabs: readonly { id: SecretTab; label: string }[] = [
  { id: 'overview', label: 'Overview' },
  { id: 'settings', label: 'Settings' },
  { id: 'rotate', label: 'Rotate' },
  { id: 'usage', label: 'Usage' },
  { id: 'release', label: 'Devices' },
];

const usagePage = 10;

const secretTitle = (secret: SecretPublic): string => `${secret.pool}/${secret.name}`;

const errorFor = (error: FieldError, field: string): string | null => (error?.field === field ? error.message : null);

const policyWords: Readonly<Record<'batch' | 'auto', string>> = {
  batch: 'Calls need your approval (batched)',
  auto: 'Calls approved automatically',
};

const policyTags: Readonly<Record<'batch' | 'auto', string>> = {
  batch: 'Calls: ask you',
  auto: 'Calls: auto-approved',
};

const deviceTags: Readonly<Record<SecretReleaseMode, string>> = {
  off: 'Devices: off',
  approval: 'Devices: ask',
  lease: 'Devices: ask or lease',
};

const policyHints: Readonly<Record<'batch' | 'auto', string>> = {
  batch: 'Each call waits on the approval page; calls an agent sends together come as one request.',
  auto: 'Agents that run without asking call without your approval; other agents ask you first.',
};

const graceText = (seconds: number): string => (seconds === 0 ? 'not at all' : durationWords(seconds));

const versionText = (secret: SecretPublic): string => `Value v${String(secret.currentVersion)} · settings v${String(secret.configVersion)}`;

const hostsLabel = 'Hosts this secret may be sent to';
const hostsHint = 'One host per line, e.g. api.example.com or api.example.com:8443. Add http:// only for a host without TLS.';
const rateHint = 'Fill both, or leave both empty to use the limit set for the whole bridge.';
const headersHint = 'Header names only, separated by commas. The agent supplies their values.';
const graceLabel = 'Default overlap after a rotation';
const writeOnlyHint = 'The value is sent once and never shown again, to you or to agents. The field clears when the bridge stores it.';

const graceEffect = (seconds: number): string => (seconds === 0 ? 'Old value stops at once' : `Old value keeps working for ${durationWords(seconds)}`);

const gracePresets: readonly (readonly [string, string])[] = [
  ['0', 'None: the old value stops at once'],
  ['300', '5\u00a0min'],
  ['3600', '1\u00a0h'],
  ['86400', '1\u00a0day'],
];

const isPreset = (value: string): boolean => gracePresets.some(([seconds]) => seconds === value.trim());

const GraceField = ({
  label,
  value,
  onChange,
  error,
  hint,
  bridgeDefault,
  secretDefault,
}: {
  label: string;
  value: string;
  onChange: (value: string) => void;
  error: string | null;
  hint?: string | undefined;
  bridgeDefault: boolean;
  secretDefault?: number;
}) => {
  const id = useId();
  const [custom, setCustom] = useState(() => value.trim().length > 0 && !isPreset(value));
  const selectRef = useFocusOnError<HTMLSelectElement>(custom ? null : error);
  const inputRef = useFocusOnError<HTMLInputElement>(custom ? error : null);
  const parsed = graceSecondsFrom(value);
  const seconds = parsed.ok ? (parsed.value ?? null) : null;
  const effectId = `${id}-effect`;
  const effect = custom && seconds !== null ? graceEffect(seconds) : null;
  const described = [fieldNoteIds(id, hint, error), effect === null ? null : effectId].filter((part) => part !== null && part !== undefined).join(' ');
  const choice = custom ? 'custom' : value.trim();
  return (
    <div className="field grace-field">
      <label htmlFor={id}>{label}</label>
      <select
        ref={selectRef}
        id={id}
        className="grace-select"
        aria-invalid={error !== null && !custom ? true : undefined}
        aria-describedby={described.length === 0 ? undefined : described}
        value={choice}
        onChange={(event) => {
          const picked = event.currentTarget.value;
          setCustom(picked === 'custom');
          if (picked !== 'custom') onChange(picked);
        }}
      >
        {bridgeDefault ? <option value="">Bridge default</option> : null}
        {gracePresets.map(([presetSeconds, words]) => (
          <option key={presetSeconds} value={presetSeconds}>
            {secretDefault !== undefined && String(secretDefault) === presetSeconds ? `${words} (this secret's default)` : words}
          </option>
        ))}
        <option value="custom">Custom, in seconds</option>
      </select>
      {custom ? (
        <span className="unit-input">
          <input
            ref={inputRef}
            id={`${id}-seconds`}
            type="text"
            inputMode="numeric"
            aria-invalid={error === null ? undefined : true}
            aria-describedby={described.length === 0 ? undefined : described}
            placeholder="e.g. 900"
            value={value}
            onChange={(event) => {
              onChange(event.currentTarget.value);
            }}
          />
          <label className="unit" htmlFor={`${id}-seconds`}>
            seconds
          </label>
        </span>
      ) : null}
      {effect === null ? null : (
        <span className="field-effect" id={effectId}>
          {effect}
        </span>
      )}
      <FieldNotes id={id} hint={hint} error={error} />
    </div>
  );
};

const PlacementSelect = <T extends string>({
  label,
  value,
  options,
  labels,
  onChange,
}: {
  label: string;
  value: T;
  options: readonly T[];
  labels: Readonly<Record<T, string>>;
  onChange: (value: T) => void;
}) => {
  const id = useId();
  return (
    <div className="field">
      <label htmlFor={id}>{label}</label>
      <select
        id={id}
        value={value}
        onChange={(event) => {
          const picked = options.find((option) => option === event.currentTarget.value);
          if (picked !== undefined) onChange(picked);
        }}
      >
        {options.map((option) => (
          <option key={option} value={option}>
            {labels[option]}
          </option>
        ))}
      </select>
    </div>
  );
};

const PlacementFields = ({ draft, onChange, error }: { draft: PlacementDraft; onChange: (draft: PlacementDraft) => void; error: string | null }) => {
  const placement = placementFromDraft(draft);
  return (
    <fieldset className="placement-fields">
      <legend>How the value is sent</legend>
      <PlacementSelect
        label="Sent in"
        value={draft.kind}
        options={placementKinds}
        labels={placementKindLabels}
        onChange={(kind) => {
          onChange({ ...draft, kind });
        }}
      />
      {draft.kind === 'header' || draft.kind === 'query' || draft.kind === 'cookie' ? (
        <TextField
          label={draft.kind === 'header' ? 'Header name' : draft.kind === 'query' ? 'Query parameter' : 'Cookie name'}
          value={draft.name}
          error={error}
          onChange={(name) => {
            onChange({ ...draft, name });
          }}
        />
      ) : null}
      {draft.kind === 'header' ? (
        <PlacementSelect
          label="Value format"
          value={draft.scheme}
          options={headerSchemes}
          labels={headerSchemeLabels}
          onChange={(scheme) => {
            onChange({ ...draft, scheme });
          }}
        />
      ) : null}
      {draft.kind === 'header' && draft.scheme === 'prefix' ? (
        <TextField
          label="Prefix"
          value={draft.prefix}
          onChange={(prefix) => {
            onChange({ ...draft, prefix });
          }}
        />
      ) : null}
      {draft.kind === 'json_body' ? (
        <TextField
          label="JSON path"
          placeholder="e.g. auth.token"
          value={draft.path}
          error={error}
          onChange={(path) => {
            onChange({ ...draft, path });
          }}
        />
      ) : null}
      {placement.ok ? <p className="field-effect placement-sent-as">Sent as: {sentAs(placement.value)}</p> : null}
    </fieldset>
  );
};

const SecretInput = ({
  label,
  value,
  onChange,
  error,
  hint,
  autoComplete = 'off',
  type = 'password',
}: {
  label: string;
  value: string;
  onChange: (value: string) => void;
  error: string | null;
  hint?: string | undefined;
  autoComplete?: string;
  type?: string;
}) => {
  const id = useId();
  const ref = useFocusOnError<HTMLInputElement>(error);
  return (
    <div className="field">
      <label htmlFor={id}>{label}</label>
      <input
        ref={ref}
        id={id}
        type={type}
        autoComplete={autoComplete}
        aria-invalid={error === null ? undefined : true}
        aria-describedby={fieldNoteIds(id, hint, error)}
        value={value}
        onChange={(event) => {
          onChange(event.currentTarget.value);
        }}
      />
      <FieldNotes id={id} hint={hint} error={error} />
    </div>
  );
};

const ValueFields = ({
  basic,
  draft,
  onChange,
  label,
  error,
  hint,
}: {
  basic: boolean;
  draft: SecretValueDraft;
  onChange: (draft: SecretValueDraft) => void;
  label: string;
  error: string | null;
  hint?: string | undefined;
}) =>
  basic ? (
    <>
      <SecretInput
        label={`${label} username`}
        type="text"
        value={draft.username}
        error={error}
        hint={hint}
        onChange={(username) => {
          onChange({ ...draft, username });
        }}
      />
      <SecretInput
        label={`${label} password`}
        value={draft.password}
        error={null}
        onChange={(password) => {
          onChange({ ...draft, password });
        }}
      />
    </>
  ) : (
    <SecretInput
      label={label}
      value={draft.token}
      error={error}
      hint={hint}
      onChange={(token) => {
        onChange({ ...draft, token });
      }}
    />
  );

const rateLimitFrom = (perMinute: string, perDay: string): Parsed<SecretCreateInput['rateLimit']> => {
  if (perMinute.trim().length === 0 && perDay.trim().length === 0) return { ok: true, value: undefined };
  const minute = positiveInteger(perMinute, 'Calls per minute');
  if (!minute.ok) return { ...minute, field: 'perMinute' };
  const day = positiveInteger(perDay, 'Calls per day');
  if (!day.ok) return { ...day, field: 'perDay' };
  return { ok: true, value: { callsPerMinute: minute.value, callsPerDay: day.value } };
};

const RateLimitFields = ({
  perMinute,
  perDay,
  error,
  onChange,
}: {
  perMinute: string;
  perDay: string;
  error: FieldError;
  onChange: (patch: { perMinute?: string; perDay?: string }) => void;
}) => (
  <fieldset className="rate-fields">
    <legend>Rate limit</legend>
    <div className="rate-pair">
      <TextField
        label="Calls per minute"
        inputMode="numeric"
        value={perMinute}
        error={errorFor(error, 'perMinute')}
        onChange={(next) => {
          onChange({ perMinute: next });
        }}
      />
      <TextField
        label="Calls per day"
        inputMode="numeric"
        value={perDay}
        error={errorFor(error, 'perDay')}
        onChange={(next) => {
          onChange({ perDay: next });
        }}
      />
    </div>
    <p className="field-hint">{rateHint}</p>
  </fieldset>
);

const optionFields: ReadonlySet<string> = new Set(['perMinute', 'perDay', 'grace']);

const MoreOptions = ({ error, children }: { error: FieldError; children: ReactNode }) => {
  const failing = error?.field !== null && error?.field !== undefined && optionFields.has(error.field);
  const [open, setOpen] = useState(false);
  return (
    <details
      className="more-options"
      open={open || failing}
      onToggle={(event) => {
        setOpen(event.currentTarget.open);
      }}
    >
      <summary>
        More options (optional) <span className="muted nowrap">· Bridge defaults</span>
      </summary>
      <div className="more-options-body">{children}</div>
    </details>
  );
};

interface CreateFormState {
  poolId: string;
  name: string;
  placement: PlacementDraft;
  hosts: string;
  headers: string;
  approvalPolicy: 'batch' | 'auto';
  perMinute: string;
  perDay: string;
  grace: string;
  description: string;
}

const emptyCreateForm = (poolId: string): CreateFormState => ({
  poolId,
  name: '',
  placement: defaultPlacementDraft,
  hosts: '',
  headers: '',
  approvalPolicy: 'batch',
  perMinute: '',
  perDay: '',
  grace: '',
  description: '',
});

const createInputFrom = (form: CreateFormState, value: SecretValueDraft): Parsed<SecretCreateInput> => {
  if (form.poolId.length === 0) return { ok: false, message: 'Choose the pool this secret belongs to.', field: 'pool' };
  const placement = placementFromDraft(form.placement);
  if (!placement.ok) return placement;
  const hosts = hostRulesFromText(form.hosts);
  if (!hosts.ok) return hosts;
  const rateLimit = rateLimitFrom(form.perMinute, form.perDay);
  if (!rateLimit.ok) return rateLimit;
  const grace = graceSecondsFrom(form.grace);
  if (!grace.ok) return grace;
  const secretValue = secretValueFor(placement.value, value);
  if (!secretValue.ok) return secretValue;
  const headers = headerNamesFromText(form.headers);
  return {
    ok: true,
    value: {
      poolId: form.poolId,
      name: form.name.trim(),
      value: secretValue.value,
      placement: placement.value,
      hosts: hosts.value,
      approvalPolicy: form.approvalPolicy,
      ...(headers.length === 0 ? {} : { extraRequestHeaders: headers }),
      ...(rateLimit.value === undefined ? {} : { rateLimit: rateLimit.value }),
      ...(grace.value === undefined ? {} : { graceSeconds: grace.value }),
      ...(form.description.trim().length === 0 ? {} : { description: form.description.trim() }),
    },
  };
};

const fieldNames: Readonly<Record<string, string>> = {
  pool: 'Pool',
  hosts: 'Hosts',
  value: 'the secret value',
  placement: 'how the value is sent',
  perMinute: 'Calls per minute',
  perDay: 'Calls per day',
  grace: 'the overlap after a rotation',
};

const PolicyField = ({ value, onChange }: { value: 'batch' | 'auto'; onChange: (value: 'batch' | 'auto') => void }) => {
  const id = useId();
  return (
    <div className="field">
      <label htmlFor={id}>Approval policy</label>
      <select
        id={id}
        aria-describedby={fieldNoteIds(id, 'hint', null)}
        value={value}
        onChange={(event) => {
          onChange(event.currentTarget.value === 'auto' ? 'auto' : 'batch');
        }}
      >
        <option value="batch">{policyWords.batch}</option>
        <option value="auto">{policyWords.auto}</option>
      </select>
      <FieldNotes id={id} hint={policyHints[value]} />
    </div>
  );
};

const SecretCreateForm = ({
  client,
  pools,
  initialPoolId,
  onCreated,
  onClose,
  focusOnOpen,
}: {
  client: SecretsApi;
  pools: SecretPoolsListOutput;
  initialPoolId: string;
  onCreated: (secret: SecretPublic) => void;
  onClose: (() => void) | null;
  focusOnOpen: boolean;
}) => {
  const poolRef = useRef<HTMLSelectElement>(null);
  useEffect(() => {
    if (focusOnOpen) poolRef.current?.focus();
  }, [focusOnOpen]);
  const [form, setForm] = useState<CreateFormState>(() => emptyCreateForm(initialPoolId.length > 0 ? initialPoolId : pools.length === 1 ? (pools[0]?.id ?? '') : ''));
  const [value, setValue] = useState<SecretValueDraft>(emptySecretValue);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<FieldError>(null);
  const [warnings, setWarnings] = useState<readonly SecretWarning[]>([]);
  const poolFieldId = useId();
  const { poolId } = form;
  const update = (patch: Partial<CreateFormState>) => {
    setForm((current) => ({ ...current, ...patch }));
    setError(null);
  };

  const submit = () => {
    const input = createInputFrom({ ...form, poolId }, value);
    setWarnings([]);
    if (!input.ok) {
      setError({ field: input.field ?? null, message: input.message });
      setMessage(null);
      return;
    }
    setValue(emptySecretValue);
    setError(null);
    setMessage('Storing secret…');
    void client.secretCreate(input.value).then((result) => {
      if (!result.ok) {
        setMessage(null);
        setError({ field: null, message: `The bridge refused it: ${actionText(result.error)}. The value was cleared; paste it again.` });
        return;
      }
      setWarnings(result.value.warnings);
      setMessage(`Secret ${secretTitle(result.value.secret)} stored.`);
      setForm(emptyCreateForm(poolId));
      onCreated(result.value.secret);
    });
  };

  return (
    <section className="admin-card create-card" aria-label="Create secret">
      <div className="content-heading">
        <h2>New secret</h2>
        {onClose === null ? null : (
          <button type="button" className="secondary" onClick={onClose}>
            Close
          </button>
        )}
      </div>
      <form
        className="credential-form"
        noValidate
        onSubmit={(event) => {
          event.preventDefault();
          submit();
        }}
      >
        <div className="field">
          <label htmlFor={`${poolFieldId}-pool`}>Pool</label>
          <select
            ref={poolRef}
            id={`${poolFieldId}-pool`}
            required
            aria-invalid={errorFor(error, 'pool') === null ? undefined : true}
            aria-describedby={fieldNoteIds(`${poolFieldId}-pool`, undefined, errorFor(error, 'pool'))}
            value={poolId}
            onChange={(event) => {
              update({ poolId: event.currentTarget.value });
            }}
          >
            <option value="" disabled>
              Choose a pool…
            </option>
            {pools.map((pool) => (
              <option key={pool.id} value={pool.id}>
                {pool.name}
              </option>
            ))}
          </select>
          <FieldNotes id={`${poolFieldId}-pool`} error={errorFor(error, 'pool')} />
        </div>
        <TextField
          label="Secret name"
          placeholder="e.g. github"
          value={form.name}
          onChange={(name) => {
            update({ name });
          }}
        />
        <PlacementFields
          draft={form.placement}
          error={errorFor(error, 'placement')}
          onChange={(placement) => {
            update({ placement });
          }}
        />
        <ValueFields
          basic={form.placement.kind === 'basic'}
          draft={value}
          error={errorFor(error, 'value')}
          onChange={(next) => {
            setValue(next);
            setError(null);
          }}
          label="Secret value"
          hint={writeOnlyHint}
        />
        <TextField
          label={hostsLabel}
          multiline
          hint={hostsHint}
          hideHintOnError
          placeholder="e.g. api.example.com"
          value={form.hosts}
          error={errorFor(error, 'hosts')}
          onChange={(hosts) => {
            update({ hosts });
          }}
        />
        <PolicyField
          value={form.approvalPolicy}
          onChange={(approvalPolicy) => {
            update({ approvalPolicy });
          }}
        />
        <MoreOptions error={error}>
          <TextField
            label="Extra request headers"
            hint={headersHint}
            placeholder="e.g. X-GitHub-Api-Version"
            value={form.headers}
            onChange={(headers) => {
              update({ headers });
            }}
          />
          <RateLimitFields perMinute={form.perMinute} perDay={form.perDay} error={error} onChange={update} />
          <GraceField
            label={graceLabel}
            hint="How long the old value keeps working after the next rotation. Bridge default uses the overlap set for the whole bridge."
            value={form.grace}
            error={errorFor(error, 'grace')}
            bridgeDefault
            onChange={(grace) => {
              update({ grace });
            }}
          />
        </MoreOptions>
        <TextField
          label="Description (optional)"
          value={form.description}
          onChange={(description) => {
            update({ description });
          }}
        />
        {error === null ? null : (
          <p className="inline-error" role="alert">
            {error.field === null ? error.message : `Fix ${fieldNames[error.field] ?? 'the marked field'}, then store the secret again.`}
          </p>
        )}
        {message === null ? null : (
          <p className="action-message" aria-live="polite">
            {message}
          </p>
        )}
        <WarningList warnings={warnings} label="Stored with warnings" />
        <div className="actions">
          <button type="submit" className="primary" disabled={pools.length === 0}>
            Store secret
          </button>
        </div>
      </form>
    </section>
  );
};

interface BindingDraft {
  placement: PlacementDraft;
  hosts: string;
  headers: string;
  approvalPolicy: 'batch' | 'auto';
  perMinute: string;
  perDay: string;
  grace: string;
  poolId: string;
}

const bindingDraftFrom = (secret: SecretPublic, poolId: string): BindingDraft => ({
  placement: placementDraftFrom(secret.placement),
  hosts: hostRulesText(secret.hosts),
  headers: secret.extraRequestHeaders.join(', '),
  approvalPolicy: secret.approvalPolicy,
  perMinute: String(secret.rateLimit.callsPerMinute),
  perDay: String(secret.rateLimit.callsPerDay),
  grace: String(secret.graceSeconds),
  poolId,
});

const samePlacement = (left: SecretPlacement, right: SecretPlacement): boolean => placementLabel(left) === placementLabel(right);

const bindingPatch = (secret: SecretPublic, currentPoolId: string, draft: BindingDraft): Parsed<SecretPatch> => {
  const placement = placementFromDraft(draft.placement);
  if (!placement.ok) return placement;
  const hosts = hostRulesFromText(draft.hosts);
  if (!hosts.ok) return hosts;
  const rateLimit = rateLimitFrom(draft.perMinute, draft.perDay);
  if (!rateLimit.ok) return rateLimit;
  const grace = graceSecondsFrom(draft.grace);
  if (!grace.ok) return grace;
  const headers = headerNamesFromText(draft.headers);
  const patch: SecretPatch = {
    ...(samePlacement(placement.value, secret.placement) ? {} : { placement: placement.value }),
    ...(hostRulesText(hosts.value) === hostRulesText(secret.hosts) ? {} : { hosts: hosts.value }),
    ...(headers.join(',') === secret.extraRequestHeaders.join(',') ? {} : { extraRequestHeaders: headers }),
    ...(draft.approvalPolicy === secret.approvalPolicy ? {} : { approvalPolicy: draft.approvalPolicy }),
    ...(rateLimit.value === undefined ||
    (rateLimit.value.callsPerMinute === secret.rateLimit.callsPerMinute && rateLimit.value.callsPerDay === secret.rateLimit.callsPerDay)
      ? {}
      : { rateLimit: rateLimit.value }),
    ...(grace.value === undefined || grace.value === secret.graceSeconds ? {} : { graceSeconds: grace.value }),
    ...(draft.poolId === currentPoolId ? {} : { poolId: draft.poolId }),
  };
  return Object.keys(patch).length === 0 ? { ok: false, message: 'Nothing changed.' } : { ok: true, value: patch };
};

const reviewLines = (secret: SecretPublic, pools: SecretPoolsListOutput, patch: SecretPatch): readonly string[] => {
  const lines: string[] = [];
  if (patch.placement !== undefined) lines.push(`Sent as: ${sentAs(secret.placement)} → ${sentAs(patch.placement)}`);
  if (patch.hosts !== undefined) {
    const before = secret.hosts.map(hostRuleLabel);
    const after = patch.hosts.map(hostRuleLabel);
    const added = after.filter((host) => !before.includes(host)).map((host) => `+ ${host}`);
    const removed = before.filter((host) => !after.includes(host)).map((host) => `− ${host}`);
    lines.push(`Hosts: ${[...added, ...removed].join(', ')}`);
  }
  if (patch.extraRequestHeaders !== undefined) {
    lines.push(`Extra request headers: ${secret.extraRequestHeaders.join(', ') || 'none'} → ${patch.extraRequestHeaders.join(', ') || 'none'}`);
  }
  if (patch.approvalPolicy !== undefined) lines.push(`Approval policy: ${policyWords[secret.approvalPolicy]} → ${policyWords[patch.approvalPolicy]}`);
  if (patch.rateLimit !== undefined) {
    lines.push(
      `Rate limit: ${secret.rateLimit.callsPerMinute.toLocaleString()}/min · ${secret.rateLimit.callsPerDay.toLocaleString()}/day → ${patch.rateLimit.callsPerMinute.toLocaleString()}/min · ${patch.rateLimit.callsPerDay.toLocaleString()}/day`,
    );
  }
  if (patch.graceSeconds !== undefined) lines.push(`Old value keeps working: ${graceText(secret.graceSeconds)} → ${graceText(patch.graceSeconds)}`);
  if (patch.poolId !== undefined) {
    const target = pools.find((pool) => pool.id === patch.poolId)?.name ?? patch.poolId;
    lines.push(`Pool: ${secret.pool} → ${target}`);
  }
  return lines;
};

const accessReasons: ReadonlySet<string> = new Set(['credential_gains_secret', 'credential_gains_host', 'credential_loses_secret']);

const andList = (values: readonly string[]): string => (values.length <= 1 ? values.join('') : `${values.slice(0, -1).join(', ')} and ${String(values.at(-1))}`);

const accessLines = (warnings: readonly SecretWarning[], addedHosts: readonly string[], automatic: boolean): { lines: readonly string[]; changes: boolean } => {
  const names = (reason: string) => [...new Set(warnings.filter((warning) => warning.reason === reason).flatMap((warning) => namesInMessage(warning.message)))];
  const gainsHost = names('credential_gains_host');
  const gainsSecret = names('credential_gains_secret');
  const loses = names('credential_loses_secret');
  if (gainsHost.length === 0 && gainsSecret.length === 0 && loses.length === 0) return { lines: ['No agent credential gains or loses access with this change.'], changes: false };
  const hosts = addedHosts.length === 0 ? 'the new host' : andList(addedHosts);
  const withoutAsking = automatic ? ' without asking you, because calls to this secret are approved automatically' : '';
  return {
    lines: [
      ...(gainsHost.length === 0 ? [] : [`${andList(gainsHost)} can now call ${hosts} with this secret${withoutAsking}.`]),
      ...(gainsSecret.length === 0 ? [] : [`${andList(gainsSecret)} can now use this secret${withoutAsking}.`]),
      ...(loses.length === 0 ? [] : [`${andList(loses)} can no longer use this secret.`]),
    ],
    changes: true,
  };
};

const addedHosts = (secret: SecretPublic, patch: SecretPatch): readonly string[] => {
  if (patch.hosts === undefined) return [];
  const before = secret.hosts.map(hostRuleLabel);
  return patch.hosts.map(hostRuleLabel).filter((host) => !before.includes(host));
};

const BindingEditor = ({
  client,
  secret,
  pools,
  onSaved,
}: {
  client: SecretsApi;
  secret: SecretPublic;
  pools: SecretPoolsListOutput;
  onSaved: (secret: SecretPublic) => void;
}) => {
  const currentPoolId = pools.find((pool) => pool.name === secret.pool)?.id ?? '';
  const [draft, setDraft] = useState<BindingDraft>(() => bindingDraftFrom(secret, currentPoolId));
  const [review, setReview] = useState<{ patch: SecretPatch; warnings: readonly SecretWarning[] } | null>(null);
  const [saved, setSaved] = useState<readonly SecretWarning[]>([]);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<FieldError>(null);
  const alsoNoteId = useId();
  const update = (patch: Partial<BindingDraft>) => {
    setDraft((current) => ({ ...current, ...patch }));
    setReview(null);
    setError(null);
  };

  const reviewChanges = () => {
    const patch = bindingPatch(secret, currentPoolId, draft);
    setSaved([]);
    if (!patch.ok) {
      if (patch.field === undefined) {
        setMessage(patch.message);
        return;
      }
      setError({ field: patch.field, message: patch.message });
      setMessage(null);
      return;
    }
    setMessage('Checking what this change would allow…');
    void client.secretUpdate(secret.id, { ...patch.value, dryRun: true }).then((result) => {
      if (!result.ok) {
        setMessage(actionText(result.error));
        return;
      }
      setReview({ patch: patch.value, warnings: result.value.warnings });
      setMessage(null);
    });
  };

  const confirm = (patch: SecretPatch) => {
    setReview(null);
    setMessage('Saving…');
    void client.secretUpdate(secret.id, patch).then((result) => {
      if (!result.ok) {
        setMessage(actionText(result.error));
        return;
      }
      setSaved(result.value.warnings.filter((warning) => !accessReasons.has(warning.reason)));
      setDraft(bindingDraftFrom(result.value.secret, pools.find((pool) => pool.name === result.value.secret.pool)?.id ?? ''));
      setMessage(`Saved. Settings are now version ${String(result.value.secret.configVersion)}.`);
      onSaved(result.value.secret);
    });
  };

  const autoFolded = review !== null && secret.approvalPolicy === 'auto' && review.patch.approvalPolicy === undefined;
  const access = review === null ? { lines: [], changes: false } : accessLines(review.warnings, addedHosts(secret, review.patch), autoFolded || review.patch.approvalPolicy === 'auto');
  const otherNotes =
    review === null
      ? []
      : review.warnings.filter(
          (warning) => !accessReasons.has(warning.reason) && !(warning.reason === 'auto_policy' && (review.patch.approvalPolicy === undefined || access.changes)),
        );
  return (
    <form
      className="credential-form binding-editor"
      aria-label={`Settings of ${secretTitle(secret)}`}
      noValidate
      onSubmit={(event) => {
        event.preventDefault();
        reviewChanges();
      }}
    >
      <TextField
        label={hostsLabel}
        multiline
        hint={hostsHint}
        hideHintOnError
        value={draft.hosts}
        error={errorFor(error, 'hosts')}
        onBlur={() => {
          const parsed = hostRulesFromText(draft.hosts);
          if (parsed.ok) setDraft((current) => ({ ...current, hosts: hostRulesText(parsed.value) }));
        }}
        onChange={(hosts) => {
          update({ hosts });
        }}
      />
      <PlacementFields
        draft={draft.placement}
        error={errorFor(error, 'placement')}
        onChange={(placement) => {
          update({ placement });
        }}
      />
      <TextField
        label="Extra request headers (optional)"
        hint={headersHint}
        value={draft.headers}
        onChange={(headers) => {
          update({ headers });
        }}
      />
      <PolicyField
        value={draft.approvalPolicy}
        onChange={(approvalPolicy) => {
          update({ approvalPolicy });
        }}
      />
      <RateLimitFields perMinute={draft.perMinute} perDay={draft.perDay} error={error} onChange={update} />
      <GraceField
        label={graceLabel}
        value={draft.grace}
        error={errorFor(error, 'grace')}
        bridgeDefault={false}
        onChange={(grace) => {
          update({ grace });
        }}
      />
      <label>
        Pool
        <select
          className="pool-select"
          value={draft.poolId}
          onChange={(event) => {
            update({ poolId: event.currentTarget.value });
          }}
        >
          {pools.map((pool) => (
            <option key={pool.id} value={pool.id}>
              {pool.name}
            </option>
          ))}
        </select>
      </label>
      {error === null ? null : (
        <p className="inline-error" role="alert">
          Fix the marked field, then review again.
        </p>
      )}
      {message === null ? null : (
        <p className="action-message" aria-live="polite">
          {message}
        </p>
      )}
      {review === null ? (
        <div className="actions">
          <button type="submit" className="primary" disabled={secret.revokedAt !== null}>
            Review changes
          </button>
        </div>
      ) : (
        <section className={access.changes ? 'confirm-notice review-block' : 'review-block review-neutral'} aria-label="Review before saving">
          <h4>Review before saving</h4>
          <ul>
            {reviewLines(secret, pools, review.patch).map((line) => (
              <li key={line}>{line}</li>
            ))}
          </ul>
          {access.lines.map((line) => (
            <p key={line}>
              <strong>{line}</strong>
            </p>
          ))}
          {otherNotes.length > 0 ? (
            <>
              <p className="review-label" id={alsoNoteId}>
                Also note
              </p>
              <ul aria-labelledby={alsoNoteId}>
                {otherNotes.map((warning) => (
                  <li key={warning.reason}>{warningText(warning)}</li>
                ))}
              </ul>
            </>
          ) : null}
          <div className="actions">
            <button
              type="button"
              className="primary"
              onClick={() => {
                confirm(review.patch);
              }}
            >
              Confirm changes
            </button>
            <button
              type="button"
              className="secondary"
              onClick={() => {
                setReview(null);
                setMessage(null);
              }}
            >
              Cancel
            </button>
          </div>
        </section>
      )}
      <WarningList warnings={saved} label="Saved with warnings" />
    </form>
  );
};

const RotationMessage = ({ deadline }: { deadline: string | null }) => {
  const nowMs = useNow(60_000);
  return deadline === null ? (
    <>The new value is current. The old value is destroyed.</>
  ) : (
    <>
      The new value is current. The old value still works until <UntilTime value={deadline} nowMs={nowMs} />.
    </>
  );
};

const rotateConsequence = (secret: SecretPublic, graceSeconds: number): string => {
  const loss = openRollbackDeadline(secret, Date.now()) === null ? '' : 'You lose the option to undo the previous rotation. ';
  if (graceSeconds === 0) return `${loss}The new value is used from now on; the current value is destroyed at once, so you cannot switch back to it.`;
  return `${loss}The new value is used from now on; the current value keeps working for ${durationWords(graceSeconds)} and you can switch back to it until then.`;
};

const RollbackControl = ({ client, secret, onChanged }: { client: SecretsApi; secret: SecretPublic; onChanged: (secret: SecretPublic) => void }) => {
  const nowMs = useNow(60_000);
  const [armed, setArmed] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const deadline = openRollbackDeadline(secret, Date.now());
  if (deadline === null) return message === null ? null : <p className="action-message">{message}</p>;
  return (
    <div className="rollback">
      <p className="preview-line">
        The old value still works until <UntilTime value={deadline} nowMs={nowMs} />; you can switch back to it until then.
      </p>
      <div className="actions">
        <ConfirmableButton
          label="Roll back"
          tone="neutral"
          armed={armed}
          consequence="The old value becomes current again; the new value stops working."
          onArm={() => {
            setArmed(true);
          }}
          onConfirm={() => {
            setArmed(false);
            setMessage('Rolling back…');
            void client.secretRollback(secret.id).then((result) => {
              if (!result.ok) {
                setMessage(actionText(result.error));
                return;
              }
              setMessage('Rolled back: the old value is current again.');
              onChanged(result.value.secret);
            });
          }}
          onCancel={() => {
            setArmed(false);
          }}
        />
      </div>
      {message === null ? null : (
        <p className="action-message" aria-live="polite">
          {message}
        </p>
      )}
    </div>
  );
};

const RotatePanel = ({
  client,
  secret,
  onRotated,
  onArmed,
}: {
  client: SecretsApi;
  secret: SecretPublic;
  onRotated: (secret: SecretPublic) => void;
  onArmed: (armed: boolean) => void;
}) => {
  const [value, setValue] = useState<SecretValueDraft>(emptySecretValue);
  const [grace, setGrace] = useState(String(secret.graceSeconds));
  const [armed, setArmedState] = useState(false);
  const setArmed = (next: boolean) => {
    setArmedState(next);
    onArmed(next);
  };
  const [message, setMessage] = useState<ReactNode>(null);
  const [error, setError] = useState<FieldError>(null);
  const parsedGrace = graceSecondsFrom(grace);
  const effectiveGrace = parsedGrace.ok ? (parsedGrace.value ?? secret.graceSeconds) : secret.graceSeconds;
  const arm = () => {
    const parsed = secretValueFor(secret.placement, value);
    if (!parsed.ok) {
      setError({ field: 'value', message: parsed.message });
      return;
    }
    if (!parsedGrace.ok) {
      setError({ field: 'grace', message: parsedGrace.message });
      return;
    }
    setError(null);
    setMessage(null);
    setArmed(true);
  };

  const rotate = () => {
    const parsed = secretValueFor(secret.placement, value);
    setArmed(false);
    if (!parsed.ok) {
      setError({ field: 'value', message: parsed.message });
      return;
    }
    if (!parsedGrace.ok) return;
    setValue(emptySecretValue);
    setMessage('Rotating…');
    void client
      .secretRotate(secret.id, { value: parsed.value, ...(parsedGrace.value === undefined ? {} : { graceSeconds: parsedGrace.value }) })
      .then((result) => {
        if (!result.ok) {
          setMessage(`${actionText(result.error)}. The new value was cleared; paste it again.`);
          return;
        }
        setGrace(String(result.value.secret.graceSeconds));
        setMessage(<RotationMessage deadline={openRollbackDeadline(result.value.secret, Date.now())} />);
        onRotated(result.value.secret);
      });
  };

  return (
    <form
      className="credential-form"
      aria-label={`Rotate ${secretTitle(secret)}`}
      noValidate
      onSubmit={(event) => {
        event.preventDefault();
        arm();
      }}
    >
      <RollbackControl client={client} secret={secret} onChanged={onRotated} />
      <ValueFields
        basic={secret.placement.kind === 'basic'}
        draft={value}
        error={errorFor(error, 'value')}
        onChange={(next) => {
          setValue(next);
          setArmed(false);
        }}
        label="New value"
      />
      <GraceField
        label="Overlap for this rotation"
        hint="Calls approved before the rotation still run with the old value until then."
        secretDefault={secret.graceSeconds}
        value={grace}
        error={errorFor(error, 'grace')}
        bridgeDefault={false}
        onChange={(next) => {
          setGrace(next);
          setArmed(false);
        }}
      />
      {message === null ? null : (
        <p className="action-message" aria-live="polite">
          {message}
        </p>
      )}
      <div className="actions">
        <ConfirmableButton
          label="Rotate"
          armed={armed}
          disabled={secret.revokedAt !== null}
          tone={effectiveGrace === 0 ? 'danger' : 'primary'}
          consequence={rotateConsequence(secret, effectiveGrace)}
          onArm={arm}
          onConfirm={rotate}
          onCancel={() => {
            setArmed(false);
          }}
        />
      </div>
    </form>
  );
};

type UsageRecord = SecretUsageOutput['records'][number];

const outcomeWords = (record: UsageRecord): string | null => {
  if (record.outcome === null || record.outcome === undefined) return null;
  if (record.outcome === 'failed') return 'failed';
  if (record.outcome === 'waiting') return 'waiting';
  return record.upstreamStatus === null || record.upstreamStatus === undefined ? record.outcome : `HTTP ${String(record.upstreamStatus)}`;
};

const outcomeTone = (record: UsageRecord): string => (record.outcome === 'refused' || record.outcome === 'failed' || record.outcome === 'waiting' ? record.outcome : 'ok');

const usageHost = (record: UsageRecord, hosts: SecretPublic['hosts']): string => {
  if (record.host === null || record.host === undefined) return 'call';
  const rule = hosts.find((candidate) => candidate.host === record.host);
  return rule === undefined ? record.host : hostRuleLabel(rule);
};

const usageLinked = (record: UsageRecord): boolean => record.operationRecordId !== null && record.projectId !== null && record.projectId !== undefined;

const UsageCall = ({ record, hosts, navigate }: { record: UsageRecord; hosts: SecretPublic['hosts']; navigate: (to: string) => void }) => {
  if (record.operationRecordId === null) return <>owner check</>;
  const words = outcomeWords(record);
  const text = (
    <>
      {usageHost(record, hosts)}
      {words === null ? null : (
        <>
          {' · '}
          <span className={`call-code ${outcomeTone(record)}`}>{words}</span>
        </>
      )}
    </>
  );
  const { projectId, operationRecordId } = record;
  if (projectId === null || projectId === undefined) return text;
  const href = callHref(projectId, operationRecordId);
  return (
    <a
      className="usage-link"
      href={appHref(href)}
      onClick={(event) => {
        event.preventDefault();
        navigate(href);
      }}
    >
      {text}
    </a>
  );
};

const UsagePanel = ({ client, secret, navigate }: { client: SecretsApi; secret: SecretPublic; navigate: (to: string) => void }) => {
  const [state, setState] = useState<LoadState<SecretUsageOutput>>({ kind: 'loading' });

  useEffect(() => {
    const controller = new AbortController();
    void client.secretUsage(secret.id, { limit: usagePage }, controller.signal).then((result) => {
      if (controller.signal.aborted) return;
      setState(result.ok ? { kind: 'ready', value: result.value } : { kind: 'error', error: result.error });
    });
    return () => {
      controller.abort();
    };
  }, [client, secret.id, secret.configVersion, secret.currentVersion]);

  if (state.kind === 'loading') return <div className="notice loading">Loading usage…</div>;
  if (state.kind === 'error') return errorPanel(state.error);
  const usage = state.value;

  const more = () => {
    if (usage.nextCursor === null) return;
    void client.secretUsage(secret.id, { cursor: usage.nextCursor, limit: usagePage }).then((result) => {
      if (!result.ok) {
        setState({ kind: 'error', error: result.error });
        return;
      }
      setState({ kind: 'ready', value: { ...result.value, records: [...usage.records, ...result.value.records] } });
    });
  };

  const [onlyAgent] = usage.credentials;
  const logPath = usage.credentials.length === 1 && onlyAgent !== undefined ? `/calls?${new URLSearchParams({ open: `${secretTitle(secret)} ${onlyAgent.id}` }).toString()}` : '/calls';
  const kinds = new Set(usage.records.map((record) => record.callKind));
  const showKind = kinds.size > 1;
  const credentialName = (id: string | null): string => usage.credentials.find((credential) => credential.id === id)?.name ?? (id === null ? '—' : 'unknown agent');
  const days: { day: string; records: SecretUsageOutput['records'] }[] = [];
  for (const record of usage.records) {
    const day = formatDay(record.at);
    const last = days.at(-1);
    if (last?.day === day) last.records.push(record);
    else days.push({ day, records: [record] });
  }
  return (
    <section className="secret-usage" aria-label={`Usage of ${secretTitle(secret)}`}>
      <dl className="admin-meta">
        <div>
          <dt>Calls this minute</dt>
          <dd>
            {usage.buckets.callsPerMinute.used.toLocaleString()} of {usage.buckets.callsPerMinute.limit.toLocaleString()}
          </dd>
        </div>
        <div>
          <dt>Calls today</dt>
          <dd>
            {usage.buckets.callsPerDay.used.toLocaleString()} of {usage.buckets.callsPerDay.limit.toLocaleString()}
          </dd>
        </div>
      </dl>
      <h4>Agent credentials that can use it</h4>
      {usage.credentials.length === 0 ? (
        <p className="muted">No agent credential can use this secret now.</p>
      ) : (
        <ul className="usage-credentials">
          {usage.credentials.map((credential) => (
            <li key={credential.id}>
              {credential.name} · {credential.executionMode === 'auto' ? 'runs without asking' : 'asks you first'}
            </li>
          ))}
        </ul>
      )}
      <h4>{usage.records.length === 0 ? 'Calls' : `Latest ${String(usage.records.length)} calls`}</h4>
      {usage.records.length === 0 ? (
        <p className="muted">No call has used this secret yet.</p>
      ) : (
        <div className={showKind ? 'session-table usage-table with-kind' : 'session-table usage-table'} role="table" aria-label="Recent calls">
          <div role="row">
            <span role="columnheader">Time</span>
            {showKind ? <span role="columnheader">Kind</span> : null}
            <span role="columnheader">Call</span>
            <span role="columnheader">Agent</span>
          </div>
          {days.map((day) => [
            <div role="row" className="usage-day" key={day.day}>
              <span role="rowheader">{day.day}</span>
            </div>,
            ...day.records.map((record) => (
              <div role="row" key={record.seq} className={usageLinked(record) ? 'usage-row--link' : undefined}>
                <span role="cell">
                  <time dateTime={record.at}>{formatSeconds(record.at)}</time>
                </span>
                {showKind ? <span role="cell">{record.callKind}</span> : null}
                <span role="cell" className="usage-call">
                  <UsageCall record={record} hosts={secret.hosts} navigate={navigate} />
                </span>
                <span role="cell" className="usage-agent">
                  {credentialName(record.credentialId)}
                  {usageLinked(record) ? (
                    <span className="call-chevron" aria-hidden="true">
                      ›
                    </span>
                  ) : null}
                </span>
              </div>
            )),
          ])}
        </div>
      )}
      <div className="actions">
        {usage.nextCursor === null ? null : (
          <button type="button" className="secondary" onClick={more}>
            Show more
          </button>
        )}
        <a
          href={appHref(logPath)}
          onClick={(event) => {
            event.preventDefault();
            navigate(logPath);
          }}
        >
          All calls with {secretTitle(secret)} in the Call log
        </a>
      </div>
    </section>
  );
};

const SecretOverview = ({ client, secret, onChanged }: { client: SecretsApi; secret: SecretPublic; onChanged: (secret: SecretPublic) => void }) => {
  const deadline = openRollbackDeadline(secret, Date.now());
  return (
    <div className="secret-overview">
      <dl className="admin-meta">
        <div>
          <dt>Sent as</dt>
          <dd>{sentAs(secret.placement)}</dd>
        </div>
        <div>
          <dt>Hosts</dt>
          <dd>{secret.hosts.map(hostRuleLabel).join(', ')}</dd>
        </div>
        <div>
          <dt>Extra request headers</dt>
          <dd>{secret.extraRequestHeaders.length === 0 ? 'none' : secret.extraRequestHeaders.join(', ')}</dd>
        </div>
        <div>
          <dt>Rate limit</dt>
          <dd>
            {secret.rateLimit.callsPerMinute.toLocaleString()}/min · {secret.rateLimit.callsPerDay.toLocaleString()}/day
          </dd>
        </div>
        <div>
          <dt>After a rotation, the old value keeps working</dt>
          <dd>{graceText(secret.graceSeconds)}</dd>
        </div>
        <div>
          <dt>Version</dt>
          <dd>{versionText(secret)}</dd>
        </div>
      </dl>
      {deadline === null || secret.revokedAt !== null ? null : <RollbackControl client={client} secret={secret} onChanged={onChanged} />}
      <div className="session-table versions-table" role="table" aria-label={`Versions of ${secretTitle(secret)}`}>
        <div role="row">
          <span role="columnheader">Version</span>
          <span role="columnheader">Length</span>
          <span role="columnheader">Usable until</span>
          <span role="columnheader">State</span>
        </div>
        {secret.versions.map((version) => (
          <div role="row" key={version.version}>
            <span role="cell">
              {version.version}
              {version.version === secret.currentVersion ? ' · current' : ''}
            </span>
            <span role="cell">{version.valueLength} bytes</span>
            <span role="cell">{version.usableUntil === null ? '—' : formatDate(version.usableUntil)}</span>
            <span role="cell">{version.destroyedAt === null ? 'stored' : `destroyed ${formatDate(version.destroyedAt)}`}</span>
          </div>
        ))}
      </div>
      <TechnicalDetails items={[['Secret ID', secret.id]]} />
    </div>
  );
};

type ArmedAction = 'revoke' | null;

const tabInset = 16;

const useTabStrip = (open: boolean, tab: SecretTab) => {
  const tabsRef = useRef<HTMLDivElement>(null);
  const [tabFade, setTabFade] = useState<readonly string[]>([]);
  const measureTabs = useCallback(() => {
    const strip = tabsRef.current;
    if (strip === null) return;
    const hiddenLeft = strip.scrollLeft > 1;
    const hiddenRight = strip.scrollLeft + strip.clientWidth < strip.scrollWidth - 1;
    setTabFade([...(hiddenLeft ? ['fade-start'] : []), ...(hiddenRight ? ['fade-end'] : [])]);
  }, []);

  useEffect(() => {
    const strip = tabsRef.current;
    if (!open || strip === null) return undefined;
    const active = strip.querySelector<HTMLElement>('[aria-selected="true"]');
    if (active !== null) {
      const left = active.offsetLeft - tabInset;
      const right = active.offsetLeft + active.offsetWidth + tabInset - strip.clientWidth;
      if (strip.scrollLeft > left) strip.scrollLeft = Math.max(0, left);
      else if (strip.scrollLeft < right) strip.scrollLeft = right;
    }
    measureTabs();
    window.addEventListener('resize', measureTabs);
    return () => {
      window.removeEventListener('resize', measureTabs);
    };
  }, [open, tab, measureTabs]);

  return { tabsRef, tabFade, measureTabs };
};

const SecretCard = ({
  client,
  secret,
  pools,
  nowMs,
  navigate,
  onChanged,
  onRevoked,
  onLeasesChanged,
  inPoolGroup,
  leaseUntil,
  leaseDevices,
  openOnRelease,
}: {
  client: SecretsApi;
  secret: SecretPublic;
  pools: SecretPoolsListOutput;
  nowMs: number;
  inPoolGroup: boolean;
  leaseUntil: string | undefined;
  leaseDevices: readonly string[];
  openOnRelease: boolean;
  navigate: (to: string) => void;
  onChanged: (secret: SecretPublic) => void;
  onRevoked: (message: string) => void;
  onLeasesChanged: () => void;
}) => {
  const [open, setOpen] = useState(openOnRelease);
  const [tab, setTab] = useState<SecretTab>(openOnRelease ? 'release' : 'overview');
  const cardRef = useRef<HTMLElement>(null);
  const [armed, setArmed] = useState<ArmedAction>(null);
  const [rotateArmed, setRotateArmed] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const rollbackDeadline = openRollbackDeadline(secret, nowMs);
  const title = secretTitle(secret);
  const revoked = secret.revokedAt !== null;
  const { tabsRef, tabFade, measureTabs } = useTabStrip(open, tab);

  useEffect(() => {
    if (openOnRelease) cardRef.current?.scrollIntoView({ block: 'start' });
  }, [openOnRelease]);

  return (
    <article ref={cardRef} className={['admin-card', 'secret-card', ...(revoked ? ['revoked'] : []), ...(open ? ['open'] : [])].join(' ')} aria-label={title}>
      <header>
        <div>
          <h3>
            <button
              type="button"
              className="card-toggle"
              aria-expanded={open}
              aria-label={`${open ? 'Hide' : 'Show'} details for ${title}`}
              onClick={() => {
                setOpen((value) => !value);
              }}
            >
              {inPoolGroup ? secret.name : title}
            </button>
          </h3>
          {secret.description.length === 0 ? null : <p className="muted">{secret.description}</p>}
          {revoked ? (
            <p className="secret-tags muted">Revoked {formatDate(secret.revokedAt)}</p>
          ) : (
            <p className="secret-tags">
              <span className={secret.approvalPolicy === 'auto' ? 'secret-tag secret-tag--attention' : 'secret-tag'}>{policyTags[secret.approvalPolicy]}</span>
              <span className="secret-tag">{deviceTags[secretReleaseMode(secret)]}</span>
              <span className="muted secret-used">{secret.lastUsedAt === null ? 'Never used' : `Last used ${relativeTime(secret.lastUsedAt, nowMs)}`}</span>
            </p>
          )}
        </div>
        <div className="card-tags">
          {revoked ? <span className="status-pill status-rejected">Revoked</span> : null}
          {revoked || rollbackDeadline === null ? null : (
            <span className="status-pill status-approved">
              Old value works until <UntilTime value={rollbackDeadline} nowMs={nowMs} />
            </span>
          )}
          {revoked || leaseUntil === undefined ? null : (
            <span className="status-pill status-approved">
              On a device until <UntilTime value={leaseUntil} nowMs={nowMs} />
            </span>
          )}
          <span className="card-chevron" aria-hidden="true" />
        </div>
      </header>
      {open ? (
        <>
          {revoked ? null : (
            <div className={['secret-tabs', ...tabFade].join(' ')} role="tablist" aria-label={`${title} sections`} ref={tabsRef} onScroll={measureTabs}>
              {secretTabs.map((item) => (
                <button
                  key={item.id}
                  type="button"
                  role="tab"
                  aria-selected={tab === item.id}
                  className={tab === item.id ? 'active' : ''}
                  onClick={() => {
                    setTab(item.id);
                  }}
                >
                  {item.label}
                </button>
              ))}
            </div>
          )}
          <div role="tabpanel" aria-label={`${title} ${revoked ? 'overview' : tab}`}>
            {revoked || tab === 'overview' ? <SecretOverview client={client} secret={secret} onChanged={onChanged} /> : null}
            {!revoked && tab === 'settings' ? <BindingEditor client={client} secret={secret} pools={pools} onSaved={onChanged} /> : null}
            {!revoked && tab === 'rotate' ? <RotatePanel client={client} secret={secret} onRotated={onChanged} onArmed={setRotateArmed} /> : null}
            {!revoked && tab === 'usage' ? <UsagePanel client={client} secret={secret} navigate={navigate} /> : null}
            {!revoked && tab === 'release' ? <SecretReleasePanel client={client} secret={secret} onChanged={onChanged} onLeasesChanged={onLeasesChanged} navigate={navigate} /> : null}
          </div>
          {message === null ? null : (
            <p className="action-message" aria-live="polite">
              {message}
            </p>
          )}
          {revoked || (rotateArmed && tab === 'rotate') ? null : (
            <footer className="card-footer actions">
              <ConfirmableButton
                label="Revoke secret"
                heading={`Revoke ${secret.name}?`}
                confirmLabel={`Revoke ${secret.name}`}
                notice="danger"
                armed={armed === 'revoke'}
                consequence={revokeConsequence(secret, leaseUntil, leaseDevices)}
                onArm={() => {
                  setArmed('revoke');
                }}
                onConfirm={() => {
                  setArmed(null);
                  setMessage('Revoking…');
                  void client.secretRevoke(secret.id).then((result) => {
                    if (!result.ok) {
                      setMessage(actionText(result.error));
                      return;
                    }
                    onRevoked(`Secret ${title} revoked; every stored version is destroyed. Revoke the token at the provider too.`);
                    onChanged(result.value.secret);
                  });
                }}
                onCancel={() => {
                  setArmed(null);
                }}
              />
            </footer>
          )}
        </>
      ) : null}
    </article>
  );
};

const UntilTime = ({ value, nowMs }: { value: string; nowMs: number }) => (
  <time className="until-time" dateTime={value} title={formatDate(value)}>
    {formatTime(value)}, <span className="nowrap">{relativeTime(value, nowMs)}</span>
  </time>
);

const revokeConsequence = (secret: SecretPublic, leaseUntil: string | undefined, devices: readonly string[]): string => {
  const head = 'Revoking destroys every stored version of this secret.';
  const tail = 'The token stays valid at the provider until you revoke it there.';
  if (secretReleaseMode(secret) === 'off') return `${head} ${tail}`;
  const lease =
    leaseUntil === undefined || devices.length === 0
      ? 'No device can fetch it again.'
      : `The lease of ${andList(devices)}, open until ${formatTime(leaseUntil)}, ends now, and no device can fetch it again.`;
  return `${head} ${lease} ${tail}`;
};

const activeCountText = (secrets: readonly SecretPublic[]): string => {
  const revoked = secrets.filter((secret) => secret.revokedAt !== null).length;
  const active = countText(secrets.length - revoked, 'secret', 'secrets');
  return revoked === 0 ? active : `${active} · ${String(revoked)} revoked`;
};

const ListCount = ({ secrets, leases }: { secrets: readonly SecretPublic[]; leases: LiveLeases }) =>
  leases.count === 0 ? (
    activeCountText(secrets)
  ) : (
    <>
      {activeCountText(secrets)} · <span className="nowrap">{`${String(leases.count)} on a device now`}</span>
    </>
  );

const PoolForm = ({
  client,
  focusOnOpen,
  onCreated,
  onCancel,
}: {
  client: SecretsApi;
  focusOnOpen: boolean;
  onCreated: (pool: SecretPoolPublic) => void;
  onCancel: (() => void) | null;
}) => {
  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const [message, setMessage] = useState<string | null>(null);
  const [nameError, setNameError] = useState<string | null>(null);
  const formRef = useRef<HTMLFormElement>(null);

  useEffect(() => {
    if (focusOnOpen) formRef.current?.querySelector('input')?.focus();
  }, [focusOnOpen]);

  const create = () => {
    if (name.trim().length === 0) {
      setNameError('Enter a pool name');
      return;
    }
    setNameError(null);
    setMessage('Creating pool…');
    void client.secretPoolCreate({ name: name.trim(), ...(description.trim().length === 0 ? {} : { description: description.trim() }) }).then((result) => {
      if (!result.ok) {
        setMessage(actionText(result.error));
        return;
      }
      setName('');
      setDescription('');
      setMessage(`Pool ${result.value.name} created.`);
      onCreated(result.value);
    });
  };

  return (
    <form
      ref={formRef}
      className="credential-form pool-form"
      aria-label="Create pool"
      onSubmit={(event) => {
        event.preventDefault();
        create();
      }}
    >
      <TextField
        label="Pool name"
        placeholder="e.g. personal-apis"
        value={name}
        error={nameError}
        onChange={(next) => {
          setName(next);
          setNameError(null);
        }}
      />
      <TextField label="Pool description (optional)" value={description} onChange={setDescription} />
      {message === null ? null : (
        <p className="action-message" aria-live="polite">
          {message}
        </p>
      )}
      <div className="actions">
        <button type="submit" className="primary">
          Create pool
        </button>
        {onCancel === null ? null : (
          <button type="button" className="secondary" onClick={onCancel}>
            Cancel
          </button>
        )}
      </div>
    </form>
  );
};

const FirstPool = ({ client, onCreated }: { client: SecretsApi; onCreated: (pool: SecretPoolPublic) => void }) => (
  <section className="admin-section" aria-label="Secret pools">
    <div className="content-heading">
      <h2>Step 1: create a pool</h2>
    </div>
    <p className="muted">A pool groups secrets, for example per project or per person. Agent credentials name the pools they may use. Next: store a secret in it.</p>
    <PoolForm client={client} focusOnOpen={false} onCreated={onCreated} onCancel={null} />
  </section>
);

const PoolTools = ({
  client,
  pool,
  empty,
  onDeleted,
}: {
  client: SecretsApi;
  pool: SecretPoolsListOutput[number];
  empty: boolean;
  onDeleted: (pool: SecretPoolPublic) => void;
}) => {
  const [armed, setArmed] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  return (
    <div className="pool-tools">
      {pool.description.length === 0 ? null : <p className="muted pool-description">{pool.description}</p>}
      {empty ? (
        <div className="actions">
          <ConfirmableButton
            label="Delete pool"
            confirmLabel={`Delete ${pool.name}`}
            armed={armed}
            consequence={`The empty pool ${pool.name} goes away. Agent credentials that name it can use nothing in it.`}
            onArm={() => {
              setArmed(true);
            }}
            onConfirm={() => {
              setArmed(false);
              setMessage('Deleting pool…');
              void client.secretPoolDelete(pool.id).then((result) => {
                if (!result.ok) {
                  setMessage(actionText(result.error));
                  return;
                }
                onDeleted(result.value.pool);
              });
            }}
            onCancel={() => {
              setArmed(false);
            }}
          />
        </div>
      ) : null}
      {message === null ? null : (
        <p className="action-message" aria-live="polite">
          {message}
        </p>
      )}
    </div>
  );
};

const bySecret = (left: SecretPublic, right: SecretPublic): number => left.pool.localeCompare(right.pool) || left.name.localeCompare(right.name);

const SecretList = ({
  client,
  data,
  focusFormOnMount,
  openRelease,
  navigate,
  onChanged,
  onCreated,
  onLeasesChanged,
  onPoolCreated,
  onPoolDeleted,
}: {
  client: SecretsApi;
  data: SecretsData;
  focusFormOnMount: boolean;
  openRelease: string | null;
  navigate: (to: string) => void;
  onChanged: (secret: SecretPublic) => void;
  onCreated: (secret: SecretPublic) => void;
  onLeasesChanged: () => void;
  onPoolCreated: (pool: SecretPoolPublic) => void;
  onPoolDeleted: (pool: SecretPoolPublic) => void;
}) => {
  const [formOpen, setFormOpen] = useState<boolean | null>(null);
  const [poolFormOpen, setPoolFormOpen] = useState(false);
  const addPoolRef = useRef<HTMLButtonElement>(null);
  const closePoolForm = () => {
    setPoolFormOpen(false);
    addPoolRef.current?.focus();
  };
  const [poolFilter, setPoolFilter] = useState<string | null>(null);
  const [nameFilter, setNameFilter] = useState('');
  const [listMessage, setListMessage] = useState<string | null>(null);
  const [returnFocus, setReturnFocus] = useState(false);
  const storeRef = useRef<HTMLButtonElement>(null);
  const nowMs = useNow(60_000);
  const showForm = formOpen ?? data.secrets.length === 0;
  const query = nameFilter.trim().toLowerCase();
  const matches = (secret: SecretPublic) => (poolFilter === null || secret.pool === poolFilter) && (query.length === 0 || secret.name.toLowerCase().includes(query));
  const active = data.secrets.filter((secret) => secret.revokedAt === null && matches(secret)).sort(bySecret);
  const revoked = data.secrets.filter((secret) => secret.revokedAt !== null && matches(secret)).sort(bySecret);
  const filteredPool = data.pools.find((pool) => pool.name === poolFilter);
  const poolsShown = [...new Set([...(filteredPool === undefined ? [] : [filteredPool.name]), ...active.map((secret) => secret.pool)])];
  const activeIn = (pool: string): number => data.secrets.filter((secret) => secret.revokedAt === null && secret.pool === pool).length;
  const emptyPool = (pool: string): boolean => data.secrets.every((secret) => secret.pool !== pool);
  const revokedIn = (pool: string): number => data.secrets.filter((secret) => secret.revokedAt !== null && secret.pool === pool).length;
  const createForm = showForm ? (
    <SecretCreateForm
      client={client}
      pools={data.pools}
      initialPoolId={filteredPool?.id ?? ''}
      onCreated={(secret) => {
        setFormOpen(true);
        onCreated(secret);
      }}
      onClose={
        data.secrets.length === 0
          ? null
          : () => {
              setFormOpen(false);
              setReturnFocus(true);
            }
      }
      focusOnOpen={formOpen ?? focusFormOnMount}
    />
  ) : null;
  useEffect(() => {
    if (!returnFocus || showForm) return;
    storeRef.current?.focus();
    setReturnFocus(false);
  }, [returnFocus, showForm]);
  const card = (inPoolGroup: boolean) => (secret: SecretPublic) => (
    <SecretCard
      key={secret.id}
      client={client}
      secret={secret}
      pools={data.pools}
      nowMs={nowMs}
      navigate={navigate}
      onChanged={onChanged}
      onRevoked={setListMessage}
      onLeasesChanged={onLeasesChanged}
      inPoolGroup={inPoolGroup}
      leaseUntil={data.leases.untilBySecret.get(secret.id)}
      leaseDevices={data.leases.devicesBySecret.get(secret.id) ?? []}
      openOnRelease={secret.id === openRelease}
    />
  );
  return (
    <>
      {createForm}
      <section className="admin-section" aria-label="Secret list">
        <div className="content-heading">
          <div className="heading-line stack-phone">
            <h2>Stored secrets</h2>
            <HeadingCount>
              <ListCount secrets={data.secrets} leases={data.leases} />
            </HeadingCount>
          </div>
          {showForm ? null : (
            <button
              ref={storeRef}
              type="button"
              className="primary"
              onClick={() => {
                setFormOpen(true);
              }}
            >
              Store a secret
            </button>
          )}
        </div>
        {data.secrets.length === 0 ? <div className="notice empty">No secrets are stored yet.</div> : null}
        {listMessage === null ? null : (
          <p className="action-message" aria-live="polite">
            {listMessage}
          </p>
        )}
        {data.pools.length === 0 ? null : (
          <div className="list-filters">
            <div className="pool-filter" role="group" aria-label="Filter by pool">
              <button
                type="button"
                className={poolFilter === null ? 'chip active' : 'chip'}
                aria-pressed={poolFilter === null}
                onClick={() => {
                  setPoolFilter(null);
                }}
              >
                All pools
              </button>
              {data.pools.map((pool) => (
                <button
                  key={pool.id}
                  type="button"
                  className={poolFilter === pool.name ? 'chip active' : 'chip'}
                  aria-pressed={poolFilter === pool.name}
                  title={pool.description}
                  onClick={() => {
                    setPoolFilter(poolFilter === pool.name ? null : pool.name);
                  }}
                >
                  {pool.name} <span className="chip-count">· {activeIn(pool.name)}</span>
                </button>
              ))}
              <button
                ref={addPoolRef}
                type="button"
                className="chip chip--add"
                aria-expanded={poolFormOpen}
                onClick={() => {
                  setPoolFormOpen((shown) => !shown);
                }}
              >
                + New pool
              </button>
            </div>
            {data.secrets.length === 0 ? null : (
              <TextField label="Filter by name" labelHidden placeholder="Filter by name" value={nameFilter} onChange={setNameFilter} />
            )}
          </div>
        )}
        {poolFormOpen ? (
          <PoolForm
            client={client}
            focusOnOpen
            onCreated={(pool) => {
              closePoolForm();
              onPoolCreated(pool);
            }}
            onCancel={closePoolForm}
          />
        ) : null}
        {poolsShown.map((pool) => {
          const listed = data.pools.find((item) => item.name === pool);
          return (
            <section className="pool-group" key={pool} aria-label={`Pool ${pool}`}>
              <h3 className="pool-heading">{pool}</h3>
              {listed === undefined || poolFilter !== pool ? null : (
                <PoolTools
                  client={client}
                  pool={listed}
                  empty={emptyPool(pool)}
                  onDeleted={(deleted) => {
                    setPoolFilter(null);
                    onPoolDeleted(deleted);
                  }}
                />
              )}
              {activeIn(pool) === 0 && emptyPool(pool) ? <p className="muted">No secret in this pool yet.</p> : null}
              {poolFilter === pool && activeIn(pool) === 0 && !emptyPool(pool) ? (
                <p className="muted">Holds {countText(revokedIn(pool), 'revoked secret', 'revoked secrets')}, so this pool cannot be deleted.</p>
              ) : null}
              <div className="admin-list">{active.filter((secret) => secret.pool === pool).map(card(true))}</div>
            </section>
          );
        })}
        {data.secrets.length > 0 && active.length === 0 && revoked.length === 0 && filteredPool === undefined ? <p className="muted">No secret matches the filter.</p> : null}
        {revoked.length === 0 ? null : (
          <details className="revoked-group">
            <summary>Revoked ({revoked.length})</summary>
            <div className="admin-list">{revoked.map(card(false))}</div>
          </details>
        )}
      </section>
    </>
  );
};

export const SecretsPage = ({ client, navigate, openRelease = null }: { client: SecretsApi; navigate: (to: string) => void; openRelease?: string | null }) => {
  const [state, setState] = useState<LoadState<SecretsData>>({ kind: 'loading' });
  const [focusSecretForm, setFocusSecretForm] = useState(false);

  const load = useCallback(
    (signal?: AbortSignal) =>
      Promise.all([client.secretPoolsList(signal), client.secretsList(signal), client.releaseProfilesList(signal)]).then(([pools, secrets, profiles]) => {
        if (signal?.aborted) return;
        if (!pools.ok) {
          setState({ kind: 'error', error: pools.error });
          return;
        }
        if (!secrets.ok) {
          setState({ kind: 'error', error: secrets.error });
          return;
        }
        // why: release may be switched off on this server; the list then simply shows no lease
        setState({ kind: 'ready', value: { pools: pools.value, secrets: secrets.value, leases: profiles.ok ? liveLeasesOf(profiles.value) : noLeases } });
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

  const replaceSecret = (secret: SecretPublic) => {
    setState((current) =>
      current.kind === 'ready'
        ? { kind: 'ready', value: { ...current.value, secrets: current.value.secrets.map((item) => (item.id === secret.id ? secret : item)) } }
        : current,
    );
    void load();
  };

  const addSecret = (secret: SecretPublic) => {
    setState((current) => (current.kind === 'ready' ? { kind: 'ready', value: { ...current.value, secrets: [...current.value.secrets, secret] } } : current));
    void load();
  };

  const firstRun = state.kind === 'ready' && state.value.pools.length === 0 && state.value.secrets.length === 0;

  const addPool = (pool: SecretPoolPublic) => {
    if (firstRun) setFocusSecretForm(true);
    setState((current) =>
      current.kind === 'ready' ? { kind: 'ready', value: { ...current.value, pools: [...current.value.pools, { ...pool, secretCount: 0 }] } } : current,
    );
  };

  const removePool = (pool: SecretPoolPublic) => {
    setState((current) =>
      current.kind === 'ready' ? { kind: 'ready', value: { ...current.value, pools: current.value.pools.filter((item) => item.id !== pool.id) } } : current,
    );
  };

  return (
    <section className="content admin-page">
      <div className="detail-heading">
        <div>
          <h1>Secrets</h1>
          <p className="muted">Values are write-only: the bridge never shows a stored value, to agents or to you.</p>
        </div>
      </div>
      {state.kind === 'loading' ? <div className="notice loading">Loading secrets…</div> : null}
      {state.kind === 'error' ? errorPanel(state.error) : null}
      {state.kind === 'ready' ? (
        <>
          {firstRun ? (
            <FirstPool client={client} onCreated={addPool} />
          ) : (
            <SecretList
              client={client}
              data={state.value}
              focusFormOnMount={focusSecretForm}
              openRelease={openRelease}
              navigate={navigate}
              onChanged={replaceSecret}
              onCreated={addSecret}
              onLeasesChanged={() => {
                void load();
              }}
              onPoolCreated={addPool}
              onPoolDeleted={removePool}
            />
          )}
        </>
      ) : null}
    </section>
  );
};
