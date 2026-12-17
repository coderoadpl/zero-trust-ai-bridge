import type { SecretCreateInput, SecretPublic } from '#core/contract/index.js';
import { SecretHostRuleSchema, SecretPlacementSchema, type SecretHostRule, type SecretPlacement } from '#core/domain/index.js';

export const placementKinds = ['header', 'query', 'basic', 'json_body', 'cookie'] as const;
export const headerSchemes = ['bearer', 'token', 'raw', 'prefix'] as const;

type PlacementKind = (typeof placementKinds)[number];
type HeaderScheme = (typeof headerSchemes)[number];

export const placementKindLabels: Readonly<Record<PlacementKind, string>> = {
  header: 'A request header',
  query: 'A query parameter',
  basic: 'Basic auth',
  json_body: 'A JSON body field',
  cookie: 'A cookie',
};

export const headerSchemeLabels: Readonly<Record<HeaderScheme, string>> = {
  bearer: 'Bearer token',
  token: 'Token',
  raw: 'The value as is',
  prefix: 'Custom prefix',
};

export interface PlacementDraft {
  kind: PlacementKind;
  name: string;
  scheme: HeaderScheme;
  prefix: string;
  path: string;
}

export type Parsed<T> = { ok: true; value: T } | { ok: false; message: string; field?: string };

export const defaultPlacementDraft: PlacementDraft = { kind: 'header', name: 'Authorization', scheme: 'bearer', prefix: '', path: '' };

export const placementDraftFrom = (placement: SecretPlacement): PlacementDraft => {
  if (placement.kind === 'header') {
    return { ...defaultPlacementDraft, name: placement.name, scheme: placement.scheme, prefix: placement.scheme === 'prefix' ? placement.prefix : '' };
  }
  if (placement.kind === 'json_body') return { ...defaultPlacementDraft, kind: 'json_body', name: '', path: placement.path.join('.') };
  if (placement.kind === 'basic') return { ...defaultPlacementDraft, kind: 'basic', name: '' };
  return { ...defaultPlacementDraft, kind: placement.kind, name: placement.name };
};

const placementCandidate = (draft: PlacementDraft): unknown => {
  if (draft.kind === 'header') {
    return draft.scheme === 'prefix'
      ? { kind: 'header', name: draft.name.trim(), scheme: 'prefix', prefix: draft.prefix }
      : { kind: 'header', name: draft.name.trim(), scheme: draft.scheme };
  }
  if (draft.kind === 'json_body') return { kind: 'json_body', path: draft.path.split('.').map((key) => key.trim()) };
  if (draft.kind === 'basic') return { kind: 'basic' };
  return { kind: draft.kind, name: draft.name.trim() };
};

export const placementFromDraft = (draft: PlacementDraft): Parsed<SecretPlacement> => {
  const parsed = SecretPlacementSchema.safeParse(placementCandidate(draft));
  return parsed.success ? { ok: true, value: parsed.data } : { ok: false, message: `Placement ${draft.kind} is not valid: check the name, prefix or path.`, field: 'placement' };
};

export const placementLabel = (placement: SecretPlacement): string => {
  if (placement.kind === 'header') return `header:${placement.name}:${placement.scheme === 'prefix' ? `prefix=${placement.prefix}` : placement.scheme}`;
  if (placement.kind === 'json_body') return `json:${placement.path.join('.')}`;
  if (placement.kind === 'basic') return 'basic';
  return `${placement.kind}:${placement.name}`;
};

const schemeWords: Readonly<Record<string, string>> = { bearer: 'Bearer …', token: 'token …', raw: '…' };

export const sentAs = (placement: SecretPlacement): string => {
  if (placement.kind === 'header') return `${placement.name}: ${placement.scheme === 'prefix' ? `${placement.prefix}…` : (schemeWords[placement.scheme] ?? '…')}`;
  if (placement.kind === 'json_body') return `JSON body field ${placement.path.join('.')}`;
  if (placement.kind === 'basic') return 'Basic authentication (username and password)';
  if (placement.kind === 'query') return `URL query ${placement.name}=…`;
  return `Cookie ${placement.name}=…`;
};

export const hostRuleLabel = (rule: SecretHostRule): string => `${rule.scheme}://${rule.host}${rule.port === undefined ? '' : `:${String(rule.port)}`}`;

const HOST_LINE = /^(?:(https|http):\/\/)?([^:/\s]+)(?::(\d{1,5}))?$/u;

const hostRuleFromLine = (line: string): Parsed<SecretHostRule> => {
  const match = HOST_LINE.exec(line);
  const parsed = SecretHostRuleSchema.safeParse(
    match === null
      ? null
      : {
          host: match[2]?.toLowerCase(),
          scheme: match[1] ?? 'https',
          ...(match[3] === undefined ? {} : { port: Number(match[3]) }),
        },
  );
  return parsed.success
    ? { ok: true, value: parsed.data }
    : { ok: false, message: `"${line}" is not a host name. Example: api.example.com`, field: 'hosts' };
};

export const hostRulesFromText = (text: string): Parsed<SecretHostRule[]> => {
  const lines = text
    .split(/[\n,]/u)
    .map((line) => line.trim())
    .filter((line) => line.length > 0);
  if (lines.length === 0) return { ok: false, message: 'Add at least one host.', field: 'hosts' };
  const rules: SecretHostRule[] = [];
  for (const line of lines) {
    const rule = hostRuleFromLine(line);
    if (!rule.ok) return rule;
    rules.push(rule.value);
  }
  return { ok: true, value: rules };
};

export const hostRulesText = (rules: readonly SecretHostRule[]): string => rules.map(hostRuleLabel).join('\n');

export const headerNamesFromText = (text: string): string[] =>
  text
    .split(/[\n,]/u)
    .map((name) => name.trim())
    .filter((name) => name.length > 0);

export const positiveInteger = (text: string, label: string): Parsed<number> => {
  const value = Number(text.trim());
  return Number.isInteger(value) && value > 0 ? { ok: true, value } : { ok: false, message: `${label} must be a positive whole number.` };
};

export const graceSecondsFrom = (text: string): Parsed<number | undefined> => {
  if (text.trim().length === 0) return { ok: true, value: undefined };
  const value = Number(text.trim());
  return Number.isInteger(value) && value >= 0 ? { ok: true, value } : { ok: false, message: 'Enter a whole number of seconds, e.g. 3600 for one hour.', field: 'grace' };
};

export interface SecretValueDraft {
  token: string;
  username: string;
  password: string;
}

export const emptySecretValue: SecretValueDraft = { token: '', username: '', password: '' };

export const secretValueFor = (placement: SecretPlacement, draft: SecretValueDraft): Parsed<SecretCreateInput['value']> => {
  if (placement.kind === 'basic') {
    return draft.username.length === 0 || draft.password.length === 0
      ? { ok: false, message: 'Enter the username and the password.', field: 'value' }
      : { ok: true, value: { username: draft.username, password: draft.password } };
  }
  return draft.token.length === 0 ? { ok: false, message: 'Enter the secret value.', field: 'value' } : { ok: true, value: draft.token };
};

export const openRollbackDeadline = (secret: SecretPublic, nowMs: number): string | null => {
  if (secret.revokedAt !== null) return null;
  const previous = secret.versions.find((version) => version.version === secret.currentVersion - 1);
  if (previous === undefined || previous.destroyedAt !== null || previous.usableUntil === null) return null;
  return Date.parse(previous.usableUntil) > nowMs ? previous.usableUntil : null;
};
