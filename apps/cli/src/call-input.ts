import {
  err,
  jsonValueSchema,
  ok,
  schemeDefaultPort,
  SecretHostRuleSchema,
  validation,
  type AppError,
  type JsonObject,
  type Result,
  type SecretHostRule,
} from '#core/domain/index.js';
import { httpRequestMeta, isRequestPath, type HttpRequestInput } from '#core/domain/operations/http/index.js';

export interface CallTarget {
  scheme: SecretHostRule['scheme'];
  host: string;
  port?: number;
  path: string;
  query: [string, string][];
}

type CallBody = NonNullable<HttpRequestInput['body']>;

const URL_SHAPE = /^([A-Za-z][A-Za-z0-9+.-]*):\/\/([^/?#]*)([^?#]*)(?:\?([^#]*))?$/su;

const refused = (message: string, reason: string): AppError => validation(message, { reason });

const AUTHORITY = /^([^:[\]\\]+)(?::(\d{1,5}))?$/u;

const invalidUrl = (): AppError => refused('The URL must be an absolute https:// or http:// URL', 'url_invalid');

const explicitPort = (scheme: SecretHostRule['scheme'], digits: string | undefined): Result<number | undefined, AppError> => {
  if (digits === undefined) return ok(undefined);
  const port = Number(digits);
  if (port < 1 || port > 65_535) return err(invalidUrl());
  return ok(port === schemeDefaultPort(scheme) ? undefined : port);
};

export const parseCallUrl = (raw: string): Result<CallTarget, AppError> => {
  if (raw.includes('#')) return err(refused('The URL must not carry a fragment', 'fragment_not_allowed'));
  const shape = URL_SHAPE.exec(raw);
  if (shape === null) return err(invalidUrl());
  const [, rawScheme = '', authority = '', rawPath = '', rawQuery] = shape;
  const scheme = SecretHostRuleSchema.shape.scheme.safeParse(rawScheme.toLowerCase());
  if (!scheme.success) return err(refused('The URL scheme must be https or http', 'scheme_not_allowed'));
  if (authority.includes('@')) return err(refused('The URL must not carry user information', 'userinfo_not_allowed'));
  const hostPort = AUTHORITY.exec(authority);
  if (hostPort?.[1] === undefined) return err(invalidUrl());
  const port = explicitPort(scheme.data, hostPort[2]);
  if (!port.ok) return port;
  const path = rawPath === '' ? '/' : rawPath;
  if (!isRequestPath(path)) return err(refused('The URL path is not allowed', 'path_invalid'));
  return ok({
    scheme: scheme.data,
    host: hostPort[1].toLowerCase(),
    ...(port.value === undefined ? {} : { port: port.value }),
    path,
    query: rawQuery === undefined || rawQuery === '' ? [] : [...new URLSearchParams(rawQuery).entries()],
  });
};

export const parseCallMethod = (raw: string): Result<HttpRequestInput['method'], AppError> => {
  const parsed = httpRequestMeta.input.shape.method.safeParse(raw.toUpperCase());
  return parsed.success ? ok(parsed.data) : err(refused('Method must be GET, HEAD, POST, PUT, PATCH or DELETE', 'method_invalid'));
};

export const parseHeaderOptions = (values: readonly string[]): Result<Record<string, string>, AppError> => {
  const headers: Record<string, string> = {};
  const seen = new Set<string>();
  for (const entry of values) {
    const colon = entry.indexOf(':');
    const name = colon < 0 ? '' : entry.slice(0, colon).trim();
    if (name === '') return err(refused("A header must be given as 'Name: value'", 'header_invalid'));
    if (seen.has(name.toLowerCase())) return err(validation('A header is given twice', { reason: 'duplicate_header', header: name }));
    seen.add(name.toLowerCase());
    headers[name] = entry.slice(colon + 1).replace(/^[\t ]+|[\t ]+$/gu, '');
  }
  return ok(headers);
};

export const parseFormFields = (values: readonly string[]): Result<[string, string][], AppError> => {
  const fields: [string, string][] = [];
  for (const entry of values) {
    const equals = entry.indexOf('=');
    if (equals < 1) return err(refused('A form field must be given as name=value', 'form_field_invalid'));
    fields.push([entry.slice(0, equals), entry.slice(equals + 1)]);
  }
  return ok(fields);
};

export const jsonCallBody = (text: string): Result<CallBody, AppError> => {
  try {
    return ok({ kind: 'json', value: jsonValueSchema.parse(JSON.parse(text)) });
  } catch {
    return err(refused('The JSON body is not valid JSON', 'body_invalid'));
  }
};

export const buildCallInput = (parts: {
  pool: string;
  secret: string;
  method: HttpRequestInput['method'];
  target: CallTarget;
  headers: Record<string, string>;
  body: CallBody | null;
}): Result<JsonObject, AppError> => {
  const input = {
    pool: parts.pool,
    secret: parts.secret,
    method: parts.method,
    host: parts.target.host,
    ...(parts.target.port === undefined ? {} : { port: parts.target.port }),
    path: parts.target.path,
    ...(parts.target.query.length === 0 ? {} : { query: parts.target.query }),
    ...(Object.keys(parts.headers).length === 0 ? {} : { headers: parts.headers }),
    ...(parts.body === null ? {} : { body: parts.body }),
  };
  if ((parts.method === 'GET' || parts.method === 'HEAD') && parts.body !== null) {
    return err(refused('GET and HEAD requests carry no body', 'body_not_allowed'));
  }
  const parsed = httpRequestMeta.input.safeParse(input);
  if (!parsed.success) return err(validation('Invalid call', { reason: 'input_invalid', issues: parsed.error.issues.map((issue) => ({ path: issue.path.join('.'), message: issue.message })) }));
  return ok({ ...input });
};
