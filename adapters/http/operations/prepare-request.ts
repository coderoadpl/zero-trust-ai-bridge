import {
  constraintViolation,
  err,
  hostRulePort,
  isAdmittedAgentHeader,
  ok,
  schemeDefaultPort,
  validation,
  type AppError,
  type JsonValue,
  type Result,
  type Secret,
  type SecretHostRule,
} from '#core/domain/index.js';
import { httpRequestMeta, isRequestPath, type HttpRequestInput } from '#core/domain/operations/http/index.js';
import type { PreparedRequest } from '#core/server/index.js';

import { agentContentTypeRefusal, placementNameCollision, placementPlan, sameName, withJsonField, type PlacementPlan } from '../placement.js';
import { secretMarker } from '../scrub.js';
import { sentUrlMatches } from '../sent-url.js';

export interface SecretRequestBinding {
  pool: string;
  secret: Pick<Secret, 'name' | 'placement' | 'hosts' | 'extraRequestHeaders' | 'configVersion'>;
}

export interface RequestLimits {
  maxRequestBytes: number;
}

export interface PreparedHttpRequest {
  request: PreparedRequest;
  placement: PlacementPlan;
  url: string;
  bodyBytes: number;
}

type Pairs = readonly (readonly [string, string])[];

const MAX_AGENT_HEADERS = 32;
const MAX_AGENT_HEADER_BYTES = 8192;
const HEADER_VALUE = /^[\t\x20-\x7e]*$/u;

const refuse = (message: string, reason: string, extra: Record<string, unknown> = {}): AppError => validation(message, { reason, ...extra });

const matchingRule = (hosts: readonly SecretHostRule[], host: string, port: number | undefined): SecretHostRule | null => {
  const candidates = hosts.filter(
    (rule) => rule.host === host && hostRulePort(rule) === (port ?? schemeDefaultPort(rule.scheme)),
  );
  return candidates.find((rule) => rule.scheme === 'https') ?? candidates[0] ?? null;
};

const agentHeaders = (input: HttpRequestInput, binding: SecretRequestBinding): Result<Pairs, AppError> => {
  const entries = Object.entries(input.headers ?? {});
  const totalBytes = entries.reduce((sum, [name, value]) => sum + Buffer.byteLength(name) + Buffer.byteLength(value), 0);
  if (entries.length > MAX_AGENT_HEADERS || totalBytes > MAX_AGENT_HEADER_BYTES) {
    return err(refuse(`Agent headers are limited to ${String(MAX_AGENT_HEADERS)} names and ${String(MAX_AGENT_HEADER_BYTES)} bytes`, 'headers_too_large'));
  }
  const { placement } = binding.secret;
  const seen = new Set<string>();
  for (const [name, value] of entries) {
    const lower = name.toLowerCase();
    if (seen.has(lower)) return err(refuse('Request headers repeat a name', 'duplicate_header', { header: name }));
    seen.add(lower);
    if (!HEADER_VALUE.test(value)) return err(refuse('Request header value is malformed', 'forbidden_header', { header: name }));
    if (placement.kind === 'header' && sameName(name, placement.name)) {
      return err(refuse('Request header collides with the secret placement', 'placement_collision', { header: name }));
    }
    if (!isAdmittedAgentHeader(binding.secret, name)) return err(refuse('Request header is not allowed', 'forbidden_header', { header: name }));
    const contentTypeRefusal = lower === 'content-type' ? agentContentTypeRefusal(name, value, input.body) : null;
    if (contentTypeRefusal !== null) return err(contentTypeRefusal);
  }
  return ok(entries);
};

const placedJsonBody = (input: HttpRequestInput, plan: PlacementPlan, path: readonly string[]): Result<JsonValue, AppError> => {
  const { body } = input;
  if (input.method === 'GET' || input.method === 'HEAD' || body?.kind !== 'json' || typeof body.value !== 'object' || body.value === null || Array.isArray(body.value)) {
    return err(refuse('The secret placement needs a JSON object body', 'body_not_allowed'));
  }
  return withJsonField(body.value, path, plan.marker);
};

const encodePair = ([name, value]: readonly [string, string]): string => `${encodeURIComponent(name)}=${encodeURIComponent(value)}`;

const serializedBody = (body: HttpRequestInput['body'], placedJson: JsonValue | null): string | null => {
  if (placedJson !== null) return JSON.stringify(placedJson);
  if (body === undefined) return null;
  if (body.kind === 'json') return JSON.stringify(body.value);
  if (body.kind === 'text') return body.value;
  return body.fields.map(encodePair).join('&').replaceAll('%20', '+');
};

const queryText = (pairs: readonly string[]): string => (pairs.length === 0 ? '' : `?${pairs.join('&')}`);

const parsedInput = (input: unknown): Result<HttpRequestInput, AppError> => {
  const parsed = httpRequestMeta.input.safeParse(input);
  if (parsed.success) return ok(parsed.data);
  const issues = parsed.error.issues.map((issue) => ({ path: issue.path.map(String), message: issue.message }));
  if (issues.every((issue) => issue.path.length === 1 && issue.path[0] === 'path')) return err(refuse('Request path is not allowed', 'path_invalid'));
  return err(validation('Invalid http.request input', { reason: 'input_invalid', issues }));
};

export const prepareRequest = (raw: unknown, binding: SecretRequestBinding, limits: RequestLimits): Result<PreparedHttpRequest, AppError> => {
  const parsed = parsedInput(raw);
  if (!parsed.ok) return parsed;
  const input = parsed.value;
  if (input.pool !== binding.pool || input.secret !== binding.secret.name) return err(refuse('The request names another secret', 'secret_mismatch'));
  const rule = matchingRule(binding.secret.hosts, input.host, input.port);
  if (rule === null) return err(constraintViolation('Host is not allowed for this secret', { reason: 'host_not_allowed' }));
  if (!isRequestPath(input.path)) return err(refuse('Request path is not allowed', 'path_invalid'));
  if ((input.method === 'GET' || input.method === 'HEAD') && input.body !== undefined) {
    return err(refuse('GET and HEAD requests carry no body', 'body_not_allowed'));
  }
  const headers = agentHeaders(input, binding);
  if (!headers.ok) return headers;
  const plan = placementPlan(binding.secret.placement, secretMarker(binding.pool, binding.secret.name));
  const { target } = plan;
  const contentTypeHeader = Object.entries(input.headers ?? {}).find(([header]) => sameName(header, 'content-type'))?.[1] ?? null;
  const collided = placementNameCollision(target, input.query ?? [], input.body, contentTypeHeader);
  if (collided !== null) return err(collided);
  const placedJson = target.slot === 'json_body' ? placedJsonBody(input, plan, target.path) : ok(null);
  if (!placedJson.ok) return placedJson;
  const body = serializedBody(input.body, placedJson.value);
  const bodyBytes = body === null ? 0 : Buffer.byteLength(body);
  if (bodyBytes > limits.maxRequestBytes) {
    return err(refuse(`The request body is limited to ${String(limits.maxRequestBytes)} bytes`, 'request_too_large', { bytes: bodyBytes }));
  }
  const port = hostRulePort(rule);
  const origin = `${rule.scheme}://${port === schemeDefaultPort(rule.scheme) ? rule.host : `${rule.host}:${String(port)}`}`;
  const query = input.query ?? [];
  const agentPairs = query.map(encodePair);
  if (!sentUrlMatches(URL.parse(`${origin}${input.path}${queryText(agentPairs)}`), rule, port, input.path)) {
    return err(refuse('Request path is not allowed', 'path_invalid'));
  }
  const redactedPairs = target.slot === 'query' ? [...agentPairs, `${encodeURIComponent(target.name)}=${plan.marker}`] : agentPairs;
  return ok({
    request: {
      configVersion: binding.secret.configVersion,
      method: input.method,
      scheme: rule.scheme,
      host: rule.host,
      port,
      path: input.path,
      query,
      headers: headers.value,
      body: input.body ?? null,
    },
    placement: plan,
    url: `${origin}${input.path}${queryText(redactedPairs)}`,
    bodyBytes,
  });
};
