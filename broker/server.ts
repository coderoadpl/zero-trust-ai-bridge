import { createHash, timingSafeEqual } from 'node:crypto';
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { isDeepStrictEqual } from 'node:util';

const REQUEST_LIMIT = 16 * 1024;
const RESPONSE_LIMIT = 256 * 1024;
const ENTITY = /^[a-z0-9_]+\.[a-z0-9_]+$/u;
const SEGMENT = /^[a-z0-9_]+$/u;
const COMMIT = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/u;
const CALLER_TOKEN = /^[\x21-\x7e]{32,512}$/u;
const BEARER = /^Bearer ([\x21-\x7e]{1,512})$/u;

interface Projection { [key: string]: true | Projection }
type JsonRecord = Record<string, unknown>;
type Operation = 'ha.state.get' | 'ha.state.list' | 'ha.service.call';
const RAW_PROVIDER_LIMIT: Record<Operation, number> = {
  'ha.state.get': RESPONSE_LIMIT,
  'ha.state.list': 8 * 1024 * 1024,
  'ha.service.call': RESPONSE_LIMIT,
};
interface Tuple {
  operation: Operation;
  resource: string;
  parameters: JsonRecord;
  response: Projection;
  request: ProviderRequest;
  subject: string;
}
interface ProviderRequest { method: 'GET' | 'POST'; path: string; body?: string }
interface BrokerOptions {
  catalogue: readonly Tuple[];
  commit: string;
  exchange: (request: ProviderRequest) => Promise<{ ok: boolean; body: AsyncIterable<Uint8Array> | null; close?: () => void }>;
  providerToken?: string;
  callerToken: string;
}

const record = (value: unknown): value is JsonRecord => typeof value === 'object' && value !== null && !Array.isArray(value);
const hasOnly = (value: JsonRecord, keys: readonly string[]) => Object.keys(value).every((key) => keys.includes(key));
const entity = (value: unknown): value is string => typeof value === 'string' && value.length <= 160 && ENTITY.test(value);
const segment = (value: unknown): value is string => typeof value === 'string' && value.length <= 80 && SEGMENT.test(value);
const operation = (value: unknown): value is Operation => value === 'ha.state.get' || value === 'ha.state.list' || value === 'ha.service.call';
const parseJson = (text: string): unknown => JSON.parse(text);

const projection = (value: unknown, depth = 0): value is Projection =>
  record(value) && depth < 12 && Object.entries(value).every(([key, child]) => key.length <= 128 && (child === true || projection(child, depth + 1)));

const tupleRequest = (op: Operation, resource: string, parameters: JsonRecord): Pick<Tuple, 'request' | 'subject'> | undefined => {
  if (op === 'ha.state.list') {
    return entity(resource) && hasOnly(parameters, []) ? { request: { method: 'GET', path: '/api/states' }, subject: resource } : undefined;
  }
  if (op === 'ha.state.get') {
    return entity(resource) && parameters.entityId === resource && hasOnly(parameters, ['entityId'])
      ? { request: { method: 'GET', path: `/api/states/${resource}` }, subject: resource } : undefined;
  }
  const { domain, service, entityId, data } = parameters;
  if (!segment(domain) || !segment(service) || !entity(entityId) || resource !== `${domain}.${service}` ||
      !hasOnly(parameters, ['domain', 'service', 'entityId', 'data']) ||
      (data !== undefined && (!record(data) || Object.keys(data).some((key) => credentialKey(key) || /^(?:entity_id|device_id|area_id|floor_id|label_id|target)$/iu.test(key))))) return undefined;
  return {
    request: { method: 'POST', path: `/api/services/${domain}/${service}`, body: JSON.stringify({ ...(data ?? {}), entity_id: entityId }) },
    subject: entityId,
  };
};

export const parseCatalogue = (value: unknown): readonly Tuple[] => {
  if (!Array.isArray(value) || value.length > 512) throw new Error('Invalid catalogue');
  const rows: readonly unknown[] = value;
  const tuples: Tuple[] = [];
  for (const row of rows) {
    if (!record(row) || !hasOnly(row, ['operation', 'resource', 'parameters', 'response']) ||
        !operation(row.operation) || typeof row.resource !== 'string' || !record(row.parameters) || !projection(row.response)) throw new Error('Invalid catalogue tuple');
    const prepared = tupleRequest(row.operation, row.resource, row.parameters);
    if (prepared === undefined || tuples.some((other) => other.operation === row.operation && other.resource === row.resource && isDeepStrictEqual(other.parameters, row.parameters))) throw new Error('Invalid catalogue tuple');
    tuples.push({ operation: row.operation, resource: row.resource, parameters: row.parameters, response: row.response, ...prepared });
  }
  return tuples;
};

const credentialKey = (key: string) => /token|password|passwd|secret|credential|authorization|apikey|privatekey|cookie|signature|bearer|keys?$|^(?:auth|sig|code|passphrase|pwd|pin|otp|jwt|session(?:id)?|sid|psk|webhookid|oauth|nonce)$/u.test(key.toLowerCase().replace(/[^a-z0-9]/gu, ''));

const decodedContains = (value: string, token: string): boolean => {
  try { return decodeURIComponent(value).includes(token); } catch { return false; }
};

const unsafeString = (value: string, providerToken: string | undefined): boolean => {
  if (providerToken !== undefined && (value.includes(providerToken) || decodedContains(value, providerToken))) return true;
  if (/\?[^\s#]*?(?:token|password|secret|credential|authorization|api[-_]?key)=/iu.test(value)) return true;
  if (!value.includes('?') && !value.includes('@') && !value.includes('#')) return false;
  try {
    const url = new URL(value, 'https://redaction.invalid');
    const fragment = url.hash.slice(1).split('?').at(-1) ?? '';
    const params = [...url.searchParams, ...new URLSearchParams(fragment)];
    return url.username !== '' || url.password !== '' || params.some(([key, parameter]) =>
      credentialKey(key) || (providerToken !== undefined && parameter.includes(providerToken)));
  } catch {
    return value.includes('?') || value.includes('#');
  }
};

const project = (value: unknown, allowed: Projection | true, providerToken: string | undefined, depth = 0): unknown => {
  if (depth > 24) return undefined;
  if (Array.isArray(value)) {
    const items: readonly unknown[] = value;
    return items.map((item) => project(item, allowed, providerToken, depth + 1)).filter((item) => item !== undefined);
  }
  if (allowed === true) {
    if (typeof value === 'string') return unsafeString(value, providerToken) ? undefined : value;
    return value === null || typeof value === 'boolean' || typeof value === 'number' ? value : undefined;
  }
  if (!record(value)) return undefined;
  return Object.fromEntries(Object.entries(allowed).flatMap(([key, child]) => {
    if (credentialKey(key) || !Object.hasOwn(value, key)) return [];
    const projected = project(value[key], child, providerToken, depth + 1);
    return projected === undefined ? [] : [[key, projected]];
  }));
};

class BodyLimit extends Error {}

const readCapped = async (body: AsyncIterable<Uint8Array>, limit: number): Promise<string> => {
  const chunks: Uint8Array[] = [];
  let size = 0;
  for await (const chunk of body) {
    size += chunk.byteLength;
    if (size > limit) throw new BodyLimit();
    chunks.push(chunk);
  }
  return Buffer.concat(chunks).toString('utf8');
};

const send = (res: ServerResponse, status: number, value: unknown) => {
  const body = JSON.stringify(value);
  if (Buffer.byteLength(body) > RESPONSE_LIMIT) { sendError(res, 502, 'provider_unavailable'); return; }
  res.writeHead(status, { 'content-type': 'application/json', 'cache-control': 'no-store' }).end(body);
};
const sendError = (res: ServerResponse, status: number, error: string): void => {
  res.writeHead(status, { 'content-type': 'application/json', 'cache-control': 'no-store' }).end(JSON.stringify({ error }));
};

export const callerTokenValid = (token: string): boolean => CALLER_TOKEN.test(token);

const digest = (value: string) => createHash('sha256').update(value, 'utf8').digest();

const callerAuthorized = (req: IncomingMessage, expected: Buffer): boolean => {
  const presented = BEARER.exec(req.headers.authorization ?? '')?.[1];
  return timingSafeEqual(digest(presented ?? ''), expected) && presented !== undefined;
};

const refuseCaller = (res: ServerResponse): void => {
  res.setHeader('connection', 'close');
  res.setHeader('www-authenticate', 'Bearer');
  sendError(res, 401, 'unauthorized');
};

const candidates = async (req: IncomingMessage, catalogue: readonly Tuple[], res: ServerResponse) => {
  try {
    if (Number(req.headers['content-length']) > REQUEST_LIMIT) throw new BodyLimit();
    const input = parseJson(await readCapped(req.iterator({ destroyOnReturn: false }), REQUEST_LIMIT));
    if (!record(input) || !hasOnly(input, ['operation', 'parameters']) || typeof input.operation !== 'string' || !record(input.parameters)) {
      sendError(res, 400, 'invalid_request');
      return [];
    }
    return catalogue.filter((item) => item.operation === input.operation && isDeepStrictEqual(item.parameters, input.parameters));
  } catch (error) {
    if (error instanceof BodyLimit) {
      res.setHeader('connection', 'close');
      sendError(res, 413, 'request_too_large');
    } else sendError(res, 400, 'invalid_request');
    return [];
  }
};

const providerData = async (options: BrokerOptions, tuple: Tuple): Promise<unknown> => {
  const reply = await options.exchange(tuple.request);
  try {
    if (!reply.ok || reply.body === null) throw new Error('Provider unavailable');
    return parseJson(await readCapped(reply.body, RAW_PROVIDER_LIMIT[tuple.operation]));
  } finally {
    reply.close?.();
  }
};

const scopedResult = (data: unknown, tuples: readonly Tuple[], first: Tuple, providerToken: string | undefined): unknown => {
  if (first.operation === 'ha.state.get') {
    if (!record(data) || data.entity_id !== first.subject) throw new Error('Unexpected entity');
    return project(data, first.response, providerToken);
  }
  if (!Array.isArray(data)) throw new Error('Unexpected provider response');
  const rows: readonly unknown[] = data;
  return rows.flatMap((row) => {
    if (!record(row)) return [];
    const allowed = tuples.find((tuple) => tuple.subject === row.entity_id);
    return allowed === undefined ? [] : [project(row, allowed.response, providerToken)];
  });
};

export const createBroker = (options: BrokerOptions) => {
  if (!callerTokenValid(options.callerToken)) throw new Error('Invalid caller token');
  const commit = COMMIT.test(options.commit) ? options.commit : null;
  const expectedCaller = digest(options.callerToken);
  const handle = async (req: IncomingMessage, res: ServerResponse) => {
    if (req.method === 'GET' && req.url === '/health') { send(res, 200, { commit }); return; }
    if (req.method !== 'POST' || req.url !== '/call') { sendError(res, 404, 'not_found'); return; }
    if (!callerAuthorized(req, expectedCaller)) { refuseCaller(res); return; }
    const tuples = await candidates(req, options.catalogue, res);
    if (res.writableEnded) return;
    const first = tuples[0];
    if (first === undefined) { sendError(res, 403, 'operation_refused'); return; }
    try {
      const data = await providerData(options, first);
      send(res, 200, scopedResult(data, tuples, first, options.providerToken)); return;
    } catch {
      sendError(res, 502, 'provider_unavailable'); return;
    }
  };
  return createServer({ requestTimeout: 10_000, headersTimeout: 5_000, connectionsCheckingInterval: 1_000 }, (req, res) => {
    void handle(req, res).catch(() => { res.destroy(); });
  });
};
