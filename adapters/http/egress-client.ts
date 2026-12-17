import { Resolver } from 'node:dns/promises';
import { request as httpRequest, type ClientRequest } from 'node:http';
import { connect as netConnect, type Socket } from 'node:net';
import { connect as tlsConnect, rootCertificates, type TLSSocket } from 'node:tls';
import { brotliDecompressSync, gunzipSync, inflateSync } from 'node:zlib';

import { appError, constraintViolation, egressRefused, providerError, staleTarget, uncertainOutcome, validation, type AppError } from '#core/domain/errors.ts';
import { err, ok, type Result } from '#core/domain/result.ts';
import { hostRulePort, isAdmittedAgentHeader, schemeDefaultPort, type Secret, type SecretHostRule, type SecretValue } from '#core/domain/secret.ts';
import { isRequestPath } from '#core/domain/http-path.ts';
import type {
  EgressBodyOmitted,
  EgressCall,
  EgressCallRecord,
  EgressConnection,
  EgressPort,
  EgressRequestRecord,
  EgressResponse,
  EgressResponseBody,
  HttpMethod,
  PreparedRequest,
} from '#core/server/egress.ts';

type EgressTarget = Parameters<EgressPort['send']>[1];

import type { AddressPolicy } from './address-policy.ts';
import { agentContentTypeRefusal, placedValue, placementNameCollision, placementPlan, withJsonField, type PlacementTarget } from './placement.ts';
import { createScrubber, type Scrubber } from './scrub.ts';
import { sentUrlMatches } from './sent-url.ts';

interface SecretMaterial {
  pool: string;
  secret: Secret;
  version: number;
  value: SecretValue;
  scrubValues: readonly SecretValue[];
}

interface VersionSelection {
  approvedAt: string;
  nowIso: string;
}

export interface SecretMaterialReader {
  read: (secretId: string, selection?: VersionSelection) => Promise<Result<SecretMaterial, AppError>>;
}

export interface ResolvedAddress {
  address: string;
  family: 4 | 6;
}

export interface EgressResolver {
  resolve: (host: string) => Promise<readonly ResolvedAddress[]>;
}

type HeaderPairs = readonly (readonly [string, string])[];

export interface TransportRequest {
  scheme: SecretHostRule['scheme'];
  host: string;
  address: ResolvedAddress;
  port: number;
  method: HttpMethod;
  target: string;
  headers: HeaderPairs;
  body: Uint8Array | null;
  connectTimeoutMs: number;
  signal: AbortSignal;
}

export interface TransportResponse {
  status: number;
  headers: HeaderPairs;
  body: AsyncIterable<Uint8Array>;
  tls: string | null;
  close: () => void;
}

export interface TransportFailure {
  stage: 'connect' | 'tls' | 'request' | 'sent';
  timedOut: boolean;
}

export type TransportOutcome = { ok: true; response: TransportResponse } | { ok: false; failure: TransportFailure };

export interface EgressTransport {
  exchange: (request: TransportRequest) => Promise<TransportOutcome>;
}

export interface EgressClientOptions {
  resolver: EgressResolver;
  addressPolicy: AddressPolicy;
  transport: EgressTransport;
  material: SecretMaterialReader;
  connectTimeoutMs: number;
  timeoutMs: number;
  maxRequestBytes: number;
  maxResponseBytes: number;
  userAgent: string;
  elapsed?: () => number;
}

interface DnsLookup {
  resolve4: (host: string) => Promise<string[]>;
  resolve6: (host: string) => Promise<string[]>;
}

const ACCEPT_ENCODING = 'gzip, deflate, br';
const HEADER_NAME = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/u;
const HEADER_VALUE = /^[\t\x20-\x7e]*$/u;
const KEPT_RESPONSE_HEADERS: ReadonlySet<string> = new Set([
  'content-type',
  'content-length',
  'content-language',
  'cache-control',
  'date',
  'etag',
  'last-modified',
  'link',
  'retry-after',
  'x-request-id',
  'ratelimit',
  'ratelimit-policy',
]);
const RATE_LIMIT_HEADER = /^x-ratelimit-(?:limit|remaining|reset|used|resource|scope)(?:-[a-z0-9]+)*$/u;
const RATE_LIMIT_HEADER_MAX_LENGTH = 64;
const UTF16_OR_32_BOMS: readonly (readonly number[])[] = [
  [0x00, 0x00, 0xfe, 0xff],
  [0xff, 0xfe, 0x00, 0x00],
  [0xfe, 0xff],
  [0xff, 0xfe],
];

export const createSystemResolver = (options: { timeoutMs: number; dns?: DnsLookup }): EgressResolver => {
  const dns = options.dns ?? new Resolver({ timeout: options.timeoutMs, tries: 1 });
  return {
    resolve: async (host) => {
      const [v4, v6] = await Promise.allSettled([dns.resolve4(host), dns.resolve6(host)]);
      return [
        ...(v4.status === 'fulfilled' ? v4.value.map((address) => ({ address, family: 4 as const })) : []),
        ...(v6.status === 'fulfilled' ? v6.value.map((address) => ({ address, family: 6 as const })) : []),
      ];
    },
  };
};

const headerPairs = (raw: readonly string[]): HeaderPairs => {
  const pairs: [string, string][] = [];
  for (let index = 0; index + 1 < raw.length; index += 2) pairs.push([String(raw[index]), String(raw[index + 1])]);
  return pairs;
};

type SocketAuthorization = { kind: 'unpinned'; signal: AbortSignal };

const createSocketTransport = (options: { trustAnchors?: readonly string[] }): EgressTransport => {
  const ca = [...(options.trustAnchors ?? rootCertificates)];
  return {
    exchange: (request) =>
      new Promise((resolve) => {
        const openSocket = (authorization: SocketAuthorization) => {
          let stage: TransportFailure['stage'] = 'connect';
          let settled = false;
          const secure: TLSSocket | null =
            request.scheme === 'https'
              ? tlsConnect({
                  host: request.address.address,
                  port: request.port,
                  servername: request.host,
                  ca,
                  rejectUnauthorized: true,
                  ALPNProtocols: ['http/1.1'],
                })
              : null;
          const socket: Socket = secure ?? netConnect({ host: request.address.address, port: request.port });
          if (request.signal.aborted) socket.destroy();
          const finish = (outcome: TransportOutcome): void => {
            if (settled) return;
            settled = true;
            clearTimeout(connectTimer);
            resolve(outcome);
          };
          const fail = (timedOut: boolean): void => {
            socket.destroy();
            finish({ ok: false, failure: { stage, timedOut } });
          };
          const connectTimer = setTimeout(() => {
            fail(true);
          }, request.connectTimeoutMs);
          request.signal.addEventListener('abort', () => {
            fail(true);
          }, { once: true });
          socket.on('error', () => {
            fail(false);
          });
          socket.once('connect', () => {
            if (secure !== null) stage = 'tls';
          });
          const sendRequest = (permitted: SocketAuthorization) => {
            if (settled || permitted.signal.aborted) return;
            let outgoing: ClientRequest;
            try {
              outgoing = httpRequest({
                method: request.method,
                path: request.target,
                headers: Object.fromEntries(request.headers),
                setHost: false,
                createConnection: () => socket,
              });
            } catch {
              stage = 'request';
              fail(false);
              return;
            }
            stage = 'sent';
            outgoing.on('error', () => {
              fail(false);
            });
            outgoing.on('response', (incoming) => {
              incoming.on('error', () => {
                socket.destroy();
              });
              finish({
                ok: true,
                response: {
                  status: incoming.statusCode ?? 0,
                  headers: headerPairs(incoming.rawHeaders),
                  body: incoming,
                  tls: secure?.getProtocol() ?? null,
                  close: () => {
                    socket.destroy();
                  },
                },
              });
            });
            outgoing.end(request.body ?? undefined);
          };
          socket.once(secure === null ? 'connect' : 'secureConnect', () => {
            clearTimeout(connectTimer);
            if (secure !== null && !secure.authorized) {
              stage = 'tls';
              fail(false);
              return;
            }
            if (authorization.signal.aborted) {
              stage = 'request';
              fail(false);
              return;
            }
            sendRequest({ kind: 'unpinned', signal: authorization.signal });
          });
        };
        openSocket({ kind: 'unpinned', signal: request.signal });
      }),
  };
};

export const socketTransport = (options: { trustAnchors?: readonly string[] } = {}): EgressTransport => createSocketTransport(options);

const detailsObject = (details: unknown): Record<string, unknown> =>
  typeof details === 'object' && details !== null && !Array.isArray(details) ? Object.fromEntries(Object.entries(details)) : {};

const preSend = (details: Record<string, unknown>): Record<string, unknown> => ({ ...details, requestSent: false });

const refuse = (message: string, reason: string, extra: Record<string, unknown> = {}): AppError =>
  validation(message, preSend({ reason, ...extra }));

interface BuiltRequest {
  url: URL;
  target: string;
  headers: HeaderPairs;
  body: Uint8Array | null;
  record: EgressRequestRecord;
}

const encodePair = ([name, value]: readonly [string, string]): string => `${encodeURIComponent(name)}=${encodeURIComponent(value)}`;

const headerPair = (name: string, value: string): [string, string] => [name, value];

const formEncode = (pairs: HeaderPairs): string => pairs.map(encodePair).join('&').replaceAll('%20', '+');

const preSendError = (error: AppError): AppError => validation(error.message, preSend(detailsObject(error.details)));

const agentHeaders = (prepared: PreparedRequest, secret: Secret): Result<HeaderPairs, AppError> => {
  const seen = new Set<string>();
  const headers: [string, string][] = [];
  for (const [name, value] of prepared.headers) {
    const lower = name.toLowerCase();
    if (!HEADER_NAME.test(name) || !HEADER_VALUE.test(value)) return err(refuse('Request header is malformed', 'forbidden_header', { header: name }));
    if (seen.has(lower)) return err(refuse('Request headers repeat a name', 'duplicate_header', { header: name }));
    seen.add(lower);
    if (secret.placement.kind === 'header' && lower === secret.placement.name.toLowerCase()) {
      return err(refuse('Request header collides with the secret placement', 'placement_collision', { header: name }));
    }
    if (!isAdmittedAgentHeader(secret, name)) return err(refuse('Request header is not allowed', 'forbidden_header', { header: name }));
    headers.push([lower, value]);
  }
  return ok(headers);
};

const serializedBody = (
  prepared: PreparedRequest,
  target: PlacementTarget,
  placed: string,
): Result<{ text: string; contentType: string } | null, AppError> => {
  const { body } = prepared;
  if (target.slot === 'json_body') {
    if (body?.kind !== 'json') return err(refuse('The secret placement needs a JSON body', 'body_not_allowed'));
    const withValue = withJsonField(body.value, target.path, placed);
    return withValue.ok ? ok({ text: JSON.stringify(withValue.value), contentType: 'application/json' }) : err(preSendError(withValue.error));
  }
  if (body === null) return ok(null);
  if (body.kind === 'text') {
    if (!HEADER_VALUE.test(body.contentType)) return err(refuse('Request header is malformed', 'forbidden_header', { header: 'content-type' }));
    return ok({ text: body.value, contentType: body.contentType });
  }
  if (body.kind === 'form') return ok({ text: formEncode(body.fields), contentType: 'application/x-www-form-urlencoded' });
  return ok({ text: JSON.stringify(body.value), contentType: 'application/json' });
};

const buildRequest = (
  prepared: PreparedRequest,
  rule: SecretHostRule,
  material: SecretMaterial,
  scrubber: Scrubber,
  limits: { userAgent: string; maxRequestBytes: number },
): Result<BuiltRequest, AppError> => {
  const { secret, value } = material;
  if (!isRequestPath(prepared.path)) return err(refuse('Request path is not allowed', 'path_invalid'));
  if ((prepared.method === 'GET' || prepared.method === 'HEAD') && prepared.body !== null) {
    return err(refuse('GET and HEAD requests carry no body', 'body_not_allowed'));
  }
  const headers = agentHeaders(prepared, secret);
  if (!headers.ok) return headers;
  const plan = placementPlan(secret.placement, scrubber.marker);
  const placed = placedValue(plan, value);
  if (placed === null) return err(appError('internal', 'The secret value does not fit its placement', preSend({ reason: 'value_not_encodable' })));
  const { target } = plan;
  const agentContentType = headers.value.find(([name]) => name === 'content-type')?.[1] ?? null;
  const refused = agentContentType === null ? null : agentContentTypeRefusal('content-type', agentContentType, prepared.body);
  if (refused !== null) return err(preSendError(refused));
  const collided = placementNameCollision(target, prepared.query, prepared.body, agentContentType);
  if (collided !== null) return err(preSendError(collided));
  const queryPlacement = target.slot === 'query' ? target.name : null;
  const body = serializedBody(prepared, target, placed);
  if (!body.ok) return body;
  const defaultPort = schemeDefaultPort(rule.scheme);
  const authority = prepared.port === defaultPort ? rule.host : `${rule.host}:${String(prepared.port)}`;
  const origin = `${rule.scheme}://${authority}`;
  const queryText = (pairs: string[]): string => (pairs.length === 0 ? '' : `?${pairs.join('&')}`);
  const agentPairs = prepared.query.map(encodePair);
  const wirePairs = queryPlacement === null ? agentPairs : [...agentPairs, encodePair([queryPlacement, placed])];
  const redactedPairs = queryPlacement === null ? agentPairs : [...agentPairs, `${encodeURIComponent(queryPlacement)}=${scrubber.marker}`];
  const url = URL.parse(`${origin}${prepared.path}${queryText(wirePairs)}`);
  if (url === null || !sentUrlMatches(url, rule, prepared.port, prepared.path)) {
    return err(refuse('Request path is not allowed', 'path_invalid'));
  }
  const agentSetUserAgent = headers.value.some(([name]) => name === 'user-agent');
  const agentSetContentType = headers.value.some(([name]) => name === 'content-type');
  const bytes = body.value === null ? null : new TextEncoder().encode(body.value.text);
  if (bytes !== null && bytes.byteLength > limits.maxRequestBytes) {
    return err(refuse(`The request body is limited to ${String(limits.maxRequestBytes)} bytes`, 'request_too_large'));
  }
  const bridgeHeaders: [string, string][] = [
    ['host', authority],
    ['accept-encoding', ACCEPT_ENCODING],
    ['connection', 'close'],
    ...(agentSetUserAgent ? [] : [headerPair('user-agent', limits.userAgent)]),
    ...(body.value === null || agentSetContentType ? [] : [headerPair('content-type', body.value.contentType)]),
    ...(bytes === null ? [] : [headerPair('content-length', String(bytes.byteLength))]),
  ];
  const placementHeaderName = target.slot === 'header' ? target.name : null;
  const wireHeaders = [...headers.value, ...bridgeHeaders, ...(placementHeaderName === null ? [] : [[placementHeaderName, placed] as const])];
  const redactedHeaders = [...headers.value, ...bridgeHeaders, ...(placementHeaderName === null ? [] : [[placementHeaderName, plan.marker] as const])];
  return ok({
    url,
    target: `${url.pathname}${url.search}`,
    headers: wireHeaders,
    body: bytes,
    record: {
      method: prepared.method,
      url: scrubber.scrub(`${origin}${prepared.path}${queryText(redactedPairs)}`).text,
      headers: Object.fromEntries(redactedHeaders.map(([name, headerValue]) => [name, scrubber.scrub(headerValue).text])),
    },
  });
};

interface ScrubbedHeaders {
  headers: Record<string, string>;
  count: number;
}

const isRateLimitHeader = (name: string): boolean => name.length <= RATE_LIMIT_HEADER_MAX_LENGTH && RATE_LIMIT_HEADER.test(name);

interface MergedHeader {
  value: string;
  receivedNames: readonly string[];
}

const reflectedInName = (name: string, receivedNames: readonly string[], scrubber: Scrubber): number => {
  const scrubbed = receivedNames.reduce((sum, receivedName) => sum + scrubber.scrub(receivedName).count, 0);
  // why: a value whose case was folded before it reached the bridge matches no listed form, and a rate-limit name is the one kept name a host can extend
  return scrubbed === 0 && isRateLimitHeader(name) && scrubber.holdsFoldedValue(name) ? 1 : scrubbed;
};

const keptHeaders = (raw: HeaderPairs, scrubber: Scrubber, keepLocation: boolean): ScrubbedHeaders => {
  const merged = new Map<string, MergedHeader>();
  for (const [receivedName, value] of raw) {
    const name = receivedName.toLowerCase();
    if (!(KEPT_RESPONSE_HEADERS.has(name) || isRateLimitHeader(name) || (keepLocation && name === 'location'))) continue;
    const previous = merged.get(name);
    merged.set(name, previous === undefined ? { value, receivedNames: [receivedName] } : { value: `${previous.value}, ${value}`, receivedNames: [...previous.receivedNames, receivedName] });
  }
  let count = 0;
  const headers: Record<string, string> = {};
  for (const [name, { value, receivedNames }] of merged) {
    const inName = reflectedInName(name, receivedNames, scrubber);
    count += inName;
    if (inName > 0) continue;
    const scrubbed = scrubber.scrub(value);
    count += scrubbed.count;
    headers[name] = scrubbed.text;
  }
  return { headers, count };
};

const headerValue = (raw: HeaderPairs, name: string): string | null => raw.find(([key]) => key.toLowerCase() === name)?.[1] ?? null;

const headerValues = (raw: HeaderPairs, name: string): readonly string[] => raw.filter(([key]) => key.toLowerCase() === name).map(([, value]) => value);

type BodyRead = { kind: 'bytes'; bytes: Buffer } | { kind: 'omitted'; omitted: EgressBodyOmitted };

const startsWith = (bytes: Buffer, prefix: readonly number[]): boolean => prefix.every((byte, index) => bytes[index] === byte);

type Decoder = (input: Buffer, maxOutputLength: number) => Buffer;

const DECODERS: ReadonlyMap<string, Decoder> = new Map<string, Decoder>([
  ['identity', (input) => input],
  ['gzip', (input, maxOutputLength) => gunzipSync(input, { maxOutputLength })],
  ['deflate', (input, maxOutputLength) => inflateSync(input, { maxOutputLength })],
  ['br', (input, maxOutputLength) => brotliDecompressSync(input, { maxOutputLength })],
]);

const decodeBody = (raw: Buffer, contentEncodings: readonly string[], maxBytes: number): BodyRead => {
  const codings = contentEncodings
    .flatMap((line) => line.split(','))
    .map((coding) => coding.trim().toLowerCase())
    .filter((coding) => coding !== '');
  const [coding = 'identity', ...stacked] = codings;
  const decode = stacked.length === 0 ? DECODERS.get(coding) : undefined;
  const omitted = (reason: EgressBodyOmitted['reason']): BodyRead => ({ kind: 'omitted', omitted: { reason, bytesRead: raw.byteLength } });
  if (decode === undefined) return omitted('unsupported_encoding');
  try {
    return { kind: 'bytes', bytes: decode(raw, maxBytes) };
  } catch (cause) {
    return omitted(cause instanceof RangeError ? 'too_large' : 'unsupported_encoding');
  }
};

const mediaTypeDelivered = (mediaType: string): boolean =>
  mediaType.startsWith('text/') ||
  mediaType === 'application/json' ||
  mediaType === 'application/xml' ||
  mediaType === 'application/x-www-form-urlencoded' ||
  /^application\/[^/]+\+(?:json|xml)$/u.test(mediaType);

const parsedContentType = (contentType: string | null): { mediaType: string; charset: string | null } => {
  const [mediaType = '', ...parameters] = (contentType ?? '').split(';');
  const charset = parameters
    .map((parameter) => parameter.trim().split('='))
    .find(([key]) => key?.trim().toLowerCase() === 'charset')?.[1];
  return { mediaType: mediaType.trim().toLowerCase(), charset: charset === undefined ? null : charset.trim().replace(/^"|"$/gu, '').toLowerCase() };
};

interface ShapedBody {
  body: EgressResponseBody | null;
  bodyOmitted: EgressBodyOmitted | null;
  scrubbed: number;
}

const shapeBody = (bytes: Buffer, contentType: string | null, scrubber: Scrubber, bytesRead: number): ShapedBody => {
  if (bytes.byteLength === 0) return { body: null, bodyOmitted: null, scrubbed: 0 };
  const { mediaType, charset } = parsedContentType(contentType);
  if (!mediaTypeDelivered(mediaType)) return { body: null, bodyOmitted: { reason: 'unsupported_type', bytesRead }, scrubbed: 0 };
  if ((charset !== null && charset !== 'utf-8' && charset !== 'us-ascii') || UTF16_OR_32_BOMS.some((bom) => startsWith(bytes, bom))) {
    return { body: null, bodyOmitted: { reason: 'unsupported_encoding', bytesRead }, scrubbed: 0 };
  }
  const scrubbed = scrubber.scrubBody(new TextDecoder('utf-8').decode(bytes), mediaType);
  return { body: scrubbed.body, bodyOmitted: null, scrubbed: scrubbed.count };
};

const shapeDecoded = (raw: Buffer, headers: HeaderPairs, scrubber: Scrubber, maxBytes: number): ShapedBody => {
  if (raw.byteLength === 0) return { body: null, bodyOmitted: null, scrubbed: 0 };
  const read = decodeBody(raw, headerValues(headers, 'content-encoding'), maxBytes);
  return read.kind === 'omitted'
    ? { body: null, bodyOmitted: read.omitted, scrubbed: 0 }
    : shapeBody(read.bytes, headerValue(headers, 'content-type'), scrubber, raw.byteLength);
};

type RawRead = { ok: true; raw: Buffer } | { ok: true; tooLarge: number } | { ok: false };

const readRaw = async (response: TransportResponse, maxBytes: number): Promise<RawRead> => {
  const chunks: Buffer[] = [];
  let total = 0;
  try {
    for await (const chunk of response.body) {
      total += chunk.byteLength;
      if (total > maxBytes) {
        response.close();
        return { ok: true, tooLarge: total };
      }
      chunks.push(Buffer.from(chunk));
    }
  } catch {
    return { ok: false };
  }
  return { ok: true, raw: Buffer.concat(chunks) };
};

const sameOrigin = (location: string, base: URL): URL | null => {
  try {
    const resolved = new URL(location, base);
    return resolved.origin === base.origin ? resolved : null;
  } catch {
    return null;
  }
};

const locationHost = (location: string, base: URL): string | null => {
  try {
    return new URL(location, base).host;
  } catch {
    return null;
  }
};

export const withDeadline = <Output>(work: Promise<Output>, signal: AbortSignal): Promise<Output | null> =>
  new Promise((resolve, reject) => {
    signal.addEventListener('abort', () => {
      resolve(null);
    }, { once: true });
    work.then(resolve, reject);
  });

const matchingRule = (secret: Secret, prepared: PreparedRequest): SecretHostRule | null =>
  secret.hosts.find((rule) => rule.host === prepared.host && rule.scheme === prepared.scheme && hostRulePort(rule) === prepared.port) ?? null;

const transportError = (failure: TransportFailure): AppError => {
  if (failure.stage === 'sent') {
    return uncertainOutcome('The outbound call may have reached the host', { reason: failure.timedOut ? 'timeout' : 'connection_lost', requestSent: true });
  }
  if (failure.stage === 'request') return providerError('The request could not be written', preSend({ reason: 'request_rejected' }));
  if (failure.stage === 'tls') return providerError('TLS verification failed', preSend({ reason: 'tls_failed' }));
  return providerError('Could not connect to the host', preSend({ reason: 'connect_failed' }));
};

export const createEgressClient = (options: EgressClientOptions): EgressPort => {
  const elapsed = options.elapsed ?? Date.now;
  const exchange = async (request: TransportRequest): Promise<TransportOutcome> => {
    try {
      return await options.transport.exchange(request);
    } catch {
      // why: a transport that throws gives no evidence of how far it got, so the attempt counts as sent
      return { ok: false, failure: { stage: 'sent', timedOut: false } };
    }
  };

  const respond = async (
    exchanged: TransportResponse,
    built: BuiltRequest,
    scrubber: Scrubber,
    signal: AbortSignal,
  ): Promise<Result<EgressResponse, { error: AppError; response: EgressResponse | null }>> => {
    const location = exchanged.status >= 300 && exchanged.status < 400 ? headerValue(exchanged.headers, 'location') : null;
    if (location !== null && sameOrigin(location, built.url) === null) {
      exchanged.close();
      const kept = keptHeaders(exchanged.headers, scrubber, false);
      // why: the URL parser case-folds and percent-decodes the host into forms the scrubber cannot match afterwards, so it only sees scrubbed text
      const host = locationHost(scrubber.scrub(location).text, built.url);
      return err({
        error: egressRefused('The host redirected to another origin', {
          reason: 'cross_host_redirect',
          requestSent: true,
          locationHost: host,
        }),
        response: { status: exchanged.status, headers: kept.headers, body: null, bodyOmitted: null, scrubbed: kept.count },
      });
    }
    const raw = await readRaw(exchanged, options.maxResponseBytes);
    if (!raw.ok) return err({ error: transportError({ stage: 'sent', timedOut: signal.aborted }), response: null });
    const kept = keptHeaders(exchanged.headers, scrubber, location !== null);
    const shaped: ShapedBody =
      'tooLarge' in raw
        ? { body: null, bodyOmitted: { reason: 'too_large', bytesRead: raw.tooLarge }, scrubbed: 0 }
        : shapeDecoded(raw.raw, exchanged.headers, scrubber, options.maxResponseBytes);
    return ok({ status: exchanged.status, headers: kept.headers, body: shaped.body, bodyOmitted: shaped.bodyOmitted, scrubbed: kept.count + shaped.scrubbed });
  };

  const send = async (prepared: PreparedRequest, target: EgressTarget, signal: AbortSignal, startedAt: number): Promise<EgressCall> => {
    const { secretId } = target;
    const record: EgressCallRecord = { secretId, secret: null, request: null, response: null, egress: null, requestSent: false };
    const material = target.versionAsOf === undefined ? await options.material.read(secretId) : await options.material.read(secretId, target.versionAsOf);
    if (!material.ok) {
      return { outcome: err({ ...material.error, details: preSend(detailsObject(material.error.details)) }), record: { ...record } };
    }
    const { secret, pool, version } = material.value;
    const secretUse = { id: secret.id, version, configVersion: secret.configVersion, approvalPolicy: secret.approvalPolicy };
    record.secret = secretUse;
    const scrubber = createScrubber({ pool, name: secret.name, values: material.value.scrubValues });
    const failed = (error: AppError): EgressCall => ({
      outcome: err(appError(error.code, scrubber.scrub(error.message).text, scrubber.scrubDetails(error.details))),
      record: { ...record },
    });
    if (prepared.configVersion !== secret.configVersion) {
      return failed(staleTarget('The secret binding changed', preSend({ reason: 'secret_config_changed' })));
    }
    const rule = matchingRule(secret, prepared);
    if (rule === null) return failed(constraintViolation('Host is not allowed for this secret', preSend({ reason: 'host_not_allowed' })));
    const built = buildRequest(prepared, rule, material.value, scrubber, options);
    if (!built.ok) return failed(built.error);
    record.request = built.value.record;
    const answers = signal.aborted ? [] : ((await withDeadline(options.resolver.resolve(rule.host).catch(() => []), signal)) ?? []);
    const [chosen] = answers;
    if (chosen === undefined) return failed(providerError('The host name did not resolve', preSend({ reason: 'dns_failed' })));
    if (!answers.every((answer) => options.addressPolicy.allows(answer.address))) {
      return failed(egressRefused('The host resolves to an address the bridge never calls', preSend({ reason: 'blocked_address' })));
    }
    const connection = (tls: string | null): EgressConnection => ({ address: chosen.address, port: prepared.port, tls, durationMs: elapsed() - startedAt });
    const exchanged = await exchange({
      scheme: rule.scheme,
      host: rule.host,
      address: chosen,
      port: prepared.port,
      method: prepared.method,
      target: built.value.target,
      headers: built.value.headers,
      body: built.value.body,
      connectTimeoutMs: options.connectTimeoutMs,
      signal,
    });
    if (!exchanged.ok) {
      record.requestSent = exchanged.failure.stage === 'sent';
      record.egress = connection(null);
      return failed(transportError(exchanged.failure));
    }
    record.requestSent = true;
    const response = await respond(exchanged.response, built.value, scrubber, signal);
    record.egress = connection(exchanged.response.tls);
    if (!response.ok) {
      record.response = response.error.response;
      return failed(response.error.error);
    }
    record.response = response.value;
    return {
      outcome: ok({ secret: secretUse, request: built.value.record, response: response.value, egress: record.egress }),
      record: { ...record },
    };
  };

  return {
    send: async (prepared, target) => {
      const deadline = new AbortController();
      const timer = setTimeout(() => {
        deadline.abort();
      }, options.timeoutMs);
      try {
        return await send(prepared, target, deadline.signal, elapsed());
      } finally {
        clearTimeout(timer);
      }
    },
  };
};
