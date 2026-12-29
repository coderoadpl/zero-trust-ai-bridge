import { readFile, stat } from 'node:fs/promises';

import { z } from 'zod';

import { brokerCallInputSchema, brokerHealthSchema } from '#core/contract/index.js';
import { err, forbidden, jsonValueSchema, ok, providerError, schemeDefaultPort, uncertainOutcome, validation } from '#core/domain/index.js';
import type { BrokerPort } from '#core/server/index.js';

import { createSystemResolver, socketTransport, withDeadline, type ResolvedAddress, type TransportFailure } from './egress-client.js';

const REQUEST_LIMIT = 16 * 1024;
const RESPONSE_LIMIT = 256 * 1024;
const CALL_TIMEOUT_MS = 10_000;
const HEALTH_TIMEOUT_MS = 2_000;

const CALLER_TOKEN = /^[\x21-\x7e]{32,512}$/u;

const REFUSED_BEFORE_PROVIDER: ReadonlySet<number> = new Set([400, 404, 413]);

const unavailable = (details?: { requestSent: false }) => err(providerError('Broker is not reachable or returned invalid data', details));
const uncertain = (details: { reason?: 'timeout' | 'connection_lost'; requestSent: true }) =>
  err(uncertainOutcome('The broker call may have reached the provider', details));

const FAILURES = {
  '/health': { notSent: () => unavailable(), transport: () => unavailable(), response: () => unavailable() },
  '/call': {
    notSent: () => unavailable({ requestSent: false }),
    transport: ({ stage, timedOut }: TransportFailure) => stage === 'sent'
      ? uncertain({ reason: timedOut ? 'timeout' : 'connection_lost', requestSent: true })
      : unavailable({ requestSent: false }),
    response: () => uncertain({ requestSent: true }),
  },
};

export const loadBrokerCallerToken = async (path: string): Promise<string> => {
  const info = await stat(path).catch(() => null);
  if (info === null || !info.isFile()) throw new Error('ZTAB_BROKER_TOKEN_FILE must be an existing regular file');
  const mode = info.mode & 0o777;
  if ((mode & 0o077) !== 0) throw new Error(`ZTAB_BROKER_TOKEN_FILE must have mode 0600; found ${mode.toString(8)}`);
  const token = (await readFile(path, 'utf8')).trim();
  if (!CALLER_TOKEN.test(token)) throw new Error('ZTAB_BROKER_TOKEN_FILE must hold 32 to 512 printable ASCII characters');
  return token;
};

export const createBrokerClient = (origin: string, callerToken: string): BrokerPort => {
  if (!CALLER_TOKEN.test(callerToken)) throw new Error('Broker caller token must hold 32 to 512 printable ASCII characters');
  const url = new URL(origin);
  const scheme = url.protocol === 'https:' ? 'https' : 'http';
  const port = url.port === '' ? schemeDefaultPort(scheme) : Number(url.port);
  const hostname = url.hostname.replace(/^\[|\]$/gu, '');
  const transport = socketTransport();
  const resolver = createSystemResolver({ timeoutMs: 1000 });
  const addressFor = async (): Promise<ResolvedAddress | undefined> => {
    if (z.ipv4().safeParse(hostname).success) return { address: hostname, family: 4 };
    if (z.ipv6().safeParse(hostname).success) return { address: hostname, family: 6 };
    return (await resolver.resolve(hostname))[0];
  };
  const request = async <Output>(method: 'GET' | 'POST', target: '/health' | '/call', output: z.ZodType<Output>, body: Buffer | null) => {
    const failure = FAILURES[target];
    try {
      const signal = AbortSignal.timeout(target === '/health' ? HEALTH_TIMEOUT_MS : CALL_TIMEOUT_MS);
      const address = await withDeadline(addressFor(), signal);
      if (address === null || address === undefined || signal.aborted) return failure.notSent();
      const headers: [string, string][] = [['host', url.host], ['accept', 'application/json'], ['connection', 'close']];
      if (target === '/call') headers.push(['authorization', `Bearer ${callerToken}`]);
      if (body !== null) headers.push(['content-type', 'application/json'], ['content-length', String(body.byteLength)]);
      const result = await transport.exchange({ scheme, port, address, host: hostname, method, target, headers, body,
        connectTimeoutMs: 1500, signal });
      if (!result.ok) return failure.transport(result.failure);
      const { response } = result;
      try {
        if (response.status === 403 && target === '/call') return err(forbidden('Broker refused the operation', { requestSent: false }));
        if (response.status === 401 && target === '/call') return err(providerError('Broker refused the ZTAB caller credential', { requestSent: false }));
        if (REFUSED_BEFORE_PROVIDER.has(response.status)) return failure.notSent();
        if (response.status !== 200) return failure.response();
        const chunks: Uint8Array[] = [];
        let size = 0;
        for await (const chunk of response.body) {
          size += chunk.byteLength;
          if (size > RESPONSE_LIMIT) return failure.response();
          chunks.push(chunk);
        }
        const raw: unknown = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        const parsed = output.safeParse(raw);
        return parsed.success ? ok(parsed.data) : failure.response();
      } finally { response.close(); }
    } catch { return failure.response(); }
  };
  return {
    call: (input) => {
      const parsed = brokerCallInputSchema.safeParse(input);
      if (!parsed.success) return Promise.resolve(err(validation('Invalid broker operation', { requestSent: false })));
      const body = Buffer.from(JSON.stringify(parsed.data));
      if (body.byteLength > REQUEST_LIMIT) return Promise.resolve(err(validation('Broker request is too large', { requestSent: false })));
      return request('POST', '/call', jsonValueSchema, body);
    },
    health: () => request('GET', '/health', brokerHealthSchema, null),
  };
};
