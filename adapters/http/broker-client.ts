import { z } from 'zod';

import { brokerCallInputSchema, brokerHealthSchema } from '#core/contract/index.js';
import { err, forbidden, jsonValueSchema, ok, providerError, schemeDefaultPort, validation } from '#core/domain/index.js';
import type { BrokerPort } from '#core/server/index.js';

import { createSystemResolver, socketTransport, withDeadline, type ResolvedAddress } from './egress-client.js';

const REQUEST_LIMIT = 16 * 1024;
const RESPONSE_LIMIT = 256 * 1024;
const CALL_TIMEOUT_MS = 10_000;
const HEALTH_TIMEOUT_MS = 2_000;

const unavailable = () => err(providerError('Broker is not reachable or returned invalid data'));

export const createBrokerClient = (origin: string): BrokerPort => {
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
    try {
      const signal = AbortSignal.timeout(target === '/health' ? HEALTH_TIMEOUT_MS : CALL_TIMEOUT_MS);
      const address = await withDeadline(addressFor(), signal);
      if (address === null || address === undefined || signal.aborted) return unavailable();
      const headers: [string, string][] = [['host', url.host], ['accept', 'application/json'], ['connection', 'close']];
      if (body !== null) headers.push(['content-type', 'application/json'], ['content-length', String(body.byteLength)]);
      const result = await transport.exchange({ scheme, port, address, host: hostname, method, target, headers, body,
        connectTimeoutMs: 1500, signal });
      if (!result.ok) return unavailable();
      const { response } = result;
      try {
        if (response.status === 403 && target === '/call') return err(forbidden('Broker refused the operation', { requestSent: false }));
        if (response.status !== 200) return unavailable();
        const chunks: Uint8Array[] = [];
        let size = 0;
        for await (const chunk of response.body) {
          size += chunk.byteLength;
          if (size > RESPONSE_LIMIT) return unavailable();
          chunks.push(chunk);
        }
        const raw: unknown = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        const parsed = output.safeParse(raw);
        return parsed.success ? ok(parsed.data) : unavailable();
      } finally { response.close(); }
    } catch { return unavailable(); }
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
