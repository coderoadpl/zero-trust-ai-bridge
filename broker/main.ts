import { open } from 'node:fs/promises';
import { isIP } from 'node:net';

import { connectExchange } from './connect.ts';
import { callerTokenValid, createBroker, parseCatalogue } from './server.ts';

const readFile = async (path: string, limit: number) => {
  const file = await open(path, 'r');
  try {
    const result = await file.read({ buffer: Buffer.alloc(limit + 1) });
    if (result.bytesRead > limit) throw new Error('File too large');
    return result.buffer.subarray(0, result.bytesRead).toString('utf8');
  } finally {
    await file.close();
  }
};

const origin = (raw: string, scheme: string) => {
  const url = new URL(raw);
  if (url.protocol !== scheme || url.username || url.password || url.href !== `${url.origin}/`) throw new Error('Invalid origin');
  return url;
};

const callerToken = async () => {
  const token = (await readFile(process.env.BROKER_CALLER_TOKEN_FILE ?? '', 4 * 1024)).trim();
  if (!callerTokenValid(token)) throw new Error('Invalid caller token file');
  return token;
};

const start = async () => {
  const caller = await callerToken();
  const path = process.env.BROKER_CATALOGUE_FILE;
  const raw: unknown = path === undefined ? [] : JSON.parse(await readFile(path, 256 * 1024));
  const catalogue = parseCatalogue(raw);
  const port = Number(process.env.BROKER_PORT ?? 47320);
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('Invalid port');
  const portOptions = await (async () => {
    if (catalogue.length === 0) return { exchange: () => Promise.reject(new Error('Provider unavailable')) };
    const proxy = origin(process.env.BROKER_CONNECT_PROXY ?? '', 'http:');
    const provider = origin(process.env.BROKER_HA_ORIGIN ?? '', 'https:');
    if (provider.port || isIP(provider.hostname) || provider.hostname.includes(':') || !provider.hostname.includes('.')) throw new Error('Invalid provider host');
    const token = (await readFile(process.env.BROKER_HA_TOKEN_FILE ?? '', 4 * 1024)).trim();
    if (!/^[\x21-\x7e]+$/u.test(token) || token === caller) throw new Error('Invalid token file');
    return { exchange: connectExchange(proxy, provider, token), providerToken: token };
  })();
  const server = createBroker({ catalogue, commit: process.env.APP_COMMIT_SHA ?? '', callerToken: caller, ...portOptions });
  server.once('error', fail);
  server.listen(port, process.env.BROKER_HOST ?? '127.0.0.1');
};

const fail = () => {
  process.stderr.write('Broker startup failed\n');
  process.exitCode = 1;
};

void start().catch(fail);
