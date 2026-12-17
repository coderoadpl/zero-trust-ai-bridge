import { createHash, X509Certificate } from 'node:crypto';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { createServer } from 'node:https';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { createSecureContext } from 'node:tls';

import { v7FixturePeerName, v7HaFixturePeerName, type V7FixturePeer } from '#core/contract/v7-scoped-read.ts';
import { v7CanonicalBytes } from '#core/contract/v7-wire.ts';

import { runV7Process } from './v7-fixture.ts';

const openssl = (cwd: string, ...args: string[]) => runV7Process('openssl', args, { cwd, timeout: 5000 });

type FixtureName = typeof v7FixturePeerName | typeof v7HaFixturePeerName;
export const createV7FixtureAuthority = async (directory: string, peerName: FixtureName = v7FixturePeerName) => {
  await mkdir(directory, { mode: 0o700 });
  await openssl(directory, 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-noenc', '-days', '1',
    '-subj', '/CN=V7 disposable fixture CA', '-addext', 'basicConstraints=critical,CA:TRUE', '-keyout', 'ca.key', '-out', 'ca.pem');
  await writeFile(join(directory, 'leaf.ext'), `basicConstraints=critical,CA:FALSE\nsubjectAltName=DNS:${peerName}\nextendedKeyUsage=serverAuth\n`);
  const ca = await readFile(join(directory, 'ca.pem'), 'utf8');
  const leaf = async (name: 'intended' | 'other') => {
    await openssl(directory, 'req', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-noenc',
      '-subj', `/CN=${peerName}`, '-keyout', `${name}.key`, '-out', `${name}.csr`);
    await openssl(directory, 'x509', '-req', '-in', `${name}.csr`, '-out', `${name}.pem`, '-CA', 'ca.pem', '-CAkey', 'ca.key',
      '-CAcreateserial', '-days', '1', '-extfile', 'leaf.ext');
    const cert = await readFile(join(directory, `${name}.pem`));
    const key = await readFile(join(directory, `${name}.key`));
    const spki = createHash('sha256').update(new X509Certificate(cert).publicKey.export({ type: 'spki', format: 'der' })).digest('base64url');
    return { ca, cert, key, spki };
  };
  return { leaf };
};

type FixtureLeaf = Awaited<ReturnType<Awaited<ReturnType<typeof createV7FixtureAuthority>>['leaf']>>;
export const startV7FixtureProvider = async (identity: FixtureLeaf, respond: (request: IncomingMessage, response: ServerResponse) => void,
  address = '127.0.0.1', onConnect?: () => void) => {
  const requests: { authorization: string | undefined; host: string | undefined; method: string | undefined; target: string | undefined }[] = [];
  const connections = { attempts: 0, active: 0, serverNames: new Array<string>() };
  const options = { cert: identity.cert, key: identity.key };
  const context = createSecureContext(options);
  const server = createServer({ ...options, SNICallback: (name, callback) => {
    connections.serverNames.push(name);
    callback(null, context);
  } }, (request, response) => {
    requests.push({ authorization: request.headers.authorization, host: request.headers.host, method: request.method, target: request.url });
    respond(request, response);
  });
  server.on('connection', (socket) => {
    connections.attempts++;
    connections.active++;
    socket.once('close', () => { connections.active--; });
    onConnect?.();
  });
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, address, resolve);
  });
  const endpoint = server.address();
  if (!endpoint || typeof endpoint === 'string') throw new Error('Missing fixture address');
  const peer: V7FixturePeer = { format: 7, address, port: endpoint.port, ca: identity.ca, spki: identity.spki };
  return { peer, requests, connections, close: () => new Promise<void>((resolve, reject) => {
    server.close((error) => { if (error) reject(error); else resolve(); });
    server.closeAllConnections();
  }) };
};

export const provisionV7FixturePeer = (directory: string, peer: V7FixturePeer, peerName: FixtureName = v7FixturePeerName) =>
  writeFile(join(directory, peerName === v7HaFixturePeerName ? 'ha-fixture-peer.json' : 'fixture-peer.json'),
    v7CanonicalBytes(peer), { mode: 0o600, flag: 'wx' });
