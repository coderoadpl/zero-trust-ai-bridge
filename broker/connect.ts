import { request as httpRequest, type IncomingMessage } from 'node:http';
import { connect as tlsConnect } from 'node:tls';

interface ProviderRequest { method: 'GET' | 'POST'; path: string; body?: string }

export const connectExchange = (proxy: URL, provider: URL, token: string) => (input: ProviderRequest) =>
  new Promise<{ ok: boolean; body: IncomingMessage; close: () => void }>((resolve, reject) => {
    const authority = `${provider.hostname}:443`;
    const signal = AbortSignal.timeout(8_000);
    const fail = () => { reject(new Error('Provider unavailable')); };
    const tunnel = httpRequest(proxy, { method: 'CONNECT', path: authority, headers: { host: authority }, signal });
    tunnel.on('error', fail);
    tunnel.on('connect', (reply, socket, head) => {
      socket.on('error', fail);
      if (reply.statusCode !== 200 || signal.aborted) {
        socket.destroy();
        fail();
        return;
      }
      const secure = tlsConnect({ socket, servername: provider.hostname, rejectUnauthorized: true, ALPNProtocols: ['http/1.1'] });
      const stop = () => { secure.destroy(); fail(); };
      signal.addEventListener('abort', stop, { once: true });
      secure.on('error', stop);
      secure.on('close', () => { signal.removeEventListener('abort', stop); });
      if (head.length > 0) socket.unshift(head);
      secure.once('secureConnect', () => {
        const outgoing = httpRequest({
          method: input.method,
          path: input.path,
          createConnection: () => secure,
          setHost: false,
          headers: {
            host: authority,
            authorization: `Bearer ${token}`,
            accept: 'application/json',
            connection: 'close',
            ...(input.body === undefined ? {} : { 'content-type': 'application/json', 'content-length': Buffer.byteLength(input.body) }),
          },
        });
        outgoing.on('error', stop);
        outgoing.on('response', (body) => {
          body.on('error', stop);
          const status = body.statusCode ?? 0;
          resolve({ ok: status >= 200 && status < 300, body, close: () => { secure.destroy(); } });
        });
        outgoing.end(input.body);
      });
    });
    tunnel.end();
  });
