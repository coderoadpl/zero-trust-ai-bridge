import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';

import type { JsonValue } from '#core/domain/index.js';

import { GMAIL_FIXTURES } from './fixtures.js';

export interface StubRequest {
  method: string;
  path: string;
  query: string;
  body: string;
  authorization: string | undefined;
}

export interface StubResponse {
  status: number;
  body: JsonValue | string;
}

const fixtureByRoute = new Map(
  Object.values(GMAIL_FIXTURES).map((fixture) => [`${fixture.httpMethod} ${fixture.path}`, fixture]),
);

export class GmailStub {
  readonly requests: StubRequest[] = [];
  readonly queued: StubResponse[] = [];
  private server: Server | null = null;
  private address = '';

  async start(): Promise<void> {
    const server = createServer((request, response) => {
      const method = request.method ?? '';
      const url = new URL(request.url ?? '/', 'http://stub');
      let body = '';
      request.setEncoding('utf8');
      request.on('data', (chunk: string) => {
        body += chunk;
      });
      request.on('end', () => {
        this.requests.push({
          method,
          path: url.pathname,
          query: url.search,
          body,
          authorization: request.headers.authorization,
        });
        const override = this.queued.shift();
        const fixture = fixtureByRoute.get(`${method} ${url.pathname}`);
        const status = override?.status ?? fixture?.status ?? 404;
        const payload = override === undefined ? (fixture?.response ?? null) : override.body;
        if (status === 204) {
          response.writeHead(status);
          response.end();
          return;
        }
        response.writeHead(status, { 'content-type': 'application/json' });
        response.end(JSON.stringify(payload));
      });
    });
    await new Promise<void>((resolve) => {
      server.listen(0, '127.0.0.1', resolve);
    });
    const info = server.address();
    const port = typeof info === 'string' || info === null ? 0 : (info satisfies AddressInfo).port;
    this.address = `http://127.0.0.1:${String(port)}`;
    this.server = server;
  }

  get rootUrl(): string {
    return this.address;
  }

  async stop(): Promise<void> {
    const server = this.server;
    this.server = null;
    if (server === null) return;
    await new Promise<void>((resolve) => {
      server.close(() => {
        resolve();
      });
    });
  }
}
