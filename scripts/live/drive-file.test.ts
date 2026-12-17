import { createHash } from 'node:crypto';
import { createServer, type Server } from 'node:http';

import { afterEach, describe, expect, it } from 'vitest';

import { observeDriveFile, type DriveFileEndpoints } from './drive-file.js';
import type { Prompt } from './prompt.js';

let server: Server | null = null;

afterEach(async () => {
  if (server !== null) await new Promise<void>((resolve) => { server?.close(() => { resolve(); }); });
  server = null;
});

const stub = async (workspaceVisible: boolean): Promise<{ endpoints: DriveFileEndpoints; requests: string[]; tokenBodies: string[]; setChallenge: (value: string) => void }> => {
  const requests: string[] = [];
  const tokenBodies: string[] = [];
  let expectedChallenge = '';
  const instance = createServer((request, response) => {
    const url = new URL(request.url ?? '/', 'http://127.0.0.1');
    requests.push(`${request.method ?? ''} ${url.pathname}`);
    let body = '';
    request.setEncoding('utf8');
    request.on('data', (chunk: string) => { body += chunk; });
    request.on('end', () => {
      if (url.pathname === '/token') {
        tokenBodies.push(body);
        const verifier = new URLSearchParams(body).get('code_verifier') ?? '';
        const challenge = createHash('sha256').update(verifier).digest('base64url');
        if (challenge !== expectedChallenge || expectedChallenge.length !== 43) { response.writeHead(400).end('{}'); return; }
        response.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ access_token: 'access-secret', token_type: 'Bearer' }));
        return;
      }
      if (request.headers.authorization !== 'Bearer access-secret') { response.writeHead(401).end('{}'); return; }
      if (url.pathname === '/drive/files/workspace' && !workspaceVisible) { response.writeHead(404).end('{}'); return; }
      if (url.pathname === '/drive/files/own') { response.writeHead(404).end('{}'); return; }
      if (url.pathname.startsWith('/drive/files/') && request.method === 'GET') {
        response.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ id: url.pathname.split('/').at(-1) }));
        return;
      }
      if (url.pathname === '/drive/files' && request.method === 'POST') {
        const parsed: unknown = JSON.parse(body);
        const name = typeof parsed === 'object' && parsed !== null && 'name' in parsed ? parsed.name : '';
        response.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ id: name === 'ztab-live-test-drive-file-doc' ? 'doc-created' : 'sheet-created' }));
        return;
      }
      if (url.pathname.startsWith('/docs/documents/')) {
        response.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ documentId: url.pathname.split('/').at(-1) }));
        return;
      }
      if (url.pathname.startsWith('/sheets/spreadsheets/')) {
        response.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ spreadsheetId: url.pathname.split('/').at(-1) }));
        return;
      }
      response.writeHead(404).end('{}');
    });
  });
  server = instance;
  await new Promise<void>((resolve) => { instance.listen(0, '127.0.0.1', resolve); });
  const address = instance.address();
  const port = address !== null && typeof address !== 'string' ? address.port : 0;
  const base = `http://127.0.0.1:${String(port)}`;
  return { endpoints: { authorization: `${base}/authorize`, token: `${base}/token`, drive: `${base}/drive`, docs: `${base}/docs`, sheets: `${base}/sheets` }, requests, tokenBodies, setChallenge: (value: string) => { expectedChallenge = value; } };
};

describe('drive.file local OAuth and REST flow', () => {
  it.each([true, false])('branches on workspace visibility: %s', async (visible) => {
    const { endpoints, requests, tokenBodies, setChallenge } = await stub(visible);
    let consentUrl = '';
    const shown: string[] = [];
    const prompt: Prompt = {
      show: (line) => {
        shown.push(line);
        consentUrl = line.replace('Open this drive.file consent URL: ', '');
        const url = new URL(consentUrl);
        setChallenge(url.searchParams.get('code_challenge') ?? '');
        const callback = new URL(url.searchParams.get('redirect_uri') ?? '');
        callback.searchParams.set('code', 'local-code');
        callback.searchParams.set('state', url.searchParams.get('state') ?? '');
        void fetch(callback);
      },
      answer: () => Promise.resolve('y'),
    };
    const result = await observeDriveFile({ clientId: 'desktop-client', clientSecret: 'desktop-secret', workspaceId: 'workspace', fileId: 'f', bridgeDocId: 'bridge-doc', ownFileId: 'own', prompt, endpoints });
    expect(new URL(consentUrl).searchParams.get('scope')).toBe('https://www.googleapis.com/auth/drive.file');
    expect(result.workspaceVisible).toBe(visible);
    expect(result.ownFileVisible).toBe(false);
    expect(result.createdDocId).toBe(visible ? 'doc-created' : null);
    expect(requests.filter((item) => item === 'POST /drive/files')).toHaveLength(visible ? 2 : 0);
    expect(tokenBodies[0]).toContain('code_verifier=');
    expect(new URL(consentUrl).searchParams.get('access_type')).toBeNull();
    expect(shown.join('\n')).not.toContain('access-secret');
    expect(shown.join('\n')).not.toContain('local-code');
    expect(JSON.stringify(result)).not.toContain('access-secret');
  });
});
