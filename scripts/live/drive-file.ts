import { createHash, randomBytes } from 'node:crypto';
import { createServer } from 'node:http';

import { z } from 'zod';

import { confirm, type Prompt } from './prompt.js';

const tokenSchema = z.object({ access_token: z.string().min(1), token_type: z.string().min(1) });
const fileSchema = z.object({ id: z.string().min(1), mimeType: z.string().optional() });
const documentSchema = z.object({ documentId: z.string().min(1) });
const sheetSchema = z.object({ spreadsheetId: z.string().min(1) });

export interface DriveFileEndpoints {
  authorization: string;
  token: string;
  drive: string;
  docs: string;
  sheets: string;
}

const googleEndpoints: DriveFileEndpoints = {
  authorization: 'https://accounts.google.com/o/oauth2/v2/auth',
  token: 'https://oauth2.googleapis.com/token',
  drive: 'https://www.googleapis.com/drive/v3',
  docs: 'https://docs.googleapis.com/v1',
  sheets: 'https://sheets.googleapis.com/v4',
};

export interface DriveFileObservation {
  workspaceVisible: boolean;
  fileVisible: boolean;
  ownFileVisible: boolean | null;
  createdDocId: string | null;
  createdSheetId: string | null;
  docsReadable: boolean | null;
  sheetsReadable: boolean | null;
  bridgeDocReadable: boolean | null;
}

const readJson = async (response: Response): Promise<unknown> => {
  try { return await response.json(); }
  catch { throw new Error('Google returned an invalid JSON response'); }
};

const callbackCode = async (prompt: Prompt, authUrl: URL): Promise<{ code: string; redirectUri: string; verifier: string }> => {
  const verifier = randomBytes(32).toString('base64url');
  const state = randomBytes(24).toString('base64url');
  const challenge = createHash('sha256').update(verifier).digest('base64url');
  let finish: (code: string) => void = () => {};
  let rejectCode: (error: Error) => void = () => {};
  const code = new Promise<string>((resolve, reject) => { finish = resolve; rejectCode = reject; });
  const server = createServer((request, response) => {
    const url = new URL(request.url ?? '/', 'http://127.0.0.1');
    if (url.pathname !== '/callback' || url.searchParams.get('state') !== state || url.searchParams.get('code') === null) {
      response.writeHead(400).end('Invalid consent callback');
      rejectCode(new Error('Invalid consent callback'));
      return;
    }
    response.writeHead(200).end('The drive.file consent was received. Return to the terminal.');
    finish(url.searchParams.get('code') ?? '');
  });
  await new Promise<void>((resolve) => { server.listen(0, '127.0.0.1', resolve); });
  const address = server.address();
  const port = address !== null && typeof address !== 'string' ? address.port : 0;
  const redirectUri = `http://127.0.0.1:${String(port)}/callback`;
  authUrl.searchParams.set('redirect_uri', redirectUri);
  authUrl.searchParams.set('response_type', 'code');
  authUrl.searchParams.set('scope', 'https://www.googleapis.com/auth/drive.file');
  authUrl.searchParams.set('code_challenge', challenge);
  authUrl.searchParams.set('code_challenge_method', 'S256');
  authUrl.searchParams.set('state', state);
  const timer = setTimeout(() => { rejectCode(new Error('Consent callback timed out')); }, 600_000);
  try {
    prompt.show(`Open this drive.file consent URL: ${authUrl.toString()}`);
    return { code: await code, redirectUri, verifier };
  } finally {
    clearTimeout(timer);
    await new Promise<void>((resolve) => { server.close(() => { resolve(); }); });
  }
};

export const observeDriveFile = async (input: {
  clientId: string;
  clientSecret: string;
  workspaceId: string;
  fileId: string;
  bridgeDocId: string;
  ownFileId?: string;
  prompt: Prompt;
  fetchImpl?: typeof fetch;
  endpoints?: DriveFileEndpoints;
}): Promise<DriveFileObservation> => {
  const endpoints = input.endpoints ?? googleEndpoints;
  const fetchImpl = input.fetchImpl ?? fetch;
  const authUrl = new URL(endpoints.authorization);
  authUrl.searchParams.set('client_id', input.clientId);
  const authorized = await callbackCode(input.prompt, authUrl);
  const exchanged = await fetchImpl(endpoints.token, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ client_id: input.clientId, client_secret: input.clientSecret, code: authorized.code, code_verifier: authorized.verifier, grant_type: 'authorization_code', redirect_uri: authorized.redirectUri }),
  });
  if (!exchanged.ok) throw new Error('drive.file token exchange failed');
  const token = tokenSchema.parse(await readJson(exchanged)).access_token;
  const request = async (base: string, path: string, body?: Record<string, unknown>): Promise<Response> => fetchImpl(`${base}${path}`, {
    method: body === undefined ? 'GET' : 'POST',
    headers: { authorization: `Bearer ${token}`, ...(body === undefined ? {} : { 'content-type': 'application/json' }) },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  });
  const visible = async (id: string): Promise<boolean> => {
    const result = await request(endpoints.drive, `/files/${encodeURIComponent(id)}?fields=id,mimeType`);
    if (result.status === 404 || result.status === 403) return false;
    if (!result.ok) throw new Error('drive.file visibility check failed');
    fileSchema.parse(await readJson(result));
    return true;
  };
  const workspaceVisible = await visible(input.workspaceId);
  const fileVisible = await visible(input.fileId);
  const ownFileVisible = input.ownFileId === undefined ? null : await visible(input.ownFileId);
  if (!workspaceVisible) return { workspaceVisible, fileVisible, ownFileVisible, createdDocId: null, createdSheetId: null, docsReadable: null, sheetsReadable: null, bridgeDocReadable: null };
  if (!await confirm(input.prompt, 'Create a kit Doc and Sheet in the workspace with drive.file consent?')) {
    return { workspaceVisible, fileVisible, ownFileVisible, createdDocId: null, createdSheetId: null, docsReadable: null, sheetsReadable: null, bridgeDocReadable: null };
  }
  const create = async (name: string, mimeType: string): Promise<string> => {
    const response = await request(endpoints.drive, '/files?fields=id,mimeType', { name, mimeType, parents: [input.workspaceId] });
    if (!response.ok) throw new Error('drive.file test file creation failed');
    return fileSchema.parse(await readJson(response)).id;
  };
  const createdDocId = await create('ztab-live-test-drive-file-doc', 'application/vnd.google-apps.document');
  const createdSheetId = await create('ztab-live-test-drive-file-sheet', 'application/vnd.google-apps.spreadsheet');
  const readable = async (base: string, path: string, schema: z.ZodType): Promise<boolean> => {
    const response = await request(base, path);
    if (response.status === 403 || response.status === 404) return false;
    if (!response.ok) throw new Error('drive.file cross-API read failed');
    schema.parse(await readJson(response));
    return true;
  };
  return {
    workspaceVisible, fileVisible, ownFileVisible, createdDocId, createdSheetId,
    docsReadable: await readable(endpoints.docs, `/documents/${encodeURIComponent(createdDocId)}`, documentSchema),
    sheetsReadable: await readable(endpoints.sheets, `/spreadsheets/${encodeURIComponent(createdSheetId)}`, sheetSchema),
    bridgeDocReadable: await readable(endpoints.docs, `/documents/${encodeURIComponent(input.bridgeDocId)}`, documentSchema),
  };
};
