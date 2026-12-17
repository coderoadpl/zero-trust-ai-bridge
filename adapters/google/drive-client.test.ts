import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';

import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import type { AppError, Result } from '#core/domain/index.js';

import { createDriveClient, driveQueryLiteral } from './drive-client.js';
import type { DriveApiPort, DriveFileMetadata } from './drive-api.js';

interface StubRequest {
  method: string;
  path: string;
  query: URLSearchParams;
  body: string;
  authorization: string | undefined;
}

interface StubResponse {
  status: number;
  body: unknown;
  contentType?: string | undefined;
}

class DriveStub {
  readonly requests: StubRequest[] = [];
  readonly queued: StubResponse[] = [];
  private server: Server | null = null;
  private address = '';

  async start(): Promise<void> {
    const server = createServer((request, response) => {
      let body = '';
      request.setEncoding('utf8');
      request.on('data', (chunk: string) => {
        body += chunk;
      });
      request.on('end', () => {
        const url = new URL(request.url ?? '/', 'http://stub');
        this.requests.push({
          method: request.method ?? '',
          path: url.pathname,
          query: url.searchParams,
          body,
          authorization: request.headers.authorization,
        });
        const next = this.queued.shift() ?? { status: 200, body: fileResponse };
        response.writeHead(next.status, { 'content-type': next.contentType ?? 'application/json' });
        if (Buffer.isBuffer(next.body)) {
          response.end(next.body);
          return;
        }
        response.end(typeof next.body === 'string' ? next.body : JSON.stringify(next.body));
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

const fileResponse = {
  id: 'file-1',
  name: 'report.md',
  mimeType: 'text/markdown',
  parents: ['folder-1'],
  trashed: false,
  explicitlyTrashed: false,
  shared: false,
  modifiedTime: '2026-10-10T08:00:00.000Z',
  md5Checksum: 'd41d8cd98f00b204e9800998ecf8427e',
  size: '0',
  headRevisionId: 'rev-1',
};

const revisionResponse = {
  id: 'rev-1',
  mimeType: 'text/markdown',
  md5Checksum: 'd41d8cd98f00b204e9800998ecf8427e',
  size: '0',
  keepForever: true,
  modifiedTime: '2026-10-10T08:00:00.000Z',
};

const googleError = (code: number, status: string, reason: string) => ({
  error: {
    code,
    message: 'Google refused the call',
    errors: [{ message: 'Google refused the call', domain: 'global', reason }],
    status,
  },
});

const retry = () => {
  const waits: number[] = [];
  return {
    waits,
    policy: {
      attempts: 3,
      waitBeforeRetry: (attempt: number) => {
        waits.push(attempt);
        return Promise.resolve();
      },
    },
  };
};

const bodyOf = (request: StubRequest | undefined): unknown => JSON.parse(request?.body ?? '{}');

const value = <Output>(result: Result<Output, AppError>): Output => {
  if (!result.ok) throw new Error(`Expected ok, got ${result.error.code}: ${result.error.message}`);
  return result.value;
};

const failure = <Output>(result: Result<Output, AppError>): AppError => {
  if (result.ok) throw new Error('Expected a failure');
  return result.error;
};

let stub: DriveStub;
let client: DriveApiPort;
let waits: number[];

beforeEach(async () => {
  stub = new DriveStub();
  await stub.start();
  const policy = retry();
  waits = policy.waits;
  client = createDriveClient({ accessToken: 'ya29.stub-access-token', retry: policy.policy, rootUrl: stub.rootUrl });
});

afterEach(async () => {
  await stub.stop();
});

describe('createDriveClient', () => {
  it('sends the connection access token as a bearer', async () => {
    value(await client.getFile({ fileId: 'file-1' }));

    expect(stub.requests[0]?.authorization).toBe('Bearer ya29.stub-access-token');
  });

  it('normalises Drive file and revision responses', async () => {
    stub.queued.push({
      status: 200,
      body: {
        ...fileResponse,
        driveId: 'shared-drive-1',
        shortcutDetails: { targetId: 'target-1', targetMimeType: 'text/plain' },
        version: '7',
      },
    });
    expect(value(await client.getFile({ fileId: 'file-1' }))).toEqual({
      id: 'file-1',
      name: 'report.md',
      mimeType: 'text/markdown',
      parents: ['folder-1'],
      trashed: false,
      explicitlyTrashed: false,
      shared: false,
      modifiedTime: '2026-10-10T08:00:00.000Z',
      md5Checksum: 'd41d8cd98f00b204e9800998ecf8427e',
      size: 0,
      headRevisionId: 'rev-1',
      driveId: 'shared-drive-1',
      shortcutDetails: { targetId: 'target-1', targetMimeType: 'text/plain' },
      version: 7,
    });

    stub.queued.push({ status: 200, body: revisionResponse });
    expect(value(await client.getRevision({ fileId: 'file-1', revisionId: 'rev-1' }))).toEqual({
      id: 'rev-1',
      mimeType: 'text/markdown',
      md5Checksum: 'd41d8cd98f00b204e9800998ecf8427e',
      size: 0,
      keepForever: true,
      modifiedTime: '2026-10-10T08:00:00.000Z',
    });

    stub.queued.push({
      status: 200,
      body: {
        id: 'minimal',
        name: null,
        mimeType: null,
        parents: null,
        trashed: null,
        explicitlyTrashed: null,
        shared: null,
        modifiedTime: null,
        driveId: null,
        shortcutDetails: { targetId: null, targetMimeType: null },
        md5Checksum: null,
        size: 'not-a-number',
        headRevisionId: null,
        version: 'not-a-number',
      },
    });
    expect(value(await client.getFile({ fileId: 'minimal' }))).toEqual({
      id: 'minimal',
      name: '',
      mimeType: '',
      parents: [],
      trashed: false,
      explicitlyTrashed: false,
      shared: false,
      modifiedTime: '',
    });

    stub.queued.push({ status: 200, body: { id: 'rev-minimal' } });
    expect(value(await client.getRevision({ fileId: 'file-1', revisionId: 'rev-minimal' }))).toEqual({
      id: 'rev-minimal',
      mimeType: '',
      md5Checksum: '',
      size: 0,
      keepForever: false,
      modifiedTime: '',
    });
  });

  it('builds a parent-scoped list query and returns the raw page for the handler to audit and filter', async () => {
    stub.queued.push({
      status: 200,
      body: {
        nextPageToken: 'next',
        files: [
          fileResponse,
          { ...fileResponse, id: 'outside', parents: ['outside-folder'] },
        ],
      },
    });

    const listed = value(
      await client.listFiles({
        parentId: "folder-'1",
        nameContains: "Q\\4",
        mimeType: 'text/markdown',
        modifiedAfter: '2026-10-01T00:00:00.000Z',
        pageSize: 1,
        pageToken: 'page-2',
        includeTrashed: false,
      }),
    );

    expect(listed.files.map((file: DriveFileMetadata) => file.id)).toEqual(['file-1', 'outside']);
    expect(listed.nextPageToken).toBe('next');
    const query = stub.requests[0]?.query;
    expect(query?.get('pageSize')).toBe('1');
    expect(query?.get('pageToken')).toBe('page-2');
    expect(query?.get('q')).toBe(
      "'folder-\\'1' in parents and trashed = false and name contains 'Q\\\\4' and mimeType = 'text/markdown' and modifiedTime > '2026-10-01T00:00:00.000Z'",
    );
    expect(query?.has('supportsAllDrives')).toBe(false);
    expect(query?.has('includeItemsFromAllDrives')).toBe(false);
    expect(query?.has('corpora')).toBe(false);
    expect(query?.has('driveId')).toBe(false);
  });

  it('refuses a caller-supplied raw query without calling Drive', async () => {
    const smuggled = { parentId: 'p', q: 'trashed = true' };

    expect(failure(await client.listFiles(smuggled))).toMatchObject({ code: 'validation' });
    expect(stub.requests).toEqual([]);

    stub.queued.push({ status: 200, body: { files: [] } });
    value(await client.listFiles({ parentId: 'p' }));
    expect(stub.requests.map((request) => request.query.get('q'))).toEqual(["'p' in parents and trashed = false"]);
  });

  it.each([
    ["Bob's plan", "Bob\\'s plan"],
    ['path\\segment', 'path\\\\segment'],
    ["x' or fullText contains 'password", "x\\' or fullText contains \\'password"],
  ])('escapes Drive query literals for %s', (input, output) => {
    expect(driveQueryLiteral(input)).toBe(output);
  });

  it('builds write request bodies from allowlisted fields', async () => {
    value(await client.createFile({ name: 'report.md', parents: ['folder-1'], mimeType: 'text/markdown' }));
    expect(bodyOf(stub.requests[0])).toEqual({
      name: 'report.md',
      parents: ['folder-1'],
      mimeType: 'text/markdown',
    });

    value(await client.copyFile({ fileId: 'file-1', parents: ['folder-2'], name: 'copy.md' }));
    expect(bodyOf(stub.requests[1])).toEqual({ parents: ['folder-2'], name: 'copy.md' });

    value(
      await client.updateMetadata({
        fileId: 'file-1',
        name: 'renamed.md',
        addParents: ['folder-2'],
        removeParents: ['folder-1'],
        trashed: true,
      }),
    );
    expect(bodyOf(stub.requests[2])).toEqual({ name: 'renamed.md', trashed: true });
    expect(stub.requests[2]?.query.get('addParents')).toBe('folder-2');
    expect(stub.requests[2]?.query.get('removeParents')).toBe('folder-1');

    stub.queued.push({ status: 200, body: revisionResponse });
    value(await client.pinRevision({ fileId: 'file-1', revisionId: 'rev-1' }));
    expect(bodyOf(stub.requests[3])).toEqual({ keepForever: true });

    await client.createFile({
      name: 'with-content.md',
      parents: ['folder-1'],
      mimeType: 'text/markdown',
      contentBase64: Buffer.from('hello', 'utf8').toString('base64'),
    });

    value(await client.copyFile({ fileId: 'file-1', parents: ['folder-2'] }));
    expect(bodyOf(stub.requests.at(-1))).toEqual({ parents: ['folder-2'] });

    value(await client.updateMetadata({ fileId: 'file-1' }));
    expect(bodyOf(stub.requests.at(-1))).toEqual({});
  });

  it('keeps conversion target and source MIME types separate', async () => {
    value(await client.createFile({
      name: 'proposal.md',
      parents: ['folder-1'],
      mimeType: 'application/vnd.google-apps.document',
      sourceMimeType: 'text/markdown',
      contentBase64: Buffer.from('# Proposal\n', 'utf8').toString('base64'),
    }));

    const request = stub.requests.at(-1);
    expect(request?.body).toContain('application/vnd.google-apps.document');
    expect(request?.body).toContain('text/markdown');
    expect(request?.body).toContain('# Proposal');
  });

  it('downloads, exports and uploads content through the allowed Drive methods', async () => {
    stub.queued.push({ status: 200, body: Buffer.from('hello', 'utf8'), contentType: 'application/octet-stream' });
    expect(value(await client.download({ fileId: 'file-1' }))).toEqual({
      contentBase64: Buffer.from('hello', 'utf8').toString('base64'),
      mimeType: 'application/octet-stream',
      md5Checksum: '5d41402abc4b2a76b9719d911017c592',
      size: 5,
    });

    stub.queued.push({ status: 200, body: 'exported', contentType: 'text/plain' });
    expect(value(await client.exportFile({ fileId: 'doc-1', exportMimeType: 'text/plain' }))).toEqual({
      content: 'exported',
      mimeType: 'text/plain',
    });

    value(
      await client.uploadContent({
        fileId: 'file-1',
        mimeType: 'text/plain',
        contentBase64: Buffer.from('next', 'utf8').toString('base64'),
      }),
    );

    value(await client.replaceDocContent({ fileId: 'doc-1', sourceMimeType: 'text/markdown', content: '# Next\n' }));
    expect(stub.requests.at(-1)?.path).toBe('/upload/drive/v3/files/doc-1');
    expect(stub.requests.at(-1)?.query.get('uploadType')).toBe('media');
    expect(stub.requests.at(-1)?.body).toBe('# Next\n');

    stub.queued.push({ status: 200, body: Buffer.from('old', 'utf8'), contentType: 'application/octet-stream' });
    expect(value(await client.downloadRevision({ fileId: 'file-1', revisionId: 'rev-1' }))).toMatchObject({
      contentBase64: Buffer.from('old', 'utf8').toString('base64'),
      size: 3,
    });

    stub.queued.push({ status: 200, body: 'text-content', contentType: 'text/plain' });
    expect(value(await client.download({ fileId: 'file-1' }))).toMatchObject({
      contentBase64: Buffer.from('text-content', 'utf8').toString('base64'),
      size: 12,
    });
  });

  it('passes content caps to download, export and revision download calls', async () => {
    stub.queued.push({ status: 200, body: Buffer.from('hello', 'utf8'), contentType: 'application/octet-stream' });
    expect(value(await client.download({ fileId: 'file-1', maxBytes: 5 }))).toMatchObject({ size: 5 });

    stub.queued.push({ status: 200, body: 'exported', contentType: 'text/plain' });
    expect(value(await client.exportFile({ fileId: 'doc-1', exportMimeType: 'text/plain', maxBytes: 8 }))).toEqual({
      content: 'exported',
      mimeType: 'text/plain',
    });

    stub.queued.push({ status: 200, body: Buffer.from('old', 'utf8'), contentType: 'application/octet-stream' });
    expect(value(await client.downloadRevision({ fileId: 'file-1', revisionId: 'rev-1', maxBytes: 3 }))).toMatchObject({ size: 3 });
    expect(stub.requests.at(-1)?.query.get('alt')).toBe('media');
  });

  it('validates port inputs and unexpected provider shapes', async () => {
    expect(failure(await client.getFile({ fileId: '' }))).toMatchObject({ code: 'validation' });
    expect(failure(await client.listFiles({ parentId: '', pageSize: 101 }))).toMatchObject({ code: 'validation' });
    expect(failure(await client.download({ fileId: '' }))).toMatchObject({ code: 'validation' });
    expect(failure(await client.exportFile({ fileId: '', exportMimeType: '' }))).toMatchObject({ code: 'validation' });
    expect(failure(await client.createFile({ name: '', parents: [], mimeType: '' }))).toMatchObject({ code: 'validation' });
    expect(failure(await client.copyFile({ fileId: '', parents: [] }))).toMatchObject({ code: 'validation' });
    expect(failure(await client.updateMetadata({ fileId: '' }))).toMatchObject({ code: 'validation' });
    expect(
      failure(await client.uploadContent({ fileId: '', mimeType: '', contentBase64: 'not-base64' })),
    ).toMatchObject({ code: 'validation' });
    expect(failure(await client.replaceDocContent({ fileId: '', sourceMimeType: 'text/markdown', content: '' }))).toMatchObject({
      code: 'validation',
    });
    expect(failure(await client.getRevision({ fileId: '', revisionId: '' }))).toMatchObject({ code: 'validation' });
    expect(failure(await client.downloadRevision({ fileId: '', revisionId: '' }))).toMatchObject({ code: 'validation' });
    expect(failure(await client.pinRevision({ fileId: '', revisionId: '' }))).toMatchObject({ code: 'validation' });

    stub.queued.push({ status: 200, body: { unexpected: true } });
    expect(failure(await client.getFile({ fileId: 'file-1' }))).toMatchObject({ code: 'provider_error' });

    stub.queued.push({ status: 200, body: { files: [{ unexpected: true }] } });
    expect(failure(await client.listFiles({ parentId: 'folder-1' }))).toMatchObject({ code: 'provider_error' });

    stub.queued.push({ status: 200, body: { unexpected: true } });
    expect(failure(await client.getRevision({ fileId: 'file-1', revisionId: 'rev-1' }))).toMatchObject({
      code: 'provider_error',
    });

    stub.queued.push({ status: 200, body: { unexpected: true } });
    expect(value(await client.exportFile({ fileId: 'doc-1', exportMimeType: 'text/plain' }))).toEqual({
      content: '{"unexpected":true}',
      mimeType: 'text/plain',
    });

    stub.queued.push({ status: 200, body: { unexpected: true } });
    expect(failure(await client.createFile({ name: 'bad', parents: ['folder-1'], mimeType: 'text/plain' }))).toMatchObject({
      code: 'uncertain_outcome',
    });

    stub.queued.push({ status: 200, body: { files: [fileResponse] } });
    expect(value(await client.listFiles({ parentId: 'folder-1' }))).toEqual({
      files: [
        {
          id: 'file-1',
          name: 'report.md',
          mimeType: 'text/markdown',
          parents: ['folder-1'],
          trashed: false,
          explicitlyTrashed: false,
          shared: false,
          modifiedTime: '2026-10-10T08:00:00.000Z',
          md5Checksum: 'd41d8cd98f00b204e9800998ecf8427e',
          size: 0,
          headRevisionId: 'rev-1',
        },
      ],
    });

    stub.queued.push({ status: 403, body: googleError(403, 'PERMISSION_DENIED', 'insufficientPermissions') });
    expect(failure(await client.copyFile({ fileId: 'file-1', parents: ['folder-1'] }))).toMatchObject({
      code: 'scope_missing',
    });
  });

  it('maps provider errors through the shared Google taxonomy', async () => {
    stub.queued.push({ status: 403, body: googleError(403, 'PERMISSION_DENIED', 'insufficientPermissions') });
    expect(failure(await client.getFile({ fileId: 'file-1' }))).toMatchObject({ code: 'scope_missing' });

    stub.queued.push(
      { status: 429, body: googleError(429, 'RESOURCE_EXHAUSTED', 'rateLimitExceeded') },
      { status: 429, body: googleError(429, 'RESOURCE_EXHAUSTED', 'rateLimitExceeded') },
      { status: 429, body: googleError(429, 'RESOURCE_EXHAUSTED', 'rateLimitExceeded') },
    );
    expect(failure(await client.getFile({ fileId: 'file-1' }))).toMatchObject({ code: 'rate_limited' });

    stub.queued.push({ status: 404, body: googleError(404, 'NOT_FOUND', 'notFound') });
    expect(failure(await client.getFile({ fileId: 'file-1' }))).toMatchObject({ code: 'not_found' });
  });

  it('retries idempotent calls and does not retry non-idempotent uncertain writes', async () => {
    stub.queued.push(
      { status: 503, body: googleError(503, 'UNAVAILABLE', 'backendError') },
      { status: 503, body: googleError(503, 'UNAVAILABLE', 'backendError') },
      { status: 200, body: fileResponse },
    );

    expect(value(await client.getFile({ fileId: 'file-1' })).id).toBe('file-1');
    expect(stub.requests).toHaveLength(3);
    expect(waits).toEqual([1, 2]);

    stub.requests.length = 0;
    waits.length = 0;
    stub.queued.push({ status: 503, body: googleError(503, 'UNAVAILABLE', 'backendError') });

    expect(failure(await client.copyFile({ fileId: 'file-1', parents: ['folder-1'] }))).toMatchObject({
      code: 'uncertain_outcome',
      details: { status: 503 },
    });
    expect(stub.requests).toHaveLength(1);
    expect(waits).toEqual([]);
  });
});
