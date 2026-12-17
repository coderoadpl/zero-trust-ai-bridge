import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import type { CredentialIssueOutput } from '#core/contract/index.js';
import type { Grant } from '#core/domain/index.js';

import { Bridge, envelopeData, envelopeError, failure, unwrap } from './harness.js';

let bridge: Bridge;

const driveReadGrants = (): readonly Grant[] => [
  {
    operationId: 'drive.files.list',
    constraints: {
      parentId: { kind: 'within', roots: ['agents'], allowShared: false, required: true },
      includeTrashed: { kind: 'exact', value: false, required: true },
    },
  },
  {
    operationId: 'drive.files.get',
    constraints: {
      fileId: { kind: 'within', roots: ['agents'], allowShared: false },
    },
  },
  {
    operationId: 'drive.files.readContent',
    constraints: {
      fileId: { kind: 'within', roots: ['agents'], allowShared: false },
    },
  },
];

const issueDriveReader = async (grants: readonly Grant[] = driveReadGrants()): Promise<CredentialIssueOutput> =>
  unwrap(
    await bridge.owner.credentialIssue({
      name: `drive-reader-${String(grants.length)}`,
      connectionId: bridge.connection,
      executionMode: 'approval',
      grants: [...grants],
    }),
  );

beforeEach(async () => {
  bridge = await Bridge.start();
});

afterEach(async () => {
  await bridge.close();
});

describe('e2e/installed ztab binary', () => {
  it('resolves relative input and output paths against the caller cwd and keeps content off stdout', async () => {
    const createGrant: Grant = {
      operationId: 'drive.files.create',
      constraints: {
        parentId: { kind: 'within', roots: ['agents'], allowShared: false, required: true },
        name: { kind: 'pattern', regex: '.+' },
        mimeType: { kind: 'exact', value: 'text/markdown' },
      },
    };
    const issued = await issueDriveReader([...driveReadGrants(), createGrant]);
    const project = unwrap(await bridge.agent(issued.token).projectCreate({ name: 'relative paths' }));
    const cwd = await mkdtemp(join(tmpdir(), 'ztab-e2e-cwd-'));
    try {
      await writeFile(
        join(cwd, 'create.json'),
        JSON.stringify({ parentId: 'drafts', name: 'from-cwd.md', mimeType: 'text/markdown', content: '# From cwd\n' }),
      );

      const proposed = await bridge.installedCliIn(
        cwd,
        ['op', 'propose', 'drive.files.create', '--project', project.project.id, '--input-file', 'create.json'],
        issued.token,
      );
      expect(proposed.code).toBe(0);

      const read = await bridge.installedCliIn(cwd, ['drive', 'read', 'report-md', '--out', 'report.md'], issued.token);
      expect(read.code).toBe(0);
      expect(envelopeData(read)).toMatchObject({ out: 'report.md', bytes: 26 });
      expect(read.stdout).not.toContain('Initial report');
      await expect(readFile(join(cwd, 'report.md'), 'utf8')).resolves.toBe('# Report\n\nInitial report.\n');
    } finally {
      await rm(cwd, { recursive: true, force: true });
    }
  });
});

describe('e2e/drive reads', () => {
  it('serves list, get and content reads inside the granted subtree', async () => {
    const issued = await issueDriveReader();
    const agent = bridge.agent(issued.token);

    const listed = unwrap(
      await agent.read({
        operationId: 'drive.files.list',
        input: { parentId: 'reports', includeTrashed: false },
      }),
    );
    const got = unwrap(await agent.read({ operationId: 'drive.files.get', input: { fileId: 'report-md' } }));
    const content = unwrap(await agent.read({ operationId: 'drive.files.readContent', input: { fileId: 'report-md' } }));

    expect(listed.result).toMatchObject({
      files: [
        { id: 'legacy-multiparent' },
        { id: 'native-doc' },
        { id: 'report-md' },
      ],
    });
    expect(got.result).toMatchObject({ id: 'report-md', name: 'report.md', parents: ['reports'] });
    expect(content.result).toMatchObject({
      content: '# Report\n\nInitial report.\n',
      encoding: 'utf8',
      mimeType: 'text/markdown',
    });
  });

  it('denies reads outside the root with the taxonomy exit code', async () => {
    const issued = await issueDriveReader();
    const run = await bridge.cli(['drive', 'get', 'outside'], issued.token);

    expect(run.code).toBe(20);
    expect(envelopeError(run)).toMatchObject({
      code: 'constraint_violation',
      details: { reason: 'outside_containment' },
    });
  });

  it('refuses shared-drive items during containment resolution', async () => {
    const issued = await issueDriveReader();
    const denied = failure(
      await bridge.agent(issued.token).read({
        operationId: 'drive.files.get',
        input: { fileId: 'shared-drive-item' },
      }),
    );

    expect(denied).toMatchObject({ code: 'constraint_violation', details: { reason: 'containment_refused' } });
  });

  it('refuses oversize content without truncating it', async () => {
    await bridge.close();
    bridge = await Bridge.start({ driveMaxContentBytes: 10 });
    const issued = await issueDriveReader();

    const denied = failure(
      await bridge.agent(issued.token).read({
        operationId: 'drive.files.readContent',
        input: { fileId: 'report-md' },
      }),
    );

    expect(denied).toMatchObject({ code: 'validation', details: { reason: 'content_too_large', maxBytes: 10 } });
  });

  it('drives the Drive read helpers and the generic read command through the CLI', async () => {
    const issued = await issueDriveReader();

    const listed = await bridge.cli(['drive', 'ls', '--parent', 'reports'], issued.token);
    const got = await bridge.cli(['drive', 'get', 'report-md'], issued.token);
    const read = await bridge.cli(['drive', 'read', 'report-md'], issued.token);
    const generic = await bridge.cli(['read', 'drive.files.get', '--input', '{"fileId":"report-md"}'], issued.token);

    for (const run of [listed, got, read, generic]) {
      expect(run.code).toBe(0);
      expect(run.envelope.ok).toBe(true);
    }
    expect(envelopeData(listed)).toMatchObject({ operationId: 'drive.files.list' });
    expect(envelopeData(got)).toMatchObject({ operationId: 'drive.files.get' });
    expect(envelopeData(read)).toMatchObject({ operationId: 'drive.files.readContent' });
    expect(envelopeData(generic)).toMatchObject({ operationId: 'drive.files.get' });
  });
});
