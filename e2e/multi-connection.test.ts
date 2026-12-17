import { randomUUID } from 'node:crypto';
import { existsSync } from 'node:fs';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { z } from 'zod';

import { migrate } from '#adapters/db/migrate.js';
import { driveApiFromUnknown, type DriveApiPort } from '#adapters/google/drive-api.js';
import { gmailApiFromUnknown, type GmailApiPort } from '#adapters/google/gmail-api.js';
import { credentialIssueOutputSchema, projectCreateOutputSchema, projectUndoOutputSchema } from '#core/contract/index.js';
import { reauthRequired, type AppError, type Result } from '#core/domain/index.js';
import { serverEnvSchema } from '#core/server/index.js';

import { compose, type AppDeps } from '../apps/server/src/composition.js';
import { fakeDriveStateFileFor, readItem } from '../scripts/fake-drive-state.js';
import { Bridge, envelopeData, envelopeError, failure, type CliRun } from './harness.js';

let bridge: Bridge;
let personal: string;
let second: string;

const SECOND_ONLY_MESSAGE = 'msg-second-only';

const succeeded = (run: CliRun): unknown => {
  expect({ code: run.code, stdout: run.stdout }).toEqual({ code: 0, stdout: run.stdout });
  return envelopeData(run);
};

const issueReader = async (connectionId: string, name: string): Promise<string> =>
  credentialIssueOutputSchema.parse(
    succeeded(
      await bridge.cli([
        'cred',
        'create',
        '--name',
        name,
        '--connection',
        connectionId,
        '--mode',
        'approval',
        '--allow',
        'gmail.messages.get',
      ]),
    ),
  ).token;

const readMessage = (id: string, token: string): Promise<CliRun> =>
  bridge.cli(['read', 'gmail.messages.get', '--input', JSON.stringify({ id, format: 'metadata' })], token);

const driveConsent = async (args: readonly string[]): Promise<CliRun> => {
  const session = bridge.cliSession(args);
  const printed = await session.waitForStderr(/grant access:\n(\S+)/u);
  await session.waitForStderr(/Waiting for the consent redirect/u);
  const authUrl = new URL(printed[1] ?? '');
  const redirect = new URL(authUrl.searchParams.get('redirect_uri') ?? '');
  redirect.searchParams.set('code', 'auth-code');
  redirect.searchParams.set('state', authUrl.searchParams.get('state') ?? '');
  const browser = await fetch(redirect);
  expect(browser.status).toBe(200);
  return session.done;
};

beforeEach(async () => {
  bridge = await Bridge.start();
  personal = bridge.connection;
  second = await bridge.addConnection({ label: 'second', accountEmail: 'second@example.com', providers: ['gmail'] });
  bridge.gmailFor(second).mailbox.messages.push({
    id: SECOND_ONLY_MESSAGE,
    threadId: 'thr-second-only',
    labelIds: ['INBOX'],
    historyId: '900',
    from: 'friend@example.com',
    to: ['second@example.com'],
    subject: 'Only in the second account',
    body: 'Second account body',
    snippet: 'Second account body',
    date: '2026-09-22T12:00:00.000Z',
  });
});

afterEach(async () => {
  await bridge.close();
});

describe('e2e/two accounts: a credential bound to one connection never touches another', () => {
  it('answers not_found for a message that exists only in the other account, without calling it', async () => {
    const personalReader = await issueReader(personal, 'personal reader');
    const secondReader = await issueReader(second, 'second reader');

    const crossed = await readMessage(SECOND_ONLY_MESSAGE, personalReader);

    expect(crossed.code).toBe(5);
    expect(envelopeError(crossed).code).toBe('not_found');
    expect(bridge.fakeCallCount(second)).toBe(0);
    expect(bridge.gmailFor(personal).callsOf('messages.get')).toEqual([
      { kind: 'messages.get', args: { id: SECOND_ONLY_MESSAGE, format: 'metadata' } },
    ]);

    const own = await readMessage(SECOND_ONLY_MESSAGE, secondReader);
    expect(succeeded(own)).toMatchObject({ result: { id: SECOND_ONLY_MESSAGE, subject: 'Only in the second account' } });
    expect(bridge.gmailFor(second).callsOf('messages.get')).toHaveLength(1);
  });

  it('executes and undoes a project on personal without a single call to second', async () => {
    const token = credentialIssueOutputSchema.parse(
      succeeded(
        await bridge.cli([
          'cred',
          'create',
          '--name',
          'personal triage',
          '--connection',
          personal,
          '--mode',
          'auto',
          '--allow',
          'gmail.messages.modify',
          '--constrain',
          'gmail.messages.modify:id~=msg-[0-9]+',
          '--constrain',
          'gmail.messages.modify:addLabelIds=STARRED',
          '--constrain',
          'gmail.messages.modify:removeLabelIds=UNREAD',
        ]),
      ),
    ).token;
    const created = projectCreateOutputSchema.parse(succeeded(await bridge.cli(['project', 'create', '--name', 'personal triage'], token)));
    succeeded(
      await bridge.cli(
        [
          'op',
          'propose',
          'gmail.messages.modify',
          '--project',
          created.project.id,
          '--input',
          JSON.stringify({ id: 'msg-1', addLabelIds: ['STARRED'], removeLabelIds: ['UNREAD'] }),
        ],
        token,
      ),
    );
    succeeded(await bridge.cli(['project', 'submit', created.project.id], token));
    await bridge.waitForProject(created.project.id, ['executed']);
    expect(bridge.gmailFor(personal).labelsForMessage('msg-1')).toEqual(['INBOX', 'STARRED']);

    const undone = projectUndoOutputSchema.parse(succeeded(await bridge.cli(['project', 'undo', created.project.id])));

    expect(undone.skipped).toEqual([]);
    expect(undone.undone).toHaveLength(1);
    expect(bridge.gmailFor(personal).labelsForMessage('msg-1')).toEqual(['INBOX', 'UNREAD']);
    expect(bridge.gmailFor(personal).callsOf('messages.modify')).toHaveLength(2);
    expect(bridge.fakeCallCount(second)).toBe(0);
    expect(bridge.gmailFor(second).labelsForMessage('msg-1')).toEqual(['INBOX', 'UNREAD']);
  });

  it('keeps second working while personal needs a reconnect', async () => {
    const personalReader = await issueReader(personal, 'personal reader');
    const secondReader = await issueReader(second, 'second reader');
    await bridge.app.connections.storeAccessToken({
      id: personal,
      accessToken: 'stale-access',
      accessTokenExpiresAt: '2020-01-01T00:00:00.000Z',
      refreshedAt: '2020-01-01T00:00:00.000Z',
    });
    bridge.auth.failNextRefresh(reauthRequired('Google refused the refresh token'));

    const denied = await readMessage('msg-1', personalReader);

    expect(denied.code).toBe(27);
    expect(envelopeError(denied).code).toBe('reauth_required');
    expect(await bridge.app.connections.findById(personal)).toMatchObject({ status: 'needs_reconnect' });
    expect(await bridge.app.connections.findById(second)).toMatchObject({ status: 'active' });
    expect(bridge.fakeCallCount(personal)).toBe(0);

    const served = await readMessage(SECOND_ONLY_MESSAGE, secondReader);
    expect(succeeded(served)).toMatchObject({ result: { id: SECOND_ONLY_MESSAGE } });
    expect((await readMessage('msg-1', personalReader)).code).toBe(27);
  });

  it('refuses to reconnect personal with the account of second', async () => {
    bridge.auth.consentAs('second@example.com');

    const refused = await driveConsent(['google', 'reconnect', personal]);

    expect(refused.code).toBe(2);
    expect(envelopeError(refused)).toMatchObject({ code: 'validation', message: 'Reconnect must use the same account' });
    expect(await bridge.app.connections.findById(personal)).toMatchObject({
      accountEmail: 'owner@example.com',
      refreshToken: 'refresh-token-personal',
    });
    expect(await bridge.auditActions()).not.toContain('connection.reconnected');

    bridge.auth.consentAs('owner@example.com');
    const reconnected = await driveConsent(['google', 'reconnect', personal]);
    expect(succeeded(reconnected)).toMatchObject({ connection: { id: personal, accountEmail: 'owner@example.com' } });
  });

  it('probes only the connection named by --connection', async () => {
    const probed = await bridge.cli(['google', 'probe', '--operation', 'gmail.messages.get', '--connection', second]);

    expect(succeeded(probed)).toMatchObject({
      connectionId: second,
      accountEmail: 'second@example.com',
      operationId: 'gmail.messages.get',
      outcome: 'granted',
    });
    expect(bridge.gmailFor(second).callsOf('messages.get')).toHaveLength(1);
    expect(bridge.fakeCallCount(personal)).toBe(0);

    const ambiguous = await bridge.cli(['google', 'probe', '--operation', 'gmail.messages.get']);
    expect(ambiguous.code).toBe(6);
    expect(envelopeError(ambiguous).code).toBe('conflict');
    expect(bridge.fakeCallCount(personal)).toBe(0);
    expect(bridge.gmailFor(second).calls).toHaveLength(1);
  });

  it('refuses to issue a Drive grant on second, which has no Drive provider', async () => {
    const before = await bridge.app.credentials.list();

    const refused = failure(
      await bridge.owner.credentialIssue({
        name: 'second drive',
        connectionId: second,
        executionMode: 'approval',
        grants: [
          { operationId: 'gmail.messages.get', constraints: {} },
          { operationId: 'drive.files.get', constraints: {} },
        ],
      }),
    );

    expect(refused).toMatchObject({
      code: 'validation',
      details: { operationId: 'drive.files.get', provider: 'drive', providers: ['gmail'] },
    });
    const cli = await bridge.cli(['cred', 'create', '--name', 'second drive', '--connection', second, '--mode', 'approval', '--allow', 'drive.files.get']);
    expect(cli.code).toBe(2);
    expect(envelopeError(cli)).toMatchObject({ code: 'validation', details: { provider: 'drive', providers: ['gmail'] } });
    expect(await bridge.app.credentials.list()).toHaveLength(before.length);
    expect(bridge.fakeCallCount(personal) + bridge.fakeCallCount(second)).toBe(0);
  });
});

const withDrive = <T>(deps: AppDeps, connectionId: string, use: (drive: DriveApiPort) => Promise<Result<T, AppError>>) =>
  deps.tokenSupplier.withProviderClient('drive', connectionId, (client) => {
    const drive = driveApiFromUnknown(client);
    return drive.ok ? use(drive.value) : Promise.resolve(drive);
  });

const withGmail = <T>(deps: AppDeps, connectionId: string, use: (gmail: GmailApiPort) => Promise<Result<T, AppError>>) =>
  deps.tokenSupplier.withProviderClient('gmail', connectionId, (client) => {
    const gmail = gmailApiFromUnknown(client);
    return gmail.ok ? use(gmail.value) : Promise.resolve(gmail);
  });

const callLogSchema = z.object({ connectionId: z.string(), kind: z.string() }).loose();

const loggedConnections = async (path: string): Promise<readonly string[]> =>
  (await readFile(path, 'utf8'))
    .split('\n')
    .filter((line) => line.length > 0)
    .map((line) => callLogSchema.parse(JSON.parse(line)).connectionId);

describe('e2e/two accounts: env-configured fakes are per connection', () => {
  it('gives each connection its own mailbox, Drive tree, state file and call-log attribution', async () => {
    const dataDir = await mkdtemp(join(tmpdir(), 'ztab-e2e-two-accounts-db-'));
    const fakeDir = await mkdtemp(join(tmpdir(), 'ztab-e2e-two-accounts-fakes-'));
    const stateFile = join(fakeDir, 'drive-state.json');
    const gmailLog = join(fakeDir, 'gmail-calls.jsonl');
    const driveLog = join(fakeDir, 'drive-calls.jsonl');
    const env = serverEnvSchema.parse({
      ZTAB_MASTER_KEY: Buffer.alloc(32, 62).toString('base64'),
      ZTAB_DB_PATH: dataDir,
      ZTAB_DB_DRIVER: 'pglite',
      APP_COMMIT_SHA: 'e2e',
      ZTAB_GMAIL_ADAPTER: 'fake',
      ZTAB_DRIVE_ADAPTER: 'fake',
      ZTAB_FAKE_DRIVE_STATE_FILE: stateFile,
      ZTAB_FAKE_DRIVE_CALL_LOG: driveLog,
      ZTAB_FAKE_GMAIL_CALL_LOG: gmailLog,
    });
    await migrate(env);
    const warn = vi.spyOn(process.stderr, 'write').mockImplementation(() => true);
    const deps = await compose(env);
    warn.mockRestore();
    try {
      const now = new Date().toISOString();
      const connect = (label: string, accountEmail: string) =>
        deps.connections.create({
          id: randomUUID(),
          label,
          accountEmail,
          providers: ['gmail', 'drive'],
          grantedScopes: [],
          refreshToken: `refresh-${label}`,
          accessToken: `access-${label}`,
          accessTokenExpiresAt: null,
          status: 'active',
          createdAt: now,
          lastRefreshedAt: now,
          lastUsedAt: now,
        });
      const first = await connect('personal', 'owner@example.com');
      const other = await connect('second', 'second@example.com');

      await expect(
        withDrive(deps, first.id, (drive) => drive.updateMetadata({ fileId: 'draft-x', name: 'renamed' })),
      ).resolves.toMatchObject({ ok: true, value: { name: 'renamed' } });
      await expect(
        withGmail(deps, first.id, (gmail) =>
          gmail.modifyMessage({ id: 'msg-1', addLabelIds: ['STARRED'], removeLabelIds: [] }),
        ),
      ).resolves.toMatchObject({ ok: true });

      await expect(
        withDrive(deps, other.id, (drive) => drive.getFile({ fileId: 'draft-x' })),
      ).resolves.toMatchObject({ ok: true, value: { name: 'x' } });
      await expect(
        withGmail(deps, other.id, (gmail) => gmail.getMessage({ id: 'msg-1', format: 'metadata' })),
      ).resolves.toMatchObject({ ok: true, value: { labelIds: ['INBOX', 'UNREAD'] } });

      await expect(readItem(fakeDriveStateFileFor(stateFile, first.id), 'draft-x')).resolves.toMatchObject({ name: 'renamed' });
      expect(existsSync(fakeDriveStateFileFor(stateFile, other.id))).toBe(false);
      expect(existsSync(stateFile)).toBe(false);
      await expect(loggedConnections(driveLog)).resolves.toEqual([first.id, other.id]);
      await expect(loggedConnections(gmailLog)).resolves.toEqual([first.id, other.id]);
    } finally {
      await deps.close();
      await rm(dataDir, { recursive: true, force: true });
      await rm(fakeDir, { recursive: true, force: true });
    }
  }, 30_000);
});
