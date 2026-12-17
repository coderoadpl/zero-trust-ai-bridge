import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import type {
  ConnectionsListOutput,
  CredentialIssueOutput,
  CredentialRevokeOutput,
  CredentialsListOutput,
  OperationsCatalogOutput,
  ProjectGetOutput,
  ProjectPreviewOutput,
  ProjectUndoOutput,
  ProjectsListOutput,
  ReleaseDetailOutput,
  ReleaseProfilePublic,
  ReleasePublic,
  SecretPublic,
  StreamEvent,
} from '#core/contract/index.js';
import { err, eventsDisabled, forbidden, ok, type AppError, type ProjectStatus } from '#core/domain/index.js';

import { App, type ApprovalApi } from './App.js';
import { LIVE_ITEM_READS_PER_MINUTE, LIVE_RELOAD_WINDOW_MS } from './live-loader.js';
import { fakeStream, type FakeStream } from './test/fake-stream.js';

const otherThanLiveIndicator = { name: '' };

const projectId = '11111111-1111-4111-8111-111111111111';
const operationId = '22222222-2222-4222-8222-222222222222';
const connectionId = '44444444-4444-4444-8444-444444444444';
const credentialId = '33333333-3333-4333-8333-333333333333';

const project = {
  id: projectId,
  name: 'approval batch',
  credentialId,
  connectionId,
  status: 'submitted',
  note: '<strong>agent note</strong>',
  createdAt: '2026-09-24T08:00:00.000Z',
  submittedAt: '2026-09-24T08:01:00.000Z',
  decidedAt: null,
  startedAt: null,
  finishedAt: null,
  expiresAt: '2026-09-27T08:01:00.000Z',
  projectHash: 'abc123',
  previewedAt: '2026-09-24T08:02:00.000Z',
  boundExecutionMode: null,
  boundAllowHighRiskAuto: null,
} satisfies ProjectGetOutput['project'];

const operation = {
  id: operationId,
  projectId,
  sequence: 1,
  operationId: 'gmail.messages.send',
  kind: 'write',
  clientRef: null,
  input: { to: ['alice@example.com'] },
  inputHash: 'input-hash',
  status: 'proposed',
  preStateHash: null,
  preStatePurgedAt: null,
  preview: {
    block: {
      kind: 'group',
      blocks: [
        { kind: 'resource', provider: 'gmail', id: 'personal', title: 'personal', meta: { from: 'owner@example.com' } },
        { kind: 'count', label: 'Recipients', value: 1 },
      ],
    },
    untrusted: [{ label: 'Body', value: '<img src=x onerror=alert(1)>' }],
  },
  previewedAt: '2026-09-24T08:02:00.000Z',
  result: null,
  error: null,
  attempts: 0,
  undoesOperationId: null,
  undoneByOperationId: null,
  boundRegistryVersion: 'gmail-send-v1',
  proposedAt: '2026-09-24T08:00:30.000Z',
  decidedAt: null,
  startedAt: null,
  finishedAt: null,
} satisfies ProjectGetOutput['operations'][number];

const credential = {
  id: credentialId,
  name: 'triage agent',
  connectionId,
  executionMode: 'approval',
  grants: [
    {
      operationId: 'gmail.messages.list',
      constraints: {
        includeSpamTrash: { kind: 'exact', value: false, required: true },
        labelIds: { kind: 'one_of', values: ['INBOX'], required: true },
        maxResults: { kind: 'range', min: 1, max: 50 },
        q: { kind: 'pattern', regex: 'from:example.com' },
      },
    },
    { operationId: 'gmail.labels.list', constraints: {} },
  ],
  expiresAt: null,
  rateLimit: { requestsPerMinute: 600, googleCallsPerMinute: 1200, googleCallsPerDay: 20000 },
  allowHighRiskAuto: false,
  revokedAt: null,
  createdAt: '2026-09-24T08:00:00.000Z',
  lastUsedAt: '2026-09-24T08:00:00.000Z',
} satisfies CredentialsListOutput[number];

const connection = {
  id: connectionId,
  label: 'personal',
  accountEmail: 'owner@example.com',
  providers: ['gmail'],
  grantedScopes: ['https://www.googleapis.com/auth/gmail.modify', 'https://www.googleapis.com/auth/gmail.send'],
  status: 'needs_reconnect',
  createdAt: '2026-09-24T08:00:00.000Z',
  lastRefreshedAt: '2026-09-24T08:00:00.000Z',
  lastUsedAt: '2026-09-24T08:00:00.000Z',
} satisfies ConnectionsListOutput[number];

const activeConnection = {
  ...connection,
  id: '99999999-9999-4999-8999-999999999999',
  label: 'work',
  accountEmail: 'work@example.com',
  status: 'active',
} satisfies ConnectionsListOutput[number];

const driveConnection = {
  ...activeConnection,
  id: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
  label: 'drive',
  accountEmail: 'drive@example.com',
  providers: ['drive'],
  grantedScopes: ['https://www.googleapis.com/auth/drive'],
} satisfies ConnectionsListOutput[number];

const catalog = [
  {
    id: 'gmail.messages.list',
    provider: 'gmail',
    version: '3',
    title: 'List messages',
    scopes: ['https://www.googleapis.com/auth/gmail.readonly'],
    kind: 'read',
    readOnly: true,
    idempotent: true,
    riskClass: 'low',
    custody: 'google',
    constrainable: [
      {
        path: 'q',
        absenceWidens: true,
        absenceWidening: 'an input omitting q lists the whole mailbox',
        advisory: 'use labelIds with required: true and includeSpamTrash exact false with required: true for enforceable read scoping',
      },
      { path: 'labelIds', absenceWidens: true, absenceWidening: 'an input omitting labelIds can search every label' },
      { path: 'maxResults', absenceWidens: true, absenceWidening: 'an input omitting maxResults uses the bridge default' },
    ],
  },
  {
    id: 'gmail.labels.list',
    provider: 'gmail',
    version: '1',
    title: 'List labels',
    scopes: ['https://www.googleapis.com/auth/gmail.readonly'],
    kind: 'read',
    readOnly: true,
    idempotent: true,
    riskClass: 'low',
    custody: 'google',
    constrainable: [],
  },
  {
    id: 'gmail.messages.trash',
    provider: 'gmail',
    version: '1',
    title: 'Trash message',
    scopes: ['https://www.googleapis.com/auth/gmail.modify'],
    kind: 'write',
    readOnly: false,
    reversible: true,
    undoReversible: true,
    idempotent: true,
    riskClass: 'high',
    custody: 'google',
    constrainable: [{ path: 'id' }],
  },
  {
    id: 'gmail.messages.send',
    provider: 'gmail',
    version: '1',
    title: 'Send message',
    scopes: ['https://www.googleapis.com/auth/gmail.send'],
    kind: 'write',
    readOnly: false,
    reversible: false,
    idempotent: false,
    riskClass: 'irreversible',
    custody: 'google',
    constrainable: [{ path: 'to' }],
  },
  {
    id: 'drive.files.create',
    provider: 'drive',
    version: '1',
    title: 'Create Drive file',
    scopes: ['https://www.googleapis.com/auth/drive'],
    kind: 'write',
    readOnly: false,
    reversible: true,
    undoReversible: false,
    idempotent: false,
    riskClass: 'medium',
    custody: 'google',
    constrainable: [
      {
        path: 'parentId',
        absenceWidens: true,
        absenceWidening: 'absent parentId creates in My Drive root',
        containment: { relation: 'drive.parents', self: 'allowed', required: true },
      },
      { path: 'name' },
      { path: 'mimeType' },
      { path: 'convertTo' },
    ],
  },
  {
    id: 'drive.files.replaceDocContent',
    provider: 'drive',
    version: '1',
    title: 'Replace Google Doc content',
    scopes: ['https://www.googleapis.com/auth/drive'],
    kind: 'write',
    readOnly: false,
    reversible: false,
    idempotent: false,
    riskClass: 'irreversible',
    custody: 'google',
    constrainable: [
      { path: 'fileId', containment: { relation: 'drive.parents', self: 'denied', required: true } },
      { path: 'sourceMimeType' },
    ],
  },
] satisfies OperationsCatalogOutput;

const httpRequestCatalogItem = {
  id: 'http.request',
  provider: 'http',
  version: '1',
  title: 'Outbound HTTP request',
  scopes: [],
  kind: 'write',
  readOnly: false,
  reversible: false,
  idempotent: false,
  riskClass: 'irreversible',
  custody: 'secrets',
  resourceAutoPolicy: true,
  constrainable: [
    { path: 'pool', mustConstrain: true },
    { path: 'secret', mustConstrain: true },
    { path: 'method' },
    { path: 'host' },
    { path: 'port', absenceWidens: true },
    { path: 'path' },
  ],
} satisfies OperationsCatalogOutput[number];

const issuedCredential = {
  credential: { ...credential, id: '55555555-5555-4555-8555-555555555555', name: 'new agent', grants: [] },
  token: 'ztab_55555555-5555-4555-8555-555555555555_abcdefghijklmnopqrstuvwxyzABCDEFGHI',
  warnings: [{ operationId: 'gmail.messages.list', path: 'q', reason: 'advisory_constraint', message: 'q is advisory only' }],
} satisfies CredentialIssueOutput;

const detail = {
  project,
  operations: [operation],
} satisfies ProjectGetOutput;

const executedOperation = {
  ...operation,
  id: '66666666-6666-4666-8666-666666666666',
  sequence: 2,
  status: 'executed',
} satisfies ProjectGetOutput['operations'][number];

const projectDetail = (overrides: Partial<ProjectGetOutput> = {}): ProjectGetOutput => ({
  ...detail,
  ...overrides,
});

const operationRecord = (
  id: string,
  preview: ProjectGetOutput['operations'][number]['preview'],
  overrides: Partial<ProjectGetOutput['operations'][number]> = {},
): ProjectGetOutput['operations'][number] => ({
  ...operation,
  id,
  preview,
  ...overrides,
});

const otherCredentialId = '88888888-8888-4888-8888-888888888888';

const autoCallProject = (index: number, at: string): ProjectsListOutput[number] => ({
  ...project,
  id: `77777777-7777-4777-8777-${String(index).padStart(12, '0')}`,
  name: 'ztab call fleet/home-assistant',
  connectionId: null,
  status: 'executed',
  note: null,
  submittedAt: at,
  decidedAt: null,
  startedAt: at,
  finishedAt: at,
  boundExecutionMode: 'auto',
  secretCall: { pool: 'fleet', secret: 'home-assistant', method: 'GET', host: 'ha.example.com', path: '/api/states', upstreamStatus: 200 },
});

const unreachableCall = (index: number, secret: string): ProjectsListOutput[number] => {
  const base = autoCallProject(index, '2026-09-24T08:00:00.000Z');
  return { ...base, status: 'failed', secretCall: { pool: 'fleet', secret, method: 'GET', host: 'ha.example.com', path: '/api/states', upstreamStatus: null } };
};

const unreachableDetail = (id: string): ProjectGetOutput => ({
  project: { ...project, id, status: 'failed', boundExecutionMode: 'auto', note: null },
  operations: [{ ...operation, projectId: id, operationId: 'http.request', status: 'failed', preview: null, error: { code: 'provider_error', message: 'Could not connect to the host', details: { requestSent: false } } }],
});

const currentSession = (lastSeenAt: string, idleExpiresAt: string, absoluteExpiresAt: string) => ({
  idPrefix: '99999999',
  createdAt: '2026-09-24T07:00:00.000Z',
  lastSeenAt,
  idleExpiresAt,
  absoluteExpiresAt,
  peer: '127.0.0.1',
  current: true,
});

const openIssueForm = async () => {
  fireEvent.click(await screen.findByRole('button', { name: 'Issue credential' }));
};

const delayed = <T,>(): Promise<T> =>
  new Promise(() => {
    return undefined;
  });

const unexpectedCall: AppError = { code: 'internal', message: 'not expected in this test' };

const makeClient = (overrides: Partial<ApprovalApi> = {}): ApprovalApi => ({
  operationsCatalog: () => Promise.resolve(ok(catalog)),
  projectsList: () =>
    Promise.resolve(
      ok([{ ...project, secretCall: null, changes: [{ operationId: 'gmail.messages.send', provider: 'gmail', title: 'Send an email', count: 1, reversible: false }] }] satisfies ProjectsListOutput),
    ),
  projectGet: () => Promise.resolve(ok(detail)),
  projectPreview: () => Promise.resolve(ok(detail satisfies ProjectPreviewOutput)),
  projectApprove: () => Promise.resolve(ok({ ...detail, executorEnqueued: true })),
  projectReject: () => Promise.resolve(ok({ ...detail, project: { ...project, status: 'rejected' } })),
  projectUndo: () => Promise.resolve(ok({ undone: [], skipped: [] } satisfies ProjectUndoOutput)),
  credentialsList: () => Promise.resolve(ok([credential] satisfies CredentialsListOutput)),
  credentialIssue: () => Promise.resolve(ok(issuedCredential)),
  credentialRevoke: () =>
    Promise.resolve(ok({ credential: { ...credential, revokedAt: '2026-09-24T08:30:00.000Z' } } satisfies CredentialRevokeOutput)),
  connectionsList: () => Promise.resolve(ok([connection] satisfies ConnectionsListOutput)),
  ownerWhoami: () =>
    Promise.resolve(
      ok({
        actor: 'owner',
        via: 'session',
        authId: '99999999-9999-4999-8999-999999999999',
        sessionExpiresAt: '2099-09-24T20:00:00.000Z',
        ownerAuth: 'initialised',
      }),
    ),
  ownerSessionCreate: () =>
    Promise.resolve(
      ok({
        sessionExpiresAt: '2026-09-24T20:00:00.000Z',
        idleExpiresAt: '2026-09-24T08:30:00.000Z',
        absoluteExpiresAt: '2026-09-24T20:00:00.000Z',
      }),
    ),
  ownerSessionDelete: () => Promise.resolve(ok({ revoked: true })),
  ownerSessionsList: () =>
    Promise.resolve(
      ok({
        sessions: [
          {
            idPrefix: '99999999',
            createdAt: '2026-09-24T07:00:00.000Z',
            lastSeenAt: '2026-09-24T08:00:00.000Z',
            idleExpiresAt: '2026-09-24T08:30:00.000Z',
            absoluteExpiresAt: '2099-09-24T20:00:00.000Z',
            peer: '127.0.0.1',
            current: true,
          },
        ],
      }),
    ),
  ownerSessionsRevokeAll: () => Promise.resolve(ok({ revoked: 1 })),
  secretPoolsList: () => Promise.resolve(ok([])),
  secretPoolCreate: () => Promise.resolve(err(unexpectedCall)),
  secretPoolDelete: () => Promise.resolve(err(unexpectedCall)),
  secretsList: () => Promise.resolve(ok([])),
  secretCreate: () => Promise.resolve(err(unexpectedCall)),
  secretUpdate: () => Promise.resolve(err(unexpectedCall)),
  secretRotate: () => Promise.resolve(err(unexpectedCall)),
  secretRollback: () => Promise.resolve(err(unexpectedCall)),
  secretRevoke: () => Promise.resolve(err(unexpectedCall)),
  secretUsage: () => Promise.resolve(err(unexpectedCall)),
  releaseProfilesList: () => Promise.resolve(ok([])),
  releaseProfileCreate: () => Promise.resolve(err(unexpectedCall)),
  releaseProfileUpdate: () => Promise.resolve(err(unexpectedCall)),
  releaseGrantEndLease: () => Promise.resolve(err(unexpectedCall)),
  releaseGrantPut: () => Promise.resolve(err(unexpectedCall)),
  releasesList: () => Promise.resolve(ok([])),
  releaseGet: () => Promise.resolve(err(unexpectedCall)),
  releaseApprove: () => Promise.resolve(err(unexpectedCall)),
  releaseReject: () => Promise.resolve(err(unexpectedCall)),
  ownerEvents: () => Promise.resolve(err(eventsDisabled())),
  ...overrides,
});

describe('App', () => {
  beforeEach(() => {
    window.history.replaceState(null, '', '/projects');
  });

  it('lists projects and filters by status', async () => {
    render(<App client={makeClient()} />);

    expect(await screen.findByRole('heading', { name: 'Waiting for your decision' })).toBeDefined();
    expect(screen.getByText('approval batch')).toBeDefined();
    expect(screen.getByText('1 waiting', { selector: '.list-heading .count' })).toBeDefined();
    expect(document.querySelector('.page-heading .count')).toBeNull();
    expect(screen.getByRole('link', { name: /^Waiting for you/u }).textContent).toBe('Waiting for you 1');
    expect(screen.queryByRole('link', { name: /^Done/u })).toBeNull();
    expect(document.querySelector('.eyebrow')).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: 'Show all statuses' }));
    expect(screen.getByRole('link', { name: /^Done/u }).className).toBe('empty');
    expect(screen.getByRole('button', { name: 'Hide empty statuses' }).getAttribute('aria-expanded')).toBe('true');
    expect(within(document.querySelector('.page-heading') ?? document.body).getByRole('checkbox', { name: 'Notify me in this browser' })).toBeDefined();

    fireEvent.click(screen.getByRole('link', { name: /^Done/u }));

    expect(await screen.findByRole('heading', { name: 'Done requests' })).toBeDefined();
    expect(await screen.findByText('No requests with this status.')).toBeDefined();
    expect(screen.queryByRole('checkbox', { name: 'Notify me in this browser' })).toBeNull();
    expect(document.querySelector('.page-heading .count')?.textContent).toBe('0');
    expect(document.querySelector('.filter-select')?.className).toBe('filter-select active');
    fireEvent.change(screen.getByLabelText('Status'), { target: { value: 'rejected' } });
    expect(await screen.findByRole('heading', { name: 'Rejected requests' })).toBeDefined();
    expect(window.location.search).toBe('?status=rejected');
    fireEvent.change(screen.getByLabelText('Status'), { target: { value: '' } });
    expect(await screen.findByRole('heading', { name: 'Waiting for your decision' })).toBeDefined();
  });
  it('navigates from the project list through row and all-filter links', async () => {
    render(<App client={makeClient()} />);

    expect(await screen.findByRole('heading', { name: 'Waiting for your decision' })).toBeDefined();
    const row = screen.getByRole('link', { name: /approval batch/u });
    expect(row.querySelector('.row-summary')?.textContent).toBe('Cannot be undone · Gmail · Send an email · 1 change · triage agent');
    expect(row.querySelector('.row-irreversible')?.textContent).toBe('Cannot be undone');
    expect(row.querySelector('time')?.textContent).toMatch(/^waiting |^just arrived$/u);
    expect(row.querySelector('time')?.getAttribute('title')).not.toBeNull();
    expect(row.textContent).not.toContain('Title by agent');
    expect(document.querySelector('.mark-key')?.textContent).toBe('Agent title and /agent/path are written by the agent; the bridge did not check them.');
    expect(document.querySelector('.mark-key strong.untrusted-name')?.className).toBe('untrusted-name');
    expect(document.querySelector('.mark-key code.untrusted-name')).not.toBeNull();
    expect(row.textContent).not.toContain(projectId);
    expect(row.querySelector('.status-pill')).toBeNull();
    expect(screen.getByRole('link', { name: 'Requests' }).getAttribute('aria-current')).toBe('page');
    fireEvent.click(screen.getByText('approval batch'));
    expect(await screen.findByText('Named by the agent:')).toBeDefined();
    expect(screen.getByRole('link', { name: 'Requests' }).getAttribute('aria-current')).toBe('page');

    fireEvent.click(screen.getByRole('button', { name: 'Back to requests' }));
    expect(await screen.findByRole('heading', { name: 'Waiting for your decision' })).toBeDefined();
    fireEvent.click(screen.getByRole('link', { name: /^All/u }));
    expect(await screen.findByRole('heading', { name: 'All requests' })).toBeDefined();
    expect(screen.getByRole('link', { name: /approval batch/u }).querySelector('.status-pill')?.textContent).toBe('Waiting for you');
  });
  it('renders owner refusal as the dedicated unreachable screen', async () => {
    const error = forbidden('Owner routes require a loopback peer', { reason: 'owner_peer_denied' });
    render(<App client={makeClient({ ownerWhoami: () => Promise.resolve(err(error)) })} />);

    expect(await screen.findByRole('heading', { name: 'Owner surface unreachable from this host' })).toBeDefined();
    expect(screen.getByText(/ZTAB_OWNER_ALLOW_REMOTE=true/u)).toBeDefined();
    expect(screen.queryByLabelText('Project status filters')).toBeNull();
  });

  it('signs in with an owner token and shows session expiry with sign out', async () => {
    const ends = new Date(Date.now() + 30 * 60_000).toISOString();
    const create = vi.fn<ApprovalApi['ownerSessionCreate']>(() =>
      Promise.resolve(
        ok({
          sessionExpiresAt: ends,
          idleExpiresAt: ends,
          absoluteExpiresAt: '2099-09-24T20:00:00.000Z',
        }),
      ),
    );
    const signOut = vi.fn<ApprovalApi['ownerSessionDelete']>(() => Promise.resolve(ok({ revoked: true })));
    render(
      <App
        client={makeClient({
          ownerWhoami: () => Promise.resolve(ok({ actor: 'anonymous', ownerAuth: 'initialised' })),
          ownerSessionCreate: create,
          ownerSessionDelete: signOut,
        })}
      />,
    );

    expect(await screen.findByRole('heading', { name: 'Sign in' })).toBeDefined();
    const field = screen.getByLabelText('Owner token');
    expect(document.activeElement).toBe(field);
    expect(field.getAttribute('aria-describedby')).toMatch(/-hint$/u);
    expect(document.getElementById(field.getAttribute('aria-describedby') ?? '')?.textContent).toBe('Starts with ztabo_. Paste it from your password manager or from the owner token file.');
    expect(screen.getByText(/Lost the token\? Stop the bridge, run/u).textContent).toContain('pnpm run owner:reset');
    expect(screen.getByRole('button', { name: 'Sign in' })).toHaveProperty('disabled', false);
    fireEvent.click(screen.getByRole('button', { name: 'Sign in' }));
    expect(screen.getByRole('alert').textContent).toBe('Paste the owner token first.');
    expect(create).not.toHaveBeenCalled();
    fireEvent.change(field, { target: { value: 'ztabo_token' } });
    expect(field).toHaveProperty('type', 'password');
    fireEvent.click(screen.getByRole('button', { name: 'Show' }));
    expect(field).toHaveProperty('type', 'text');
    fireEvent.click(screen.getByRole('button', { name: 'Hide' }));
    expect(field).toHaveProperty('type', 'password');
    fireEvent.click(screen.getByRole('button', { name: 'Sign in' }));
    expect(await screen.findByRole('heading', { name: 'Waiting for your decision' })).toBeDefined();
    const session = screen.getByRole('link', { name: 'Signed in · ends in 30 min' });
    expect(session.getAttribute('href')).toBe('/admin#sessions');
    expect(create).toHaveBeenCalledWith({ ownerToken: 'ztabo_token' });
    expect(screen.queryByRole('status', otherThanLiveIndicator)).toBeNull();
    const menu = screen.getByRole('button', { name: 'Menu' });
    expect(menu.getAttribute('aria-expanded')).toBe('false');
    expect(screen.queryByRole('navigation', { name: 'More pages' })).toBeNull();
    fireEvent.click(menu);
    expect(menu.getAttribute('aria-expanded')).toBe('true');
    expect(within(screen.getByRole('navigation', { name: 'More pages' })).getAllByRole('link').map((item) => item.textContent)).toEqual(['Call log', 'Credentials', 'Secrets']);

    fireEvent.click(screen.getByRole('button', { name: 'Sign out' }));
    expect(await screen.findByRole('heading', { name: 'Sign in' })).toBeDefined();
    expect(signOut).toHaveBeenCalled();
  });

  it('keeps the owner signed in from the countdown, and says when the session reached its time limit', async () => {
    const soon = new Date(Date.now() + 2 * 60_000).toISOString();
    const later = new Date(Date.now() + 30 * 60_000).toISOString();
    const whoami = vi
      .fn<ApprovalApi['ownerWhoami']>()
      .mockResolvedValueOnce(ok({ actor: 'owner', via: 'session', sessionExpiresAt: soon, ownerAuth: 'initialised' }))
      .mockResolvedValueOnce(ok({ actor: 'owner', via: 'session', sessionExpiresAt: soon, ownerAuth: 'initialised' }))
      .mockResolvedValueOnce(ok({ actor: 'owner', via: 'session', sessionExpiresAt: later, ownerAuth: 'initialised' }));
    const { unmount } = render(<App client={makeClient({ ownerWhoami: whoami })} />);
    fireEvent.click(await screen.findByRole('button', { name: 'Stay signed in' }));
    await waitFor(() => {
      expect(document.querySelector('.session-banner')).toBeNull();
    });
    expect(whoami).toHaveBeenCalledTimes(3);
    unmount();

    const capped = vi.fn<ApprovalApi['ownerWhoami']>(() => Promise.resolve(ok({ actor: 'owner', via: 'session', sessionExpiresAt: soon, ownerAuth: 'initialised' })));
    const signOut = vi.fn<ApprovalApi['ownerSessionDelete']>(() => Promise.resolve(ok({ revoked: true })));
    render(<App client={makeClient({ ownerWhoami: capped, ownerSessionDelete: signOut })} />);
    fireEvent.click(await screen.findByRole('button', { name: 'Stay signed in' }));
    expect(await screen.findByText('Your session hits its time limit in 2 min. Sign in again to keep working.', { selector: '[aria-hidden="true"]' })).toBeDefined();
    expect(screen.getByText('Your session hits its time limit in 2 min. Sign in again to keep working.', { selector: '[role="status"]' })).toBeDefined();
    fireEvent.click(screen.getByRole('button', { name: 'Sign in again' }));
    expect(await screen.findByRole('heading', { name: 'Sign in' })).toBeDefined();
    expect(signOut).toHaveBeenCalled();
  });

  it('warns with a live countdown when the session ends within five minutes', async () => {
    const ends = new Date(Date.now() + 2 * 60_000).toISOString();
    render(
      <App
        client={makeClient({
          ownerWhoami: () => Promise.resolve(ok({ actor: 'owner', via: 'session', sessionExpiresAt: ends, ownerAuth: 'initialised' })),
          ownerSessionsList: () => Promise.resolve(ok({ sessions: [currentSession(new Date(Date.now() - 28 * 60_000).toISOString(), ends, ends)] })),
        })}
      />,
    );

    expect((await screen.findByRole('status', otherThanLiveIndicator)).textContent).toBe("You'll be signed out within 2 min because of inactivity.");
    expect(document.querySelector('.session-banner [aria-hidden="true"]')?.textContent).toBe("You'll be signed out in 2 min because of inactivity.");
    expect(screen.getByRole('link', { name: 'Signed in · ends in 2 min' })).toBeDefined();
    fireEvent.click(screen.getByRole('link', { name: 'Signed in · ends in 2 min' }));
    expect(await screen.findByRole('heading', { name: 'Credentials', level: 1 })).toBeDefined();
    expect(window.location.hash).toBe('#sessions');
    await waitFor(() => {
      expect(document.activeElement?.textContent).toBe('Your sessions');
    });
  });

  it('checks at zero before saying anything and stays calm when the server still knows the session', async () => {
    const ended = new Date(Date.now() - 1000).toISOString();
    let answer: (value: Awaited<ReturnType<ApprovalApi['ownerWhoami']>>) => void = () => undefined;
    const whoami = vi
      .fn<ApprovalApi['ownerWhoami']>()
      .mockResolvedValueOnce(ok({ actor: 'owner', via: 'session', sessionExpiresAt: ended, ownerAuth: 'initialised' }))
      .mockImplementation(
        () =>
          new Promise((resolve) => {
            answer = resolve;
          }),
      );
    const { unmount } = render(
      <App
        client={makeClient({
          ownerWhoami: whoami,
          ownerSessionsList: () => Promise.resolve(ok({ sessions: [currentSession(new Date(Date.now() - 31 * 60_000).toISOString(), ended, ended)] })),
        })}
      />,
    );
    expect((await screen.findByRole('status', otherThanLiveIndicator)).textContent).toBe('Checking your session…');
    expect(screen.getByRole('link', { name: 'Signed in · checking…' }).getAttribute('title')).toBeNull();
    await waitFor(() => {
      expect(whoami).toHaveBeenCalledTimes(2);
    });
    answer(ok({ actor: 'owner', via: 'session', sessionExpiresAt: ended, ownerAuth: 'initialised' }));
    await waitFor(() => {
      expect(screen.getByRole('status', otherThanLiveIndicator).textContent).toBe("You'll be signed out within 1 min because of inactivity.");
    });
    expect(document.querySelector('.session-banner [aria-hidden="true"]')?.textContent).toBe("You'll be signed out in less than 1 min because of inactivity.");
    expect(screen.queryByText(/has ended/u)).toBeNull();
    expect(whoami).toHaveBeenCalledTimes(2);
    unmount();
    const soon = new Date(Date.now() + 30_000).toISOString();
    render(
      <App
        client={makeClient({
          ownerWhoami: () => Promise.resolve(ok({ actor: 'owner', via: 'session', sessionExpiresAt: soon, ownerAuth: 'initialised' })),
          ownerSessionsList: () => Promise.resolve(ok({ sessions: [currentSession(new Date(Date.now() - 29 * 60_000).toISOString(), soon, soon)] })),
        })}
      />,
    );
    expect((await screen.findByRole('status', otherThanLiveIndicator)).textContent).toBe("You'll be signed out within 1 min because of inactivity.");
    expect(document.querySelector('.session-banner [aria-hidden="true"]')?.textContent).toBe("You'll be signed out in less than 1 min because of inactivity.");
  });

  it('re-reads the session end after owner actions and never says it ended while the owner is active', async () => {
    window.history.replaceState(null, '', '/projects');
    const soon = new Date(Date.now() + 2 * 60_000).toISOString();
    const extended = new Date(Date.now() + 30 * 60_000).toISOString();
    const whoami = vi
      .fn<ApprovalApi['ownerWhoami']>()
      .mockResolvedValueOnce(ok({ actor: 'owner', via: 'session', sessionExpiresAt: soon, ownerAuth: 'initialised' }))
      .mockResolvedValue(ok({ actor: 'owner', via: 'session', sessionExpiresAt: extended, ownerAuth: 'initialised' }));
    render(
      <App
        client={makeClient({
          ownerWhoami: whoami,
          ownerSessionsList: () =>
            Promise.resolve(
              ok({
                sessions: [
                  currentSession(new Date(Date.now() - 1000).toISOString(), extended, '2099-09-24T20:00:00.000Z'),
                  { ...currentSession(new Date(Date.now() + 5 * 60_000).toISOString(), extended, '2099-09-24T20:00:00.000Z'), idPrefix: '88888888', current: false },
                ],
              }),
            ),
        })}
      />,
    );
    expect((await screen.findByRole('status', otherThanLiveIndicator)).textContent).toBe("You'll be signed out within 2 min because of inactivity.");
    expect(whoami).toHaveBeenCalledTimes(1);
    fireEvent.click(screen.getByRole('link', { name: 'Signed in · ends in 2 min' }));
    expect(await screen.findByRole('link', { name: 'Signed in · ends in 30 min' })).toBeDefined();
    expect(whoami).toHaveBeenCalledTimes(2);
    expect(screen.queryByRole('status', otherThanLiveIndicator)).toBeNull();
    expect(screen.queryByText(/has ended/u)).toBeNull();
    const rows = within(await screen.findByRole('table', { name: 'Owner sessions' })).getAllByRole('row');
    expect(rows[2]?.textContent).toContain('seen just now');
    screen.getByRole('button', { name: 'Sign out everywhere' }).focus();
    fireEvent.click(screen.getByRole('link', { name: 'Signed in · ends in 30 min' }));
    expect(document.activeElement?.textContent).toBe('Your sessions');
    Object.defineProperty(document, 'visibilityState', { configurable: true, value: 'visible' });
    document.dispatchEvent(new Event('visibilitychange'));
    await waitFor(() => {
      expect(whoami).toHaveBeenCalledTimes(4);
    });
  });

  it('offers a retry when the zero check fails, and takes the new end it then reads', async () => {
    window.history.replaceState(null, '', '/projects');
    const ended = new Date(Date.now() - 1000).toISOString();
    const extended = new Date(Date.now() + 30 * 60_000).toISOString();
    const whoami = vi
      .fn<ApprovalApi['ownerWhoami']>()
      .mockResolvedValueOnce(ok({ actor: 'owner', via: 'session', sessionExpiresAt: ended, ownerAuth: 'initialised' }))
      .mockResolvedValueOnce(err({ code: 'internal', message: 'network down' }))
      .mockResolvedValue(ok({ actor: 'owner', via: 'session', sessionExpiresAt: extended, ownerAuth: 'initialised' }));
    render(<App client={makeClient({ ownerWhoami: whoami })} />);
    await waitFor(() => {
      expect(screen.getByRole('status', otherThanLiveIndicator).textContent).toBe("Can't reach the bridge to confirm you're still signed in.");
    });
    expect(screen.queryByText(/has ended/u)).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
    expect(await screen.findByRole('link', { name: 'Signed in · ends in 30 min' })).toBeDefined();
    expect(screen.queryByRole('status', otherThanLiveIndicator)).toBeNull();
    expect(whoami).toHaveBeenCalledTimes(3);
  });

  it('keeps the focus on Retry while it checks again and after a second failure', async () => {
    window.history.replaceState(null, '', '/projects');
    const ended = new Date(Date.now() - 1000).toISOString();
    let answer: (value: Awaited<ReturnType<ApprovalApi['ownerWhoami']>>) => void = () => undefined;
    const whoami = vi
      .fn<ApprovalApi['ownerWhoami']>()
      .mockResolvedValueOnce(ok({ actor: 'owner', via: 'session', sessionExpiresAt: ended, ownerAuth: 'initialised' }))
      .mockResolvedValueOnce(err({ code: 'internal', message: 'network down' }))
      .mockImplementation(
        () =>
          new Promise((resolve) => {
            answer = resolve;
          }),
      );
    render(<App client={makeClient({ ownerWhoami: whoami })} />);
    const retry = await screen.findByRole('button', { name: 'Retry' });
    const statuses = screen.getAllByRole('status', otherThanLiveIndicator);
    retry.focus();
    fireEvent.click(retry);
    expect(screen.getByRole('button', { name: 'Retrying…' })).toBe(retry);
    expect(retry.getAttribute('aria-disabled')).toBe('true');
    expect(screen.getAllByRole('status', otherThanLiveIndicator)).toEqual(statuses);
    expect(statuses[0]?.textContent).toBe('Checking your session…');
    fireEvent.click(retry);
    expect(whoami).toHaveBeenCalledTimes(3);
    expect(document.activeElement).toBe(retry);
    answer(err({ code: 'internal', message: 'network down' }));
    expect(await screen.findByRole('button', { name: 'Retry' })).toBe(retry);
    expect(retry.getAttribute('aria-disabled')).toBeNull();
    expect(document.activeElement).toBe(retry);
    expect(screen.getAllByRole('status', otherThanLiveIndicator)).toEqual(statuses);
    expect(statuses[0]?.textContent).toBe("Can't reach the bridge to confirm you're still signed in.");
  });

  it('says it could not check in the header and the current session row instead of an end time', async () => {
    window.history.replaceState(null, '', '/admin');
    const ended = new Date(Date.now() - 1000).toISOString();
    const whoami = vi
      .fn<ApprovalApi['ownerWhoami']>()
      .mockResolvedValueOnce(ok({ actor: 'owner', via: 'session', sessionExpiresAt: ended, ownerAuth: 'initialised' }))
      .mockResolvedValue(err({ code: 'internal', message: 'network down' }));
    render(
      <App
        client={makeClient({
          ownerWhoami: whoami,
          ownerSessionsList: () => Promise.resolve(ok({ sessions: [currentSession(new Date(Date.now() - 31 * 60_000).toISOString(), ended, ended)] })),
        })}
      />,
    );
    const rows = within(await screen.findByRole('table', { name: 'Owner sessions' })).getAllByRole('row');
    await waitFor(() => {
      expect(screen.getByRole('status', otherThanLiveIndicator).textContent).toBe("Can't reach the bridge to confirm you're still signed in.");
    });
    const header = screen.getByRole('link', { name: 'Session unconfirmed' });
    expect(header.getAttribute('title')).toBeNull();
    expect(rows[1]?.querySelectorAll('[role="cell"]')[3]?.textContent).toBe('· ends unconfirmed');
    expect(screen.getAllByRole('button', { name: 'Sign in again' })).toHaveLength(1);
    expect(document.querySelector('.session-banner [aria-hidden="true"]')?.textContent).toBe("Can't reach the bridge to confirm you're still signed in.");
  });

  it('moves the banner, the header and the current session row to the next minute together', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    try {
      window.history.replaceState(null, '', '/admin');
      const ends = new Date(Date.now() + 3 * 60_000 + 5_000).toISOString();
      render(
        <App
          client={makeClient({
            ownerWhoami: () => Promise.resolve(ok({ actor: 'owner', via: 'session', sessionExpiresAt: ends, ownerAuth: 'initialised' })),
            ownerSessionsList: () => Promise.resolve(ok({ sessions: [currentSession(new Date(Date.now() - 1000).toISOString(), ends, ends)] })),
          })}
        />,
      );
      const rows = within(await screen.findByRole('table', { name: 'Owner sessions' })).getAllByRole('row');
      const shown = (minutes: string) => {
        expect(rows[1]?.querySelectorAll('[role="cell"]')[3]?.textContent).toBe(`· ends in ${minutes}`);
        expect(screen.getByRole('link', { name: `Signed in · ends in ${minutes}` })).toBeDefined();
        expect(document.querySelector('.session-banner [aria-hidden="true"]')?.textContent).toBe(`You'll be signed out in ${minutes} because of inactivity.`);
      };
      shown('4 min');
      await act(async () => {
        await vi.advanceTimersByTimeAsync(10_000);
      });
      shown('3 min');
    } finally {
      vi.useRealTimers();
    }
  });

  it('goes to sign-in when the retried zero check is refused', async () => {
    window.history.replaceState(null, '', '/projects');
    const ended = new Date(Date.now() - 1000).toISOString();
    const whoami = vi
      .fn<ApprovalApi['ownerWhoami']>()
      .mockResolvedValueOnce(ok({ actor: 'owner', via: 'session', sessionExpiresAt: ended, ownerAuth: 'initialised' }))
      .mockResolvedValueOnce(err({ code: 'internal', message: 'network down' }))
      .mockResolvedValue(err({ code: 'unauthorized', message: 'Session expired' }));
    render(<App client={makeClient({ ownerWhoami: whoami })} />);
    fireEvent.click(await screen.findByRole('button', { name: 'Retry' }));
    expect(await screen.findByRole('heading', { name: 'Sign in' })).toBeDefined();
    expect(screen.getByText('Session expired. Sign in again.')).toBeDefined();
  });

  it('prints one remaining time in the banner, the header and the current session row', async () => {
    for (const [leftMs, shown] of [
      [45_000, 'less than 1 min'],
      [4 * 60_000 + 20_000, '5 min'],
    ] as const) {
      window.history.replaceState(null, '', '/admin');
      const ends = new Date(Date.now() + leftMs).toISOString();
      const { unmount } = render(
        <App
          client={makeClient({
            ownerWhoami: () => Promise.resolve(ok({ actor: 'owner', via: 'session', sessionExpiresAt: ends, ownerAuth: 'initialised' })),
            ownerSessionsList: () => Promise.resolve(ok({ sessions: [currentSession(new Date(Date.now() - 1000).toISOString(), ends, ends)] })),
          })}
        />,
      );
      const rows = within(await screen.findByRole('table', { name: 'Owner sessions' })).getAllByRole('row');
      expect(rows[1]?.textContent).toContain(`ends in ${shown}`);
      expect(screen.getByRole('link', { name: `Signed in · ends in ${shown}` })).toBeDefined();
      expect(document.querySelector('.session-banner [aria-hidden="true"]')?.textContent).toBe(`You'll be signed out in ${shown} because of inactivity.`);
      unmount();
    }
  });

  it('checks the session once when the countdown reaches zero and signs out on a refusal', async () => {
    const ended = new Date(Date.now() - 1000).toISOString();
    const whoami = vi
      .fn<ApprovalApi['ownerWhoami']>()
      .mockResolvedValueOnce(ok({ actor: 'owner', via: 'session', sessionExpiresAt: ended, ownerAuth: 'initialised' }))
      .mockResolvedValue(err({ code: 'unauthorized', message: 'Session expired' }));
    render(<App client={makeClient({ ownerWhoami: whoami })} />);
    expect(await screen.findByRole('heading', { name: 'Sign in' })).toBeDefined();
    expect(screen.getByText('Session expired. Sign in again.')).toBeDefined();
    expect(whoami).toHaveBeenCalledTimes(2);
  });
  it('shows sign-in and project-list owner-unreachable errors in place', async () => {
    const create = vi
      .fn<ApprovalApi['ownerSessionCreate']>()
      .mockResolvedValueOnce(err({ code: 'unauthorized', message: 'Authentication required' }))
      .mockResolvedValueOnce(err({ code: 'validation', message: 'Invalid owner session request' }))
      .mockResolvedValueOnce(err({ code: 'rate_limited', message: 'Rate limit exceeded' }));
    const { unmount } = render(
      <App
        client={makeClient({
          ownerWhoami: () => Promise.resolve(ok({ actor: 'anonymous', ownerAuth: 'initialised' })),
          ownerSessionCreate: create,
        })}
      />,
    );
    expect(await screen.findByRole('heading', { name: 'Sign in' })).toBeDefined();
    const field = screen.getByLabelText('Owner token');
    fireEvent.change(field, { target: { value: 'bad-token' } });
    fireEvent.click(screen.getByRole('button', { name: 'Sign in' }));
    const rejected = 'That owner token was not accepted. Paste the whole token again.';
    expect((await screen.findByRole('alert')).textContent).toBe(rejected);
    expect(field.getAttribute('aria-invalid')).toBe('true');
    expect(field.getAttribute('aria-describedby')).toContain('-error');
    expect(document.activeElement).toBe(field);
    fireEvent.click(screen.getByRole('button', { name: 'Sign in' }));
    await waitFor(() => {
      expect(create).toHaveBeenCalledTimes(2);
    });
    expect((await screen.findByRole('alert')).textContent).toBe(rejected);
    fireEvent.click(screen.getByRole('button', { name: 'Sign in' }));
    expect(await screen.findByText('Rate limit exceeded')).toBeDefined();
    unmount();

    const error = forbidden('Owner routes require a loopback peer', { reason: 'owner_peer_denied' });
    render(<App client={makeClient({ projectsList: () => Promise.resolve(err(error)) })} />);
    expect(await screen.findByRole('heading', { name: 'Owner surface unreachable from this host' })).toBeDefined();
    expect(screen.queryByLabelText('Project status filters')).toBeNull();
  });
  it('renders setup and expired-session sign-in screens', async () => {
    const whoami = vi
      .fn<ApprovalApi['ownerWhoami']>()
      .mockResolvedValueOnce(ok({ actor: 'anonymous', ownerAuth: 'not_initialised' }))
      .mockResolvedValueOnce(ok({ actor: 'anonymous', ownerAuth: 'not_initialised' }))
      .mockResolvedValue(ok({ actor: 'anonymous', ownerAuth: 'initialised' }));
    const { unmount } = render(<App client={makeClient({ ownerWhoami: whoami })} />);
    expect(await screen.findByRole('heading', { name: 'Set up the owner first' })).toBeDefined();
    expect(screen.getByText('Zero-trust AI bridge')).toBeDefined();
    expect(document.querySelector('.command-block')?.textContent).toBe('ztab owner init \\\n  --setup-code-file <setup-file> \\\n  --owner-token-file <token-file>');
    expect(document.querySelectorAll('.command-block .command-word')).toHaveLength(9);
    expect(document.querySelector('.signin-panel')?.textContent).toContain(
      'For <setup-file>, use the path from the bridge log. For <token-file>, pick a new file: the command saves your owner token there (it starts with ztabo_).',
    );
    expect(screen.queryByText(/ZTAB_OWNER_TOKEN_FILE/u)).toBeNull();
    expect(screen.getByText(/printed the path of a setup-code file in its log/u)).toBeDefined();
    expect(screen.getByText('When it has run, continue to sign in.')).toBeDefined();
    fireEvent.click(screen.getByRole('button', { name: 'Continue to sign in' }));
    expect(await screen.findByText('The bridge has no owner yet. Run the command above first.')).toBeDefined();
    fireEvent.click(screen.getByRole('button', { name: 'Continue to sign in' }));
    expect(await screen.findByRole('heading', { name: 'Sign in' })).toBeDefined();
    expect(whoami).toHaveBeenCalledTimes(3);
    unmount();

    render(
      <App
        client={makeClient({
          projectsList: () => Promise.resolve(err({ code: 'unauthorized', message: 'Owner session expired' })),
        })}
      />,
    );
    expect(await screen.findByRole('heading', { name: 'Sign in' })).toBeDefined();
    const notice = await screen.findByText('Session expired. Sign in again.');
    expect(notice.className).toBe('notice info');
    expect(screen.queryByRole('alert')).toBeNull();
  });
  it('maps unauthorized whoami to the sign-in screen', async () => {
    render(
      <App
        client={makeClient({
          ownerWhoami: () =>
            Promise.resolve(err({ code: 'unauthorized', message: 'Owner session expired', details: { reason: 'session_expired' } })),
        })}
      />,
    );

    expect(await screen.findByRole('heading', { name: 'Sign in' })).toBeDefined();
    expect(await screen.findByText('Session expired. Sign in again.')).toBeDefined();
  });

  it('says the last change was not saved when a change hits an expired session', async () => {
    window.history.replaceState(null, '', `/projects/${projectId}`);
    render(<App client={makeClient({ projectReject: () => Promise.resolve(err({ code: 'unauthorized', message: 'Owner session expired' })) })} />);
    fireEvent.click(await screen.findByRole('button', { name: 'Reject request' }));
    fireEvent.click(await screen.findByRole('button', { name: 'Confirm reject request' }));
    expect(await screen.findByText('Session expired before your last change was saved. Sign in, then do it again.')).toBeDefined();
  });

  it('renders grouped previews and untrusted text without creating markup', async () => {
    window.history.replaceState(null, '', `/projects/${projectId}`);

    render(<App client={makeClient()} />);

    expect(await screen.findByText('approval batch')).toBeDefined();
    expect(screen.getByRole('heading', { level: 1 }).textContent).toBe('Send an email to alice@example.com');
    expect(screen.getByText('personal', { selector: 'strong' })).toBeDefined();
    expect(screen.queryByText('Recipients')).toBeNull();
    expect(screen.getByText('<img src=x onerror=alert(1)>')).toBeDefined();
    expect(screen.getByText('Written by the agent (not verified)')).toBeDefined();
    expect(document.querySelector('img')).toBeNull();
  });
  it('renders an http.request preview with trusted secret, host and method and the agent-written parts in the untrusted lane', async () => {
    window.history.replaceState(null, '', `/projects/${projectId}`);
    const call = operationRecord(
      'dddddddd-dddd-4ddd-8ddd-dddddddddddd',
      {
        block: {
          kind: 'group',
          blocks: [
            {
              kind: 'resource',
              role: 'Secret',
              provider: 'http',
              id: 'personal-apis/todoist',
              title: 'personal-apis/todoist',
              meta: { placement: 'header', currentVersion: '2', approvalPolicy: 'batch', configVersion: '3' },
            },
            { kind: 'resource', role: 'Host', provider: 'http', id: 'api.todoist.com:443', title: 'api.todoist.com:443', meta: { scheme: 'https' } },
            { kind: 'text', label: 'Method', value: 'POST' },
            { kind: 'count', label: 'request body bytes', value: 31 },
            { kind: 'text', label: 'Warning', value: "query placement: the value lands in the provider's URL logs" },
          ],
        },
        untrusted: [
          { label: 'Path', value: '/api/v1/tasks' },
          { label: 'Query', value: 'filter=<b>today</b>' },
          { label: 'Headers', value: 'accept: application/json' },
          { label: 'Body', value: '{"content": "<script>alert(1)</script>"}' },
        ],
      },
      { operationId: 'http.request' },
    );
    const connectionless = projectDetail({ project: { ...project, connectionId: null }, operations: [call] });
    const approve = vi.fn<ApprovalApi['projectApprove']>(() => Promise.resolve(ok({ ...connectionless, executorEnqueued: true })));
    render(
      <App
        client={makeClient({
          projectGet: () => Promise.resolve(ok(connectionless)),
          projectApprove: approve,
          operationsCatalog: () => Promise.resolve(ok([...catalog, httpRequestCatalogItem])),
        })}
      />,
    );

    const card = (await screen.findByText('personal-apis/todoist', { selector: 'strong' })).closest('article.operation-card');
    if (!(card instanceof HTMLElement)) throw new Error('operation card missing');
    const untrusted = within(card).getByLabelText('Untrusted agent text');
    for (const trusted of ['personal-apis/todoist', 'Request: POST to api.todoist.com:443 over https', 'Request body bytes: 31']) {
      expect(within(card).getAllByText(trusted).every((element) => !untrusted.contains(element))).toBe(true);
    }
    expect(within(card).getByText(/^Uses the secret/u).textContent).toBe('Uses the secret personal-apis/todoist, sent in a request header. Value version 2 now; a rotation before you approve changes it.');
    expect(document.querySelector('.project-heading .mark-key')?.textContent).toBe('Shaded text was written by the agent; the bridge did not check it.');
    expect(within(card).getByText(/^Query placement/u).className).toBe('inline-warning');
    expect(within(card).getByText('Cannot be undone: once this runs, the bridge cannot take it back.')).toBeDefined();
    for (const agentWritten of ['/api/v1/tasks', 'filter=<b>today</b>', 'accept: application/json', '{"content": "<script>alert(1)</script>"}']) {
      expect(untrusted.contains(within(card).getByText(agentWritten))).toBe(true);
    }
    expect(document.querySelector('.operation-card script, .operation-card b')).toBeNull();
    expect(screen.queryByText('Account')).toBeNull();

    fireEvent.click(screen.getByRole('button', { name: 'Approve' }));
    expect(await screen.findByText('Approval submitted')).toBeDefined();
    expect(approve).toHaveBeenCalledWith(projectId, { expectedProjectHash: 'abc123', expectedItems: [{ operationRecordId: call.id, preStateHash: null }] });
  });

  it('routes every Secrets page action through the session client', async () => {
    window.history.replaceState(null, '', '/secrets');
    const failing = () => Promise.resolve(err(unexpectedCall));
    const actions = {
      secretPoolCreate: vi.fn<ApprovalApi['secretPoolCreate']>(failing),
      secretCreate: vi.fn<ApprovalApi['secretCreate']>(failing),
      secretUpdate: vi.fn<ApprovalApi['secretUpdate']>(failing),
      secretRotate: vi.fn<ApprovalApi['secretRotate']>(failing),
      secretRollback: vi.fn<ApprovalApi['secretRollback']>(failing),
      secretRevoke: vi.fn<ApprovalApi['secretRevoke']>(failing),
      secretUsage: vi.fn<ApprovalApi['secretUsage']>(() => Promise.resolve(err({ code: 'unauthorized', message: 'Owner session expired' }))),
    };
    const later = new Date(Date.now() + 3_600_000).toISOString();
    const listed: SecretPublic = {
      id: '77777777-7777-4777-8777-777777777777',
      pool: 'personal-apis',
      name: 'todoist',
      description: '',
      placement: { kind: 'header', name: 'Authorization', scheme: 'bearer' },
      hosts: [{ host: 'api.todoist.com', scheme: 'https' }],
      extraRequestHeaders: [],
      approvalPolicy: 'batch',
      rateLimit: { callsPerMinute: 60, callsPerDay: 2000 },
      graceSeconds: 0,
      configVersion: 1,
      currentVersion: 2,
      versions: [
        { version: 1, valueLength: 32, createdAt: project.createdAt, supersededAt: project.createdAt, usableUntil: later, destroyedAt: null },
        { version: 2, valueLength: 32, createdAt: project.createdAt, supersededAt: null, usableUntil: null, destroyedAt: null },
      ],
      createdAt: project.createdAt,
      updatedAt: project.createdAt,
      lastUsedAt: null,
      revokedAt: null,
    };
    render(
      <App
        client={makeClient({
          ...actions,
          secretPoolsList: () =>
            Promise.resolve(ok([{ id: '88888888-8888-4888-8888-888888888888', name: 'personal-apis', description: '', createdAt: project.createdAt, updatedAt: project.createdAt, secretCount: 1 }])),
          secretsList: () => Promise.resolve(ok([listed])),
        })}
      />,
    );

    const card = await screen.findByRole('article', { name: 'personal-apis/todoist' });
    fireEvent.click(screen.getByRole('button', { name: '+ New pool' }));
    fireEvent.change(screen.getByLabelText('Pool name'), { target: { value: 'dev' } });
    fireEvent.click(screen.getByRole('button', { name: 'Create pool' }));
    fireEvent.click(screen.getByRole('button', { name: 'Store a secret' }));
    const createForm = screen.getByRole('region', { name: 'Create secret' });
    fireEvent.change(within(createForm).getByLabelText('Secret name'), { target: { value: 'github' } });
    fireEvent.change(within(createForm).getByLabelText('Secret value'), { target: { value: 'value-0123456789abcdef' } });
    fireEvent.change(within(createForm).getByLabelText('Hosts this secret may be sent to'), { target: { value: 'api.github.com' } });
    fireEvent.click(within(createForm).getByRole('button', { name: 'Store secret' }));
    fireEvent.click(within(card).getByRole('button', { name: /^Show details/u }));
    fireEvent.click(within(card).getByRole('tab', { name: 'Settings' }));
    fireEvent.change(within(card).getByLabelText('Approval policy'), { target: { value: 'auto' } });
    fireEvent.click(within(card).getByRole('button', { name: 'Review changes' }));
    fireEvent.click(within(card).getByRole('tab', { name: 'Rotate' }));
    fireEvent.change(within(card).getByLabelText('New value'), { target: { value: 'value-fedcba9876543210' } });
    fireEvent.click(within(card).getByRole('button', { name: 'Rotate' }));
    fireEvent.click(within(card).getByRole('button', { name: 'Confirm rotate' }));
    fireEvent.click(within(card).getByRole('button', { name: 'Roll back' }));
    fireEvent.click(within(card).getByRole('button', { name: 'Confirm roll back' }));
    await within(card).findByText('not expected in this test');
    fireEvent.click(within(card).getByRole('button', { name: 'Revoke secret' }));
    fireEvent.click(within(card).getByRole('button', { name: 'Revoke todoist' }));
    await within(card).findByText('not expected in this test');

    for (const action of [actions.secretPoolCreate, actions.secretCreate, actions.secretUpdate, actions.secretRotate, actions.secretRollback, actions.secretRevoke]) {
      expect(action).toHaveBeenCalledTimes(1);
    }
    fireEvent.click(within(card).getByRole('tab', { name: 'Usage' }));
    expect(await screen.findByRole('heading', { name: 'Sign in' })).toBeDefined();
    expect(actions.secretUsage).toHaveBeenCalledTimes(1);
  });
  it('opens the Secrets page from the navigation', async () => {
    render(<App client={makeClient()} />);

    expect(await screen.findByRole('heading', { name: 'Waiting for your decision' })).toBeDefined();
    fireEvent.click(screen.getByRole('link', { name: 'Secrets' }));
    expect(await screen.findByRole('heading', { name: 'Secrets', level: 1 })).toBeDefined();
    expect(window.location.pathname).toBe('/secrets');
    expect(screen.getByRole('link', { name: 'Secrets' }).classList.contains('active')).toBe(true);
    expect(screen.getByRole('link', { name: 'Secrets' }).getAttribute('aria-current')).toBe('page');
    expect(screen.queryByText('Secrets', { selector: '.session-status *' })).toBeNull();
  });

  it('counts waiting releases in the navigation, lists them beside the project approvals and opens the Releases page', async () => {
    const releaseId = '55555555-5555-4555-8555-555555555555';
    const waiting: ReleasePublic = {
      id: releaseId,
      credential: { id: credentialId, name: 'node-exec' },
      profile: { id: '66666666-6666-4666-8666-666666666666', name: 'kube-test-1' },
      secret: { id: '77777777-7777-4777-8777-777777777777', pool: 'fleet-test', name: 'kube-agent' },
      profileConfigVersion: 1,
      status: 'pending',
      clientRef: null,
      claim: { freeArgs: [], hostname: 'device', cwd: '/', cliVersion: '0.1.0', subcommand: 'exec-credential' },
      peer: '127.0.0.1',
      bindingHash: 'd'.repeat(64),
      decidedBy: null,
      openedLease: false,
      createdAt: project.createdAt,
      decidedAt: null,
      collectableUntil: null,
      collectedAt: null,
      expiresAt: project.expiresAt,
      secretVersion: null,
      refusal: null,
      report: null,
    };
    const shown: ReleaseDetailOutput = {
      release: waiting,
      profile: { description: '', target: { kind: 'kubectl_exec_credential', expirySeconds: 600 }, command: null, configVersion: 1, deletedAt: null },
      secret: { releaseMode: 'approval', currentVersion: 2, revoked: false },
      grant: { mode: 'approval', leaseSeconds: null, leaseUntil: null, leaseLive: false },
      effectiveMode: 'approval',
      leaseWouldOpen: null,
      bindingCurrent: true,
    };
    const releasesList = vi.fn<ApprovalApi['releasesList']>(() => Promise.resolve(ok([waiting])));
    const releaseReject = vi.fn<ApprovalApi['releaseReject']>(() => Promise.resolve(ok({ ...waiting, status: 'rejected' })));
    render(<App client={makeClient({ releasesList, releaseGet: () => Promise.resolve(ok(shown)), releaseReject })} />);

    expect(await screen.findByRole('link', { name: 'Releases 1 waiting' })).toBeDefined();
    expect(releasesList).toHaveBeenCalledWith({ status: 'pending' }, expect.any(AbortSignal));
    const queue = await screen.findByRole('region', { name: 'Releases waiting for approval' });
    const row = await within(queue).findByRole('listitem', { name: 'Release kube-test-1 for node-exec' });
    expect(row.textContent).toContain('Gives the secret kube-agent to a kubectl credential valid for 10m on node-exec, once.');
    const headings = screen.getAllByRole('heading').map((heading) => heading.textContent);
    expect(headings.indexOf('Waiting for your decision')).toBeLessThan(headings.indexOf('Device releases'));

    fireEvent.click(screen.getByRole('link', { name: /^All/u }));
    expect(await screen.findByRole('heading', { name: 'All requests' })).toBeDefined();
    expect(screen.queryByRole('region', { name: 'Releases waiting for approval' })).toBeNull();
    expect(screen.getByText(/1 device release is waiting on the/u)).toBeDefined();
    fireEvent.click(screen.getByRole('link', { name: /^Waiting for you/u }));
    const again = await screen.findByRole('region', { name: 'Releases waiting for approval' });

    releasesList.mockImplementation(() => Promise.resolve(ok([])));
    fireEvent.click(await within(again).findByRole('button', { name: 'Reject' }));
    expect(await within(again).findByText('Request from node-exec for kube-test-1 rejected.')).toBeDefined();
    await waitFor(() => {
      expect(screen.getByRole('link', { name: 'Releases' })).toBeDefined();
    });

    fireEvent.click(screen.getByRole('link', { name: 'Releases' }));
    expect(await screen.findByRole('heading', { name: 'Releases', level: 1 })).toBeDefined();
    expect(window.location.pathname).toBe('/releases');
    expect(screen.getByRole('link', { name: 'Releases' }).className).toBe('active');
    expect(await screen.findByText('No device is waiting for a secret.')).toBeDefined();
    expect(await screen.findByText(/^Add a secret first/u)).toBeDefined();
  });

  it('routes every release call of the web UI through the session client', async () => {
    window.history.replaceState(null, '', '/releases');
    const secretId = '77777777-7777-4777-8777-777777777777';
    const profileId = '66666666-6666-4666-8666-666666666666';
    const releaseIds = ['55555555-5555-4555-8555-555555555551', '55555555-5555-4555-8555-555555555552'] as const;
    const leased: SecretPublic = {
      id: secretId,
      pool: 'fleet-test',
      name: 'kube-agent',
      description: '',
      placement: { kind: 'header', name: 'Authorization', scheme: 'bearer' },
      hosts: [{ host: 'kube.example.com', scheme: 'https' }],
      extraRequestHeaders: [],
      approvalPolicy: 'batch',
      rateLimit: { callsPerMinute: 60, callsPerDay: 2000 },
      graceSeconds: 0,
      configVersion: 1,
      currentVersion: 1,
      releaseMode: 'lease',
      versions: [],
      createdAt: project.createdAt,
      updatedAt: project.createdAt,
      lastUsedAt: null,
      revokedAt: null,
    };
    const grant = {
      credentialId,
      credential: 'node-exec',
      mode: 'lease' as const,
      leaseSeconds: 3600,
      releasesPerDay: 500,
      leaseUntil: project.expiresAt,
      leaseConfigVersion: 1,
      leaseLive: true,
      createdAt: project.createdAt,
      removedAt: null,
    };
    const profile: ReleaseProfilePublic = {
      id: profileId,
      name: 'kube-test-1',
      description: '',
      secret: { id: secretId, pool: 'fleet-test', name: 'kube-agent' },
      target: { kind: 'kubectl_exec_credential', expirySeconds: 600 },
      command: null,
      argvAcknowledged: false,
      configVersion: 1,
      createdAt: project.createdAt,
      updatedAt: project.createdAt,
      deletedAt: null,
      grants: [grant],
    };
    const releaseOf = (id: string): ReleasePublic => ({
      id,
      credential: { id: credentialId, name: 'node-exec' },
      profile: { id: profileId, name: 'kube-test-1' },
      secret: { id: secretId, pool: 'fleet-test', name: 'kube-agent' },
      profileConfigVersion: 1,
      status: 'pending',
      clientRef: null,
      claim: { freeArgs: [], hostname: 'device', cwd: '/', cliVersion: '0.1.0', subcommand: 'exec-credential' },
      peer: '127.0.0.1',
      bindingHash: 'e'.repeat(64),
      decidedBy: null,
      openedLease: false,
      createdAt: project.createdAt,
      decidedAt: null,
      collectableUntil: null,
      collectedAt: null,
      expiresAt: project.expiresAt,
      secretVersion: null,
      refusal: null,
      report: null,
    });
    const detailOf = (id: string): ReleaseDetailOutput => ({
      release: releaseOf(id),
      profile: { description: '', target: profile.target, command: null, configVersion: 1, deletedAt: null },
      secret: { releaseMode: 'lease', currentVersion: 1, revoked: false },
      grant: { mode: 'lease', leaseSeconds: 3600, leaseUntil: null, leaseLive: false },
      effectiveMode: 'lease',
      leaseWouldOpen: { seconds: 3600 },
      bindingCurrent: true,
    });
    const calls = {
      releaseProfilesList: vi.fn<ApprovalApi['releaseProfilesList']>(() => Promise.resolve(ok([profile]))),
      releaseProfileCreate: vi.fn<ApprovalApi['releaseProfileCreate']>(() => Promise.resolve(ok({ profile, warnings: [] }))),
      releaseProfileUpdate: vi.fn<ApprovalApi['releaseProfileUpdate']>(() => Promise.resolve(ok({ profile, warnings: [] }))),
      releaseGrantEndLease: vi.fn<ApprovalApi['releaseGrantEndLease']>(() => Promise.resolve(err<AppError>({ code: 'unauthorized', message: 'Owner session expired' }))),
      releasesList: vi.fn<ApprovalApi['releasesList']>((input) => Promise.resolve(ok(input?.status === 'pending' ? releaseIds.map(releaseOf) : []))),
      releaseGet: vi.fn<ApprovalApi['releaseGet']>((id) => Promise.resolve(ok(detailOf(id)))),
      releaseApprove: vi.fn<ApprovalApi['releaseApprove']>((id) => Promise.resolve(ok(detailOf(id)))),
      releaseReject: vi.fn<ApprovalApi['releaseReject']>((id) => Promise.resolve(ok(releaseOf(id)))),
    };
    render(<App client={makeClient({ ...calls, secretsList: () => Promise.resolve(ok([leased])) })} />);

    const [first] = await screen.findAllByRole('article', { name: 'Release kube-test-1 for node-exec' });
    fireEvent.click(within(first ?? document.body).getByRole('button', { name: 'Approve for 1h' }));
    await waitFor(() => {
      expect(calls.releaseApprove).toHaveBeenCalledTimes(1);
    });
    const remaining = screen.getAllByRole('article', { name: 'Release kube-test-1 for node-exec' });
    fireEvent.click(within(remaining.at(-1) ?? document.body).getByRole('button', { name: 'Reject' }));
    fireEvent.click(await screen.findByRole('button', { name: 'New release profile' }));
    const createForm = screen.getByRole('form', { name: 'Create release profile' });
    fireEvent.change(within(createForm).getByLabelText('Profile name'), { target: { value: 'kube-test-2' } });
    fireEvent.change(within(createForm).getByLabelText('Target'), { target: { value: 'stdout' } });
    fireEvent.click(within(createForm).getByRole('button', { name: 'Review profile' }));
    fireEvent.click(within(createForm).getByRole('button', { name: 'Confirm profile' }));
    const card = screen.getByRole('article', { name: 'Profile kube-test-1' });
    fireEvent.click(within(card).getByRole('button', { name: 'Edit profile' }));
    fireEvent.change(within(card).getByLabelText('Description'), { target: { value: 'kubectl on test-1' } });
    fireEvent.click(within(card).getByRole('button', { name: 'Review profile' }));
    fireEvent.click(within(card).getByRole('button', { name: 'Confirm profile' }));
    await waitFor(() => {
      expect(calls.releaseProfileUpdate).toHaveBeenCalledTimes(1);
    });

    fireEvent.click(screen.getByRole('link', { name: /^Releases/u }));
    fireEvent.click(screen.getByRole('link', { name: 'Secrets' }));
    const secretCard = await screen.findByRole('article', { name: 'fleet-test/kube-agent' });
    fireEvent.click(within(secretCard).getByRole('button', { name: /^Show details/u }));
    fireEvent.click(within(secretCard).getByRole('tab', { name: 'Devices' }));
    fireEvent.click(await within(secretCard).findByRole('button', { name: 'End lease' }));
    expect(await screen.findByRole('heading', { name: 'Sign in' })).toBeDefined();
    for (const call of Object.values(calls)) expect(call).toHaveBeenCalled();
    expect(calls.releaseApprove.mock.calls[0]?.slice(0, 2)).toEqual([releaseIds[0], { expectedReleaseHash: 'e'.repeat(64), openLease: true }]);
  });

  it('renders Drive previews with provider-origin styling, shared warnings and collapsible untrusted text', async () => {
    window.history.replaceState(null, '', `/projects/${projectId}`);
    const driveCreate = operationRecord(
      'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb',
      {
        block: {
          kind: 'group',
          blocks: [
            {
              kind: 'resource',
              role: 'Create in',
              provider: 'drive',
              id: 'shared',
              title: 'Shared',
              titleOrigin: 'provider',
              metaOrigin: 'provider',
              meta: { path: 'My Drive / Agents / Shared', shared: 'yes', sharedVia: 'Shared' },
            },
            { kind: 'count', label: 'bytes', value: 24000 },
          ],
        },
        untrusted: [
          {
            label: 'Proposed content',
            value: '<h1>agent html</h1>\n[truncated: showing 20000 of 24001 characters, sha256 abc123]',
          },
        ],
      },
      { operationId: 'drive.files.create' },
    );
    const replaceDoc = operationRecord(
      'cccccccc-cccc-4ccc-8ccc-cccccccccccc',
      {
        block: {
          kind: 'resource',
          provider: 'drive',
          id: 'native-doc',
          title: 'Native Doc',
          titleOrigin: 'provider',
          meta: { path: 'My Drive / Agents / Reports / Native Doc' },
          metaOrigin: 'provider',
        },
        untrusted: [],
      },
      { operationId: 'drive.files.replaceDocContent' },
    );
    const mixed = projectDetail({ operations: [operation, driveCreate, replaceDoc] });

    render(<App client={makeClient({ projectGet: () => Promise.resolve(ok(mixed)) })} />);

    expect(await screen.findByRole('heading', { name: 'Send message 1 item', level: 2 })).toBeDefined();
    const groups = screen.getAllByRole('heading', { level: 2 }).map((heading) => heading.textContent);
    expect(groups.slice(-3)).toEqual(['Send message 1 item', 'Replace Google Doc content 1 item', 'Create Drive file 1 item']);
    expect(screen.getAllByText('From Drive')).toHaveLength(2);
    expect(screen.getByText('My Drive / Agents / Shared')).toBeDefined();
    expect(screen.getByText('Create in:')).toBeDefined();
    expect(screen.getByText('yes')).toBeDefined();
    expect(screen.getAllByText('Cannot be undone: once this runs, the bridge cannot take it back.')).toHaveLength(2);
    const band = document.querySelector('.irreversible-band');
    expect(band?.textContent).toBe('2 items cannot be undone: sends an email to alice@example.com; replace google doc content.');
    expect([...(band?.querySelectorAll('[data-untrusted="true"]') ?? [])].map((mark) => mark.textContent)).toEqual(['alice@example.com']);
    const approving = screen.getByRole('region', { name: 'What approving does' });
    const lines = [...approving.querySelectorAll('li')];
    expect(lines.length).toBeGreaterThan(0);
    for (const line of lines.filter((item) => item.textContent.includes('alice@example.com'))) {
      expect(line.querySelector('[data-untrusted="true"]')?.textContent).toBe('alice@example.com');
    }
    expect(screen.getByText(/truncated: showing 20000/u)).toBeDefined();
    expect(screen.getByText(/<h1>agent html<\/h1>/u)).toBeDefined();
    expect(screen.queryByRole('heading', { name: 'agent html' })).toBeNull();
  });

  it('marks the agent recipient and the provider title inside the approval summary lines', async () => {
    window.history.replaceState(null, '', `/projects/${projectId}`);
    const send = operationRecord(operationId, {
      block: { kind: 'group', blocks: [{ kind: 'resource', provider: 'gmail', id: 'personal', title: 'personal', meta: { from: 'owner@example.com' } }, { kind: 'text', label: 'To', value: 'alice@example.com' }] },
      untrusted: [],
    });
    const driveCreate = operationRecord(
      'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb',
      { block: { kind: 'resource', role: 'Create in', provider: 'drive', id: 'shared', title: 'Shared', titleOrigin: 'provider', meta: {} }, untrusted: [] },
      { operationId: 'drive.files.create' },
    );
    render(<App client={makeClient({ projectGet: () => Promise.resolve(ok(projectDetail({ operations: [send, driveCreate] }))) })} />);

    const approving = await screen.findByRole('region', { name: 'What approving does' });
    const lines = [...approving.querySelectorAll('li')];
    const recipient = lines.find((line) => line.textContent === 'To alice@example.com');
    const folder = lines.find((line) => line.textContent === 'Create in Shared (shared)');
    if (recipient === undefined || folder === undefined) throw new Error(`expected both summary lines, got ${JSON.stringify(lines.map((line) => line.textContent))}`);
    expect([...recipient.querySelectorAll('[data-untrusted="true"]')].map((mark) => mark.textContent)).toEqual(['alice@example.com']);
    expect([...folder.querySelectorAll('.provider-origin')].map((mark) => mark.textContent)).toEqual(['Shared']);
  });

  it('renders the agent-supplied project name as untrusted and names the credential and account', async () => {
    render(<App client={makeClient()} />);

    expect(await screen.findByRole('heading', { name: 'Waiting for your decision' })).toBeDefined();
    expect(screen.getByText('approval batch').closest('[data-untrusted="true"]')).not.toBeNull();
    fireEvent.click(screen.getByText('approval batch'));

    const named = await screen.findByText('approval batch');
    expect(named.getAttribute('data-untrusted')).toBe('true');
    expect(screen.getByText('Named by the agent:')).toBeDefined();
    expect(screen.getByText('Requested by').nextElementSibling?.textContent).toBe('triage agent');
    expect(screen.getByText('Account').nextElementSibling?.textContent).toBe('personal · owner@example.com');
    expect(screen.getByText('Waiting for you', { selector: '.status-pill' })).toBeDefined();
    expect(document.querySelector('.timeline')?.textContent).toMatch(/^Submitted /u);
    expect(document.querySelector('.expiry-note')?.textContent).toMatch(/^expire/u);
    expect(document.querySelector('.expiry-note')?.getAttribute('title')).not.toBeNull();
    expect(screen.getByText(projectId).closest('details')?.open).toBe(false);
  });

  it('titles a project of several items with the untrusted agent name and groups the items under owner words', async () => {
    window.history.replaceState(null, '', `/projects/${projectId}`);
    const labelled = operationRecord(
      'eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee',
      {
        block: {
          kind: 'group',
          blocks: [
            { kind: 'resource', provider: 'gmail', id: 'msg-2', title: 'Beta', titleOrigin: 'provider', meta: { from: 'bob@example.com', date: '2026-09-22T09:00:00.000Z', labels: 'INBOX' }, metaOrigin: 'provider' },
            { kind: 'diff', label: 'Labels', adding: ['Y'], removing: [] },
          ],
        },
        untrusted: [],
      },
      { operationId: 'gmail.messages.trash', sequence: 2, preStateHash: 'f'.repeat(64) },
    );
    render(<App client={makeClient({ projectGet: () => Promise.resolve(ok(projectDetail({ operations: [operation, labelled] }))) })} />);

    const heading = await screen.findByRole('heading', { name: 'approval batch', level: 1 });
    expect(heading.getAttribute('data-untrusted')).toBe('true');
    expect(screen.getByText('Title written by the agent')).toBeDefined();
    const card = screen.getByRole('heading', { name: /^Add label Y to/u, level: 3 }).closest('article');
    if (card === null) throw new Error('card missing');
    expect(card.querySelector('h3')?.textContent).toBe('Add label Y to “Beta” from bob@example.com');
    expect(card.querySelectorAll('h3 .provider-origin')).toHaveLength(2);
    const shownDate = new Date('2026-09-22T09:00:00.000Z').toLocaleString(undefined, { year: 'numeric', month: 'numeric', day: 'numeric', hour: 'numeric', minute: '2-digit' });
    expect(card.querySelector('.compact-resource')?.textContent).toBe(`Message in Gmail · Date: ${shownDate} · Labels now: Inbox`);
    expect(card.querySelector('.compact-resource .nowrap')?.textContent).toBe(`Date: ${shownDate}`);
    expect(document.querySelector('.mark-key')?.textContent).toBe('Shaded text was written by the agent or read from Gmail; the bridge did not check it.');
    expect(within(card).getByText('f'.repeat(64)).closest('details')?.open).toBe(false);
    fireEvent.click(within(card).getByRole('checkbox', { name: 'Reject item' }));
    expect(within(card).getByText('Will be rejected').className).toBe('status-pill item-marked');
    expect(card.className).toBe('operation-card pending-reject');
    expect(document.querySelector('.change-summary .summary-line')?.textContent).toBe('Will be rejected (1): Add label Y to “Beta” from bob@example.com');
    expect(card.querySelector('.compact-resource')).toBeNull();
    fireEvent.click(within(card).getByRole('button', { name: 'Show change' }));
    expect(card.querySelector('.compact-resource')).not.toBeNull();
    expect(screen.getByRole('button', { name: 'Approve 1 · reject 1' })).toBeDefined();
    for (const box of screen.getAllByRole('checkbox', { name: 'Reject item' })) if (!(box instanceof HTMLInputElement && box.checked)) fireEvent.click(box);
    expect(screen.queryByRole('button', { name: 'Reject request' })).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: 'Reject all 2' }));
    expect(screen.getByText('Rejects every item. Nothing runs.')).toBeDefined();
    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
    expect(screen.getByText('Nothing will run.')).toBeDefined();
    fireEvent.click(screen.getByRole('button', { name: 'Clear marks' }));
    expect(screen.getByRole('button', { name: 'Approve all 2' })).toBeDefined();
    expect(screen.queryByRole('button', { name: 'Clear marks' })).toBeNull();
  });
  it('says unknown agent and unknown account when the credential or connection cannot be resolved', async () => {
    window.history.replaceState(null, '', `/projects/${projectId}`);
    render(
      <App
        client={makeClient({
          credentialsList: () => Promise.resolve(err({ code: 'internal', message: 'credentials down' })),
          connectionsList: () => Promise.resolve(err({ code: 'internal', message: 'connections down' })),
        })}
      />,
    );

    expect(await screen.findByText('approval batch')).toBeDefined();
    expect(screen.getByText('unknown agent')).toBeDefined();
    expect(screen.getByText('unknown account')).toBeDefined();
    expect(screen.queryByText(credentialId)).toBeNull();
  });
  it('sends expectedProjectHash and rejectItemIds when approving', async () => {
    window.history.replaceState(null, '', `/projects/${projectId}`);
    const approve = vi.fn<ApprovalApi['projectApprove']>(() => Promise.resolve(ok({ ...detail, executorEnqueued: true })));

    const second = { ...executedOperation, operationId: 'gmail.messages.trash', status: 'proposed' } satisfies ProjectGetOutput['operations'][number];
    render(<App client={makeClient({ projectApprove: approve, projectGet: () => Promise.resolve(ok(projectDetail({ operations: [operation, second] }))) })} />);

    expect(await screen.findByText('approval batch')).toBeDefined();
    const [firstToggle] = screen.getAllByRole('checkbox', { name: 'Reject item' });
    if (firstToggle === undefined) throw new Error('toggle missing');
    fireEvent.click(firstToggle);
    fireEvent.click(screen.getByRole('button', { name: 'Approve 1 · reject 1' }));

    expect(await screen.findByText('Approval submitted')).toBeDefined();
    expect(approve).toHaveBeenCalledWith(
      projectId,
      {
        expectedProjectHash: 'abc123',
        expectedItems: [
          { operationRecordId: operationId, preStateHash: null },
          { operationRecordId: second.id, preStateHash: second.preStateHash },
        ],
        rejectItemIds: [operationId],
      },
    );
  });

  it('keeps loading, empty, generic error and stale states inside the shell', async () => {
    render(<App client={makeClient({ projectsList: () => delayed() })} />);
    expect(await screen.findByText('Loading requests…')).toBeDefined();

    window.history.replaceState(null, '', '/projects');
    const fresh = render(<App client={makeClient({ projectsList: () => Promise.resolve(ok([])) })} />);
    expect(await screen.findByText(/Requests from your agents and devices appear here\. Connect an agent first:/u)).toBeDefined();
    expect(screen.queryByRole('link', { name: /^Done/u })).toBeNull();
    expect(screen.queryByLabelText('Status')).toBeNull();
    fireEvent.click(screen.getByRole('link', { name: 'issue an agent credential' }));
    expect(await screen.findByRole('heading', { name: 'Credentials', level: 1 })).toBeDefined();
    fresh.unmount();

    window.history.replaceState(null, '', '/projects');
    const used = render(<App client={makeClient({ projectsList: () => Promise.resolve(ok([{ ...project, status: 'executed', secretCall: null }])) })} />);
    expect(await screen.findByText('Nothing is waiting for your decision.')).toBeDefined();
    used.unmount();

    window.history.replaceState(null, '', '/projects');
    const internal: AppError = { code: 'internal', message: 'database down' };
    render(<App client={makeClient({ projectsList: () => Promise.resolve(err(internal)) })} />);
    expect(await screen.findByText('database down')).toBeDefined();

    window.history.replaceState(null, '', `/projects/${projectId}`);
    render(
      <App
        client={makeClient({
          projectGet: () => Promise.resolve(ok({ project, operations: [{ ...operation, preview: null, previewedAt: null }] })),
        })}
      />,
    );
    expect(await screen.findByRole('heading', { name: 'Not checked yet' })).toBeDefined();
    const blocked = screen.getByRole('button', { name: 'Approve' });
    expect(blocked).toHaveProperty('disabled', true);
    expect(blocked.className).toBe('secondary');
    expect(screen.getByRole('button', { name: 'Check what this changes' }).className).toBe('primary');
    expect(screen.getByText(/Check what this changes, then approve\./u)).toBeDefined();
    expect(document.getElementById(blocked.getAttribute('aria-describedby') ?? '')?.querySelector('h2')?.textContent).toBe('Not checked yet');
    expect(document.querySelector('.bar-reason')).toBeNull();
    expect(screen.queryByText(/^Not checked yet: /u)).toBeNull();
    expect(screen.queryByRole('heading', { name: 'Details', level: 3 })).toBeNull();
    expect(document.querySelector('.operation-card h3')).toBeNull();
    expect(screen.getByText('Technical details')).toBeDefined();
    expect(screen.queryByRole('checkbox', { name: 'Reject item' })).toBeNull();
    expect(screen.getByRole('region', { name: 'What approving does' }).querySelector('li')).toBeNull();
    expect(screen.getByText('The bridge will show the change after the check.')).toBeDefined();
    expect(screen.queryByText(/^Checked /u)).toBeNull();
    expect(screen.queryByText('Previewed')).toBeNull();
  });

  it('titles a label change that has no preview yet from the request input, marked as agent text', async () => {
    window.history.replaceState(null, '', `/projects/${projectId}`);
    const modify = { ...operation, operationId: 'gmail.messages.modify', input: { id: 'msg-3', addLabelIds: ['X'], removeLabelIds: ['UNREAD'] }, preview: null, previewedAt: null };
    render(<App client={makeClient({ projectGet: () => Promise.resolve(ok({ project, operations: [modify] })) })} />);

    const heading = await screen.findByRole('heading', { level: 1, name: 'Add label X and remove label UNREAD on a message' });
    expect([...heading.querySelectorAll('[data-untrusted="true"]')].map((mark) => mark.textContent)).toEqual(['X', 'UNREAD']);
    expect(screen.getByRole('region', { name: 'What approving does' }).querySelector('li')).toBeNull();
  });

  it('renders every preview primitive and hides empty untrusted blocks', async () => {
    window.history.replaceState(null, '', `/projects/${projectId}`);
    const variants = projectDetail({
      project: { ...project, note: null },
      operations: [
        operationRecord('55555555-5555-4555-8555-555555555555', {
          block: {
            kind: 'resource',
            provider: 'gmail',
            id: 'msg-1',
            title: 'Alpha',
            subtitle: 'Inbox',
            meta: {},
          },
          untrusted: [],
        }),
        operationRecord('66666666-6666-4666-8666-666666666666', {
          block: { kind: 'diff', label: 'Labels', adding: [], removing: [] },
          untrusted: [],
        }),
        operationRecord('77777777-7777-4777-8777-777777777777', {
          block: { kind: 'text', label: 'Body', value: 'Line one\nLine two' },
          untrusted: [],
        }),
        operationRecord('88888888-8888-4888-8888-888888888888', {
          block: { kind: 'unavailable', reason: 'Provider refused preview' },
          untrusted: [],
        }),
      ],
    });

    render(<App client={makeClient({ projectGet: () => Promise.resolve(ok(variants)) })} />);

    expect(await screen.findByText(/· Inbox/u)).toBeDefined();
    expect(screen.getByRole('heading', { name: 'Nothing changes', level: 3 }).closest('article')?.className).toContain('no-change');
    expect([...document.querySelectorAll('.operation-group > article')].at(-1)?.className).toContain('no-change');
    expect(screen.getByText('1 item changes nothing.')).toBeDefined();
    expect(screen.getByText(/Line one\s+Line two/u)).toBeDefined();
    expect(screen.getByText('This item cannot be checked: Provider refused preview')).toBeDefined();
    expect(screen.queryByLabelText('Untrusted project note')).toBeNull();
  });

  it('surfaces refresh, reject and approve action outcomes while a request waits', async () => {
    window.history.replaceState(null, '', `/projects/${projectId}`);
    const trashOperation = { ...executedOperation, operationId: 'gmail.messages.trash', status: 'proposed' } satisfies ProjectGetOutput['operations'][number];
    const refreshed = projectDetail({ project: { ...project, name: 'refreshed batch' }, operations: [operation, trashOperation] });
    const rejected = projectDetail({ project: { ...project, name: 'refreshed batch', status: 'rejected', decidedAt: '2026-09-24T08:05:00.000Z', finishedAt: '2026-09-24T08:06:00.000Z' }, operations: [{ ...operation, status: 'rejected' }, { ...trashOperation, status: 'rejected' }] });
    const refresh = vi.fn<ApprovalApi['projectPreview']>(() => Promise.resolve(ok(refreshed)));
    const reject = vi.fn<ApprovalApi['projectReject']>(() => Promise.resolve(ok(rejected)));
    const approve = vi.fn<ApprovalApi['projectApprove']>(() =>
      Promise.resolve(err({ code: 'approval_invalid', message: 'Preview refreshed; review again' })),
    );

    render(<App client={makeClient({ projectGet: () => Promise.resolve(ok(projectDetail({ operations: [operation, trashOperation] }))), projectPreview: refresh, projectReject: reject, projectApprove: approve })} />);

    expect(await screen.findByRole('heading', { name: 'approval batch', level: 1 })).toBeDefined();
    expect(screen.queryByRole('button', { name: 'Undo this change' })).toBeNull();
    expect(screen.getByRole('button', { name: 'Approve all 2' }).className).toBe('primary');
    expect(screen.queryByRole('button', { name: 'More' })).toBeNull();
    expect(screen.getByRole('button', { name: 'Reject request' }).closest('.approval-bar')).not.toBeNull();
    expect(screen.getByText(/^Checked /u).closest('.change-summary')).not.toBeNull();
    fireEvent.click(screen.getByRole('button', { name: 'Check again' }));
    expect(await screen.findByRole('heading', { name: 'refreshed batch', level: 1 })).toBeDefined();

    fireEvent.click(screen.getByRole('button', { name: 'Approve all 2' }));
    expect(await screen.findByText('Preview refreshed; review again')).toBeDefined();

    fireEvent.click(screen.getByRole('button', { name: 'Reject request' }));
    expect(reject).not.toHaveBeenCalled();
    expect(screen.getByText('Rejects every item. Nothing runs.')).toBeDefined();
    expect(document.activeElement).toBe(screen.getByRole('button', { name: 'Confirm reject request' }));
    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
    expect(document.activeElement).toBe(screen.getByRole('button', { name: 'Reject request' }));
    fireEvent.click(screen.getByRole('button', { name: 'Reject request' }));
    fireEvent.click(screen.getByRole('button', { name: 'Confirm reject request' }));
    expect(await screen.findByText('Rejected', { selector: '.action-message' })).toBeDefined();
    expect(screen.getByText('You rejected this request. Nothing was changed.')).toBeDefined();
    expect(screen.queryByRole('region', { name: 'Approval actions' })).toBeNull();
    expect(screen.queryByRole('checkbox', { name: 'Reject item' })).toBeNull();
    expect(screen.getByText('Not sent, rejected by you')).toBeDefined();
    expect(screen.getByText('Rejected by you, nothing changed')).toBeDefined();
    expect(screen.queryByText('Cannot be undone: once this runs, the bridge cannot take it back.')).toBeNull();
    expect(document.querySelector('.timeline')?.textContent).not.toContain('Finished');
    expect(document.querySelector('.timeline')?.textContent).toMatch(/^Submitted .* · Rejected /u);
    expect(document.querySelector('.heading-status .status-pill')?.textContent).toBe('Rejected');
    expect(document.querySelector('.outcome-bar')?.className).toBe('outcome-bar ended');
  });

  it('shows what an executed request did and undoes it only after a confirmation that names the change', async () => {
    window.history.replaceState(null, '', `/projects/${projectId}`);
    const labelled = operationRecord(
      'ffffffff-ffff-4fff-8fff-ffffffffffff',
      { block: { kind: 'diff', label: 'Labels', adding: ['Y'], removing: ['UNREAD'] }, untrusted: [] },
      { operationId: 'gmail.messages.trash', status: 'executed', decidedAt: '2026-09-24T08:05:00.000Z', finishedAt: '2026-09-24T08:06:00.000Z' },
    );
    const executed = projectDetail({ project: { ...project, status: 'executed', decidedAt: '2026-09-24T08:05:00.000Z', finishedAt: '2026-09-24T08:06:00.000Z' }, operations: [labelled] });
    const undo = vi
      .fn<ApprovalApi['projectUndo']>()
      .mockResolvedValueOnce(err({ code: 'not_reversible', message: 'Nothing can be undone' }))
      .mockResolvedValueOnce(ok({ undone: [{ original: labelled, undoRecord: { ...labelled, id: '99999999-9999-4999-8999-999999999999', kind: 'undo' } }], skipped: [] }));
    render(<App client={makeClient({ projectGet: () => Promise.resolve(ok(executed)), projectUndo: undo })} />);

    expect(await screen.findByRole('heading', { name: 'Added label Y, marked as read', level: 1 })).toBeDefined();
    expect(screen.getByText('Done', { selector: '.status-pill' })).toBeDefined();
    expect(screen.getByText('Done: the change was made. You can undo it below.')).toBeDefined();
    expect(screen.getByRole('region', { name: 'Outcome' }).className).toBe('outcome-bar done');
    expect(document.querySelector('.timeline')?.textContent).toMatch(/^Submitted .* · Approved .* · Finished /u);
    expect(document.querySelector('.timeline')?.textContent).toContain(`Finished ${new Date('2026-09-24T08:06:00.000Z').toLocaleTimeString(undefined, { hour: 'numeric', minute: '2-digit' })}`);
    expect(document.querySelector('.operation-card h3')).toBeNull();
    expect(screen.getAllByText('Technical details')).toHaveLength(1);
    expect(screen.queryByRole('button', { name: /^Approve/u })).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: 'Undo this change' }));
    expect(screen.getByRole('status', otherThanLiveIndicator).textContent).toBe('Undo will remove label Y and mark it unread again.');
    expect(screen.getByText('Done: the change was made.')).toBeDefined();
    expect(document.querySelector('.outcome-bar .confirm-notice')).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: 'Keep the change' }));
    expect(screen.queryByRole('status', otherThanLiveIndicator)).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: 'Undo this change' }));
    fireEvent.click(screen.getByRole('button', { name: 'Undo now' }));
    expect(await screen.findByText('Nothing can be undone')).toBeDefined();
    fireEvent.click(screen.getByRole('button', { name: 'Undo this change' }));
    fireEvent.click(screen.getByRole('button', { name: 'Undo now' }));
    expect(await screen.findByText('Undo requested for 1 item')).toBeDefined();
    expect(undo).toHaveBeenCalledTimes(2);
  });

  it('counts a partly approved request by what each item did, not by the project status', async () => {
    window.history.replaceState(null, '', `/projects/${projectId}`);
    const item = (suffix: string, sequence: number, status: ProjectGetOutput['operations'][number]['status']) =>
      operationRecord(`ffffffff-ffff-4fff-8fff-${suffix.repeat(12)}`, { block: { kind: 'diff', label: 'Labels', adding: [`L${String(sequence)}`], removing: [] }, untrusted: [] }, {
        operationId: 'gmail.messages.modify',
        sequence,
        status,
      });
    const partial = projectDetail({ project: { ...project, status: 'executed' }, operations: [item('a', 1, 'executed'), item('b', 2, 'executed'), item('c', 3, 'rejected')] });
    render(<App client={makeClient({ projectGet: () => Promise.resolve(ok(partial)) })} />);

    const outcome = await screen.findByRole('region', { name: 'Outcome' });
    expect(outcome.querySelector('.outcome-lead')?.textContent).toMatch(/^Done: 2 changes were made; 1 was rejected by you\./u);
  });

  it('counts a failed request against the items that ran and names the rejected ones', async () => {
    window.history.replaceState(null, '', `/projects/${projectId}`);
    const item = (suffix: string, sequence: number, status: ProjectGetOutput['operations'][number]['status']) =>
      operationRecord(`ffffffff-ffff-4fff-8fff-${suffix.repeat(12)}`, { block: { kind: 'diff', label: 'Labels', adding: [`L${String(sequence)}`], removing: [] }, untrusted: [] }, {
        operationId: 'gmail.messages.modify',
        sequence,
        status,
        error: status === 'failed' ? { code: 'provider_error', message: 'Gmail refused the change', details: {} } : null,
      });
    const outcomeOf = async (status: ProjectStatus, statuses: readonly ProjectGetOutput['operations'][number]['status'][]) => {
      const shown = projectDetail({ project: { ...project, status }, operations: statuses.map((each, index) => item(['a', 'b', 'c'][index] ?? 'd', index + 1, each)) });
      const { unmount } = render(<App client={makeClient({ projectGet: () => Promise.resolve(ok(shown)) })} />);
      const outcome = await screen.findByRole('region', { name: 'Outcome' });
      const read = { lead: outcome.querySelector('.outcome-lead')?.textContent ?? '', text: outcome.textContent };
      unmount();
      return read;
    };

    const failed = await outcomeOf('failed', ['failed', 'failed', 'rejected']);
    expect(failed.lead).toMatch(/^It failed/u);
    expect(failed.text).toContain('1 item was rejected by you.');
    const partial = await outcomeOf('partially_failed', ['failed', 'executed', 'rejected']);
    expect(partial.lead).toMatch(/^1 of 2 items failed/u);
    expect(partial.text).toContain('1 item was rejected by you.');
  });

  it('names the message a done change touched with on, not to', async () => {
    window.history.replaceState(null, '', `/projects/${projectId}`);
    const done = operationRecord(
      'ffffffff-ffff-4fff-8fff-ffffffffffff',
      {
        block: {
          kind: 'group',
          blocks: [
            { kind: 'resource', provider: 'gmail', id: 'msg-2', title: 'Beta', titleOrigin: 'provider', subtitle: 'personal', meta: { from: 'bob@example.com', labels: 'INBOX, UNREAD' }, metaOrigin: 'provider' },
            { kind: 'diff', label: 'Labels', adding: ['Y'], removing: [] },
            { kind: 'resource', provider: 'gmail', id: connectionId, title: 'personal', subtitle: 'owner@example.com', meta: {} },
            { kind: 'text', label: 'Warning', value: 'query placement: the value lands in URL logs' },
          ],
        },
        untrusted: [],
      },
      { operationId: 'gmail.messages.trash', status: 'executed' },
    );
    render(<App client={makeClient({ projectGet: () => Promise.resolve(ok(projectDetail({ project: { ...project, status: 'executed' }, operations: [done] }))) })} />);
    expect((await screen.findByRole('heading', { level: 1, name: /^Added label Y/u })).textContent).toBe('Added label Y on “Beta” from bob@example.com');
    expect(document.querySelector('.compact-resource')?.textContent).toBe('From Gmail, before the change · Labels: Inbox, Unread');
    expect(screen.queryByText(/query placement/iu)).toBeNull();
    expect(document.querySelectorAll('.operation-card .preview-line')).toHaveLength(0);
    expect(document.querySelector('.operation-card .result-line')).toBeNull();
  });

  it('reads an undone, a failed and a withdrawn request in owner words', async () => {
    window.history.replaceState(null, '', `/projects/${projectId}`);
    const reverted = operationRecord('ffffffff-ffff-4fff-8fff-ffffffffffff', { block: { kind: 'diff', label: 'Labels', adding: ['Y'], removing: [] }, untrusted: [] }, { operationId: 'gmail.messages.trash', status: 'undone' });
    const undoRecord = { ...reverted, id: '99999999-9999-4999-8999-999999999999', kind: 'undo', undoesOperationId: reverted.id, status: 'executed', finishedAt: '2026-09-24T09:00:00.000Z' } satisfies ProjectGetOutput['operations'][number];
    const read = { ...operation, id: '12121212-1212-4121-8121-121212121212', kind: 'read', sequence: null, status: 'executed', operationId: 'gmail.messages.list' } satisfies ProjectGetOutput['operations'][number];
    const { unmount } = render(
      <App client={makeClient({ projectGet: () => Promise.resolve(ok(projectDetail({ project: { ...project, status: 'undone' }, operations: [reverted, undoRecord, read] }))) })} />,
    );
    expect(await screen.findByRole('heading', { name: 'Added label Y', level: 1 })).toBeDefined();
    expect(document.querySelector('.operation-card .result-line')).toBeNull();
    expect(screen.getByRole('region', { name: 'Outcome' }).className).toBe('outcome-bar ended');
    expect(document.querySelector('.operation-card h3')).toBeNull();
    expect(screen.getByText('Undone: label Y was removed, so the message is back as it was.')).toBeDefined();
    expect(screen.getByText('The bridge read 1 item before making the change; nothing to undo.')).toBeDefined();
    expect(document.querySelector('.timeline')?.textContent).toMatch(/ · Undone /u);
    unmount();

    const secretBlock = { kind: 'resource', role: 'Secret', provider: 'http', id: 'personal-apis/weather', title: 'personal-apis/weather', meta: { placement: 'query', currentVersion: '1' } } as const;
    const call = operationRecord('dddddddd-dddd-4ddd-8ddd-dddddddddddd', { block: secretBlock, untrusted: [] }, {
      operationId: 'http.request',
      input: { pool: 'personal-apis', secret: 'weather', method: 'GET', host: 'down.weather.test', path: '/v1/forecast' },
      status: 'failed',
      error: { code: 'provider_error', message: 'Could not connect to the host', details: { reason: 'connect_failed', requestSent: false } },
    });
    const second = render(
      <App
        client={makeClient({
          operationsCatalog: () => Promise.resolve(ok([...catalog, httpRequestCatalogItem])),
          projectGet: () => Promise.resolve(ok(projectDetail({ project: { ...project, name: 'ztab call personal-apis/weather', status: 'failed', connectionId: null }, operations: [call] }))),
        })}
      />,
    );
    const title = await screen.findByRole('heading', { level: 1 });
    expect(title.textContent).toBe('GET down.weather.test/v1/forecast');
    expect(title.querySelector('[data-untrusted="true"]')?.textContent).toBe('/v1/forecast');
    expect(title.querySelectorAll('wbr')).toHaveLength(1);
    expect(screen.queryByText('Named by the agent:')).toBeNull();
    expect(screen.queryByText(/^Request: /u)).toBeNull();
    expect(document.querySelector('.outcome-lead')?.textContent).toBe('It failed: could not connect to down.weather.test.');
    expect(title.querySelector('[title]')).toBeNull();
    expect(title.getAttribute('title')).toBeNull();
    expect(document.querySelector('.project-heading .mark-key')?.textContent).toBe('Shaded text was written by the agent; the bridge did not check it.');
    expect(document.querySelector('.outcome-sentence')?.textContent).toBe('It failed: could not connect to down.weather.test. Nothing was changed. Check the cause, then ask the agent to try again.');
    expect(screen.queryByText('Failed: could not connect to down.weather.test.')).toBeNull();
    expect(screen.getByRole('region', { name: 'Outcome' }).className).toBe('outcome-bar failed');
    expect(document.querySelector('.operation-card h3')).toBeNull();
    expect(screen.getByText(/^Uses the secret/u).textContent).toBe('Uses the secret personal-apis/weather. It would have gone in the URL query; it was not sent.');
    second.unmount();

    for (const [status, sentence] of [
      ['cancelled', 'The agent withdrew this request before you decided. Nothing was changed.'],
      ['expired', 'This request expired before you decided. Nothing was changed.'],
      ['partially_undone', 'Partly undone: some changes were reverted, the others stay.'],
      ['draft', 'The agent has not sent this request for approval yet.'],
      ['executing', 'Approved. The bridge is running it now.'],
    ] as const) {
      const view = render(<App client={makeClient({ projectGet: () => Promise.resolve(ok(projectDetail({ project: { ...project, status } }))) })} />);
      expect(await screen.findByText(sentence)).toBeDefined();
      view.unmount();
    }
  });
  it('surfaces refresh and reject action errors', async () => {
    window.history.replaceState(null, '', `/projects/${projectId}`);
    const unavailable: AppError = { code: 'provider_error', message: 'Provider unavailable' };
    const conflict: AppError = { code: 'conflict', message: 'Project already decided' };

    render(
      <App
        client={makeClient({
          projectPreview: () => Promise.resolve(err(unavailable)),
          projectReject: () => Promise.resolve(err(conflict)),
        })}
      />,
    );

    expect(await screen.findByText('approval batch')).toBeDefined();
    fireEvent.click(screen.getByRole('button', { name: 'Check again' }));
    expect(await screen.findByText('Provider unavailable')).toBeDefined();
    fireEvent.click(screen.getByRole('button', { name: 'Reject request' }));
    fireEvent.keyDown(screen.getByRole('button', { name: 'Confirm reject request' }), { key: 'Escape' });
    expect(screen.queryByRole('button', { name: 'Confirm reject request' })).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: 'Reject request' }));
    fireEvent.click(screen.getByRole('button', { name: 'Confirm reject request' }));
    expect(await screen.findByText('Project already decided')).toBeDefined();
  });
  it('renders detail empty and error states', async () => {
    window.history.replaceState(null, '', `/projects/${projectId}`);
    const { unmount } = render(
      <App client={makeClient({ projectGet: () => Promise.resolve(ok(projectDetail({ operations: [] }))) })} />,
    );

    expect(await screen.findByText('This request has no items yet.')).toBeDefined();
    unmount();

    const error = forbidden('Owner routes require a loopback peer', { reason: 'owner_peer_denied' });
    render(<App client={makeClient({ projectGet: () => Promise.resolve(err(error)) })} />);
    expect(await screen.findByRole('heading', { name: 'Owner surface unreachable from this host' })).toBeDefined();
  });

  it('refuses approval when the project hash is missing', async () => {
    window.history.replaceState(null, '', `/projects/${projectId}`);

    render(
      <App client={makeClient({ projectGet: () => Promise.resolve(ok(projectDetail({ project: { ...project, projectHash: null } }))) })} />,
    );

    expect(await screen.findByText('approval batch')).toBeDefined();
    fireEvent.click(screen.getByRole('button', { name: 'Approve' }));
    expect(await screen.findByText('Project hash is not available yet.')).toBeDefined();
  });

  it('renders credential and connection administration without edit actions', async () => {
    window.history.replaceState(null, '', '/admin');
    const secondCredential = {
      ...credential,
      id: '77777777-7777-4777-8777-777777777777',
      name: 'labels reader',
      executionMode: 'auto',
      grants: [
        { operationId: 'gmail.messages.list', constraints: { q: { kind: 'pattern', regex: '.*' }, id: { kind: 'pattern', regex: '^.*$' } } },
        { operationId: 'gmail.threads.get', constraints: { id: { kind: 'pattern', regex: '/.*' } } },
      ],
    } satisfies CredentialsListOutput[number];
    const revoked = { ...credential, id: '12121212-1212-4121-8121-121212121212', name: 'old laptop agent', revokedAt: '2026-09-24T08:10:00.000Z' } satisfies CredentialsListOutput[number];
    const device = {
      ...credential,
      id: '13131313-1313-4131-8131-131313131313',
      name: 'node-exec',
      connectionId: null,
      grants: [],
      releaseGrants: [
        { profileId: '66666666-6666-4666-8666-666666666666', profile: 'kube-test-1', mode: 'lease', releasesPerDay: 500, leaseUntil: new Date(Date.now() + 3_600_000).toISOString() },
        { profileId: '66666666-6666-4666-8666-666666666667', profile: 'gh-fleet', mode: 'lease', releasesPerDay: 10, leaseUntil: '2026-09-24T09:00:00.000Z' },
      ],
    } satisfies CredentialsListOutput[number];
    const empty = { ...credential, id: '14141414-1414-4141-8141-141414141414', name: 'idle agent', grants: [] } satisfies CredentialsListOutput[number];
    const revoke = vi.fn<ApprovalApi['credentialRevoke']>(() =>
      Promise.resolve(ok({ credential: { ...credential, revokedAt: '2026-09-24T08:30:00.000Z' } })),
    );

    render(<App client={makeClient({ credentialsList: () => Promise.resolve(ok([credential, secondCredential, revoked, device, empty])), credentialRevoke: revoke })} />);

    expect(await screen.findByRole('heading', { name: 'Credentials', level: 1 })).toBeDefined();
    const headings = screen.getAllByRole('heading', { level: 2 }).map((heading) => heading.textContent);
    expect(headings).toEqual(['Agent credentials', 'Google connections', 'Your sessions']);
    expect(screen.getByText('4 active')).toBeDefined();
    const triage = screen.getByRole('article', { name: 'triage agent' });
    expect(within(triage).getByText('Asks you first', { selector: '.status-pill' })).toBeDefined();
    expect(within(triage).getByRole('heading', { name: 'List messages' }).getAttribute('title')).toBe('gmail.messages.list');
    expect(within(triage).getByText('Labels: INBOX; the agent has to say which one')).toBeDefined();
    expect(within(triage).getByText('Issued').nextElementSibling?.textContent).not.toBe('');
    expect(within(triage).queryByText('Last use')).toBeNull();
    expect(within(triage).getByText('from:example.com', { selector: 'code' }).parentElement?.textContent).toBe('Search: matching from:example.com');
    expect(within(triage).getByText('Results per call: 1 to 50')).toBeDefined();
    expect(within(triage).getByText('Include spam and trash: false; the agent has to say which one')).toBeDefined();
    expect(within(triage).getByText('No extra limits')).toBeDefined();
    expect(within(triage).getByText('Expires').nextElementSibling?.textContent).toBe('Never');
    expect(within(triage).getByText(`ID ${credentialId}`).closest('.card-footer')).not.toBeNull();
    expect(within(triage).getByRole('button', { name: 'Revoke' }).className).toBe('secondary');
    const auto = screen.getByRole('article', { name: 'labels reader' });
    expect(within(auto).getByText('Runs without asking').className).toBe('status-pill mode-auto');
    expect(within(auto).getByText('Search: any')).toBeDefined();
    expect(within(auto).getByText('^.*$', { selector: 'code' }).parentElement?.textContent).toBe('Message ID: matching ^.*$');
    expect(within(auto).getByText('/.*', { selector: 'code' }).parentElement?.textContent).toBe('Thread ID: matching /.*');
    const deviceCard = screen.getByRole('article', { name: 'node-exec' });
    expect(within(deviceCard).getByText('Device', { selector: '.kind-label' })).toBeDefined();
    expect(deviceCard.textContent).toContain('kube-test-1: one approval opens a time window · up to 500/day · window open until');
    expect(within(deviceCard).getByText(/^gh-fleet:/u).textContent).toBe('gh-fleet: one approval opens a time window · up to 10/day');
    expect(within(deviceCard).queryByText('Asks you first', { selector: '.status-pill' })).toBeNull();
    expect(within(deviceCard).getByRole('link', { name: 'Manage on the Releases page' }).getAttribute('href')).toBe('/releases');
    const idle = screen.getByRole('article', { name: 'idle agent' });
    expect(within(idle).getByText('Grants nothing yet.')).toBeDefined();
    const revokedGroup = screen.getByText('Revoked (1)').closest('details');
    expect(revokedGroup?.open).toBe(false);
    const oldLaptop = screen.getByRole('article', { name: 'old laptop agent' });
    expect(revokedGroup?.contains(oldLaptop)).toBe(true);
    expect(within(oldLaptop).queryByRole('button', { name: 'Revoke' })).toBeNull();
    expect(within(oldLaptop).getByText(/^Revoked /u)).toBeDefined();
    expect(screen.getByText('owner@example.com')).toBeDefined();
    expect(screen.getAllByText('personal · owner@example.com').length).toBeGreaterThan(0);
    expect(screen.getByText('Access: Gmail: modify · Gmail: send')).toBeDefined();
    expect(screen.getByText('Needs reconnect', { selector: '.status-pill' })).toBeDefined();
    expect(screen.getByText(`ID ${connectionId}`)).toBeDefined();
    expect(screen.getByText(/ztab google reconnect/u)).toBeDefined();
    expect(screen.queryByRole('button', { name: /edit/iu })).toBeNull();

    const sessions = screen.getByRole('table', { name: 'Owner sessions' });
    const [header, current] = within(sessions).getAllByRole('row');
    expect(header?.textContent).toBe('Signed inIP addressLast seenEnds if unused');
    expect(within(current ?? sessions).getByText('This browser')).toBeDefined();
    expect(current?.getAttribute('title')).toBe('Session 99999999');
    expect(current?.textContent).not.toContain('99999999');
    expect(screen.getByRole('region', { name: 'Your sessions' }).querySelector('.count')?.textContent).toBe('1 signed in');
    expect(screen.getByText('Each row is a browser signed in as owner.')).toBeDefined();

    fireEvent.click(await screen.findByRole('button', { name: 'Issue credential' }));
    expect(screen.getByRole('option', { name: 'personal · owner@example.com (needs reconnect)' })).toBeDefined();
    expect(screen.getByLabelText('Connection')).toHaveProperty('value', '');
    expect(screen.getByRole('button', { name: 'Issue credential' }).getAttribute('type')).toBe('submit');
    fireEvent.click(screen.getByRole('button', { name: 'Close' }));
    expect(screen.queryByLabelText('Connection')).toBeNull();

    fireEvent.click(within(triage).getByRole('button', { name: 'Revoke' }));
    expect(within(triage).getByText('The agent using it is refused from now on. This cannot be undone.')).toBeDefined();
    fireEvent.click(within(triage).getByRole('button', { name: 'Cancel' }));
    expect(within(triage).queryByText('The agent using it is refused from now on. This cannot be undone.')).toBeNull();
    fireEvent.click(within(triage).getByRole('button', { name: 'Revoke' }));
    expect(within(triage).getByRole('button', { name: 'Confirm revoke' }).className).toBe('danger confirm');
    fireEvent.click(within(triage).getByRole('button', { name: 'Confirm revoke' }));
    expect(await screen.findByText('Credential revoked. Issue a new credential to change grants or constraints.')).toBeDefined();
    expect(screen.getByText('labels reader')).toBeDefined();
    expect(screen.getByText('Revoked (2)')).toBeDefined();
    expect(revoke).toHaveBeenCalledWith(credentialId);
  });
  it('shows an em dash for a connection-less credential and resets the form connection after issuing one', async () => {
    window.history.replaceState(null, '', '/admin');
    const connectionLess = { ...credential, id: '66666666-6666-4666-8666-666666666666', name: 'secret caller', connectionId: null };
    const issue = vi.fn<ApprovalApi['credentialIssue']>(() =>
      Promise.resolve(ok({ ...issuedCredential, credential: { ...issuedCredential.credential, connectionId: null } })),
    );

    render(<App client={makeClient({ credentialsList: () => Promise.resolve(ok([connectionLess])), credentialIssue: issue })} />);

    expect(await screen.findByRole('heading', { name: 'Credentials', level: 1 })).toBeDefined();
    expect(screen.getByText('secret caller')).toBeDefined();
    expect(screen.getByText('Not needed', { selector: '.muted' })).toBeDefined();
    await openIssueForm();
    fireEvent.change(screen.getByLabelText('Name'), { target: { value: 'new agent' } });
    fireEvent.change(screen.getByLabelText('Connection'), { target: { value: connectionId } });
    fireEvent.click(screen.getByLabelText(/List messages/u));
    fireEvent.click(screen.getByRole('button', { name: 'Issue credential' }));

    const panel = await screen.findByRole('region', { name: 'One-time secret' });
    expect(within(panel).getByRole('heading', { name: 'Token for new agent' })).toBeDefined();
    expect(panel.textContent).toContain('Credential issued.');
    expect(screen.getByRole('article', { name: 'new agent' }).className).toContain('just-issued');
    fireEvent.click(within(panel).getByRole('button', { name: 'Done, I saved it' }));
    expect(screen.queryByRole('region', { name: 'One-time secret' })).toBeNull();
    expect(screen.getByRole('article', { name: 'new agent' }).className).not.toContain('just-issued');
    await openIssueForm();
    expect(screen.getByLabelText('Connection')).toHaveProperty('value', '');
  });
  it('issues a connection-less http.request credential with pool and secret pickers and the auto acknowledgement', async () => {
    window.history.replaceState(null, '', '/admin');
    const pool = (id: string, name: string) => ({ id, name, description: '', createdAt: project.createdAt, updatedAt: project.createdAt, secretCount: 1 });
    const secretIn = (id: string, poolName: string, name: string, revokedAt: string | null = null): SecretPublic => ({
      id,
      pool: poolName,
      name,
      description: '',
      placement: { kind: 'header', name: 'Authorization', scheme: 'bearer' },
      hosts: [{ host: 'api.example.com', scheme: 'https' }],
      extraRequestHeaders: [],
      approvalPolicy: 'batch',
      rateLimit: { callsPerMinute: 60, callsPerDay: 2000 },
      graceSeconds: 0,
      configVersion: 1,
      currentVersion: 1,
      versions: [],
      createdAt: project.createdAt,
      updatedAt: project.createdAt,
      lastUsedAt: null,
      revokedAt,
    });
    const issue = vi.fn<ApprovalApi['credentialIssue']>(() =>
      Promise.resolve(ok({ ...issuedCredential, credential: { ...issuedCredential.credential, connectionId: null }, warnings: [] })),
    );
    render(
      <App
        client={makeClient({
          operationsCatalog: () => Promise.resolve(ok([...catalog, httpRequestCatalogItem])),
          connectionsList: () => Promise.resolve(ok([activeConnection])),
          credentialIssue: issue,
          secretPoolsList: () =>
            Promise.resolve(ok([pool('00000000-0000-4000-8000-000000000031', 'personal-apis'), pool('00000000-0000-4000-8000-000000000032', 'dev')])),
          secretsList: () =>
            Promise.resolve(
              ok([
                secretIn('00000000-0000-4000-8000-000000000041', 'personal-apis', 'todoist'),
                secretIn('00000000-0000-4000-8000-000000000042', 'dev', 'github-agent'),
                secretIn('00000000-0000-4000-8000-000000000043', 'dev', 'todoist'),
                secretIn('00000000-0000-4000-8000-000000000044', 'personal-apis', 'retired', project.createdAt),
              ]),
            ),
        })}
      />,
    );

    expect(await screen.findByRole('heading', { name: 'Credentials', level: 1 })).toBeDefined();
    await openIssueForm();
    fireEvent.change(screen.getByLabelText('Name'), { target: { value: 'lookup-agent' } });
    fireEvent.click(screen.getByLabelText(/List messages/u));
    fireEvent.click(screen.getByLabelText(/Outbound HTTP request/u));
    expect(screen.getByText('Google operations and secret calls cannot share a credential. Issue one credential for each.')).toBeDefined();
    fireEvent.click(screen.getByLabelText(/List messages/u));

    expect(screen.getByLabelText('Connection')).toHaveProperty('disabled', true);
    expect(screen.getByText('Secret calls need no Google connection; none is sent.')).toBeDefined();
    expect(screen.getByText('http.request: pool must be constrained, with Required checked.')).toBeDefined();
    expect(screen.getAllByText('The bridge requires this argument to be constrained with Required checked.')).toHaveLength(2);

    const poolPicker = screen.getByRole('group', { name: 'Pick pool names' });
    const secretPicker = () => screen.getByRole('group', { name: 'Pick secret names' });
    expect(within(secretPicker()).getAllByRole('checkbox').map((box) => box.parentElement?.textContent)).toEqual(['github-agent', 'todoist']);
    fireEvent.click(within(poolPicker).getByLabelText('personal-apis'));
    expect(within(secretPicker()).getAllByRole('checkbox').map((box) => box.parentElement?.textContent)).toEqual(['todoist']);
    expect(screen.getByText('http.request: secret must be constrained, with Required checked.')).toBeDefined();
    fireEvent.click(within(secretPicker()).getByLabelText('todoist'));
    fireEvent.click(within(poolPicker).getByLabelText('dev'));
    expect(within(secretPicker()).getAllByRole('checkbox').map((box) => box.parentElement?.textContent)).toEqual(['github-agent', 'todoist']);
    fireEvent.click(within(poolPicker).getByLabelText('dev'));

    fireEvent.change(screen.getByLabelText('Mode'), { target: { value: 'auto' } });
    expect(screen.queryByText(/is not reversible, so auto credentials cannot grant it/u)).toBeNull();
    expect(screen.getByText('High-risk auto grants require the acknowledgement checkbox.')).toBeDefined();
    fireEvent.click(
      screen.getByLabelText('I understand this auto credential makes outbound calls without my approval through every secret whose policy is auto.'),
    );
    fireEvent.click(screen.getByRole('button', { name: 'Issue credential' }));

    expect(await screen.findByText(/Credential issued\./u)).toBeDefined();
    expect(issue).toHaveBeenCalledWith({
      name: 'lookup-agent',
      executionMode: 'auto',
      grants: [
        {
          operationId: 'http.request',
          constraints: {
            pool: { kind: 'exact', value: 'personal-apis', required: true },
            secret: { kind: 'exact', value: 'todoist', required: true },
          },
        },
      ],
      allowHighRiskAuto: true,
    });
  });

  it('combines both acknowledgements and offers empty pickers when no pool or secret can be listed', async () => {
    window.history.replaceState(null, '', '/admin');
    render(
      <App
        client={makeClient({
          operationsCatalog: () => Promise.resolve(ok([...catalog, httpRequestCatalogItem])),
          secretPoolsList: () => Promise.resolve(err(unexpectedCall)),
          secretsList: () => Promise.resolve(err(unexpectedCall)),
        })}
      />,
    );

    expect(await screen.findByRole('heading', { name: 'Credentials', level: 1 })).toBeDefined();
    await openIssueForm();
    fireEvent.click(screen.getByLabelText(/Outbound HTTP request/u));
    expect(screen.getByText('No pool exists yet.')).toBeDefined();
    expect(screen.getByText('No secret exists yet.')).toBeDefined();
    fireEvent.click(screen.getByLabelText(/Trash message/u));
    fireEvent.change(screen.getByLabelText('Mode'), { target: { value: 'auto' } });
    expect(
      screen.getByLabelText(
        'I understand this auto credential grants a high-risk operation. I understand this auto credential makes outbound calls without my approval through every secret whose policy is auto.',
      ),
    ).toBeDefined();
  });

  it('signs out every owner session from the admin page', async () => {
    window.history.replaceState(null, '', '/admin');
    const revokeAll = vi.fn<ApprovalApi['ownerSessionsRevokeAll']>(() => Promise.resolve(ok({ revoked: 1 })));
    render(<App client={makeClient({ ownerSessionsRevokeAll: revokeAll })} />);

    expect(await screen.findByRole('heading', { name: 'Credentials', level: 1 })).toBeDefined();
    fireEvent.click(screen.getByRole('button', { name: 'Sign out everywhere' }));
    expect(revokeAll).not.toHaveBeenCalled();
    expect(screen.getByRole('button', { name: 'Confirm sign out everywhere' }).closest('.session-actions')?.className).toBe('actions session-actions armed');
    expect(screen.getByText('Signs out all 1 browser session, including this one. You will need to sign in again.')).toBeDefined();
    expect(document.activeElement).toBe(screen.getByRole('button', { name: 'Confirm sign out everywhere' }));
    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
    fireEvent.click(screen.getByRole('button', { name: 'Sign out everywhere' }));
    fireEvent.click(screen.getByRole('button', { name: 'Confirm sign out everywhere' }));

    expect(await screen.findByRole('heading', { name: 'Sign in' })).toBeDefined();
    expect(screen.getByText('Signed out everywhere.')).toBeDefined();
    expect(revokeAll).toHaveBeenCalled();
  });

  it('surfaces owner session load and revoke-all errors', async () => {
    window.history.replaceState(null, '', '/admin');
    const { unmount } = render(
      <App client={makeClient({ ownerSessionsList: () => Promise.resolve(err({ code: 'internal', message: 'sessions down' })) })} />,
    );
    expect(await screen.findByText('sessions down')).toBeDefined();
    unmount();

    window.history.replaceState(null, '', '/admin');
    render(
      <App
        client={makeClient({
          ownerSessionsRevokeAll: () => Promise.resolve(err({ code: 'internal', message: 'revoke sessions failed' })),
        })}
      />,
    );
    expect(await screen.findByRole('heading', { name: 'Credentials', level: 1 })).toBeDefined();
    fireEvent.click(screen.getByRole('button', { name: 'Sign out everywhere' }));
    fireEvent.click(screen.getByRole('button', { name: 'Confirm sign out everywhere' }));
    expect(await screen.findByText('revoke sessions failed')).toBeDefined();
  });

  it('builds credential grants with warnings, high-risk acknowledgement and one-time secret display', async () => {
    window.history.replaceState(null, '', '/admin');
    const issue = vi.fn<ApprovalApi['credentialIssue']>(() => Promise.resolve(ok(issuedCredential)));
    const writeText = vi.fn<Clipboard['writeText']>(() => Promise.resolve());
    Object.defineProperty(navigator, 'clipboard', { configurable: true, value: { writeText } });

    render(<App client={makeClient({ credentialIssue: issue })} />);

    expect(await screen.findByRole('heading', { name: 'Credentials', level: 1 })).toBeDefined();
    await openIssueForm();
    expect(document.activeElement).toBe(screen.getByLabelText('Name'));
    expect(screen.getByRole('region', { name: 'Issue credential form' }).closest('[aria-label="Agent credentials"]')).not.toBeNull();
    expect(screen.getByLabelText('Connection')).toHaveProperty('value', '');
    expect(screen.queryByText('Credential name is required.')).toBeNull();
    expect(screen.getByRole('button', { name: 'Issue credential' })).toHaveProperty('disabled', false);
    fireEvent.change(screen.getByLabelText('Name'), { target: { value: 'new agent' } });
    fireEvent.change(screen.getByLabelText('Connection'), { target: { value: connectionId } });
    fireEvent.change(screen.getByLabelText('Mode'), { target: { value: 'auto' } });
    expect(screen.getByRole('option', { name: 'Run without asking' })).toBeDefined();
    expect(screen.getByText('The agent acts at once. Allowed: reads, changes you can undo, and calls through a stored secret whose approval policy is automatic.')).toBeDefined();
    fireEvent.click(screen.getByLabelText(/List messages/u));
    expect(screen.getByRole('heading', { name: 'Gmail', level: 3 })).toBeDefined();
    expect(screen.getAllByText('Read', { selector: '.risk-tag' }).length).toBeGreaterThan(0);
    const qLimit = screen.getAllByLabelText(/^Limit /u)[0];
    if (qLimit === undefined) throw new Error('Expected q constraint controls');
    expect(screen.queryByLabelText('Allowed values')).toBeNull();
    fireEvent.click(qLimit);
    const qValue = screen.getAllByLabelText('Allowed values')[0];
    if (qValue === undefined) throw new Error('Expected q value');
    fireEvent.change(qValue, { target: { value: 'from:example.com' } });

    expect(screen.getByText('an input omitting q lists the whole mailbox')).toBeDefined();
    expect(screen.getAllByText(/Advisory only/u).length).toBeGreaterThan(0);

    fireEvent.click(screen.getByLabelText(/Trash message/u));
    expect(screen.getByText('High-risk auto grants require the acknowledgement checkbox.').className).toBe('inline-error');
    fireEvent.click(screen.getByLabelText(/I understand this auto credential/u));
    expect(screen.queryByText('High-risk auto grants require the acknowledgement checkbox.')).toBeNull();

    fireEvent.click(screen.getByRole('button', { name: 'Issue credential' }));
    expect(await screen.findByText(/This token will not be shown again\./u)).toBeDefined();
    expect(screen.queryByText('Credential name is required.')).toBeNull();
    expect(screen.getByLabelText('One-time token')).toHaveProperty('value', issuedCredential.token);
    expect(issue).toHaveBeenCalledWith({
      name: 'new agent',
      connectionId,
      executionMode: 'auto',
      grants: [
        { operationId: 'gmail.messages.list', constraints: { q: { kind: 'exact', value: 'from:example.com' } } },
        { operationId: 'gmail.messages.trash', constraints: {} },
      ],
      allowHighRiskAuto: true,
    });
    expect(screen.getByText('q is advisory only')).toBeDefined();

    fireEvent.click(screen.getByRole('button', { name: 'Copy' }));
    expect(await screen.findByText('Secret copied')).toBeDefined();
    expect(writeText).toHaveBeenCalledWith(issuedCredential.token);
  });
  it('builds non-default constraint kinds and handles copy failure', async () => {
    window.history.replaceState(null, '', '/admin');
    const issue = vi.fn<ApprovalApi['credentialIssue']>(() => Promise.resolve(ok({ ...issuedCredential, warnings: [] })));
    const writeText = vi.fn<Clipboard['writeText']>(() => Promise.reject(new Error('denied')));
    Object.defineProperty(navigator, 'clipboard', { configurable: true, value: { writeText } });

    render(
      <App
        client={makeClient({
          credentialIssue: issue,
          connectionsList: () => Promise.resolve(ok([connection, activeConnection] satisfies ConnectionsListOutput)),
        })}
      />,
    );

    expect(await screen.findByRole('heading', { name: 'Credentials', level: 1 })).toBeDefined();
    await openIssueForm();
    expect(screen.getByLabelText('Connection')).toHaveProperty('value', activeConnection.id);
    fireEvent.change(screen.getByLabelText('Name'), { target: { value: 'scoped reader' } });
    expect(screen.getByText('Optional. Leave empty for no expiry.')).toBeDefined();
    fireEvent.change(screen.getByLabelText('Expiry'), { target: { value: '2026-09-25T12:30' } });
    fireEvent.click(screen.getByLabelText(/List messages/u));

    for (const limit of screen.getAllByLabelText(/^Limit /u)) fireEvent.click(limit);
    const kind = screen.getAllByLabelText('Rule');
    const value = screen.getAllByLabelText('Allowed values');
    const required = screen.getAllByLabelText('Agent must include it');
    if (kind[0] === undefined || kind[1] === undefined || kind[2] === undefined || value[0] === undefined || value[1] === undefined || value[2] === undefined || required[1] === undefined) {
      throw new Error('Expected constraint controls');
    }

    fireEvent.change(kind[0], { target: { value: 'pattern' } });
    fireEvent.change(value[0], { target: { value: 'from:example.com' } });
    fireEvent.change(kind[1], { target: { value: 'one_of' } });
    fireEvent.change(value[1], { target: { value: 'INBOX, , UNREAD' } });
    fireEvent.click(required[1]);
    fireEvent.change(kind[2], { target: { value: 'range' } });
    fireEvent.change(value[2], { target: { value: '1..' } });

    fireEvent.click(screen.getByRole('button', { name: 'Issue credential' }));
    expect(await screen.findByText(/This token will not be shown again\./u)).toBeDefined();
    expect(issue).toHaveBeenCalledWith({
      name: 'scoped reader',
      connectionId: activeConnection.id,
      executionMode: 'approval',
      grants: [
        {
          operationId: 'gmail.messages.list',
          constraints: {
            q: { kind: 'pattern', regex: 'from:example.com' },
            labelIds: { kind: 'one_of', values: ['INBOX', 'UNREAD'], required: true },
            maxResults: { kind: 'range', min: 1, max: undefined },
          },
        },
      ],
      expiresAt: new Date('2026-09-25T12:30').toISOString(),
    });

    fireEvent.click(screen.getByRole('button', { name: 'Copy' }));
    expect(await screen.findByText('Copy failed')).toBeDefined();
  });
  it('builds Drive within grants with shared and whole-Drive controls', async () => {
    window.history.replaceState(null, '', '/admin');
    const driveIssued = {
      ...issuedCredential,
      warnings: [
        {
          operationId: 'drive.files.create',
          path: 'parentId',
          reason: 'shared_root',
          message: 'shared_root: anything placed under this folder is visible to its collaborators',
        },
        {
          operationId: 'drive.files.create',
          path: 'parentId',
          reason: 'absence_widens_without_required',
          message: 'parentId constrained but not required; absent parentId creates in My Drive root',
        },
      ],
    } satisfies CredentialIssueOutput;
    const issue = vi.fn<ApprovalApi['credentialIssue']>(() => Promise.resolve(ok(driveIssued)));

    render(
      <App
        client={makeClient({
          connectionsList: () => Promise.resolve(ok([connection, driveConnection] satisfies ConnectionsListOutput)),
          credentialIssue: issue,
        })}
      />,
    );

    expect(await screen.findByRole('heading', { name: 'Credentials', level: 1 })).toBeDefined();
    await openIssueForm();
    fireEvent.change(screen.getByLabelText('Name'), { target: { value: 'drive writer' } });
    fireEvent.change(screen.getByLabelText('Connection'), { target: { value: driveConnection.id } });
    fireEvent.click(screen.getByLabelText(/Create Drive file/u));
    fireEvent.click(screen.getAllByLabelText(/^Limit /u)[0] ?? screen.getByLabelText(/^Limit /u));
    fireEvent.change(screen.getByLabelText('Root ids'), { target: { value: 'shared, agents' } });
    fireEvent.click(screen.getAllByLabelText('Agent must include it')[0] ?? screen.getByLabelText('Agent must include it'));
    fireEvent.click(screen.getByLabelText(/Allow shared folders/u));
    expect(screen.getByText(/cannot un-disclose/u)).toBeDefined();
    fireEvent.click(screen.getByLabelText(/Whole Drive/u));
    expect(screen.getByText(/broader Drive authority/u)).toBeDefined();

    fireEvent.click(screen.getByRole('button', { name: 'Issue credential' }));
    expect(await screen.findByText(/This token will not be shown again\./u)).toBeDefined();
    expect(issue).toHaveBeenCalledWith({
      name: 'drive writer',
      connectionId: driveConnection.id,
      executionMode: 'approval',
      grants: [
        {
          operationId: 'drive.files.create',
          constraints: {
            parentId: { kind: 'within', roots: ['shared', 'agents'], allowShared: true, required: true },
          },
          containmentWaived: true,
        },
      ],
    });
    expect(screen.getByText(/shared_root/u)).toBeDefined();
    expect(screen.getByText(/absent parentId creates in My Drive root/u)).toBeDefined();
  });

  it('surfaces credential issue containment and provider errors inline', async () => {
    window.history.replaceState(null, '', '/admin');
    const firstIssue = vi
      .fn<ApprovalApi['credentialIssue']>()
      .mockResolvedValueOnce(err({ code: 'validation', message: 'Containment constraint is required', details: { path: 'parentId', reason: 'containment_required' } }))
      .mockResolvedValueOnce(
        err({
          code: 'validation',
          message: 'Grant operation provider is not in the connection provider set',
          details: { operationId: 'drive.files.create', provider: 'drive', providers: ['gmail'] },
        }),
      );

    render(<App client={makeClient({ credentialIssue: firstIssue })} />);

    expect(await screen.findByRole('heading', { name: 'Credentials', level: 1 })).toBeDefined();
    await openIssueForm();
    fireEvent.change(screen.getByLabelText('Name'), { target: { value: 'drive writer' } });
    fireEvent.change(screen.getByLabelText('Connection'), { target: { value: connectionId } });
    fireEvent.click(screen.getByLabelText(/Create Drive file/u));
    fireEvent.click(screen.getByRole('button', { name: 'Issue credential' }));
    expect(await screen.findAllByText('Containment constraint is required')).toHaveLength(2);

    fireEvent.click(screen.getByRole('button', { name: 'Issue credential' }));
    expect(await screen.findByText(/drive is not available on this connection/u)).toBeDefined();
    expect(screen.getAllByText('Grant operation provider is not in the connection provider set')).toHaveLength(2);
  });

  it('handles unavailable clipboard on insecure origins', async () => {
    window.history.replaceState(null, '', '/admin');
    Object.defineProperty(navigator, 'clipboard', { configurable: true, value: undefined });

    render(<App client={makeClient()} />);

    expect(await screen.findByRole('heading', { name: 'Credentials', level: 1 })).toBeDefined();
    await openIssueForm();
    fireEvent.change(screen.getByLabelText('Name'), { target: { value: 'new agent' } });
    fireEvent.change(screen.getByLabelText('Connection'), { target: { value: connectionId } });
    fireEvent.click(screen.getByLabelText(/List labels/u));
    fireEvent.click(screen.getByRole('button', { name: 'Issue credential' }));
    expect(await screen.findByText(/This token will not be shown again\./u)).toBeDefined();
    fireEvent.click(screen.getByRole('button', { name: 'Copy' }));
    expect(await screen.findByText('Copy is unavailable over an insecure origin; select the token above manually.')).toBeDefined();
  });

  it('blocks auto credentials granting non-reversible operations with the reason at the mode field', async () => {
    window.history.replaceState(null, '', '/admin');

    render(<App client={makeClient()} />);

    expect(await screen.findByRole('heading', { name: 'Credentials', level: 1 })).toBeDefined();
    await openIssueForm();
    fireEvent.change(screen.getByLabelText('Name'), { target: { value: 'send agent' } });
    fireEvent.change(screen.getByLabelText('Connection'), { target: { value: connectionId } });
    fireEvent.change(screen.getByLabelText('Mode'), { target: { value: 'auto' } });
    fireEvent.click(screen.getByLabelText(/Send message/u));

    expect(screen.getByText('Send message cannot run without asking you first: the bridge could not undo it. Switch to Ask me first, or untick Send message.')).toBeDefined();
    expect(screen.getByLabelText('Mode').getAttribute('aria-invalid')).toBe('true');
    expect(screen.getAllByText('Cannot be undone', { selector: '.risk-tag.danger' }).filter((tag) => tag.closest('.offending') !== null).map((tag) => tag.closest('label')?.textContent)).toEqual([
      'Send messageCannot be undone · Needs Ask me first',
    ]);
    expect(document.querySelector('.mode-block')).toBeNull();
    expect(screen.getByRole('button', { name: 'Issue credential' }).hasAttribute('disabled')).toBe(false);
    expect(screen.getAllByRole('button', { name: 'Switch to Ask me first' })).toHaveLength(1);
    fireEvent.click(screen.getByRole('button', { name: 'Switch to Ask me first' }));
    expect(screen.getByLabelText('Mode')).toHaveProperty('value', 'approval');
    expect(screen.queryByText(/cannot run without asking/u)).toBeNull();
    fireEvent.click(screen.getByLabelText(/Send message/u));
    fireEvent.click(screen.getByRole('button', { name: 'Issue credential' }));
    expect(screen.getByText('Choose at least one operation.')).toBeDefined();
    expect(document.activeElement).toBe(screen.getAllByRole('checkbox')[0]);
  });

  it('marks every missing field when the owner issues too early and focuses the first one, and warns about a name already in use', async () => {
    window.history.replaceState(null, '', '/admin');

    render(<App client={makeClient()} />);

    expect(await screen.findByRole('heading', { name: 'Credentials', level: 1 })).toBeDefined();
    await openIssueForm();
    fireEvent.click(screen.getByRole('button', { name: 'Issue credential' }));
    expect(screen.getByText('Credential name is required.').getAttribute('role')).toBe('alert');
    expect(screen.getByLabelText('Name').getAttribute('aria-invalid')).toBe('true');
    expect(screen.getByText('Choose a connection.')).toBeDefined();
    expect(screen.getByText('Choose at least one operation.')).toBeDefined();
    expect(document.activeElement).toBe(screen.getByLabelText('Name'));
    fireEvent.change(screen.getByLabelText('Name'), { target: { value: ' Triage Agent ' } });
    expect(screen.getByText(/^An active credential is already called Triage Agent\./u)).toBeDefined();
    fireEvent.click(screen.getByLabelText(/List messages/u));
    const entry = screen.getByLabelText(/List messages/u).closest('.operation-entry');
    expect(entry?.querySelector('.constraint-editor')).not.toBeNull();
  });
  it('renders admin empty states and no-constraint operation selections', async () => {
    window.history.replaceState(null, '', '/admin');

    render(
      <App
        client={makeClient({
          credentialsList: () => Promise.resolve(ok([])),
          connectionsList: () => Promise.resolve(ok([])),
          ownerSessionsList: () => Promise.resolve(ok({ sessions: [] })),
        })}
      />,
    );

    expect(await screen.findByText('No credentials yet. Issue the first one.')).toBeDefined();
    expect(screen.getAllByText(/No Google account connected\. Run/u)).toHaveLength(1);
    expect(screen.getByRole('link', { name: 'Google connections' }).getAttribute('href')).toBe('#google-connections');
    expect(screen.getByText('No browser sessions are active.')).toBeDefined();
    expect(screen.queryByRole('button', { name: 'Close' })).toBeNull();
    expect(screen.queryByText('Credential name is required.')).toBeNull();
    fireEvent.change(screen.getByLabelText('Name'), { target: { value: 'labels reader' } });
    fireEvent.click(screen.getByLabelText(/List labels/u));
    expect(screen.getByText('This operation has no constrainable paths.')).toBeDefined();
    fireEvent.click(screen.getByRole('button', { name: 'Issue credential' }));
    expect(screen.getByText('Choose a connection.')).toBeDefined();
  });
  it('surfaces admin load and action errors', async () => {
    window.history.replaceState(null, '', '/admin');
    const { unmount } = render(
      <App client={makeClient({ credentialsList: () => Promise.resolve(err({ code: 'internal', message: 'credentials down' })) })} />,
    );

    expect(await screen.findByText('credentials down')).toBeDefined();
    unmount();

    window.history.replaceState(null, '', '/admin');
    const second = render(
      <App client={makeClient({ connectionsList: () => Promise.resolve(err({ code: 'internal', message: 'connections down' })) })} />,
    );
    expect(await screen.findByText('connections down')).toBeDefined();
    second.unmount();

    window.history.replaceState(null, '', '/admin');
    const third = render(
      <App client={makeClient({ operationsCatalog: () => Promise.resolve(err({ code: 'internal', message: 'catalog down' })) })} />,
    );
    expect(await screen.findByText('catalog down')).toBeDefined();
    third.unmount();

    window.history.replaceState(null, '', '/admin');
    render(
      <App
        client={makeClient({
          credentialIssue: () => Promise.resolve(err({ code: 'validation', message: 'bad grant' })),
          credentialRevoke: () => Promise.resolve(err({ code: 'not_found', message: 'missing credential' })),
        })}
      />,
    );
    expect(await screen.findByRole('heading', { name: 'Credentials', level: 1 })).toBeDefined();
    await openIssueForm();
    fireEvent.change(screen.getByLabelText('Name'), { target: { value: 'bad agent' } });
    fireEvent.change(screen.getByLabelText('Connection'), { target: { value: connectionId } });
    fireEvent.click(screen.getByLabelText(/List labels/u));
    fireEvent.click(screen.getByRole('button', { name: 'Issue credential' }));
    expect(await screen.findByText('bad grant')).toBeDefined();

    fireEvent.click(screen.getByRole('button', { name: 'Revoke' }));
    fireEvent.click(screen.getByRole('button', { name: 'Confirm revoke' }));
    expect(await screen.findByText('missing credential')).toBeDefined();
  });

  it('summarizes, marks and confirms large batch approvals', async () => {
    window.history.replaceState(null, '', `/projects/${projectId}`);
    const operations = Array.from({ length: 60 }, (_value, index) =>
      operationRecord(`00000000-0000-4000-8000-${String(index + 1).padStart(12, '0')}`, {
        block: {
          kind: 'group',
          blocks: [
            { kind: 'diff', label: 'Labels', adding: [index % 2 === 0 ? 'X' : 'Y'], removing: [] },
            { kind: 'text', label: 'To', value: index < 3 ? 'carol@example.com' : 'dave@example.com, erin@example.com' },
          ],
        },
        untrusted: [],
      }),
    );
    const large = projectDetail({ operations });
    const approve = vi.fn<ApprovalApi['projectApprove']>(() => Promise.resolve(ok({ ...large, executorEnqueued: true })));

    render(<App client={makeClient({ projectGet: () => Promise.resolve(ok(large)), projectApprove: approve })} />);

    expect(await screen.findByRole('button', { name: 'Approve all 60' })).toBeDefined();
    const summary = screen.getByRole('region', { name: 'What approving does' });
    expect(summary.textContent).toContain('Send message · 60 items');
    expect(summary.textContent).toContain('30× Add label X');
    expect(summary.textContent).toContain('30× Add label Y');
    expect(summary.textContent).toContain('3× To carol@example.com');
    expect(summary.textContent).toContain('57× To erin@example.com');
    expect(summary.textContent).toContain('60 items cannot be undone: sends an email to alice@example.com.');
    const disclosures = () => screen.getAllByRole('button', { name: /^(Show|Hide) change$/u });
    const collapsedCount = () => disclosures().filter((button) => button.getAttribute('aria-expanded') === 'false').length;
    expect(disclosures()).toHaveLength(60);
    expect(screen.getAllByRole('button', { name: 'Hide change' })).toHaveLength(2);
    expect(collapsedCount()).toBe(58);
    expect(
      screen.getAllByRole('heading', { level: 3, name: /^Add label [XY] 30 items$/u }).map((heading) => heading.closest('.change-kind')?.querySelector('.disclosure-toggle')?.textContent),
    ).toEqual(['Hide change', 'Hide change']);
    expect(disclosures().every((button) => button.closest('.item-side') !== null)).toBe(true);
    expect(screen.getAllByRole('heading', { level: 3, name: /^Add label [XY] 30 items$/u })).toHaveLength(2);
    const firstShow = screen.getAllByRole('button', { name: 'Show change' })[0];
    if (firstShow === undefined) throw new Error('no collapsed item');
    fireEvent.click(firstShow);
    expect(collapsedCount()).toBe(57);
    fireEvent.click(firstShow);
    fireEvent.click(screen.getAllByRole('button', { name: 'Hide change' })[0] ?? firstShow);
    expect(collapsedCount()).toBe(59);
    fireEvent.click(screen.getAllByRole('checkbox', { name: 'Reject item' })[0] ?? screen.getByRole('checkbox', { name: 'Reject item' }));
    expect(screen.getByRole('button', { name: 'Approve 59 · reject 1' })).toBeDefined();
    for (const group of screen.getAllByRole('checkbox', { name: 'Reject these 30' })) fireEvent.click(group);
    expect(screen.getAllByRole('checkbox', { name: 'Reject these 30' }).every((box) => box instanceof HTMLInputElement && box.checked)).toBe(true);
    expect(screen.getByRole('button', { name: 'Reject all 60' })).toBeDefined();
    expect(screen.getByRole('region', { name: 'What approving does' }).textContent).not.toContain('cannot be undone');
    expect(screen.getByRole('region', { name: 'What approving does' }).textContent).toContain('Nothing will run.');
    expect(screen.getByRole('region', { name: 'What approving does' }).querySelector('.summary-line.muted')?.textContent).toBe(
      'Will be rejected (60): Add label X; Add label Y; Add label X; and 57 more',
    );
    fireEvent.click(screen.getByRole('button', { name: 'Clear marks' }));
    expect(screen.getByRole('button', { name: 'Approve all 60' })).toBeDefined();

    expect(screen.getByRole('region', { name: 'Approval actions' }).className).toBe('approval-bar');
    fireEvent.click(screen.getByRole('button', { name: 'Approve all 60' }));
    expect(screen.getByRole('region', { name: 'Approval actions' }).className).toBe('approval-bar approval-bar--armed');
    const armedButtons = within(screen.getByRole('region', { name: 'Approval actions' })).getAllByRole('button');
    expect(armedButtons.map((button) => button.textContent)).toEqual(['Cancel', 'Confirm: approve all 60']);
    expect(document.activeElement).toBe(screen.getByRole('button', { name: 'Cancel' }));
    expect(screen.getByRole('region', { name: 'Confirm these changes: 60 items make a change' }).textContent).toContain('30× Add label X');
    expect(screen.queryByText(/Review the change summary below/u)).toBeNull();
    expect(approve).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
    expect(screen.getByRole('region', { name: 'What approving does' })).toBeDefined();
    expect(document.activeElement).toBe(screen.getByRole('button', { name: 'Approve all 60' }));
    fireEvent.click(screen.getByRole('button', { name: 'Approve all 60' }));
    fireEvent.click(screen.getAllByRole('checkbox', { name: 'Reject item' })[1] ?? screen.getByRole('checkbox', { name: 'Reject item' }));
    expect(screen.queryByRole('button', { name: /^Confirm:/u })).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: 'Clear marks' }));
    const clock = vi.spyOn(Date, 'now').mockReturnValue(1_000_000);
    try {
      fireEvent.click(screen.getByRole('button', { name: 'Approve all 60' }));
      fireEvent.click(screen.getByRole('button', { name: 'Confirm: approve all 60' }));
      expect(approve).not.toHaveBeenCalled();
      clock.mockReturnValue(1_000_450);
      fireEvent.click(screen.getByRole('button', { name: 'Confirm: approve all 60' }));
    } finally {
      clock.mockRestore();
    }
    expect(await screen.findByText('Approval submitted')).toBeDefined();
    expect(approve).toHaveBeenCalledOnce();
  }, 15_000);
  it('approves without rejections and folds read items into one line', async () => {
    window.history.replaceState(null, '', `/projects/${projectId}`);
    const writeId = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';
    const failedId = 'cccccccc-cccc-4ccc-8ccc-cccccccccccc';
    const approved = vi.fn<ApprovalApi['projectApprove']>(() => Promise.resolve(ok({ ...detail, executorEnqueued: true })));
    const mixed = projectDetail({
      operations: [
        operationRecord(writeId, {
          block: { kind: 'diff', label: 'Labels', adding: ['X'], removing: ['UNREAD'] },
          untrusted: [],
        }),
        operationRecord(
          failedId,
          {
            block: { kind: 'count', label: 'Messages', value: 4 },
            untrusted: [],
          },
          {
            kind: 'read',
            sequence: null,
            status: 'failed',
            error: { code: 'provider_error', message: 'Read failed' },
          },
        ),
      ],
    });

    render(<App client={makeClient({ projectGet: () => Promise.resolve(ok(mixed)), projectApprove: approved })} />);

    expect(await screen.findByRole('heading', { name: 'Add label X and mark as read', level: 1 })).toBeDefined();
    expect(screen.getByText('The bridge read 1 item before making the change; nothing to undo.')).toBeDefined();
    expect(screen.queryByRole('checkbox', { name: 'Reject item' })).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: 'Approve' }));
    expect(await screen.findByText('Approval submitted')).toBeDefined();
    expect(approved).toHaveBeenCalledWith(projectId, {
      expectedProjectHash: 'abc123',
      expectedItems: [{ operationRecordId: writeId, preStateHash: null }],
    });
  });
  it('keeps calls that ran under an auto credential off every project filter and points to the call log', async () => {
    const autoCalls = [1, 2, 3].map((index) => ({
      ...autoCallProject(index, '2026-09-24T09:00:00.000Z'),
      name: `ztab call fleet/home-assistant ${String(index)}`,
    }));
    const approvalCall = {
      ...project,
      id: '77777777-7777-4777-8777-000000000001',
      name: 'call waiting for the owner',
      boundExecutionMode: 'approval',
      secretCall: { pool: 'fleet', secret: 'home-assistant', method: 'POST', host: 'ha.example.com', path: '/api/services', upstreamStatus: null },
    } satisfies ProjectsListOutput[number];
    render(<App client={makeClient({ projectsList: () => Promise.resolve(ok([{ ...project, secretCall: null }, approvalCall, ...autoCalls])) })} />);

    expect(await screen.findByRole('heading', { name: 'Waiting for your decision' })).toBeDefined();
    expect(screen.getByText('approval batch')).toBeDefined();
    expect(screen.getByText('call waiting for the owner')).toBeDefined();
    expect(screen.queryByText(/ztab call fleet\/home-assistant/u)).toBeNull();
    expect(screen.getByText(/3 calls ran on their own without asking you/u)).toBeDefined();
    const callRow = screen.getByText('call waiting for the owner').closest('a');
    expect(callRow?.querySelector('.row-title strong')?.textContent).toBe('POST ha.example.com/api/services');
    expect(callRow?.querySelector('.row-summary')?.textContent).toBe('triage agent · home-assistant · call waiting for the owner');
    expect(screen.getByText('call waiting for the owner').getAttribute('data-untrusted')).toBe('true');

    fireEvent.click(screen.getByRole('button', { name: 'Show all statuses' }));
    fireEvent.click(screen.getByRole('link', { name: /^Done/u }));
    expect(await screen.findByText('No requests with this status.')).toBeDefined();
    expect(screen.queryByText(/calls ran on their own/u)).toBeNull();
    fireEvent.click(screen.getByRole('link', { name: /^All/u }));
    expect(await screen.findByRole('heading', { name: 'All requests' })).toBeDefined();
    expect(screen.queryByText(/ztab call fleet\/home-assistant/u)).toBeNull();

    fireEvent.click(screen.getByRole('link', { name: 'call log' }));
    expect(await screen.findByRole('heading', { name: 'Call log', level: 1 })).toBeDefined();
    expect(window.location.pathname).toBe('/calls');
  });

  it('heads a one-call request that keeps the CLI default name with the call itself and the agent path marked', async () => {
    const defaultNamed = {
      ...project,
      id: '77777777-7777-4777-8777-000000000002',
      name: 'ztab call personal-apis/todoist',
      boundExecutionMode: 'approval',
      secretCall: { pool: 'personal-apis', secret: 'todoist', method: 'GET', host: 'api.todoist.test', path: '/rest/v2/tasks', upstreamStatus: null },
    } satisfies ProjectsListOutput[number];
    render(<App client={makeClient({ projectsList: () => Promise.resolve(ok([defaultNamed])) })} />);

    expect(await screen.findByRole('heading', { name: 'Waiting for your decision' })).toBeDefined();
    const row = screen.getByText('/rest/v2/tasks').closest('a');
    expect(row?.querySelector('strong')?.textContent).toBe('GET api.todoist.test/rest/v2/tasks');
    expect(screen.getByText('/rest/v2/tasks').getAttribute('data-untrusted')).toBe('true');
    expect(row?.textContent).not.toContain('by agent');
    expect(row?.querySelector('.row-summary')?.textContent).toBe('triage agent · todoist');
    expect(screen.queryByText('ztab call personal-apis/todoist')).toBeNull();
  });

  it('marks only changes that cannot be undone, counts them in a mixed batch and lists those requests first', async () => {
    const httpChange = { operationId: 'http.call', provider: 'http', title: 'HTTP call', count: 1, reversible: false };
    const readCall = {
      ...project,
      id: '77777777-7777-4777-8777-000000000010',
      name: 'ztab call personal-apis/todoist',
      boundExecutionMode: 'approval',
      changes: [httpChange],
      secretCall: { pool: 'personal-apis', secret: 'todoist', method: 'GET', host: 'api.todoist.test', path: '/rest/v2/tasks', upstreamStatus: null },
    } satisfies ProjectsListOutput[number];
    const labels = {
      ...project,
      id: '77777777-7777-4777-8777-000000000011',
      name: 'label invoices',
      secretCall: null,
      changes: [{ operationId: 'gmail.messages.modify', provider: 'gmail', title: 'Modify message labels', count: 2, reversible: true }],
    } satisfies ProjectsListOutput[number];
    const mixed = {
      ...labels,
      id: '77777777-7777-4777-8777-000000000012',
      name: 'weekly clean-up',
      changes: [
        { operationId: 'gmail.messages.modify', provider: 'gmail', title: 'Modify message labels', count: 4, reversible: true },
        { operationId: 'gmail.messages.send', provider: 'gmail', title: 'Send message', count: 1, reversible: false },
      ],
    } satisfies ProjectsListOutput[number];
    const writeCall = {
      ...readCall,
      id: '77777777-7777-4777-8777-000000000013',
      secretCall: { ...readCall.secretCall, method: 'POST' },
    } satisfies ProjectsListOutput[number];
    render(<App client={makeClient({ projectsList: () => Promise.resolve(ok([readCall, labels, mixed, writeCall])) })} />);

    expect(await screen.findByRole('heading', { name: 'Waiting for your decision' })).toBeDefined();
    const summaries = [...document.querySelectorAll('.project-row .row-summary')].map((summary) => summary.textContent);
    expect(summaries).toEqual([
      'Cannot be undone · triage agent · todoist',
      '1 of 5 cannot be undone · Gmail · 5 changes: Modify message labels, Send message · triage agent',
      'Cannot be undone · triage agent · todoist',
      'Gmail · Modify message labels · 2 changes · can be undone · triage agent',
    ]);
    expect([...document.querySelectorAll('.project-row .row-irreversible')].map((marker) => marker.textContent)).toEqual(['Cannot be undone', '1 of 5 cannot be undone', 'Cannot be undone']);
    expect(document.body.textContent).not.toContain('read request');
    expect(screen.queryByLabelText('Status')).toBeNull();

    fireEvent.click(screen.getByRole('link', { name: /^All/u }));
    expect(await screen.findByRole('heading', { name: 'All requests' })).toBeDefined();
    expect([...document.querySelectorAll('.project-row .row-summary')].map((summary) => summary.textContent)).toEqual([
      'Cannot be undone · triage agent · todoist',
      'Gmail · Modify message labels · 2 changes · can be undone · triage agent',
      '1 of 5 cannot be undone · Gmail · 5 changes: Modify message labels, Send message · triage agent',
      'Cannot be undone · triage agent · todoist',
    ]);
    expect(screen.getByLabelText('Status')).toBeDefined();
  });

  it('groups a hundred auto calls by secret and credential into one line and opens each call in full', async () => {
    const haCalls = Array.from({ length: 100 }, (_value, index) =>
      autoCallProject(index, `2026-09-24T${String(8 + Math.floor(index / 60)).padStart(2, '0')}:${String(index % 60).padStart(2, '0')}:00.000Z`),
    );
    const failedCall = {
      ...autoCallProject(200, '2026-09-24T07:00:00.000Z'),
      credentialId: otherCredentialId,
      status: 'failed',
      secretCall: { pool: 'personal-apis', secret: 'todoist', method: 'GET', host: 'api.todoist.com', path: '/rest/v2/tasks', upstreamStatus: null },
    } satisfies ProjectsListOutput[number];
    const refusedCall = { ...autoCallProject(300, '2026-09-24T06:00:00.000Z'), secretCall: { pool: 'fleet', secret: 'home-assistant', method: 'GET', host: 'ha.example.com', path: '/api/secret', upstreamStatus: 401 } } satisfies ProjectsListOutput[number];
    const newest = haCalls[99];
    if (newest === undefined) throw new Error('expected a call');
    const callInput = { pool: 'fleet', secret: 'home-assistant', method: 'GET', host: 'ha.example.com', path: '/api/states', query: [['a', '1']], headers: { accept: 'application/json' } };
    const callResult = {
      request: { method: 'GET', url: 'https://ha.example.com/api/states?a=1', headers: { authorization: '[ztab-secret:fleet/home-assistant]', accept: 'application/json' } },
      response: { status: 200, headers: { 'content-type': 'application/json' }, body: { encoding: 'json', value: { state: 'on' } }, bodyOmitted: null, scrubbed: 0 },
      egress: { durationMs: 12 },
    };
    const projectGet = vi.fn<ApprovalApi['projectGet']>((id) =>
      Promise.resolve(
        ok(
          id === failedCall.id
            ? {
                project: { ...project, id, status: 'failed', boundExecutionMode: 'auto', note: null },
                operations: [
                  {
                    ...operation,
                    projectId: id,
                    operationId: 'http.request',
                    input: { pool: 'personal-apis', secret: 'todoist', method: 'GET', host: 'api.todoist.com', path: '/rest/v2/tasks' },
                    status: 'failed',
                    preview: null,
                    error: { code: 'provider_error', message: 'Could not connect to the host', details: { requestSent: false } },
                  },
                ],
              }
            : {
                project: { ...project, id, name: 'ztab call fleet/home-assistant', status: 'executed', boundExecutionMode: 'auto' },
                operations: [{ ...operation, projectId: id, operationId: 'http.request', input: callInput, status: 'executed', preview: null, result: callResult, preStateHash: 'c'.repeat(64) }],
              },
        ),
      ),
    );
    window.history.replaceState(null, '', '/calls');
    render(
      <App
        client={makeClient({
          projectsList: () => Promise.resolve(ok([{ ...project, secretCall: null }, ...haCalls, failedCall, refusedCall])),
          credentialsList: () => Promise.resolve(ok([{ ...credential, name: 'home agent' }, { ...credential, id: otherCredentialId, name: 'todo agent' }])),
          operationsCatalog: () => Promise.resolve(ok([...catalog, httpRequestCatalogItem])),
          projectGet,
        })}
      />,
    );

    expect(await screen.findByRole('heading', { name: 'Call log', level: 1 })).toBeDefined();
    expect(await screen.findByText('102 calls')).toBeDefined();
    expect(screen.getByRole('link', { name: 'Call log' }).classList.contains('active')).toBe(true);
    const groups = screen.getAllByRole('article');
    expect(groups.map((group) => group.getAttribute('aria-label'))).toEqual(['fleet/home-assistant by home agent', 'personal-apis/todoist by todo agent']);
    const [home, todo] = groups;
    if (home === undefined || todo === undefined) throw new Error('expected two groups');
    expect(within(home).getAllByRole('listitem').map((item) => item.textContent)).toEqual(['100 ok', '1 refused by host · HTTP 401']);
    const rows = (group: HTMLElement) => [...group.querySelectorAll<HTMLElement>('.call-row')];
    expect(within(home).queryByText(/^The host did not accept the secret/u)).toBeNull();
    expect(await within(todo).findByText('The bridge could not reach api.todoist.com. Check that the host is up.')).toBeDefined();
    expect(within(todo).getByText(/^The bridge could not reach/u).parentElement?.className).toBe('call-outcome-line');
    expect(await within(todo).findByText('1 failed · could not connect to api.todoist.com')).toBeDefined();
    expect(within(home).getByText(/ago$/u).getAttribute('title')).toBe(new Date(newest.finishedAt ?? '').toLocaleString(undefined, { year: 'numeric', month: 'numeric', day: 'numeric', hour: 'numeric', minute: '2-digit' }));
    expect(screen.queryByText('approval batch')).toBeNull();
    expect(screen.queryByText(/ztab call/u)).toBeNull();
    expect(rows(home)).toHaveLength(0);
    expect(within(home).getByText(/^by home agent · to ha\.example\.com · last call/u)).toBeDefined();
    fireEvent.click(within(home).getByRole('button', { name: 'Show calls (101)' }));
    expect(rows(home)).toHaveLength(1);
    expect(within(home).getByLabelText('Only problems')).toHaveProperty('checked', true);
    expect(within(home).queryAllByRole('button', { name: 'Hide calls' })).toHaveLength(1);
    fireEvent.click(within(home).getByLabelText('Only problems'));
    expect(rows(home)).toHaveLength(20);
    expect(rows(home)[0]?.querySelector('.call-code')?.textContent).toBe('');
    expect(rows(home)[0]?.children).toHaveLength(5);
    expect(rows(home)[0]?.querySelector('.call-chevron')?.getAttribute('aria-hidden')).toBe('true');
    expect(rows(home)[0]?.querySelector('.call-target')?.textContent).toBe('GET');
    expect(within(home).getByText(/^Showing 20 of 101/u)).toBeDefined();
    fireEvent.click(within(home).getByRole('button', { name: 'Show 20 more' }));
    expect(rows(home)).toHaveLength(40);
    expect(Object.fromEntries(new URLSearchParams(window.location.search))).toEqual({ open: `fleet/home-assistant ${credentialId}`, shown: '40', calls: 'all' });
    expect(within(home).getAllByRole('button', { name: 'Hide calls' }).map((button) => button.className)).toEqual(['link-button call-toggle', 'link-button call-toggle tools-end']);
    expect(rows(home)[0]?.className).toBe('call-row call-row--method-only');
    expect(within(todo).getByRole('button', { name: 'Show the call' })).toBeDefined();
    const [firstPath] = within(home).getAllByText('/api/states');
    expect(firstPath?.getAttribute('data-untrusted')).toBe('true');
    expect(firstPath?.querySelectorAll('wbr')).toHaveLength(2);

    fireEvent.click(rows(home)[0] ?? home);
    expect(await screen.findByRole('heading', { name: 'Succeeded · HTTP 200', level: 1 })).toBeDefined();
    expect(window.location.pathname).toBe(`/calls/${newest.id}`);
    expect(screen.getByRole('link', { name: 'Call log' }).getAttribute('aria-current')).toBe('page');
    expect(screen.getByText('Call')).toBeDefined();
    expect(screen.queryByText(/The bridge sent/u)).toBeNull();
    expect(screen.getByText('When').nextElementSibling?.textContent).toMatch(/^[A-Z][a-z]+day, .+ at \d{1,2}:\d{2}/u);
    const written = screen.getByRole('group', { name: 'Untrusted agent text' });
    expect(written.textContent).toContain('a=1');
    expect(written.textContent).toContain('accept: application/json');
    expect(written.textContent).not.toContain('[ztab-secret:fleet/home-assistant]');
    expect(written.textContent).toContain('Asked by the agent (not verified)');
    expect(written.textContent).not.toContain('URL as sent');
    const sent = screen.getByRole('group', { name: 'Sent by the bridge' });
    expect(sent.className).toBe('bridge-sent');
    expect(sent.textContent).toContain('Headers as sent, secret masked');
    expect(sent.textContent).toContain('GET https://ha.example.com/api/states?a=1');
    expect(sent.textContent).toContain('[ztab-secret:fleet/home-assistant]');
    expect([...sent.querySelectorAll('[data-untrusted="true"]')].map((mark) => mark.textContent)).toEqual(['/api/states?a=1', 'application/json']);
    expect(screen.getByRole('group', { name: 'Response from the host' }).textContent).toContain('"state": "on"');
    expect(screen.getByText('Took').nextElementSibling?.textContent).toBe('12 ms');
    expect(screen.queryByText('Status')).toBeNull();
    expect(screen.getByRole('link', { name: 'fleet/home-assistant' }).getAttribute('href')).toBe('/secrets');
    expect(screen.queryByText('Path')).toBeNull();
    expect(screen.getByText('c'.repeat(64)).closest('details')?.open).toBe(false);
    expect(screen.queryByRole('region', { name: 'Approval actions' })).toBeNull();
    expect(screen.queryByText(/project/iu)).toBeNull();
    const note = screen.getByRole('region', { name: 'Untrusted project note' });
    expect(note.textContent).toBe('Note from the agent (not verified)<strong>agent note</strong>');
    expect(note.querySelector('strong')).toBeNull();
    expect(projectGet).toHaveBeenCalledWith(newest.id, expect.anything());
    fireEvent.click(screen.getByRole('button', { name: 'Back to call log' }));
    expect(await screen.findByRole('heading', { name: 'Call log', level: 1 })).toBeDefined();
    const restoredHome = await screen.findByRole('article', { name: 'fleet/home-assistant by home agent' });
    await waitFor(() => {
      expect(rows(restoredHome)).toHaveLength(40);
    });
    expect(within(restoredHome).getByLabelText('Only problems')).toHaveProperty('checked', false);
    expect(document.activeElement?.id).toBe(`call-row-${newest.id}`);

    const todoGroup = await screen.findByRole('article', { name: 'personal-apis/todoist by todo agent' });
    fireEvent.click(within(todoGroup).getByRole('button', { name: 'Show the call' }));
    fireEvent.click(within(todoGroup).getByRole('link'));
    expect(await screen.findByRole('heading', { name: 'Failed', level: 1 })).toBeDefined();
    expect(screen.getByText('Could not connect to the host. The request never left the bridge, so nothing reached the host.')).toBeDefined();
    expect(screen.getByText('The bridge could not reach api.todoist.com. Check that the host is up.')).toBeDefined();
    expect(screen.queryByRole('region', { name: 'Untrusted project note' })).toBeNull();
    expect(screen.queryByText(/The agent asked for/u)).toBeNull();
    expect(screen.getByRole('heading', { name: 'Request', level: 2 })).toBeDefined();
  });

  it('counts a call that is still running as running, not failed, and reads no failure cause for it', async () => {
    const running = {
      ...autoCallProject(2, '2026-09-24T08:10:00.000Z'),
      status: 'executing',
      finishedAt: null,
      secretCall: { pool: 'fleet', secret: 'home-assistant', method: 'GET', host: 'ha.example.com', path: '/api/states', upstreamStatus: null },
    } satisfies ProjectsListOutput[number];
    const otherSecret = { ...autoCallProject(3, '2026-09-24T08:20:00.000Z'), secretCall: { pool: 'fleet', secret: 'todoist', method: 'GET', host: 'api.todoist.com', path: '/tasks', upstreamStatus: 200 } } satisfies ProjectsListOutput[number];
    const projectGet = vi.fn<ApprovalApi['projectGet']>((id) =>
      Promise.resolve(
        ok({
          project: { ...project, id, status: 'executing', boundExecutionMode: 'auto', note: null },
          operations: [{ ...operation, projectId: id, operationId: 'http.request', input: { pool: 'fleet', secret: 'home-assistant', method: 'GET', host: 'ha.example.com', path: '/api/states' }, status: 'executing', preview: null, result: null }],
        }),
      ),
    );
    window.history.replaceState(null, '', '/calls');
    render(<App client={makeClient({ projectsList: () => Promise.resolve(ok([autoCallProject(1, '2026-09-24T08:00:00.000Z'), running, otherSecret])), projectGet })} />);

    expect(await screen.findByText('3 calls')).toBeDefined();
    const groups = screen.getAllByRole('article');
    expect(groups.map((group) => group.getAttribute('aria-label'))).toEqual([`fleet/todoist by ${credential.name}`, `fleet/home-assistant by ${credential.name}`]);
    const home = groups[1] ?? document.body;
    expect(within(within(home).getByRole('list', { name: 'Outcomes' })).getAllByRole('listitem').map((item) => item.textContent)).toEqual(['1 ok', '1 running']);
    expect(projectGet).not.toHaveBeenCalled();
    fireEvent.click(within(home).getByRole('button', { name: 'Show calls (2)' }));
    expect(within(home).queryByLabelText('Only problems')).toBeNull();
    expect([...home.querySelectorAll('.call-row .call-code')].map((code) => code.textContent)).toEqual(['running', '']);
    fireEvent.click(home.querySelector('.call-row') ?? home);
    expect(await screen.findByRole('heading', { name: 'Still running', level: 1 })).toBeDefined();
  });

  it('bases the recovery line on the newest call of a group', async () => {
    const refusedAt = (index: number, at: string) => ({
      ...autoCallProject(index, at),
      secretCall: { pool: 'fleet', secret: 'home-assistant', method: 'GET', host: 'ha.example.com', path: '/api/states', upstreamStatus: 401 },
    });
    const recovered = [1, 2, 3, 4, 5, 6].map((index) => refusedAt(index, `2026-09-24T08:0${String(index)}:00.000Z`));
    const stillRefused = [7, 8].map((index) => ({ ...refusedAt(index, `2026-09-24T08:1${String(index)}:00.000Z`), credentialId: otherCredentialId }));
    window.history.replaceState(null, '', '/calls');
    render(
      <App
        client={makeClient({
          projectsList: () => Promise.resolve(ok([...recovered, autoCallProject(9, '2026-09-24T08:30:00.000Z'), ...stillRefused])),
          credentialsList: () => Promise.resolve(ok([{ ...credential, name: 'home agent' }, { ...credential, id: otherCredentialId, name: 'todo agent' }])),
        })}
      />,
    );

    const fixed = await screen.findByRole('article', { name: 'fleet/home-assistant by home agent' });
    const failing = screen.getByRole('article', { name: 'fleet/home-assistant by todo agent' });
    expect(within(fixed).getAllByRole('listitem').map((item) => item.textContent)).toEqual(['1 ok', '6 refused by host · HTTP 401']);
    expect(fixed.querySelector('.recovery-line')).toBeNull();
    expect(failing.querySelector('.call-outcome-line > .recovery-line')?.textContent).toBe('The host did not accept the secret fleet/home-assistant. Replace it in Secrets →');
  });

  it('shows seconds only for calls that share their minute and hides Only problems when every call is fine', async () => {
    const sameMinute = [autoCallProject(1, '2026-09-24T08:00:05.000Z'), autoCallProject(2, '2026-09-24T08:00:40.000Z'), autoCallProject(3, '2026-09-24T08:05:00.000Z')];
    const projectsList = vi.fn<ApprovalApi['projectsList']>(() => Promise.resolve(ok(sameMinute)));
    window.history.replaceState(null, '', '/calls');
    render(<App client={makeClient({ projectsList, credentialsList: () => Promise.resolve(ok([{ ...credential, name: 'home agent' }])) })} />);
    const home = await screen.findByRole('article', { name: 'fleet/home-assistant by home agent' });
    expect(within(home).queryByLabelText('Only problems')).toBeNull();
    fireEvent.click(within(home).getByRole('button', { name: 'Show calls (3)' }));
    const times = [...home.querySelectorAll('.call-time')].map((time) => time.textContent);
    expect(times).toEqual([
      new Date('2026-09-24T08:05:00.000Z').toLocaleTimeString(undefined, { hour: 'numeric', minute: '2-digit' }),
      new Date('2026-09-24T08:00:40.000Z').toLocaleTimeString(undefined, { hour: 'numeric', minute: '2-digit', second: '2-digit' }),
      new Date('2026-09-24T08:00:05.000Z').toLocaleTimeString(undefined, { hour: 'numeric', minute: '2-digit', second: '2-digit' }),
    ]);
  });

  it('opens a decided auto call through the project route with the way back to the call log, and refuses a record that is no call', async () => {
    const id = '77777777-7777-4777-8777-000000000099';
    window.history.replaceState(null, '', `/projects/${id}`);
    const call = { ...operation, projectId: id, operationId: 'http.request', input: { pool: 'fleet', secret: 'nas', method: 'GET', host: 'nas.example.com', path: '/x' }, status: 'executed', preview: null } satisfies ProjectGetOutput['operations'][number];
    const { unmount } = render(
      <App
        client={makeClient({
          operationsCatalog: () => Promise.resolve(ok([...catalog, httpRequestCatalogItem])),
          projectGet: () => Promise.resolve(ok({ project: { ...project, id, status: 'executed', boundExecutionMode: 'auto' }, operations: [call] })),
        })}
      />,
    );
    fireEvent.click(await screen.findByRole('button', { name: 'Back to call log' }));
    expect(await screen.findByRole('heading', { name: 'Call log', level: 1 })).toBeDefined();
    unmount();

    window.history.replaceState(null, '', `/calls/${projectId}`);
    render(<App client={makeClient()} />);
    expect(await screen.findByText('This record is not a call.')).toBeDefined();
  });
  it('opens the record a usage row names, and leads back to the request for a call that went through approval', async () => {
    const id = '77777777-7777-4777-8777-000000000098';
    const callRecord = (recordId: string, host: string, sequence: number) =>
      ({
        ...operation,
        id: recordId,
        sequence,
        projectId: id,
        operationId: 'http.request',
        input: { pool: 'fleet', secret: 'nas', method: 'GET', host, path: '/x' },
        status: 'executed',
        preview: null,
      }) satisfies ProjectGetOutput['operations'][number];
    const first = callRecord('88888888-8888-4888-8888-000000000001', 'first.example.com', 1);
    const second = callRecord('88888888-8888-4888-8888-000000000002', 'second.example.com', 2);
    window.history.replaceState(null, '', `/calls/${id}?record=${second.id}`);
    render(
      <App
        client={makeClient({
          operationsCatalog: () => Promise.resolve(ok([...catalog, httpRequestCatalogItem])),
          projectGet: () => Promise.resolve(ok({ project: { ...project, id, status: 'executed', boundExecutionMode: 'approval' }, operations: [first, second] })),
        })}
      />,
    );

    expect(await screen.findByText('second.example.com', { exact: false, selector: '.call-target-line span' })).toBeDefined();
    expect(screen.queryByText(/first\.example\.com/u)).toBeNull();
    expect(screen.getByText('Operation record').nextElementSibling?.textContent).toBe(second.id);
    fireEvent.click(screen.getByRole('button', { name: 'Back to request' }));
    await waitFor(() => {
      expect(window.location.pathname).toBe(`/projects/${id}`);
    });
  });

  it('shows an empty call log and its loading failure inside the shell', async () => {
    window.history.replaceState(null, '', '/calls');
    const { unmount } = render(<App client={makeClient()} />);
    expect(await screen.findByText(/No agent has used a secret on its own yet\./u)).toBeDefined();
    expect(screen.queryByText(/\d+ calls?$/u)).toBeNull();
    fireEvent.click(screen.getByRole('link', { name: 'allow to run without approval' }));
    expect(await screen.findByRole('heading', { name: 'Credentials', level: 1 })).toBeDefined();
    unmount();

    window.history.replaceState(null, '', '/calls');

    render(<App client={makeClient({ projectsList: () => Promise.resolve(err({ code: 'internal', message: 'database down' })) })} />);
    expect(await screen.findByText('database down')).toBeDefined();
  });

  it('charges the failure-cause reads of the call log to the one item budget', async () => {
    window.history.replaceState(null, '', '/calls');
    const pendingIds = [1, 2, 3].map((index) => `55555555-5555-4555-8555-${String(index).padStart(12, '0')}`);
    const pendingRelease = (id: string): ReleasePublic => ({
      id,
      credential: { id: credentialId, name: 'node-exec' },
      profile: { id: '66666666-6666-4666-8666-666666666666', name: 'kube-test-1' },
      secret: { id: '77777777-7777-4777-8777-777777777777', pool: 'fleet-test', name: 'kube-agent' },
      profileConfigVersion: 1,
      status: 'pending',
      clientRef: null,
      claim: { freeArgs: [], hostname: 'device', cwd: '/', cliVersion: '0.1.0', subcommand: 'exec-credential' },
      peer: '127.0.0.1',
      bindingHash: 'd'.repeat(64),
      decidedBy: null,
      openedLease: false,
      createdAt: project.createdAt,
      decidedAt: null,
      collectableUntil: null,
      collectedAt: null,
      expiresAt: project.expiresAt,
      secretVersion: null,
      refusal: null,
      report: null,
    });
    const secrets = Array.from({ length: 10 }, (_, index) => `secret-${String(index).padStart(2, '0')}`);
    const projectsList = vi.fn<ApprovalApi['projectsList']>(() => Promise.resolve(ok(secrets.map((secret, index) => unreachableCall(index + 1, secret)))));
    const projectGet = vi.fn<ApprovalApi['projectGet']>((id) => Promise.resolve(ok(unreachableDetail(id))));
    const releasesList = vi.fn<ApprovalApi['releasesList']>((input) => Promise.resolve(ok(input?.status === 'pending' ? pendingIds.map(pendingRelease) : [])));
    const releaseGet = vi.fn<ApprovalApi['releaseGet']>(() => Promise.resolve(err(unexpectedCall)));
    render(<App client={makeClient({ projectsList, projectGet, releasesList, releaseGet })} />);

    expect(await screen.findByText('10 calls')).toBeDefined();
    await waitFor(() => {
      expect(projectGet.mock.calls.length + releaseGet.mock.calls.length).toBe(LIVE_ITEM_READS_PER_MINUTE);
    });
    await waitFor(() => {
      expect(screen.getAllByText('1 failed · could not connect to ha.example.com')).toHaveLength(projectGet.mock.calls.length);
    });
    const bare = screen.getAllByRole('article').filter((article) => within(article).queryByText('1 failed') !== null);
    expect(bare).toHaveLength(secrets.length - projectGet.mock.calls.length);
    const [unread] = bare;
    if (unread === undefined) throw new Error('expected a group past the budget');
    const before = projectGet.mock.calls.length;
    fireEvent.click(within(unread).getByRole('button', { name: 'Show the call' }));
    await act(async () => {
      await Promise.resolve();
    });
    expect(projectGet.mock.calls.length).toBe(before);
    expect(within(unread).getByText('1 failed')).toBeDefined();
  });

  it('navigates through page links and responds to history changes', async () => {
    window.history.replaceState(null, '', `/projects/${projectId}`);
    render(<App client={makeClient()} />);

    expect(await screen.findByText('approval batch')).toBeDefined();
    fireEvent.click(screen.getByRole('button', { name: 'Back to requests' }));
    expect(await screen.findByRole('heading', { name: 'Waiting for your decision' })).toBeDefined();
    fireEvent.click(screen.getByRole('link', { name: 'Credentials' }));
    expect(await screen.findByRole('heading', { name: 'Credentials', level: 1 })).toBeDefined();
    fireEvent.click(screen.getByRole('link', { name: 'Zero Trust AI Bridge' }));
    expect(await screen.findByRole('heading', { name: 'Waiting for your decision' })).toBeDefined();

    window.history.pushState(null, '', `/projects/${projectId}`);
    window.dispatchEvent(new PopStateEvent('popstate'));
    expect(await screen.findByText('approval batch')).toBeDefined();
  });

  it('opens the Release tab of the secret a Secrets link names and ignores a malformed one', async () => {
    Object.defineProperty(HTMLElement.prototype, 'scrollIntoView', { configurable: true, value: vi.fn() });
    const secretId = '77777777-7777-4777-8777-777777777777';
    const listed: SecretPublic = {
      id: secretId,
      pool: 'fleet-test',
      name: 'kube-agent',
      description: '',
      placement: { kind: 'header', name: 'Authorization', scheme: 'bearer' },
      hosts: [{ host: 'kube.example.com', scheme: 'https' }],
      extraRequestHeaders: [],
      approvalPolicy: 'batch',
      rateLimit: { callsPerMinute: 60, callsPerDay: 2000 },
      graceSeconds: 0,
      configVersion: 1,
      currentVersion: 1,
      releaseMode: 'lease',
      versions: [],
      createdAt: project.createdAt,
      updatedAt: project.createdAt,
      lastUsedAt: null,
      revokedAt: null,
    };
    window.history.replaceState(null, '', `/secrets?release=${secretId}`);
    const { unmount } = render(<App client={makeClient({ secretsList: () => Promise.resolve(ok([listed])) })} />);

    const card = await screen.findByRole('article', { name: 'fleet-test/kube-agent' });
    expect(within(card).getByRole('tab', { name: 'Devices' }).getAttribute('aria-selected')).toBe('true');
    unmount();
    window.history.replaceState(null, '', '/secrets?release=not-an-id');
    render(<App client={makeClient({ secretsList: () => Promise.resolve(ok([listed])) })} />);
    const closed = await screen.findByRole('article', { name: 'fleet-test/kube-agent' });
    expect(within(closed).queryByRole('tab', { name: 'Devices' })).toBeNull();
    Reflect.deleteProperty(HTMLElement.prototype, 'scrollIntoView');
  });
});

describe('App under a base path', () => {
  beforeEach(() => {
    vi.stubEnv('BASE_URL', '/ztab/');
  });

  afterEach(() => {
    vi.unstubAllEnvs();
  });

  it('opens a project deep link and keeps every link and history entry inside the base path', async () => {
    window.history.replaceState(null, '', `/ztab/projects/${projectId}`);

    render(<App client={makeClient()} />);

    expect(await screen.findByText('approval batch')).toBeDefined();
    expect(screen.getByRole('link', { name: 'Zero Trust AI Bridge' }).getAttribute('href')).toBe('/ztab/projects');
    expect(screen.getByRole('link', { name: 'Credentials' }).getAttribute('href')).toBe('/ztab/admin');
    expect(screen.getByRole('link', { name: 'Secrets' }).getAttribute('href')).toBe('/ztab/secrets');
    expect(screen.getByRole('link', { name: /^Signed in/u }).getAttribute('href')).toBe('/ztab/admin#sessions');

    fireEvent.click(screen.getByRole('button', { name: 'Back to requests' }));

    expect(await screen.findByRole('heading', { name: 'Waiting for your decision' })).toBeDefined();
    expect(window.location.pathname).toBe('/ztab/projects');
    fireEvent.click(screen.getByRole('button', { name: 'Show all statuses' }));
    expect(screen.getByRole('link', { name: /^Done/u }).getAttribute('href')).toBe('/ztab/projects?status=executed');
    expect(screen.getByRole('link', { name: /approval batch/u }).getAttribute('href')).toBe(`/ztab/projects/${projectId}`);

    fireEvent.click(screen.getByRole('link', { name: 'Credentials' }));

    expect(window.location.pathname).toBe('/ztab/admin');
    expect(screen.getByRole('link', { name: 'Credentials' }).getAttribute('aria-current')).toBe('page');
  });

  it('reads the bare base path as the project list and follows popstate under it', async () => {
    window.history.replaceState(null, '', '/ztab/');

    render(<App client={makeClient()} />);

    expect(await screen.findByRole('heading', { name: 'Waiting for your decision' })).toBeDefined();
    window.history.pushState(null, '', '/ztab/secrets');
    window.dispatchEvent(new PopStateEvent('popstate'));
    expect(await screen.findByRole('heading', { name: 'Secrets', level: 1 })).toBeDefined();
  });
});

describe('App live updates (PRD v5 §3.69)', () => {
  const readyFrame: StreamEvent = { name: 'ready', data: { scope: 'owner', heartbeatSeconds: 15, idleSeconds: 300 } };

  beforeEach(() => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    window.history.replaceState(null, '', '/projects');
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  const nextWindow = () =>
    act(async () => {
      await vi.advanceTimersByTimeAsync(LIVE_RELOAD_WINDOW_MS);
    });

  const liveClient = (overrides: Partial<ApprovalApi> = {}) => {
    const streams: FakeStream[] = [];
    const ownerEvents = vi.fn<ApprovalApi['ownerEvents']>(() => {
      const stream = fakeStream();
      streams.push(stream);
      return Promise.resolve(ok(stream.iterable));
    });
    const stream = (): FakeStream => {
      const current = streams.at(-1);
      if (current === undefined) throw new Error('no stream opened');
      return current;
    };
    return { client: makeClient({ ownerEvents, ...overrides }), stream, ownerEvents };
  };

  const send = (stream: FakeStream, event: StreamEvent) =>
    act(async () => {
      stream.push(event);
      await new Promise((resolve) => setTimeout(resolve, 0));
    });

  it('keeps polling with the paused indicator when the server has the stream off', async () => {
    const ownerEvents = vi.fn<ApprovalApi['ownerEvents']>(() => Promise.resolve(err(eventsDisabled())));
    render(<App client={makeClient({ ownerEvents })} />);

    expect(await screen.findByRole('heading', { name: 'Waiting for your decision' })).toBeDefined();
    expect(screen.getByRole('status', { name: 'Live updates' }).textContent).toBe('Updates every 15 s');
    expect(screen.getByRole('checkbox', { name: 'Notify me in this browser' })).toBeDefined();
    expect(ownerEvents).toHaveBeenCalledTimes(1);
  });

  it('reads after ready, so a decision taken while the stream opened is shown, then follows project events', async () => {
    let status: ProjectStatus = 'submitted';
    const projectsList = vi.fn<ApprovalApi['projectsList']>(() => Promise.resolve(ok([{ ...project, status, secretCall: null }])));
    const { client, stream, ownerEvents } = liveClient({ projectsList });
    window.history.replaceState(null, '', '/projects?status=all');
    render(<App client={client} />);

    expect(await screen.findByText('Waiting for you', { selector: '.status-pill' })).toBeDefined();
    await waitFor(() => {
      expect(ownerEvents).toHaveBeenCalledTimes(1);
    });
    status = 'approved';
    await send(stream(), readyFrame);

    expect(await screen.findByText('Approved', { selector: '.status-pill' })).toBeDefined();
    expect(screen.getByRole('status', { name: 'Live updates' }).textContent).toBe('Live');
    status = 'executed';
    await send(stream(), { name: 'project.status', data: { projectId, credentialId, status: 'executed' } });
    await nextWindow();
    expect(await screen.findByText('Done', { selector: '.status-pill' })).toBeDefined();
  });

  it('reloads the open detail for its own id only', async () => {
    window.history.replaceState(null, '', `/projects/${projectId}`);
    const projectGet = vi.fn<ApprovalApi['projectGet']>(() => Promise.resolve(ok(detail)));
    const { client, stream, ownerEvents } = liveClient({ projectGet });
    render(<App client={client} />);

    expect(await screen.findByRole('heading', { name: 'Send an email to alice@example.com', level: 1 })).toBeDefined();
    await waitFor(() => {
      expect(ownerEvents).toHaveBeenCalledTimes(1);
    });
    await send(stream(), readyFrame);
    await waitFor(() => {
      expect(projectGet).toHaveBeenCalledTimes(2);
    });

    await send(stream(), { name: 'project.status', data: { projectId: operationId, credentialId, status: 'submitted' } });
    await send(stream(), { name: 'release.status', data: { releaseId: operationId, credentialId, status: 'pending' } });
    await nextWindow();
    expect(projectGet).toHaveBeenCalledTimes(2);

    await send(stream(), { name: 'project.status', data: { projectId, credentialId, status: 'approved' } });
    await nextWindow();
    expect(projectGet).toHaveBeenCalledTimes(3);
    expect(projectGet).toHaveBeenLastCalledWith(projectId, undefined);
  });

  it('reloads the call log from the one shared list on a project event, reading no credentials and no failure cause, and reads a new cause when its group is opened', async () => {
    window.history.replaceState(null, '', '/calls');
    const failedCall = (index: number, secret: string): ProjectsListOutput[number] => {
      const base = autoCallProject(index, '2026-09-24T08:00:00.000Z');
      return { ...base, status: 'failed', secretCall: { pool: 'fleet', secret, method: 'GET', host: 'ha.example.com', path: '/api/states', upstreamStatus: null } };
    };
    let calls = [failedCall(1, 'alpha'), failedCall(2, 'beta')];
    const projectsList = vi.fn<ApprovalApi['projectsList']>(() => Promise.resolve(ok(calls)));
    const credentialsList = vi.fn<ApprovalApi['credentialsList']>(() => Promise.resolve(ok([credential])));
    const projectGet = vi.fn<ApprovalApi['projectGet']>((id) =>
      Promise.resolve(
        ok({
          project: { ...project, id, status: 'failed', boundExecutionMode: 'auto', note: null },
          operations: [{ ...operation, projectId: id, operationId: 'http.request', status: 'failed', preview: null, error: { code: 'provider_error', message: 'Could not connect to the host', details: { requestSent: false } } }],
        }),
      ),
    );
    const { client, stream, ownerEvents } = liveClient({ projectsList, credentialsList, projectGet });
    render(<App client={client} />);

    expect(await screen.findByText('2 calls')).toBeDefined();
    await waitFor(() => {
      expect(projectGet).toHaveBeenCalledTimes(2);
    });
    await waitFor(() => {
      expect(ownerEvents).toHaveBeenCalledTimes(1);
    });
    await send(stream(), readyFrame);
    await nextWindow();
    const before = { list: projectsList.mock.calls.length, credentials: credentialsList.mock.calls.length, details: projectGet.mock.calls.length };

    const added = failedCall(3, 'gamma');
    calls = [...calls, added];
    await send(stream(), { name: 'project.status', data: { projectId: added.id, credentialId, status: 'failed' } });
    expect(await screen.findByText('3 calls')).toBeDefined();
    await nextWindow();
    expect({ list: projectsList.mock.calls.length - before.list, credentials: credentialsList.mock.calls.length - before.credentials, details: projectGet.mock.calls.length - before.details }).toEqual({
      list: 1,
      credentials: 0,
      details: 0,
    });
    const gamma = screen.getByRole('article', { name: `fleet/gamma by ${credential.name}` });
    expect(within(gamma).getByText('1 failed')).toBeDefined();
    expect(within(screen.getByRole('article', { name: `fleet/alpha by ${credential.name}` })).getByText('1 failed · could not connect to ha.example.com')).toBeDefined();

    fireEvent.click(within(gamma).getByRole('button', { name: 'Show the call' }));
    expect(await within(gamma).findByText('1 failed · could not connect to ha.example.com')).toBeDefined();
    expect(projectGet.mock.calls.length - before.details).toBe(1);
    expect(projectGet).toHaveBeenLastCalledWith(added.id, expect.any(AbortSignal));
  });

  it('keeps the credential names and reads the failure causes when a live reload overtakes the first load of the call log', async () => {
    window.history.replaceState(null, '', '/calls');
    const releases: (() => void)[] = [];
    const credentialsList = vi.fn<ApprovalApi['credentialsList']>(
      () =>
        new Promise((resolve) => {
          releases.push(() => {
            resolve(ok([credential]));
          });
        }),
    );
    const projectsList = vi.fn<ApprovalApi['projectsList']>(() => Promise.resolve(ok([unreachableCall(1, 'alpha')])));
    const projectGet = vi.fn<ApprovalApi['projectGet']>((id) => Promise.resolve(ok(unreachableDetail(id))));
    const { client, stream, ownerEvents } = liveClient({ projectsList, credentialsList, projectGet });
    render(<App client={client} />);

    await waitFor(() => {
      expect(ownerEvents).toHaveBeenCalledTimes(1);
    });
    await waitFor(() => {
      expect(releases.length).toBeGreaterThan(0);
    });
    await send(stream(), readyFrame);
    expect(await screen.findByText('1 call')).toBeDefined();

    await act(async () => {
      for (const release of releases) release();
      await Promise.resolve();
    });

    const alpha = await screen.findByRole('article', { name: `fleet/alpha by ${credential.name}` });
    expect(await within(alpha).findByText('1 failed · could not connect to ha.example.com')).toBeDefined();
    expect(projectGet).toHaveBeenCalledTimes(1);
  });

  it('shows the failure cause and the recovery line when a live reload lands while the first load reads the causes', async () => {
    window.history.replaceState(null, '', '/calls');
    const answers: (() => void)[] = [];
    const projectsList = vi.fn<ApprovalApi['projectsList']>(() => Promise.resolve(ok([unreachableCall(1, 'alpha')])));
    const projectGet = vi.fn<ApprovalApi['projectGet']>(
      (id) =>
        new Promise((resolve) => {
          answers.push(() => {
            resolve(ok(unreachableDetail(id)));
          });
        }),
    );
    const { client, stream, ownerEvents } = liveClient({ projectsList, projectGet });
    render(<App client={client} />);

    await waitFor(() => {
      expect(ownerEvents).toHaveBeenCalledTimes(1);
    });
    await waitFor(() => {
      expect(answers).toHaveLength(1);
    });
    await send(stream(), readyFrame);
    const alpha = await screen.findByRole('article', { name: `fleet/alpha by ${credential.name}` });
    expect(within(alpha).getByText('1 failed')).toBeDefined();

    await act(async () => {
      answers[0]?.();
      await Promise.resolve();
    });

    expect(await within(alpha).findByText('1 failed · could not connect to ha.example.com')).toBeDefined();
    expect(within(alpha).getByText('The bridge could not reach ha.example.com. Check that the host is up.')).toBeDefined();
    expect(projectGet).toHaveBeenCalledTimes(1);
  });

  it('reloads only the project detail on a live change, not the catalog, the credentials or the connections', async () => {
    window.history.replaceState(null, '', `/projects/${projectId}`);
    const operationsCatalog = vi.fn<ApprovalApi['operationsCatalog']>(() => Promise.resolve(ok(catalog)));
    const credentialsList = vi.fn<ApprovalApi['credentialsList']>(() => Promise.resolve(ok([credential])));
    const connectionsList = vi.fn<ApprovalApi['connectionsList']>(() => Promise.resolve(ok([connection])));
    const projectGet = vi.fn<ApprovalApi['projectGet']>(() => Promise.resolve(ok(detail)));
    const { client, stream, ownerEvents } = liveClient({ operationsCatalog, credentialsList, connectionsList, projectGet });
    render(<App client={client} />);
    expect(await screen.findByRole('heading', { name: 'Send an email to alice@example.com', level: 1 })).toBeDefined();
    await waitFor(() => {
      expect(ownerEvents).toHaveBeenCalledTimes(1);
    });

    await send(stream(), readyFrame);
    await send(stream(), { name: 'project.status', data: { projectId, credentialId, status: 'approved' } });
    await nextWindow();

    expect([projectGet.mock.calls.length, operationsCatalog.mock.calls.length, credentialsList.mock.calls.length, connectionsList.mock.calls.length]).toEqual([3, 1, 1, 1]);
  });

  it('keeps the answer of the latest live read when an older one resolves after it', async () => {
    window.history.replaceState(null, '', `/projects/${projectId}`);
    const answers: ((status: ProjectStatus) => void)[] = [];
    const projectGet = vi.fn<ApprovalApi['projectGet']>(() => Promise.resolve(ok(detail)));
    const { client, stream, ownerEvents } = liveClient({ projectGet });
    const { container } = render(<App client={client} />);
    expect(await screen.findByRole('heading', { name: 'Send an email to alice@example.com', level: 1 })).toBeDefined();
    await waitFor(() => {
      expect(ownerEvents).toHaveBeenCalledTimes(1);
    });
    projectGet.mockImplementation(
      () =>
        new Promise((resolve) => {
          answers.push((status) => {
            resolve(ok({ ...detail, project: { ...project, status } }));
          });
        }),
    );

    await send(stream(), readyFrame);
    await nextWindow();
    await send(stream(), { name: 'project.status', data: { projectId, credentialId, status: 'executed' } });
    expect(answers).toHaveLength(2);
    await act(async () => {
      answers[1]?.('executed');
      await Promise.resolve();
    });
    await act(async () => {
      answers[0]?.('approved');
      await Promise.resolve();
    });

    expect(container.querySelector('.status-pill.status-executed')).not.toBeNull();
    expect(container.querySelector('.status-pill.status-approved')).toBeNull();
  });

  it('keeps the shown list when a live reload is refused, and reads the list once for the list and the counter', async () => {
    const projectsList = vi.fn<ApprovalApi['projectsList']>(() => Promise.resolve(ok([{ ...project, secretCall: null }])));
    const { client, stream, ownerEvents } = liveClient({ projectsList });
    render(<App client={client} />);
    expect(await screen.findByText('approval batch')).toBeDefined();
    await waitFor(() => {
      expect(ownerEvents).toHaveBeenCalledTimes(1);
    });
    const mounted = projectsList.mock.calls.length;
    projectsList.mockImplementation(() => Promise.resolve(err({ code: 'rate_limited', message: 'Global request rate limit exceeded' })));

    await send(stream(), readyFrame);

    expect(projectsList.mock.calls.length - mounted).toBe(1);
    expect(screen.getByText('approval batch')).toBeDefined();
    expect(screen.queryByText('Global request rate limit exceeded')).toBeNull();
  });

  it('coalesces a burst of status events into one trailing read and keeps a minute of events under the read ceiling', async () => {
    const minuteEvent = (second: number): StreamEvent =>
      second % 2 === 0
        ? { name: 'project.status', data: { projectId, credentialId, status: 'draft' } }
        : { name: 'release.status', data: { releaseId: operationId, credentialId, status: 'pending' } };
    const projectsList = vi.fn<ApprovalApi['projectsList']>(() => Promise.resolve(ok([{ ...project, secretCall: null }])));
    const releasesList = vi.fn<ApprovalApi['releasesList']>(() => Promise.resolve(ok([])));
    const { client, stream, ownerEvents } = liveClient({ projectsList, releasesList });
    render(<App client={client} />);
    expect(await screen.findByRole('heading', { name: 'Waiting for your decision' })).toBeDefined();
    await waitFor(() => {
      expect(ownerEvents).toHaveBeenCalledTimes(1);
    });
    await send(stream(), readyFrame);
    const afterReady = projectsList.mock.calls.length;

    await act(async () => {
      for (let index = 0; index < 60; index += 1) stream().push({ name: 'project.status', data: { projectId, credentialId, status: 'draft' } });
      await vi.advanceTimersByTimeAsync(0);
    });
    await nextWindow();
    expect(projectsList.mock.calls.length - afterReady).toBeLessThanOrEqual(2);

    const beforeMinute = projectsList.mock.calls.length + releasesList.mock.calls.length;
    for (let second = 0; second < 60; second += 1) {
      await act(async () => {
        stream().push(minuteEvent(second));
        await vi.advanceTimersByTimeAsync(1_000);
      });
    }
    expect(projectsList.mock.calls.length + releasesList.mock.calls.length - beforeMinute).toBeLessThanOrEqual(30);
  });

  it('keeps a minute of request-and-cancel at the pending cap under the read ceiling', async () => {
    let issued = 0;
    const pendingRelease = (): ReleasePublic => {
      issued += 1;
      return {
        id: `55555555-5555-4555-8555-${String(issued).padStart(12, '0')}`,
        credential: { id: credentialId, name: 'node-exec' },
        profile: { id: '66666666-6666-4666-8666-666666666666', name: 'kube-test-1' },
        secret: { id: '77777777-7777-4777-8777-777777777777', pool: 'fleet-test', name: 'kube-agent' },
        profileConfigVersion: 1,
        status: 'pending',
        clientRef: null,
        claim: { freeArgs: [], hostname: 'device', cwd: '/', cliVersion: '0.1.0', subcommand: 'exec-credential' },
        peer: '127.0.0.1',
        bindingHash: 'd'.repeat(64),
        decidedBy: null,
        openedLease: false,
        createdAt: project.createdAt,
        decidedAt: null,
        collectableUntil: null,
        collectedAt: null,
        expiresAt: project.expiresAt,
        secretVersion: null,
        refusal: null,
        report: null,
      };
    };
    const projectsList = vi.fn<ApprovalApi['projectsList']>(() => Promise.resolve(ok([{ ...project, secretCall: null }])));
    const releasesList = vi.fn<ApprovalApi['releasesList']>(() => Promise.resolve(ok(Array.from({ length: 15 }, pendingRelease))));
    const releaseGet = vi.fn<ApprovalApi['releaseGet']>((id) =>
      Promise.resolve(
        ok({
          release: { ...pendingRelease(), id },
          profile: { description: '', target: { kind: 'kubectl_exec_credential', expirySeconds: 600 }, command: null, configVersion: 1, deletedAt: null },
          secret: { releaseMode: 'approval', currentVersion: 1, revoked: false },
          grant: { mode: 'approval', leaseSeconds: null, leaseUntil: null, leaseLive: false },
          effectiveMode: 'approval',
          leaseWouldOpen: null,
          bindingCurrent: true,
        }),
      ),
    );
    const { client, stream, ownerEvents } = liveClient({ projectsList, releasesList, releaseGet });
    render(<App client={client} />);
    expect(await screen.findByRole('heading', { name: 'Waiting for your decision' })).toBeDefined();
    await waitFor(() => {
      expect(ownerEvents).toHaveBeenCalledTimes(1);
    });
    await send(stream(), readyFrame);
    await act(async () => {
      await vi.advanceTimersByTimeAsync(60_000);
    });

    const reads = () => projectsList.mock.calls.length + releasesList.mock.calls.length + releaseGet.mock.calls.length;
    const beforeMinute = reads();
    for (let second = 0; second < 60; second += 1) {
      await act(async () => {
        stream().push({ name: 'release.status', data: { releaseId: operationId, credentialId, status: 'pending' } });
        await vi.advanceTimersByTimeAsync(1_000);
      });
    }

    expect(reads() - beforeMinute).toBeLessThanOrEqual(30);
  });

  it('reloads only the project on a live change of a detail that shows no operation yet', async () => {
    window.history.replaceState(null, '', `/projects/${projectId}`);
    const operationsCatalog = vi.fn<ApprovalApi['operationsCatalog']>(() => Promise.resolve(ok(catalog)));
    const credentialsList = vi.fn<ApprovalApi['credentialsList']>(() => Promise.resolve(ok([credential])));
    const connectionsList = vi.fn<ApprovalApi['connectionsList']>(() => Promise.resolve(ok([connection])));
    const projectGet = vi.fn<ApprovalApi['projectGet']>(() => Promise.resolve(ok({ ...detail, operations: [] })));
    const { client, stream, ownerEvents } = liveClient({ operationsCatalog, credentialsList, connectionsList, projectGet });
    render(<App client={client} />);
    expect(await screen.findByText('This request has no items yet.')).toBeDefined();
    await waitFor(() => {
      expect(ownerEvents).toHaveBeenCalledTimes(1);
    });

    await send(stream(), readyFrame);
    projectGet.mockImplementation(() => Promise.resolve(ok(detail)));
    await send(stream(), { name: 'project.status', data: { projectId, credentialId, status: 'submitted' } });
    await nextWindow();

    expect(await screen.findByRole('heading', { name: 'Send an email to alice@example.com', level: 1 })).toBeDefined();
    expect([projectGet.mock.calls.length, operationsCatalog.mock.calls.length, credentialsList.mock.calls.length, connectionsList.mock.calls.length]).toEqual([3, 1, 1, 1]);
  });

  it('reloads the pending releases on a release event and counts what waits', async () => {
    const releasesList = vi.fn<ApprovalApi['releasesList']>(() => Promise.resolve(ok([])));
    const { client, stream, ownerEvents } = liveClient({ releasesList });
    render(<App client={client} />);

    expect(await screen.findByLabelText('1 project and 0 releases wait for approval')).toBeDefined();
    await waitFor(() => {
      expect(ownerEvents).toHaveBeenCalledTimes(1);
    });
    await send(stream(), readyFrame);
    await waitFor(() => {
      expect(releasesList).toHaveBeenCalledTimes(2);
    });

    await send(stream(), { name: 'project.status', data: { projectId, credentialId, status: 'approved' } });
    await nextWindow();
    expect(releasesList).toHaveBeenCalledTimes(2);
    await send(stream(), { name: 'release.status', data: { releaseId: operationId, credentialId, status: 'pending' } });
    await nextWindow();
    expect(releasesList).toHaveBeenCalledTimes(3);
    expect(releasesList).toHaveBeenLastCalledWith({ status: 'pending' }, undefined);
  });

  it('reads nothing while the tab is hidden and notifications are off, whatever the stream sends', async () => {
    Object.defineProperty(document, 'visibilityState', { configurable: true, get: () => 'hidden' });
    try {
      const projectsList = vi.fn<ApprovalApi['projectsList']>(() => Promise.resolve(ok([{ ...project, secretCall: null }])));
      const releasesList = vi.fn<ApprovalApi['releasesList']>(() => Promise.resolve(ok([])));
      const projectGet = vi.fn<ApprovalApi['projectGet']>(() => Promise.resolve(ok(detail)));
      const { client, stream, ownerEvents } = liveClient({ projectsList, releasesList, projectGet });
      render(<App client={client} />);
      expect(await screen.findByRole('heading', { name: 'Waiting for your decision' })).toBeDefined();
      await waitFor(() => {
        expect(ownerEvents).toHaveBeenCalledTimes(1);
      });
      const mounted = [projectsList.mock.calls.length, releasesList.mock.calls.length];

      await send(stream(), readyFrame);
      for (let index = 0; index < 3; index += 1) await send(stream(), { name: 'project.status', data: { projectId, credentialId, status: 'draft' } });
      await send(stream(), { name: 'end', data: { reason: 'idle' } });
      await waitFor(() => {
        expect(ownerEvents).toHaveBeenCalledTimes(2);
      });
      await send(stream(), readyFrame);

      expect([projectsList.mock.calls.length, releasesList.mock.calls.length]).toEqual(mounted);
      expect(projectGet).not.toHaveBeenCalled();
    } finally {
      Reflect.deleteProperty(document, 'visibilityState');
    }
  });

  it('shows the paused state after a drop', async () => {
    const { client, stream, ownerEvents } = liveClient();
    render(<App client={client} />);
    await waitFor(() => {
      expect(ownerEvents).toHaveBeenCalledTimes(1);
    });
    await send(stream(), readyFrame);
    expect(screen.getByRole('status', { name: 'Live updates' }).textContent).toBe('Live');

    await act(async () => {
      stream().close();
      await new Promise((resolve) => setTimeout(resolve, 0));
    });

    expect(screen.getByRole('status', { name: 'Live updates' }).textContent).toBe('Updates every 15 s');
  });

  it('signs out when the stream ends revoked and the read that follows is refused', async () => {
    const expired: AppError = { code: 'unauthorized', message: 'Owner session expired' };
    const projectsList = vi.fn<ApprovalApi['projectsList']>(() => Promise.resolve(ok([{ ...project, secretCall: null }])));
    const { client, stream, ownerEvents } = liveClient({ projectsList });
    render(<App client={client} />);
    await waitFor(() => {
      expect(ownerEvents).toHaveBeenCalledTimes(1);
    });
    await send(stream(), readyFrame);

    projectsList.mockImplementation(() => Promise.resolve(err(expired)));
    await send(stream(), { name: 'end', data: { reason: 'revoked' } });
    await nextWindow();

    expect(await screen.findByText('Session expired. Sign in again.')).toBeDefined();
    expect(ownerEvents).toHaveBeenCalledTimes(1);
  });

  it('signs out when the stream open itself is refused as unauthorized', async () => {
    const ownerEvents = vi.fn<ApprovalApi['ownerEvents']>(() => Promise.resolve(err({ code: 'unauthorized', message: 'Owner session expired' })));
    render(<App client={makeClient({ ownerEvents })} />);

    expect(await screen.findByText('Session expired. Sign in again.')).toBeDefined();
  });
});
