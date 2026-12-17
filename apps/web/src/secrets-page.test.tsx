import { fireEvent, render, screen, within, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import type { SecretCreateOutput, SecretPoolsListOutput, SecretPublic, SecretUsageOutput } from '#core/contract/index.js';
import { conflict, err, forbidden, ok, validation, type AppError } from '#core/domain/index.js';

import { SecretsPage, type SecretsApi } from './secrets-page.js';

const noop = (): undefined => undefined;

const plantedValue = 'planted-secret-value-0123456789abcdef';
const rotatedValue = 'rotated-secret-value-fedcba9876543210';
const poolId = '00000000-0000-4000-8000-000000000031';
const devPoolId = '00000000-0000-4000-8000-000000000032';
const secretId = '00000000-0000-4000-8000-000000000041';
const now = Date.now();
const iso = (offsetMs: number): string => new Date(now + offsetMs).toISOString();

const pools: SecretPoolsListOutput = [
  { id: poolId, name: 'personal-apis', description: 'personal', createdAt: iso(-60_000), updatedAt: iso(-60_000), secretCount: 1 },
  { id: devPoolId, name: 'dev', description: '', createdAt: iso(-60_000), updatedAt: iso(-60_000), secretCount: 0 },
];

const stored: SecretPublic = {
  id: secretId,
  pool: 'personal-apis',
  name: 'todoist',
  description: 'Todoist token',
  placement: { kind: 'header', name: 'Authorization', scheme: 'bearer' },
  hosts: [{ host: 'api.todoist.com', scheme: 'https' }],
  extraRequestHeaders: [],
  approvalPolicy: 'batch',
  rateLimit: { callsPerMinute: 60, callsPerDay: 2000 },
  graceSeconds: 0,
  configVersion: 1,
  currentVersion: 1,
  versions: [{ version: 1, valueLength: 37, createdAt: iso(-60_000), supersededAt: null, usableUntil: null, destroyedAt: null }],
  createdAt: iso(-60_000),
  updatedAt: iso(-60_000),
  lastUsedAt: null,
  revokedAt: null,
};

const revoked: SecretPublic = {
  ...stored,
  id: '00000000-0000-4000-8000-000000000042',
  name: 'retired',
  description: '',
  placement: { kind: 'basic' },
  extraRequestHeaders: ['X-Trace'],
  lastUsedAt: iso(-30_000),
  revokedAt: iso(-10_000),
  versions: [{ version: 1, valueLength: 20, createdAt: iso(-60_000), supersededAt: null, usableUntil: null, destroyedAt: iso(-10_000) }],
};

const firstVersion: SecretPublic['versions'][number] = { version: 1, valueLength: 37, createdAt: iso(-60_000), supersededAt: iso(-1000), usableUntil: iso(3_600_000), destroyedAt: null };
const secondVersion: SecretPublic['versions'][number] = { version: 2, valueLength: 37, createdAt: iso(-1000), supersededAt: null, usableUntil: null, destroyedAt: null };

const rotated: SecretPublic = {
  ...stored,
  currentVersion: 2,
  graceSeconds: 0,
  versions: [firstVersion, secondVersion],
};

const usage: SecretUsageOutput = {
  secretId,
  records: [
    {
      seq: 7,
      at: iso(-5000),
      callKind: 'execute',
      operationRecordId: '00000000-0000-4000-8000-000000000300',
      credentialId: '00000000-0000-4000-8000-000000000051',
      projectId: '00000000-0000-4000-8000-000000000700',
      host: 'api.todoist.com',
      outcome: 'refused',
      upstreamStatus: 401,
    },
    { seq: 8, at: iso(-4000), callKind: 'probe', operationRecordId: null, credentialId: null },
    { seq: 9, at: iso(-3000), callKind: 'execute', operationRecordId: '00000000-0000-4000-8000-000000000301', credentialId: '00000000-0000-4000-8000-000000000099' },
  ],
  nextCursor: null,
  credentials: [{ id: '00000000-0000-4000-8000-000000000051', name: 'todo-assistant', executionMode: 'approval' }],
  buckets: { callsPerMinute: { limit: 60, used: 2 }, callsPerDay: { limit: 2000, used: 9 } },
};

const unexpected: AppError = { code: 'internal', message: 'not expected in this test' };

const makeClient = (overrides: Partial<SecretsApi> = {}): SecretsApi => ({
  secretPoolsList: () => Promise.resolve(ok(pools)),
  secretPoolCreate: () => Promise.resolve(err(unexpected)),
  secretPoolDelete: () => Promise.resolve(err(unexpected)),
  secretsList: () => Promise.resolve(ok([stored, revoked])),
  secretCreate: () => Promise.resolve(err(unexpected)),
  secretUpdate: () => Promise.resolve(err(unexpected)),
  secretRotate: () => Promise.resolve(err(unexpected)),
  secretRollback: () => Promise.resolve(err(unexpected)),
  secretRevoke: () => Promise.resolve(err(unexpected)),
  secretUsage: () => Promise.resolve(ok(usage)),
  releaseProfilesList: () => Promise.resolve(ok([])),
  releasesList: () => Promise.resolve(ok([])),
  releaseGrantEndLease: () => Promise.resolve(err(unexpected)),
  releaseGrantPut: () => Promise.resolve(err(unexpected)),
  ...overrides,
});

const storageText = (): string => {
  const entries: string[] = [];
  for (const storage of [window.localStorage, window.sessionStorage]) {
    for (let index = 0; index < storage.length; index += 1) {
      const key = storage.key(index) ?? '';
      entries.push(key, storage.getItem(key) ?? '');
    }
  }
  return entries.join('\n');
};

const inputValues = (): string =>
  [...document.querySelectorAll('input, textarea')].map((element) => (element instanceof HTMLInputElement || element instanceof HTMLTextAreaElement ? element.value : '')).join('\n');

const expectNoValueAnywhere = (value: string) => {
  expect(document.body.innerHTML).not.toContain(value);
  expect(inputValues()).not.toContain(value);
  expect(storageText()).not.toContain(value);
};

const card = async (title: string): Promise<HTMLElement> => screen.findByRole('article', { name: title });

const openCard = async (title: string): Promise<HTMLElement> => {
  const found = await card(title);
  fireEvent.click(within(found).getByRole('button', { name: /^Show details/u }));
  return found;
};

const gainsMessage = 'credential_gains_host: these credentials can call http://other.example.com:80 with personal-apis/todoist now: repo-assistant (00000000-0000-4000-8000-000000000061)';
const losesMessage = 'credential_loses_secret: these credentials can no longer use personal-apis/todoist: todo-assistant (00000000-0000-4000-8000-000000000051)';

const type = (element: HTMLElement, value: string) => {
  fireEvent.change(element, { target: { value } });
};

const gracePresets = ['0', '300', '3600', '86400'];

const setGrace = (scope: HTMLElement, label: string, value: string) => {
  if (gracePresets.includes(value)) {
    fireEvent.change(within(scope).getByLabelText(label), { target: { value } });
    return;
  }
  fireEvent.change(within(scope).getByLabelText(label), { target: { value: 'custom' } });
  type(within(scope).getByLabelText('seconds'), value);
};

afterEach(() => {
  window.localStorage.clear();
  window.sessionStorage.clear();
});

describe('SecretsPage', () => {
  it('lists secrets as compact rows grouped by pool, with revoked ones collapsed last, and opens the detail', async () => {
    render(<SecretsPage navigate={noop} client={makeClient()} />);

    expect(await screen.findByRole('heading', { name: 'Secrets', level: 1 })).toBeDefined();
    const headings = screen.getAllByRole('heading', { level: 2 }).map((heading) => heading.textContent);
    expect(headings).toEqual(['Stored secrets']);
    expect(document.activeElement).toBe(document.body);
    expect(screen.queryByText('Owner administration')).toBeNull();
    const chips = screen.getByRole('group', { name: 'Filter by pool' });
    expect(within(chips).getAllByRole('button').map((chip) => chip.textContent)).toEqual(['All pools', 'personal-apis · 1', 'dev · 0', '+ New pool']);
    expect(screen.getByRole('region', { name: 'Secret list' }).querySelector('.heading-line')?.textContent).toBe('Stored secrets1 secret · 1 revoked');
    const active = await card('personal-apis/todoist');
    expect(active.textContent).toContain('Todoist token');
    expect([...active.querySelectorAll('.secret-tag')].map((tag) => tag.textContent)).toEqual(['Calls: ask you', 'Devices: off']);
    expect(active.querySelector('.secret-used')?.textContent).toBe('Never used');
    expect(active.textContent).not.toContain('batched');
    expect(within(active).queryByText('Active', { selector: '.status-pill' })).toBeNull();
    expect(within(active).getByRole('heading', { level: 3 }).textContent).toBe('todoist');
    expect(within(active).getByRole('button', { name: 'Show details for personal-apis/todoist' }).className).toBe('card-toggle');
    expect(within(active).queryByRole('tab')).toBeNull();
    fireEvent.click(within(active).getByRole('button', { name: /^Show details/u }));
    expect(within(active).getByText('Sent as').nextElementSibling?.textContent).toBe('Authorization: Bearer …');
    expect(within(active).getByText('Version', { selector: 'dt' }).nextElementSibling?.textContent).toBe('Value v1 · settings v1');
    expect(active.textContent).toContain('https://api.todoist.com');
    expect(active.textContent).toContain('37 bytes');
    expect(within(active).getByText(secretId)).toBeDefined();
    expect(within(active).getAllByRole('tab').map((tab) => tab.textContent)).toEqual(['Overview', 'Settings', 'Rotate', 'Usage', 'Devices']);
    expect(within(active).getByRole('tab', { name: 'Devices' }).textContent).toBe('Devices');
    fireEvent.click(within(active).getByRole('button', { name: /^Hide details/u }));
    expect(within(active).queryByRole('tab')).toBeNull();

    const revokedGroup = screen.getByText('Revoked (1)').closest('details');
    if (revokedGroup === null) throw new Error('revoked group missing');
    expect(revokedGroup.open).toBe(false);
    const retired = await card('personal-apis/retired');
    expect(revokedGroup.contains(retired)).toBe(true);
    expect(within(retired).getByText('Revoked', { selector: '.status-pill' })).toBeDefined();
    expect(within(retired).getByRole('heading', { level: 3 }).textContent).toBe('personal-apis/retired');
    fireEvent.click(within(retired).getByRole('button', { name: /^Show details/u }));
    expect(retired.textContent).toContain('Basic authentication');
    expect(retired.textContent).toContain('X-Trace');
    expect(retired.textContent).toContain('destroyed');
    expect(within(retired).queryByRole('tab')).toBeNull();
    expect(within(retired).queryByRole('button', { name: 'Revoke secret' })).toBeNull();
  });

  it('filters the list by pool and by name', async () => {
    const other: SecretPublic = { ...stored, id: '00000000-0000-4000-8000-000000000044', pool: 'dev', name: 'github', lastUsedAt: iso(-120_000) };
    const devPools: SecretPoolsListOutput = [pools[0] ?? pools[1] ?? { ...stored, id: poolId, name: 'x', description: '', createdAt: iso(0), updatedAt: iso(0), secretCount: 1 }, { id: devPoolId, name: 'dev', description: '', createdAt: iso(0), updatedAt: iso(0), secretCount: 1 }];
    render(<SecretsPage navigate={noop} client={makeClient({ secretPoolsList: () => Promise.resolve(ok(devPools)), secretsList: () => Promise.resolve(ok([stored, other])) })} />);

    expect((await card('dev/github')).textContent).toContain('Last used 2 min ago');
    fireEvent.click(screen.getByRole('button', { name: 'dev · 1' }));
    expect(screen.queryByRole('article', { name: 'personal-apis/todoist' })).toBeNull();
    expect(screen.getByRole('button', { name: 'dev · 1' }).getAttribute('aria-pressed')).toBe('true');
    fireEvent.click(screen.getByRole('button', { name: 'All pools' }));
    type(screen.getByLabelText('Filter by name'), 'TODO');
    expect(screen.queryByRole('article', { name: 'dev/github' })).toBeNull();
    expect(screen.getByRole('article', { name: 'personal-apis/todoist' })).toBeDefined();
    type(screen.getByLabelText('Filter by name'), 'nothing-matches');
    expect(screen.getByText('No secret matches the filter.')).toBeDefined();
  });

  it('shows load errors and, on an empty instance, only the pool step', async () => {
    const { unmount } = render(<SecretsPage navigate={noop} client={makeClient({ secretPoolsList: () => Promise.resolve(err(forbidden('Owner routes require a loopback peer', { reason: 'owner_peer_denied' }))) })} />);
    expect(await screen.findByRole('heading', { name: 'Owner surface unreachable from this host' })).toBeDefined();
    unmount();

    const second = render(<SecretsPage navigate={noop} client={makeClient({ secretsList: () => Promise.resolve(err(unexpected)) })} />);
    expect(await screen.findByText('not expected in this test')).toBeDefined();
    second.unmount();

    render(<SecretsPage navigate={noop} client={makeClient({ secretPoolsList: () => Promise.resolve(ok([])), secretsList: () => Promise.resolve(ok([])) })} />);
    expect(await screen.findByRole('heading', { name: 'Step 1: create a pool' })).toBeDefined();
    expect(screen.getByRole('form', { name: 'Create pool' })).toBeDefined();
    expect(screen.getByText(/Next: store a secret in it\.$/u)).toBeDefined();
    expect(screen.queryByRole('region', { name: 'Create secret' })).toBeNull();
    expect(screen.queryByRole('heading', { name: 'Stored secrets' })).toBeNull();
  });

  it('creates the first pool, then offers the secret form with it', async () => {
    const create = vi.fn<SecretsApi['secretPoolCreate']>((input) =>
      Promise.resolve(ok({ id: '00000000-0000-4000-8000-000000000033', name: input.name, description: input.description ?? '', createdAt: iso(0), updatedAt: iso(0) })),
    );
    render(<SecretsPage navigate={noop} client={makeClient({ secretPoolCreate: create, secretPoolsList: () => Promise.resolve(ok([])), secretsList: () => Promise.resolve(ok([])) })} />);

    const form = await screen.findByRole('form', { name: 'Create pool' });
    fireEvent.click(within(form).getByRole('button', { name: 'Create pool' }));
    expect(within(form).getByText('Enter a pool name')).toBeDefined();
    expect(within(form).getByLabelText('Pool name').getAttribute('aria-invalid')).toBe('true');
    expect(document.activeElement).toBe(within(form).getByLabelText('Pool name'));
    expect(create).not.toHaveBeenCalled();
    type(within(form).getByLabelText('Pool name'), 'work-apis');
    expect(within(form).queryByText('Enter a pool name')).toBeNull();
    type(within(form).getByLabelText('Pool description (optional)'), ' work ');
    fireEvent.click(within(form).getByRole('button', { name: 'Create pool' }));

    expect(await screen.findByRole('button', { name: 'work-apis · 0' })).toBeDefined();
    expect(create).toHaveBeenCalledWith({ name: 'work-apis', description: 'work' });
    expect(within(screen.getByRole('region', { name: 'Create secret' })).getByRole('option', { name: 'work-apis' })).toBeDefined();
    expect(within(screen.getByRole('region', { name: 'Create secret' })).getByLabelText('Pool')).toHaveProperty('value', '00000000-0000-4000-8000-000000000033');
    expect(document.activeElement).toBe(within(screen.getByRole('region', { name: 'Create secret' })).getByLabelText('Pool'));
    expect(screen.queryByRole('button', { name: 'Close' })).toBeNull();

    fireEvent.click(screen.getByRole('button', { name: '+ New pool' }));
    const again = screen.getByRole('form', { name: 'Create pool' });
    type(within(again).getByLabelText('Pool name'), 'dup');
    create.mockResolvedValueOnce(err(conflict('Pool exists')));
    fireEvent.click(within(again).getByRole('button', { name: 'Create pool' }));
    expect(await screen.findByText('Pool exists')).toBeDefined();
    expect(create).toHaveBeenLastCalledWith({ name: 'dup' });

    create.mockResolvedValueOnce(err(forbidden('Owner routes require a loopback peer', { reason: 'owner_peer_denied' })));
    fireEvent.click(within(again).getByRole('button', { name: 'Create pool' }));
    expect(await screen.findByText('owner surface unreachable from this host')).toBeDefined();
  });

  it('shows a filtered pool with its description and deletes an empty pool after a confirmation', async () => {
    const described: SecretPoolsListOutput = pools.map((pool) => ({ ...pool, description: pool.name === 'dev' ? 'Development keys' : pool.description }));
    const remove = vi.fn<SecretsApi['secretPoolDelete']>((id) => Promise.resolve(ok({ pool: { id, name: 'dev', description: 'Development keys', createdAt: iso(0), updatedAt: iso(0) } })));
    render(<SecretsPage navigate={noop} client={makeClient({ secretPoolsList: () => Promise.resolve(ok(described)), secretPoolDelete: remove })} />);
    fireEvent.click(await screen.findByRole('button', { name: 'dev · 0' }));
    const group = screen.getByRole('region', { name: 'Pool dev' });
    expect(within(group).getByText('Development keys')).toBeDefined();
    expect(within(group).getByText('No secret in this pool yet.')).toBeDefined();
    fireEvent.click(within(group).getByRole('button', { name: 'Delete pool' }));
    expect(remove).not.toHaveBeenCalled();
    fireEvent.click(within(group).getByRole('button', { name: 'Delete dev' }));
    await waitFor(() => {
      expect(screen.queryByRole('button', { name: 'dev · 0' })).toBeNull();
    });
    expect(remove).toHaveBeenCalledWith(devPoolId);
    fireEvent.click(screen.getByRole('button', { name: 'personal-apis · 1' }));
    expect(within(screen.getByRole('region', { name: 'Pool personal-apis' })).queryByRole('button', { name: 'Delete pool' })).toBeNull();
  });

  it('says why a pool that holds only revoked secrets cannot be deleted', async () => {
    render(<SecretsPage navigate={noop} client={makeClient({ secretsList: () => Promise.resolve(ok([stored, { ...revoked, pool: 'dev' }])) })} />);
    fireEvent.click(await screen.findByRole('button', { name: 'dev · 0' }));
    const group = screen.getByRole('region', { name: 'Pool dev' });
    expect(within(group).getByText('Holds 1 revoked secret, so this pool cannot be deleted.')).toBeDefined();
    expect(within(group).queryByText('No secret in this pool yet.')).toBeNull();
    expect(within(group).queryByRole('button', { name: 'Delete pool' })).toBeNull();
  });

  it('opens and closes the pool and secret forms from their section headings', async () => {
    render(<SecretsPage navigate={noop} client={makeClient()} />);
    fireEvent.click(await screen.findByRole('button', { name: '+ New pool' }));
    expect(document.activeElement).toBe(within(screen.getByRole('form', { name: 'Create pool' })).getByLabelText('Pool name'));
    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
    expect(screen.queryByRole('form', { name: 'Create pool' })).toBeNull();
    expect(document.activeElement).toBe(screen.getByRole('button', { name: '+ New pool' }));
    fireEvent.click(screen.getByRole('button', { name: 'Store a secret' }));
    expect(document.activeElement).toBe(within(screen.getByRole('region', { name: 'Create secret' })).getByLabelText('Pool'));
    expect(screen.queryByRole('button', { name: 'Store a secret' })).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: 'Close' }));
    expect(screen.queryByRole('region', { name: 'Create secret' })).toBeNull();
    expect(document.activeElement).toBe(screen.getByRole('button', { name: 'Store a secret' }));
  });

  it('stores a secret, clears the value field and keeps the value out of the DOM and browser storage', async () => {
    const created: SecretCreateOutput = {
      secret: { ...stored, id: '00000000-0000-4000-8000-000000000043', pool: 'dev', name: 'example-api', approvalPolicy: 'auto' },
      warnings: [
        { reason: 'auto_policy', message: 'approval policy auto: calls may run without approval' },
        { reason: 'credential_gains_secret', message: 'credential_gains_secret: these credentials can use dev/example-api now: lookup-agent (00000000-0000-4000-8000-000000000051)' },
      ],
    };
    let listed: SecretPublic[] = [stored];
    const create = vi.fn<SecretsApi['secretCreate']>(() => {
      listed = [stored, created.secret];
      return Promise.resolve(ok(created));
    });
    render(<SecretsPage navigate={noop} client={makeClient({ secretCreate: create, secretsList: () => Promise.resolve(ok(listed)) })} />);

    fireEvent.click(await screen.findByRole('button', { name: 'Store a secret' }));
    const form = screen.getByRole('region', { name: 'Create secret' });
    fireEvent.change(within(form).getByLabelText('Pool'), { target: { value: devPoolId } });
    type(within(form).getByLabelText('Secret name'), 'example-api');
    type(within(form).getByLabelText('Header name'), 'X-Api-Key');
    fireEvent.change(within(form).getByLabelText('Value format'), { target: { value: 'raw' } });
    type(within(form).getByLabelText('Secret value'), plantedValue);
    expect(within(form).getByLabelText('Secret value')).toHaveProperty('type', 'password');
    type(within(form).getByLabelText('Hosts this secret may be sent to'), 'api.example.com\napi.example.com:8443');
    expect(within(form).getByLabelText('Hosts this secret may be sent to').getAttribute('aria-describedby')).toMatch(/-hint$/u);
    expect(within(form).getByText('More options (optional)').closest('details')?.open).toBe(false);
    type(within(form).getByLabelText('Extra request headers'), 'X-Trace');
    fireEvent.change(within(form).getByLabelText('Approval policy'), { target: { value: 'auto' } });
    expect(within(form).getByText('Agents that run without asking call without your approval; other agents ask you first.')).toBeDefined();
    type(within(form).getByLabelText('Calls per minute'), '10');
    type(within(form).getByLabelText('Calls per day'), '100');
    setGrace(form, 'Default overlap after a rotation', '600');
    expect(within(form).getByText('Fill both, or leave both empty to use the limit set for the whole bridge.')).toBeDefined();
    expect(within(form).getByText('Old value keeps working for 10 min')).toBeDefined();
    expect(within(form).getByLabelText('Secret value').getAttribute('aria-describedby')).toMatch(/-hint$/u);
    expect(within(form).getByText(/^The value is sent once and never shown again/u).id).toBe(within(form).getByLabelText('Secret value').getAttribute('aria-describedby'));
    type(within(form).getByLabelText('Description (optional)'), ' lookup ');
    fireEvent.click(within(form).getByRole('button', { name: 'Store secret' }));

    expect(await screen.findByText('Secret dev/example-api stored.')).toBeDefined();
    expect(create).toHaveBeenCalledWith({
      poolId: devPoolId,
      name: 'example-api',
      value: plantedValue,
      placement: { kind: 'header', name: 'X-Api-Key', scheme: 'raw' },
      hosts: [
        { host: 'api.example.com', scheme: 'https' },
        { host: 'api.example.com', scheme: 'https', port: 8443 },
      ],
      approvalPolicy: 'auto',
      extraRequestHeaders: ['X-Trace'],
      rateLimit: { callsPerMinute: 10, callsPerDay: 100 },
      graceSeconds: 600,
      description: 'lookup',
    });
    const warnings = within(form).getByRole('region', { name: 'Stored with warnings' });
    expect(warnings.textContent).toContain('Calls are approved automatically: agents that run without asking use this secret without your approval, on the hosts their own access covers. Other agents still ask you.');
    expect(warnings.textContent).toContain('These agent credentials can use this secret now: lookup-agent.');
    expect(warnings.textContent).not.toContain('00000000-0000-4000-8000-000000000051');
    expect(warnings.textContent).not.toContain('auto_policy');
    expect(within(form).getByLabelText('Secret value')).toHaveProperty('value', '');
    expect(await card('dev/example-api')).toBeDefined();
    expectNoValueAnywhere(plantedValue);
  });

  it('builds every placement kind, keeps the value on a field error and clears it only after a refused submit', async () => {
    const create = vi.fn<SecretsApi['secretCreate']>(() => Promise.resolve(err(validation('Value is too short', { reason: 'secret_too_short' }))));
    render(<SecretsPage navigate={noop} client={makeClient({ secretCreate: create })} />);
    fireEvent.click(await screen.findByRole('button', { name: 'Store a secret' }));
    const form = screen.getByRole('region', { name: 'Create secret' });
    const kind = within(form).getByLabelText('Sent in');
    expect(within(form).getByLabelText('Pool')).toHaveProperty('value', '');
    fireEvent.change(within(form).getByLabelText('Pool'), { target: { value: poolId } });
    const submit = () => {
      fireEvent.click(within(form).getByRole('button', { name: 'Store secret' }));
    };

    type(within(form).getByLabelText('Secret name'), 'basic-one');
    type(within(form).getByLabelText('Hosts this secret may be sent to'), 'api.example.com');
    fireEvent.change(kind, { target: { value: 'basic' } });
    type(within(form).getByLabelText('Secret value username'), 'robot');
    type(within(form).getByLabelText('Secret value password'), plantedValue);
    submit();
    expect(await screen.findByText('The bridge refused it: Value is too short. The value was cleared; paste it again.')).toBeDefined();
    expect(create).toHaveBeenLastCalledWith(expect.objectContaining({ placement: { kind: 'basic' }, value: { username: 'robot', password: plantedValue } }));
    expect(within(form).getByLabelText('Secret value password')).toHaveProperty('value', '');
    expect(within(form).getByLabelText('Secret value username')).toHaveProperty('value', '');

    fireEvent.change(kind, { target: { value: 'json_body' } });
    type(within(form).getByLabelText('JSON path'), 'auth.token');
    type(within(form).getByLabelText('Secret value'), plantedValue);
    submit();
    await screen.findByText('Storing secret…');
    expect(create).toHaveBeenLastCalledWith(expect.objectContaining({ placement: { kind: 'json_body', path: ['auth', 'token'] } }));

    fireEvent.change(kind, { target: { value: 'query' } });
    type(within(form).getByLabelText('Query parameter'), 'api_key');
    type(within(form).getByLabelText('Secret value'), plantedValue);
    submit();
    await screen.findByText('Storing secret…');
    expect(create).toHaveBeenLastCalledWith(expect.objectContaining({ placement: { kind: 'query', name: 'api_key' } }));

    fireEvent.change(kind, { target: { value: 'cookie' } });
    type(within(form).getByLabelText('Cookie name'), 'session');
    type(within(form).getByLabelText('Secret value'), plantedValue);
    submit();
    await screen.findByText('Storing secret…');
    expect(create).toHaveBeenLastCalledWith(expect.objectContaining({ placement: { kind: 'cookie', name: 'session' } }));

    fireEvent.change(kind, { target: { value: 'header' } });
    fireEvent.change(within(form).getByLabelText('Value format'), { target: { value: 'prefix' } });
    type(within(form).getByLabelText('Header name'), 'Authorization');
    type(within(form).getByLabelText('Prefix'), 'Key ');
    type(within(form).getByLabelText('Secret value'), plantedValue);
    submit();
    await screen.findByText('Storing secret…');
    expect(create).toHaveBeenLastCalledWith(expect.objectContaining({ placement: { kind: 'header', name: 'Authorization', scheme: 'prefix', prefix: 'Key ' } }));
    expect(create).toHaveBeenCalledTimes(5);

    const graceLabel = 'Default overlap after a rotation';
    const refusals: readonly [string, string, string][] = [
      ['Header name', 'Host', 'Placement header is not valid: check the name, prefix or path.'],
      ['Hosts this secret may be sent to', 'localhost', '"localhost" is not a host name. Example: api.example.com'],
      ['Calls per minute', 'x', 'Calls per minute must be a positive whole number.'],
      ['Calls per day', 'x', 'Calls per day must be a positive whole number.'],
      [graceLabel, '-1', 'Enter a whole number of seconds, e.g. 3600 for one hour.'],
    ];
    const valid: Record<string, string> = { 'Header name': 'Authorization', 'Hosts this secret may be sent to': 'api.example.com', 'Calls per minute': '5', 'Calls per day': '50', [graceLabel]: '0' };
    type(within(form).getByLabelText('Secret value'), plantedValue);
    for (const [label, value, message] of refusals) {
      for (const [field, good] of Object.entries(valid)) type(within(form).getByLabelText(field), good);
      if (label === graceLabel) setGrace(form, label, value);
      else type(within(form).getByLabelText(label), value);
      submit();
      expect(await within(form).findByText(message)).toBeDefined();
      const field = within(form).getByLabelText(label === graceLabel ? 'seconds' : label);
      expect(field.getAttribute('aria-invalid')).toBe('true');
      expect(document.activeElement).toBe(field);
      expect(within(form).getByLabelText('Secret value')).toHaveProperty('value', plantedValue);
    }
    for (const [field, good] of Object.entries(valid)) type(within(form).getByLabelText(field), good);
    type(within(form).getByLabelText('Secret value'), '');
    submit();
    expect(await within(form).findByText('Enter the secret value.')).toBeDefined();
    expect(create).toHaveBeenCalledTimes(5);
    expectNoValueAnywhere(plantedValue);
  });

  it('reviews a settings change field by field with who gains or loses access, and saves only after confirmation', async () => {
    const saved: SecretPublic = {
      ...stored,
      pool: 'dev',
      placement: { kind: 'header', name: 'X-Token', scheme: 'token' },
      hosts: [...stored.hosts, { host: 'other.example.com', scheme: 'http' }],
      extraRequestHeaders: ['X-GitHub-Api-Version'],
      approvalPolicy: 'auto',
      rateLimit: { callsPerMinute: 5, callsPerDay: 50 },
      graceSeconds: 120,
      configVersion: 2,
    };
    const update = vi.fn<SecretsApi['secretUpdate']>((_id, input) =>
      Promise.resolve(
        ok({
          secret: input.dryRun === true ? stored : saved,
          warnings:
            input.dryRun === true
              ? [
                  { reason: 'insecure_transport', message: 'host other.example.com:80 uses http: the value travels without TLS' },
                  { reason: 'credential_gains_host', message: gainsMessage },
                  { reason: 'credential_loses_secret', message: losesMessage },
                ]
              : [{ reason: 'insecure_transport', message: 'host other.example.com:80 uses http: the value travels without TLS' }],
        }),
      ),
    );
    render(<SecretsPage navigate={noop} client={makeClient({ secretUpdate: update })} />);
    const todoist = await openCard('personal-apis/todoist');
    fireEvent.click(within(todoist).getByRole('tab', { name: 'Settings' }));
    const editor = within(todoist).getByRole('form', { name: 'Settings of personal-apis/todoist' });

    fireEvent.click(within(editor).getByRole('button', { name: 'Review changes' }));
    expect(await within(editor).findByText('Nothing changed.')).toBeDefined();
    expect(update).not.toHaveBeenCalled();

    type(within(editor).getByLabelText('Header name'), 'X-Token');
    fireEvent.change(within(editor).getByLabelText('Value format'), { target: { value: 'token' } });
    type(within(editor).getByLabelText('Hosts this secret may be sent to'), 'https://api.todoist.com\nhttp://other.example.com');
    type(within(editor).getByLabelText('Extra request headers (optional)'), 'X-GitHub-Api-Version');
    fireEvent.change(within(editor).getByLabelText('Approval policy'), { target: { value: 'auto' } });
    type(within(editor).getByLabelText('Calls per minute'), '5');
    type(within(editor).getByLabelText('Calls per day'), '50');
    setGrace(editor, 'Default overlap after a rotation', '120');
    fireEvent.change(within(editor).getByLabelText('Pool'), { target: { value: devPoolId } });
    fireEvent.click(within(editor).getByRole('button', { name: 'Review changes' }));

    const review = await within(editor).findByRole('region', { name: 'Review before saving' });
    expect(within(review).getAllByRole('listitem').map((item) => item.textContent)).toEqual([
      'Sent as: Authorization: Bearer … → X-Token: token …',
      'Hosts: + http://other.example.com',
      'Extra request headers: none → X-GitHub-Api-Version',
      'Approval policy: Calls need your approval (batched) → Calls approved automatically',
      'Rate limit: 60/min · 2,000/day → 5/min · 50/day',
      'Old value keeps working: not at all → 2\u00a0min',
      'Pool: personal-apis → dev',
      'other.example.com:80 uses plain http, so the value travels unencrypted.',
    ]);
    expect(within(review).getByText('repo-assistant can now call http://other.example.com with this secret without asking you, because calls to this secret are approved automatically.')).toBeDefined();
    expect(within(review).getByText('todo-assistant can no longer use this secret.')).toBeDefined();
    expect(review.className).toBe('confirm-notice review-block');
    expect(within(review).getByRole('list', { name: 'Also note' }).textContent).toContain('uses plain http');
    expect(within(review).getByText('Also note', { selector: 'p' })).toBeDefined();
    expect(review.textContent).not.toContain('00000000-0000-4000-8000-0000000000');
    expect(review.textContent).not.toContain('credential_');
    const patch = {
      placement: { kind: 'header', name: 'X-Token', scheme: 'token' },
      hosts: [
        { host: 'api.todoist.com', scheme: 'https' },
        { host: 'other.example.com', scheme: 'http' },
      ],
      extraRequestHeaders: ['X-GitHub-Api-Version'],
      approvalPolicy: 'auto',
      rateLimit: { callsPerMinute: 5, callsPerDay: 50 },
      graceSeconds: 120,
      poolId: devPoolId,
    };
    expect(update).toHaveBeenCalledTimes(1);
    expect(update).toHaveBeenLastCalledWith(secretId, { ...patch, dryRun: true });

    fireEvent.click(within(editor).getByRole('button', { name: 'Confirm changes' }));
    expect(await within(editor).findByText('Saved. Settings are now version 2.')).toBeDefined();
    expect(update).toHaveBeenLastCalledWith(secretId, patch);
    expect(within(editor).getByRole('region', { name: 'Saved with warnings' }).textContent).toContain('uses plain http');
    expect(within(editor).getByLabelText('Hosts this secret may be sent to')).toHaveProperty('value', 'https://api.todoist.com\nhttp://other.example.com');
  });

  it('marks the failing settings field, says when no credential gains access, drops a stale review and reports failures', async () => {
    const update = vi
      .fn<SecretsApi['secretUpdate']>()
      .mockResolvedValueOnce(err(validation('extra request header refused', { reason: 'forbidden_header' })))
      .mockResolvedValueOnce(ok({ secret: stored, warnings: [{ reason: 'auto_policy', message: 'approval policy auto' }] }))
      .mockResolvedValueOnce(ok({ secret: stored, warnings: [] }))
      .mockResolvedValueOnce(ok({ secret: stored, warnings: [] }));
    render(<SecretsPage navigate={noop} client={makeClient({ secretUpdate: update })} />);
    const todoist = await openCard('personal-apis/todoist');
    fireEvent.click(within(todoist).getByRole('tab', { name: 'Settings' }));
    const editor = within(todoist).getByRole('form', { name: 'Settings of personal-apis/todoist' });

    const refusals: readonly [string, string, string][] = [
      ['Hosts this secret may be sent to', 'not a host', '"not a host" is not a host name. Example: api.example.com'],
      ['Header name', 'Host', 'Placement header is not valid: check the name, prefix or path.'],
      ['Calls per day', '0', 'Calls per day must be a positive whole number.'],
      ['Default overlap after a rotation', 'soon', 'Enter a whole number of seconds, e.g. 3600 for one hour.'],
    ];
    for (const [label, value, message] of refusals) {
      if (label.startsWith('Default overlap')) setGrace(editor, label, value);
      else type(within(editor).getByLabelText(label), value);
      fireEvent.click(within(editor).getByRole('button', { name: 'Review changes' }));
      expect(await within(editor).findByText(message)).toBeDefined();
      const field = within(editor).getByLabelText(label.startsWith('Default overlap') ? 'seconds' : label);
      expect(field.getAttribute('aria-invalid')).toBe('true');
      expect(field.getAttribute('aria-describedby')).toContain('-error');
      expect(document.activeElement).toBe(field);
      type(field, label.startsWith('Hosts') ? 'api.todoist.com' : label === 'Header name' ? 'Authorization' : label === 'Calls per day' ? '2000' : '');
    }
    expect(within(editor).getByLabelText('Calls per minute').getAttribute('inputmode')).toBe('numeric');
    type(within(editor).getByLabelText('Calls per minute'), '');
    type(within(editor).getByLabelText('Calls per day'), '');
    fireEvent.click(within(editor).getByRole('button', { name: 'Review changes' }));
    expect(await within(editor).findByText('Nothing changed.')).toBeDefined();

    type(within(editor).getByLabelText('Extra request headers (optional)'), 'Authorization');
    fireEvent.click(within(editor).getByRole('button', { name: 'Review changes' }));
    expect(await within(editor).findByText('extra request header refused')).toBeDefined();

    type(within(editor).getByLabelText('Extra request headers (optional)'), 'X-Trace');
    fireEvent.click(within(editor).getByRole('button', { name: 'Review changes' }));
    expect(await within(editor).findByText('No agent credential gains or loses access with this change.')).toBeDefined();
    expect(within(editor).queryByText(/^Calls are approved automatically/u)).toBeNull();
    expect(within(editor).getByRole('region', { name: 'Review before saving' }).className).toBe('review-block review-neutral');
    type(within(editor).getByLabelText('Extra request headers (optional)'), 'X-Other');
    expect(within(editor).queryByRole('button', { name: 'Confirm changes' })).toBeNull();
    expect(within(editor).getByRole('button', { name: 'Review changes' })).toBeDefined();

    fireEvent.click(within(editor).getByRole('button', { name: 'Review changes' }));
    fireEvent.click(await within(editor).findByRole('button', { name: 'Cancel' }));
    expect(within(editor).queryByRole('button', { name: 'Confirm changes' })).toBeNull();

    fireEvent.click(within(editor).getByRole('button', { name: 'Review changes' }));
    await within(editor).findByRole('button', { name: 'Confirm changes' });
    update.mockResolvedValueOnce(err(conflict('Secret is revoked', { reason: 'secret_revoked' })));
    fireEvent.click(within(editor).getByRole('button', { name: 'Confirm changes' }));
    expect(await within(editor).findByText('Secret is revoked')).toBeDefined();
  });

  it('rotates with grace after a confirmation that names its consequence, clears the value and offers rollback', async () => {
    const rotate = vi.fn<SecretsApi['secretRotate']>(() => Promise.resolve(ok({ secret: rotated })));
    const rollback = vi.fn<SecretsApi['secretRollback']>(() => Promise.resolve(ok({ secret: { ...rotated, currentVersion: 3 } })));
    let listed: SecretPublic[] = [stored];
    const client = makeClient({ secretRotate: rotate, secretRollback: rollback, secretsList: () => Promise.resolve(ok(listed)) });
    render(<SecretsPage navigate={noop} client={client} />);
    const todoist = await openCard('personal-apis/todoist');
    expect(within(todoist).queryByRole('button', { name: 'Roll back' })).toBeNull();
    fireEvent.click(within(todoist).getByRole('tab', { name: 'Rotate' }));
    const panel = within(todoist).getByRole('form', { name: 'Rotate personal-apis/todoist' });

    fireEvent.submit(panel);
    expect(await within(panel).findByText('Enter the secret value.')).toBeDefined();
    type(within(panel).getByLabelText('New value'), rotatedValue);
    fireEvent.click(within(panel).getByRole('button', { name: 'Rotate' }));
    expect(within(panel).getByText('The new value is used from now on; the current value is destroyed at once, so you cannot switch back to it.')).toBeDefined();
    expect(within(panel).getByRole('button', { name: 'Confirm rotate' }).className).toBe('danger confirm');
    fireEvent.click(within(panel).getByRole('button', { name: 'Cancel' }));
    expect(within(panel).getByRole('option', { name: "None: the old value stops at once (this secret's default)" })).toBeDefined();
    expect(within(panel).queryByText(/Preselected/u)).toBeNull();
    setGrace(panel, 'Overlap for this rotation', '3600');
    expect(panel.querySelector('.field-effect')).toBeNull();
    fireEvent.click(within(panel).getByRole('button', { name: 'Rotate' }));
    expect(within(panel).getByText('The new value is used from now on; the current value keeps working for 1 h and you can switch back to it until then.')).toBeDefined();
    expect(within(todoist).queryByRole('button', { name: 'Revoke secret' })).toBeNull();
    expect(within(panel).getByRole('button', { name: 'Confirm rotate' }).className).toBe('primary');
    expect(rotate).not.toHaveBeenCalled();
    listed = [rotated];
    fireEvent.click(within(panel).getByRole('button', { name: 'Confirm rotate' }));

    const rotatedLine = await within(panel).findByText(/^The new value is current\. The old value still works until/u, { selector: '.action-message' });
    expect(rotatedLine.textContent).toMatch(/^The new value is current\. The old value still works until \d{1,2}:\d{2}.+, in .+\.$/u);
    expect(rotatedLine.textContent).not.toMatch(/version/iu);
    expect(rotate).toHaveBeenCalledWith(secretId, { value: rotatedValue, graceSeconds: 3600 });
    expect(within(panel).getByLabelText('New value')).toHaveProperty('value', '');
    expectNoValueAnywhere(rotatedValue);
    const rollbackLine = await within(todoist).findByText(/^The old value still works until/u, { selector: '.rollback .preview-line' });
    expect(rollbackLine.textContent).toMatch(/^The old value still works until \d{1,2}:\d{2}.+, in .+; you can switch back to it until then\.$/u);
    expect(rollbackLine.textContent).not.toContain('version');
    type(within(panel).getByLabelText('New value'), 'another-value');
    setGrace(panel, 'Overlap for this rotation', '60');
    fireEvent.click(within(panel).getByRole('button', { name: 'Rotate' }));
    expect(within(panel).getByText(/^You lose the option to undo the previous rotation\. /u)).toBeDefined();
    fireEvent.click(within(panel).getByRole('button', { name: 'Cancel' }));

    expect(within(todoist).getByText(/^Old value works until/u, { selector: '.card-tags .status-pill' })).toBeDefined();
    expect(todoist.querySelector('.secret-tags')?.textContent).not.toContain('Old value');
    fireEvent.click(within(todoist).getByRole('button', { name: 'Roll back' }));
    expect(within(todoist).getByText('The old value becomes current again; the new value stops working.')).toBeDefined();
    fireEvent.click(within(todoist).getByRole('button', { name: 'Cancel' }));
    fireEvent.click(within(todoist).getByRole('button', { name: 'Roll back' }));
    fireEvent.click(within(todoist).getByRole('button', { name: 'Confirm roll back' }));
    expect(await within(todoist).findByText('Rolled back: the old value is current again.')).toBeDefined();
    expect(rollback).toHaveBeenCalledWith(secretId);

    rollback.mockResolvedValueOnce(err(conflict('Grace window is closed', { reason: 'grace_expired' })));
    fireEvent.click(within(todoist).getByRole('button', { name: 'Roll back' }));
    fireEvent.click(within(todoist).getByRole('button', { name: 'Confirm roll back' }));
    expect(await within(todoist).findByText('Grace window is closed')).toBeDefined();
  });

  it('reports rotation refusals and a value cleared before confirmation', async () => {
    const basicSecret: SecretPublic = { ...stored, placement: { kind: 'basic' } };
    const rotate = vi
      .fn<SecretsApi['secretRotate']>()
      .mockResolvedValueOnce(err(validation('Value is too short', { reason: 'secret_too_short' })))
      .mockResolvedValueOnce(ok({ secret: { ...rotated, versions: [{ ...firstVersion, destroyedAt: iso(0) }, secondVersion] } }));
    render(<SecretsPage navigate={noop} client={makeClient({ secretRotate: rotate, secretsList: () => Promise.resolve(ok([basicSecret])) })} />);
    const basic = await openCard('personal-apis/todoist');
    fireEvent.click(within(basic).getByRole('tab', { name: 'Rotate' }));
    const panel = within(basic).getByRole('form', { name: 'Rotate personal-apis/todoist' });

    type(within(panel).getByLabelText('New value username'), 'robot');
    type(within(panel).getByLabelText('New value password'), rotatedValue);
    fireEvent.click(within(panel).getByRole('button', { name: 'Rotate' }));
    type(within(panel).getByLabelText('New value password'), '');
    expect(within(panel).queryByRole('button', { name: 'Confirm rotate' })).toBeNull();
    fireEvent.click(within(panel).getByRole('button', { name: 'Rotate' }));
    expect(await within(panel).findByText('Enter the username and the password.')).toBeDefined();

    type(within(panel).getByLabelText('New value password'), rotatedValue);
    setGrace(panel, 'Overlap for this rotation', 'later');
    fireEvent.click(within(panel).getByRole('button', { name: 'Rotate' }));
    expect(await within(panel).findByText('Enter a whole number of seconds, e.g. 3600 for one hour.')).toBeDefined();
    expect(within(panel).queryByRole('button', { name: 'Confirm rotate' })).toBeNull();
    expect(rotate).not.toHaveBeenCalled();

    setGrace(panel, 'Overlap for this rotation', '');
    type(within(panel).getByLabelText('New value password'), 'short');
    fireEvent.click(within(panel).getByRole('button', { name: 'Rotate' }));
    fireEvent.click(within(panel).getByRole('button', { name: 'Confirm rotate' }));
    expect(await within(panel).findByText('Value is too short. The new value was cleared; paste it again.')).toBeDefined();
    expect(rotate).toHaveBeenLastCalledWith(secretId, { value: { username: 'robot', password: 'short' } });

    type(within(panel).getByLabelText('New value username'), 'robot');
    type(within(panel).getByLabelText('New value password'), rotatedValue);
    fireEvent.click(within(panel).getByRole('button', { name: 'Rotate' }));
    fireEvent.keyDown(within(panel).getByRole('button', { name: 'Confirm rotate' }), { key: 'Escape' });
    expect(within(panel).queryByRole('button', { name: 'Confirm rotate' })).toBeNull();
    expect(document.activeElement).toBe(within(panel).getByRole('button', { name: 'Rotate' }));
    fireEvent.click(within(panel).getByRole('button', { name: 'Rotate' }));
    expect(document.activeElement).toBe(within(panel).getByRole('button', { name: 'Confirm rotate' }));
    fireEvent.click(within(panel).getByRole('button', { name: 'Confirm rotate' }));
    expect(await within(panel).findByText('The new value is current. The old value is destroyed.')).toBeDefined();
    expectNoValueAnywhere(rotatedValue);
  });

  it('revokes only after a confirmation that says leases end and the token stays valid at the provider', async () => {
    let listed: SecretPublic[] = [stored];
    const revoke = vi
      .fn<SecretsApi['secretRevoke']>()
      .mockResolvedValueOnce(err(conflict('Secret is already revoked')))
      .mockImplementationOnce(() => {
        listed = [{ ...stored, revokedAt: iso(0) }];
        return Promise.resolve(ok({ secret: { ...stored, revokedAt: iso(0) } }));
      });
    render(<SecretsPage navigate={noop} client={makeClient({ secretRevoke: revoke, secretsList: () => Promise.resolve(ok(listed)) })} />);
    const todoist = await openCard('personal-apis/todoist');

    expect(within(todoist).queryByText(/stays valid at the provider/u)).toBeNull();
    fireEvent.click(within(todoist).getByRole('button', { name: 'Revoke secret' }));
    const danger = within(todoist).getByRole('region', { name: 'Revoke todoist?' });
    expect(danger.className).toContain('confirm-notice--danger');
    expect(within(danger).getByRole('heading', { name: 'Revoke todoist?' })).toBeDefined();
    const notice = within(todoist).getByRole('status');
    expect(notice.textContent).not.toContain('device');
    expect(notice.textContent).toContain('The token stays valid at the provider until you revoke it there.');
    expect(notice.compareDocumentPosition(within(todoist).getByRole('button', { name: 'Revoke todoist' })) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    const confirm = within(todoist).getByRole('button', { name: 'Revoke todoist' });
    expect(fireEvent.keyDown(confirm, { key: 'Enter', repeat: true }), 'a held Enter must not reach the confirm button').toBe(false);
    expect(fireEvent.keyDown(confirm, { key: 'Enter', repeat: false })).toBe(true);
    fireEvent.click(within(todoist).getByRole('button', { name: 'Cancel' }));
    expect(within(todoist).queryByText(/stays valid at the provider/u)).toBeNull();
    expect(revoke).not.toHaveBeenCalled();

    fireEvent.click(within(todoist).getByRole('button', { name: 'Revoke secret' }));
    fireEvent.click(within(todoist).getByRole('button', { name: 'Revoke todoist' }));
    expect(await within(todoist).findByText('Secret is already revoked')).toBeDefined();
    fireEvent.click(within(todoist).getByRole('button', { name: 'Revoke secret' }));
    fireEvent.click(within(todoist).getByRole('button', { name: 'Revoke todoist' }));
    expect(await screen.findByText(/Secret personal-apis\/todoist revoked; every stored version is destroyed/u)).toBeDefined();
    expect(await screen.findByText('Revoked (1)')).toBeDefined();
    const after = await card('personal-apis/todoist');
    expect(within(after).getByText('Revoked', { selector: '.status-pill' })).toBeDefined();
    expect(within(after).queryByRole('button', { name: 'Revoke secret' })).toBeNull();
  });

  it('shows the latest calls with short operation IDs, the agents able to use the secret and the bucket state', async () => {
    const more: SecretUsageOutput = { ...usage, records: [{ seq: 3, at: iso(-9000), callKind: 'execute', operationRecordId: '00000000-0000-4000-8000-000000000302', credentialId: null }], nextCursor: null };
    const readUsage = vi
      .fn<SecretsApi['secretUsage']>()
      .mockResolvedValueOnce(ok({ ...usage, nextCursor: 4 }))
      .mockResolvedValueOnce(ok(more));
    const navigate = vi.fn<(to: string) => void>();
    render(<SecretsPage navigate={navigate} client={makeClient({ secretUsage: readUsage })} />);
    const todoist = await openCard('personal-apis/todoist');
    fireEvent.click(within(todoist).getByRole('tab', { name: 'Usage' }));

    const panel = await within(todoist).findByRole('region', { name: 'Usage of personal-apis/todoist' });
    expect(readUsage).toHaveBeenCalledWith(secretId, { limit: 10 }, expect.any(AbortSignal));
    expect(panel.textContent).toContain('2 of 60');
    expect(panel.textContent).toContain('9 of 2,000');
    expect(panel.textContent).toContain('todo-assistant · asks you first');
    expect(panel.textContent).not.toContain('00000000-0000-4000-8000-000000000051');
    expect(within(panel).getByRole('heading', { name: 'Latest 3 calls' })).toBeDefined();
    const rows = within(panel).getAllByRole('row');
    expect(rows).toHaveLength(5);
    expect(rows[0]?.textContent).toContain('Kind');
    expect(rows[0]?.textContent).toContain('Call');
    expect(rows[0]?.textContent).not.toContain('Call ID');
    expect(rows[1]?.textContent).toMatch(/day, /u);
    expect(rows[2]?.textContent).toMatch(/\d{1,2}:\d{2}:\d{2}/u);
    expect(rows[2]?.querySelector('.usage-call')?.textContent).toBe('https://api.todoist.com · HTTP 401');
    expect(rows[2]?.className).toBe('usage-row--link');
    expect(rows[2]?.querySelector('.usage-agent .call-chevron')?.getAttribute('aria-hidden')).toBe('true');
    expect(rows[3]?.className).toBe('');
    expect(rows[2]?.querySelector('.call-code')?.className).toBe('call-code refused');
    expect(rows[2]?.querySelector('code')).toBeNull();
    expect(rows[2]?.textContent).toContain('todo-assistant');
    expect(rows[3]?.textContent).toContain('owner check');
    expect(rows[4]?.textContent).toContain('unknown agent');
    expect(rows[4]?.querySelector('.usage-call')?.textContent).toBe('call');
    expect(within(panel).queryByRole('button', { name: 'Copy the full call ID' })).toBeNull();
    fireEvent.click(within(rows[2] ?? panel).getByRole('link'));
    expect(navigate).toHaveBeenCalledWith('/calls/00000000-0000-4000-8000-000000000700?record=00000000-0000-4000-8000-000000000300');
    fireEvent.click(within(panel).getByRole('link', { name: 'All calls with personal-apis/todoist in the Call log' }));
    expect(navigate).toHaveBeenLastCalledWith('/calls?open=personal-apis%2Ftodoist+00000000-0000-4000-8000-000000000051');

    fireEvent.click(within(panel).getByRole('button', { name: 'Show more' }));
    expect(await within(panel).findByRole('heading', { name: 'Latest 4 calls' })).toBeDefined();
    expect(readUsage).toHaveBeenLastCalledWith(secretId, { cursor: 4, limit: 10 });
    expect(within(panel).queryByRole('button', { name: 'Show more' })).toBeNull();
    expect(within(todoist).getByRole('tab', { name: 'Usage' }).getAttribute('aria-selected')).toBe('true');

    fireEvent.click(within(todoist).getByRole('tab', { name: 'Overview' }));
    expect(within(todoist).queryByRole('region', { name: 'Usage of personal-apis/todoist' })).toBeNull();
  });

  it('hides the kind column while every call has the same kind and reports paging failures', async () => {
    const same: SecretUsageOutput = { ...usage, records: usage.records.filter((record) => record.callKind === 'execute'), nextCursor: 2 };
    const readUsage = vi.fn<SecretsApi['secretUsage']>().mockResolvedValueOnce(ok(same)).mockResolvedValueOnce(err(unexpected));
    render(<SecretsPage navigate={noop} client={makeClient({ secretUsage: readUsage, secretsList: () => Promise.resolve(ok([stored])) })} />);
    const todoist = await openCard('personal-apis/todoist');
    fireEvent.click(within(todoist).getByRole('tab', { name: 'Usage' }));
    const table = await within(todoist).findByRole('table', { name: 'Recent calls' });
    expect(within(table).getAllByRole('row')[0]?.textContent).not.toContain('Kind');
    fireEvent.click(within(todoist).getByRole('button', { name: 'Show more' }));
    expect(await within(todoist).findByText('not expected in this test')).toBeDefined();
  });

  it('renders empty and failed usage', async () => {
    const readUsage = vi
      .fn<SecretsApi['secretUsage']>()
      .mockResolvedValueOnce(ok({ ...usage, records: [], credentials: [] }))
      .mockResolvedValueOnce(err(unexpected));
    render(<SecretsPage navigate={noop} client={makeClient({ secretUsage: readUsage, secretsList: () => Promise.resolve(ok([stored])) })} />);
    const todoist = await openCard('personal-apis/todoist');
    fireEvent.click(within(todoist).getByRole('tab', { name: 'Usage' }));
    expect(await within(todoist).findByText('No call has used this secret yet.')).toBeDefined();
    expect(within(todoist).getByText('No agent credential can use this secret now.')).toBeDefined();

    fireEvent.click(within(todoist).getByRole('tab', { name: 'Overview' }));
    fireEvent.click(within(todoist).getByRole('tab', { name: 'Usage' }));
    expect(within(todoist).getByText('Loading usage…')).toBeDefined();
    expect(await within(todoist).findByText('not expected in this test')).toBeDefined();
  });
});
