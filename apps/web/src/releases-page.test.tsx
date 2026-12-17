import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import type { ReleaseDetailOutput, ReleaseProfileChangeOutput, ReleaseProfilePublic, ReleasePublic, SecretPublic } from '#core/contract/index.js';
import { approvalInvalid, conflict, err, internal, ok, releaseBindingOf, releaseBindingText, releaseLeaseLength, type AppError } from '#core/domain/index.js';

import { createReadBudget, type ReadBudget } from './live-loader.js';
import { PendingReleaseRows as RowsView, PendingReleases as QueueView, ReleasesPage as PageView, useReleaseDetails, type ReleasesApi } from './releases-page.js';

const noop = (): undefined => undefined;

type WithBudget<P> = Omit<P, 'details'> & { budget: ReadBudget };

const PendingReleaseRows = ({ budget, ...props }: WithBudget<Parameters<typeof RowsView>[0]>) => <RowsView {...props} details={useReleaseDetails(props.client, budget, props.pending)} />;

const PendingReleases = ({ budget, ...props }: Omit<WithBudget<Parameters<typeof QueueView>[0]>, 'onRefresh'>) => (
  <QueueView {...props} onRefresh={props.onDecided} details={useReleaseDetails(props.client, budget, props.pending)} />
);

const ReleasesPage = ({ budget, ...props }: Omit<WithBudget<Parameters<typeof PageView>[0]>, 'onRefresh'>) => (
  <PageView {...props} onRefresh={props.onDecided} details={useReleaseDetails(props.client, budget, props.pending)} />
);

const unlimited: ReadBudget = { take: () => true };

const releaseId = '00000000-0000-4000-8000-000000000801';
const secondReleaseId = '00000000-0000-4000-8000-000000000802';
const profileId = '00000000-0000-4000-8000-000000000601';
const credentialId = '00000000-0000-4000-8000-000000000701';
const secretId = '00000000-0000-4000-8000-000000000501';
const basicSecretId = '00000000-0000-4000-8000-000000000502';
const renderedHash = 'a'.repeat(64);
const changedHash = 'b'.repeat(64);
const plantedValue = 'ztab-web-release-planted-4c1d9e7b2a';
const at = '2026-11-20T08:00:00.000Z';
const later = '2026-11-20T09:00:00.000Z';

const release = (overrides: Partial<ReleasePublic> = {}): ReleasePublic => ({
  id: releaseId,
  credential: { id: credentialId, name: 'node-exec' },
  profile: { id: profileId, name: 'kube-test-1' },
  secret: { id: secretId, pool: 'fleet-test', name: 'kube-agent' },
  profileConfigVersion: 2,
  status: 'pending',
  clientRef: null,
  claim: {
    freeArgs: ['get', '<img src=x onerror=alert(1)>'],
    hostname: '<b>device</b>',
    cwd: '/home/<i>agent</i>',
    cliVersion: '0.1.0',
    subcommand: 'exec-credential',
  },
  peer: '127.0.0.1',
  bindingHash: renderedHash,
  decidedBy: null,
  openedLease: false,
  createdAt: at,
  decidedAt: null,
  collectableUntil: null,
  collectedAt: null,
  expiresAt: later,
  secretVersion: null,
  refusal: null,
  report: null,
  ...overrides,
});

const detail = (overrides: Partial<ReleaseDetailOutput> = {}): ReleaseDetailOutput => ({
  release: release(),
  profile: { description: '', target: { kind: 'kubectl_exec_credential', expirySeconds: 600 }, command: null, configVersion: 2, deletedAt: null },
  secret: { releaseMode: 'lease', currentVersion: 4, revoked: false },
  grant: { mode: 'lease', leaseSeconds: 3600, leaseUntil: null, leaseLive: false },
  effectiveMode: 'lease',
  leaseWouldOpen: { seconds: 3600 },
  bindingCurrent: true,
  ...overrides,
});

const approvalDetail = detail({
  release: release({ id: secondReleaseId, profile: { id: profileId, name: 'gh-fleet' }, claim: { freeArgs: [], hostname: 'device', cwd: '/', cliVersion: '0.1.0', subcommand: 'run' } }),
  profile: { description: '', target: { kind: 'env', name: 'GH_TOKEN' }, command: { executable: '/usr/bin/gh', sha256: null, fixedArgs: ['api'], freeArgs: 'any', maxRunSeconds: null }, configVersion: 2, deletedAt: null },
  secret: { releaseMode: 'approval', currentVersion: 1, revoked: false },
  grant: { mode: 'approval', leaseSeconds: null, leaseUntil: null, leaseLive: false },
  effectiveMode: 'approval',
  leaseWouldOpen: null,
});

const secret = (overrides: Partial<SecretPublic> = {}): SecretPublic => ({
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
  currentVersion: 4,
  releaseMode: 'lease',
  versions: [],
  createdAt: at,
  updatedAt: at,
  lastUsedAt: null,
  revokedAt: null,
  ...overrides,
});

const storedProfile = (overrides: Partial<ReleaseProfilePublic> = {}): ReleaseProfilePublic => ({
  id: profileId,
  name: 'gh-fleet',
  description: 'gh on the fleet',
  secret: { id: secretId, pool: 'fleet-test', name: 'kube-agent' },
  target: { kind: 'env', name: 'GH_TOKEN' },
  command: { executable: '/usr/bin/gh', sha256: null, fixedArgs: ['api'], freeArgs: 'none', maxRunSeconds: 600 },
  argvAcknowledged: false,
  configVersion: 2,
  createdAt: at,
  updatedAt: at,
  deletedAt: null,
  grants: [
    { credentialId, credential: 'node-exec', mode: 'lease', leaseSeconds: 3600, releasesPerDay: 500, leaseUntil: later, leaseConfigVersion: 2, leaseLive: true, createdAt: at, removedAt: null },
  ],
  ...overrides,
});

const unexpected: AppError = { code: 'internal', message: 'not expected in this test' };

const makeClient = (overrides: Partial<ReleasesApi> = {}): ReleasesApi => ({
  releaseProfilesList: () => Promise.resolve(ok([])),
  releaseProfileCreate: () => Promise.resolve(err(unexpected)),
  releaseProfileUpdate: () => Promise.resolve(err(unexpected)),
  releaseGrantEndLease: () => Promise.resolve(err(unexpected)),
  releaseGrantPut: () => Promise.resolve(err(unexpected)),
  releasesList: () => Promise.resolve(ok([])),
  releaseGet: (id) => Promise.resolve(ok(id === secondReleaseId ? approvalDetail : detail())),
  releaseApprove: () => Promise.resolve(err(unexpected)),
  releaseReject: () => Promise.resolve(err(unexpected)),
  secretsList: () => Promise.resolve(ok([secret()])),
  ...overrides,
});

const inputValues = (): string =>
  [...document.querySelectorAll('input, textarea, select')]
    .map((element) => (element instanceof HTMLInputElement || element instanceof HTMLTextAreaElement || element instanceof HTMLSelectElement ? element.value : ''))
    .join('\n');

const storageText = (): string =>
  [window.localStorage, window.sessionStorage].flatMap((storage) => Object.keys(storage).flatMap((key) => [key, storage.getItem(key) ?? ''])).join('\n');

const type = (element: HTMLElement, value: string) => {
  fireEvent.change(element, { target: { value } });
};

const pendingOf = (...ids: string[]) => ({ kind: 'ready' as const, value: ids.map((id) => release({ id })) });

afterEach(() => {
  vi.restoreAllMocks();
});

const kubeCard = 'Release kube-test-1 for node-exec';
const ghCard = 'Release gh-fleet for node-exec';

describe('PendingReleases', () => {
  it('shows each command argument as its own chip, keeping spaces and marking an empty one apart from a literal pair of quotes', async () => {
    const spaced = detail({
      release: release({ claim: { freeArgs: ['a b', '', '""'], hostname: 'device', cwd: '/', cliVersion: '0.1.0', subcommand: 'run' } }),
      profile: { description: '', target: { kind: 'env', name: 'GH_TOKEN' }, command: { executable: '/usr/bin/gh', sha256: null, fixedArgs: ['api', ''], freeArgs: 'any', maxRunSeconds: null }, configVersion: 2, deletedAt: null },
    });
    render(<PendingReleases budget={unlimited} client={makeClient({ releaseGet: () => Promise.resolve(ok(spaced)) })} pending={pendingOf(releaseId)} onDecided={() => undefined} />);

    const card = await screen.findByRole('article', { name: kubeCard });
    const command = within(within(card).getByRole('region', { name: 'Trusted labels' })).getByText('Command').nextElementSibling;
    const fixedChips = [...(command?.querySelectorAll('.arg-chip') ?? [])];
    expect(fixedChips.map((chip) => chip.textContent)).toEqual(['/usr/bin/gh', 'api', 'empty argument']);
    expect(fixedChips.map((chip) => chip.classList.contains('arg-chip--empty'))).toEqual([false, false, true]);
    expect(fixedChips[2]?.getAttribute('title')).toBe('Empty argument');
    expect(command?.textContent).toBe('/usr/bin/gh api empty argument');
    const added = within(card).getByRole('region', { name: 'Arguments added by the device' });
    const deviceChips = [...added.querySelectorAll('[data-untrusted="true"] .arg-chip')];
    expect(deviceChips).toHaveLength(3);
    expect(deviceChips.map((chip) => chip.textContent)).toEqual(['a b', 'empty argument', '""']);
    expect(deviceChips.map((chip) => chip.classList.contains('arg-chip--empty'))).toEqual([false, true, false]);
    expect(deviceChips[1]?.getAttribute('title')).toBe('Empty argument added by the device');
    expect(deviceChips[2]?.getAttribute('title')).toBeNull();
    expect(added.textContent).toBe('Added by the device: a b empty argument ""');
    expect(added.querySelector('.device-args-label')?.textContent).toBe('Added by the device:');
  });

  it('shows what the owner approves, the device claims as text, the banner and the lease the approval would open', async () => {
    render(<PendingReleases budget={unlimited} client={makeClient()} pending={pendingOf(releaseId)} onDecided={() => undefined} />);

    const card = await screen.findByRole('article', { name: kubeCard });
    expect(card.querySelector('.status-pill')).toBeNull();
    expect(within(card).getByRole('heading', { name: 'What you approve', level: 4 })).toBeDefined();
    const trusted = within(card).getByRole('region', { name: 'Trusted labels' });
    for (const [label, value] of [
      ['Device', 'node-exec'],
      ['Profile', 'kube-test-1'],
      ['Secret', 'kube-agent'],
      ['Value goes into', 'a kubectl credential valid for 10m'],
    ] as const) {
      expect(within(trusted).getByText(label).nextElementSibling?.textContent).toBe(value);
    }
    expect([...trusted.querySelectorAll('dt')].map((term) => term.textContent)).toEqual(['Device', 'Profile', 'Secret', 'Value goes into', 'Command', 'Release mode']);
    expect(within(trusted).getByText('Command').nextElementSibling?.textContent).toBe('no command');
    expect(within(trusted).getByText('Release mode').nextElementSibling?.textContent).toBe('lease of 1\u00a0h');
    expect(trusted.querySelector('[data-untrusted="true"]')).toBeNull();
    expect(trusted.textContent).not.toContain('onerror');
    const added = within(card).getByRole('region', { name: 'Arguments added by the device' });
    expect(added.querySelector('[data-untrusted="true"]')?.textContent).toBe('get <img src=x onerror=alert(1)>');
    expect(added.compareDocumentPosition(within(card).getByRole('button', { name: 'Approve for 1h' })) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    const information = within(card).getByRole('region', { name: 'Not part of the approval' });
    expect(within(information).getByText('Pool').nextElementSibling?.textContent).toBe('fleet-test');
    expect(within(information).getByText('Secret version').nextElementSibling?.textContent).toBe('version 4 now; the device gets the version current when it picks the value up');
    expect(within(card).getByText(renderedHash).closest('details')?.open).toBe(false);
    const untrusted = within(card).getByRole('group', { name: 'Untrusted device claims' });
    expect(untrusted.className).toBe('technical-details device-claims');
    expect(untrusted.querySelector('summary')?.textContent).toBe('Device’s own report: host, folder, CLI version not verified');
    expect(untrusted.querySelector('.claims-body')?.className).toBe('untrusted claims-body');
    expect(untrusted.textContent).toContain('<b>device</b>');
    expect(untrusted.textContent).toContain('/home/<i>agent</i>');
    expect(untrusted.textContent).toContain('0.1.0 · exec-credential');
    expect(trusted.textContent).not.toContain('<b>device</b>');
    expect(document.querySelector('img, b, i')).toBeNull();
    const banner = screen.getByRole('note', { name: 'Release banner' });
    expect(banner.querySelector('.desktop-only')?.textContent).toBe('Approving gives the device the secret value. It cannot be taken back.');
    expect(banner.querySelector('.phone-only')?.textContent).toBe('Approving hands over the value for good.');
    expect(untrusted.querySelector('summary .claims-scope')?.textContent).toBe(': host, folder, CLI version');
    expect(within(card).getByLabelText('Let this device get this secret again without asking for 1h')).toHaveProperty('checked', true);
  });

  it('says a lease lets the device use any arguments when the profile allows them, and shows the expiry as relative time', async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(new Date('2026-11-20T08:46:00.000Z'));
    const open = detail({ profile: { ...approvalDetail.profile } });
    render(<PendingReleases budget={unlimited} client={makeClient({ releaseGet: () => Promise.resolve(ok(open)) })} pending={pendingOf(releaseId)} onDecided={() => undefined} />);

    const card = await screen.findByRole('article', { name: kubeCard });
    expect(within(card).getByLabelText('Let this device get this secret again without asking for 1h, with any arguments')).toHaveProperty('checked', true);
    const expiry = within(card).getByText('Expires in 14 min');
    expect(expiry.getAttribute('title')).toContain('2026');
    expect(expiry.getAttribute('datetime')).toBe(later);
    vi.useRealTimers();
  });

  it('reads each waiting release once and keeps its details when the list is refreshed, reading only the release that is new', async () => {
    const get = vi.fn<ReleasesApi['releaseGet']>((id) => Promise.resolve(ok(id === secondReleaseId ? approvalDetail : detail())));
    const client = makeClient({ releaseGet: get });
    const { rerender } = render(<PendingReleases budget={unlimited} client={client} pending={pendingOf(releaseId)} onDecided={() => undefined} />);
    await screen.findByRole('article', { name: kubeCard });
    rerender(<PendingReleases budget={unlimited} client={client} pending={pendingOf(releaseId, secondReleaseId)} onDecided={() => undefined} />);
    await screen.findByRole('article', { name: ghCard });
    expect(get.mock.calls.map(([id]) => id)).toEqual([releaseId, secondReleaseId]);
    expect(screen.getByRole('article', { name: kubeCard })).toBeDefined();
  });

  it('shows a card past the read budget as the trusted summary of its request, never approves it, and reads its details once on Show details', async () => {
    const approve = vi.fn<ReleasesApi['releaseApprove']>(() => Promise.resolve(ok(detail({ release: release({ status: 'approved', collectableUntil: later }) }))));
    const get = vi.fn<ReleasesApi['releaseGet']>((id) => Promise.resolve(ok(id === secondReleaseId ? approvalDetail : detail())));
    const budget = createReadBudget({ limit: 1, windowMs: 60_000 });
    const pending = { kind: 'ready' as const, value: [release(), release({ id: secondReleaseId, profile: { id: profileId, name: 'gh-fleet' }, bindingHash: changedHash })] };
    render(<PendingReleases client={makeClient({ releaseApprove: approve, releaseGet: get })} budget={budget} pending={pending} onDecided={() => undefined} />);

    await screen.findByRole('article', { name: kubeCard });
    const summary = screen.getByRole('article', { name: ghCard });
    expect(get.mock.calls.map(([id]) => id)).toEqual([releaseId]);
    expect(within(summary).getByRole('heading', { name: 'gh-fleet for node-exec', level: 3 })).toBeDefined();
    const trusted = within(summary).getByRole('region', { name: 'Trusted labels' });
    for (const [label, value] of [
      ['Device', 'node-exec'],
      ['Profile', 'gh-fleet'],
      ['Secret', 'kube-agent'],
    ] as const) {
      expect(within(trusted).getByText(label).nextElementSibling?.textContent).toBe(value);
    }
    expect([...trusted.querySelectorAll('.in-title dt')].map((term) => term.textContent)).toEqual(['Device', 'Profile']);
    expect(within(summary).getByText('Details not loaded yet. Show them to check this request before you approve.')).toBeDefined();
    expect(within(summary).queryByText(changedHash)).toBeNull();
    expect(within(summary).queryByRole('group', { name: 'Untrusted device claims' })).toBeNull();
    expect(within(summary).queryByRole('checkbox')).toBeNull();
    expect(within(summary).queryByRole('button', { name: /^Approve/u })).toBeNull();
    expect(within(summary).getByRole('button', { name: 'Show details' }).className).toBe('primary');
    expect(approve).not.toHaveBeenCalled();
    expect(budget.take(1)).toBe(false);

    fireEvent.click(within(summary).getByRole('button', { name: 'Show details' }));
    const shown = await screen.findByRole('article', { name: ghCard });
    await within(shown).findByText('Command');
    expect(get.mock.calls.map(([id]) => id)).toEqual([releaseId, secondReleaseId]);
    expect(within(shown).queryByRole('button', { name: 'Show details' })).toBeNull();
    fireEvent.click(within(shown).getByRole('button', { name: 'Approve once' }));
    expect(approve).toHaveBeenCalledWith(secondReleaseId, { expectedReleaseHash: renderedHash });
  });

  it('rejects a request past the read budget from its summary without reading its details', async () => {
    const reject = vi.fn<ReleasesApi['releaseReject']>(() => Promise.resolve(ok(release({ status: 'rejected', decidedBy: 'owner' }))));
    const get = vi.fn<ReleasesApi['releaseGet']>(() => Promise.resolve(ok(detail())));
    const onDecided = vi.fn();
    render(<PendingReleases client={makeClient({ releaseReject: reject, releaseGet: get })} budget={{ take: () => false }} pending={pendingOf(releaseId)} onDecided={onDecided} />);

    const summary = await screen.findByRole('article', { name: kubeCard });
    fireEvent.click(within(summary).getByRole('button', { name: 'Reject' }));
    expect(await screen.findByText('Request from node-exec for kube-test-1 rejected.')).toBeDefined();
    expect(reject).toHaveBeenCalledWith(releaseId);
    expect(get).not.toHaveBeenCalled();
    expect(onDecided).toHaveBeenCalledTimes(1);
  });

  it('approves with the hash of what it rendered and the lease choice, then reports the decision', async () => {
    const approve = vi.fn<ReleasesApi['releaseApprove']>(() =>
      Promise.resolve(
        ok(
          detail({
            release: release({ status: 'approved', decidedBy: 'owner', openedLease: true, collectableUntil: later }),
            grant: { mode: 'lease', leaseSeconds: 3600, leaseUntil: later, leaseLive: true },
            leaseWouldOpen: null,
          }),
        ),
      ),
    );
    const get = vi.fn<ReleasesApi['releaseGet']>(() => Promise.resolve(ok(detail())));
    const onDecided = vi.fn();
    render(<PendingReleases budget={unlimited} client={makeClient({ releaseApprove: approve, releaseGet: get })} pending={pendingOf(releaseId)} onDecided={onDecided} />);

    const card = await screen.findByRole('article', { name: kubeCard });
    get.mockImplementation(() => Promise.resolve(ok(detail({ release: release({ bindingHash: changedHash }) }))));
    fireEvent.click(within(card).getByRole('button', { name: 'Approve for 1h' }));
    expect(approve).toHaveBeenCalledWith(releaseId, { expectedReleaseHash: renderedHash, openLease: true });
    expect(await screen.findByText(/^Approved kube-test-1 for node-exec: the device can fetch the value until .*\. It can get it again without asking until /u)).toBeDefined();
    expect(onDecided).toHaveBeenCalledTimes(1);
    expect(get).toHaveBeenCalledTimes(1);
  });

  it('names the approval after the lease choice, sends openLease false when unticked and no openLease for an approval grant', async () => {
    const approve = vi.fn<ReleasesApi['releaseApprove']>(() => Promise.resolve(ok(detail({ release: release({ status: 'approved', collectableUntil: later }) }))));
    render(<PendingReleases budget={unlimited} client={makeClient({ releaseApprove: approve })} pending={pendingOf(releaseId, secondReleaseId)} onDecided={() => undefined} />);

    const leased = await screen.findByRole('article', { name: kubeCard });
    expect(within(leased).getByRole('button', { name: 'Approve for 1h' })).toBeDefined();
    fireEvent.click(within(leased).getByRole('checkbox'));
    fireEvent.click(within(leased).getByRole('button', { name: 'Approve once' }));
    const plain = await screen.findByRole('article', { name: ghCard });
    expect(within(plain).queryByRole('checkbox')).toBeNull();
    expect(within(plain).getByText('Command').nextElementSibling?.textContent).toBe('/usr/bin/gh api');
    expect(within(plain).getByText('Release mode').nextElementSibling?.textContent).toBe('asks you every time');
    expect(within(plain).queryByRole('region', { name: 'Arguments added by the device' })).toBeNull();
    expect(within(plain).queryByText('Approval rule')).toBeNull();
    expect(within(plain).queryByText('Lease')).toBeNull();
    fireEvent.click(within(plain).getByRole('button', { name: 'Approve once' }));
    expect(approve.mock.calls).toEqual([
      [releaseId, { expectedReleaseHash: renderedHash, openLease: false }],
      [secondReleaseId, { expectedReleaseHash: renderedHash }],
    ]);
    expect(await screen.findByText(/the device can fetch the value until [^.]*\.$/u)).toBeDefined();
  });

  it('renders the release again after approval_invalid and approves the new rendering with its own hash', async () => {
    const approve = vi
      .fn<ReleasesApi['releaseApprove']>()
      .mockResolvedValueOnce(err(approvalInvalid('The release no longer matches what was rendered; render it again', { reason: 'release_hash_mismatch' })))
      .mockResolvedValueOnce(err(conflict('Release is not pending', { reason: 'release_not_pending' })));
    const get = vi.fn<ReleasesApi['releaseGet']>(() => Promise.resolve(ok(detail())));
    render(<PendingReleases budget={unlimited} client={makeClient({ releaseApprove: approve, releaseGet: get })} pending={pendingOf(releaseId)} onDecided={() => undefined} />);

    const card = await screen.findByRole('article', { name: kubeCard });
    get.mockImplementation(() => Promise.resolve(ok(detail({ release: release({ bindingHash: changedHash }) }))));
    fireEvent.click(within(card).getByRole('button', { name: 'Approve for 1h' }));
    expect(await within(card).findByText('This request changed since it was shown. It is shown again: check it before you approve.')).toBeDefined();
    await within(card).findByText(changedHash);
    fireEvent.click(within(card).getByRole('button', { name: 'Approve for 1h' }));
    expect(await within(card).findByText('Release is not pending')).toBeDefined();
    expect(approve.mock.calls.map(([, input]) => input.expectedReleaseHash)).toEqual([renderedHash, changedHash]);
  });

  it('rejects a release and shows a failed rejection', async () => {
    const reject = vi
      .fn<ReleasesApi['releaseReject']>()
      .mockResolvedValueOnce(err(conflict('Release is not pending', { reason: 'release_not_pending' })))
      .mockResolvedValueOnce(ok(release({ status: 'rejected', decidedBy: 'owner' })));
    const onDecided = vi.fn();
    render(<PendingReleases budget={unlimited} client={makeClient({ releaseReject: reject })} pending={pendingOf(releaseId)} onDecided={onDecided} />);

    const card = await screen.findByRole('article', { name: kubeCard });
    fireEvent.click(within(card).getByRole('button', { name: 'Reject' }));
    expect(await within(card).findByText('Release is not pending')).toBeDefined();
    fireEvent.click(within(card).getByRole('button', { name: 'Reject' }));
    expect(await screen.findByText('Request from node-exec for kube-test-1 rejected.')).toBeDefined();
    expect(reject).toHaveBeenCalledWith(releaseId);
    expect(onDecided).toHaveBeenCalledTimes(1);
  });

  it('offers only a dismissal, with the reason under the title, for a release whose grant, profile, claim or mode no longer matches', async () => {
    const variants: Array<readonly [ReleaseDetailOutput, string]> = [
      [detail({ grant: null, effectiveMode: null, leaseWouldOpen: null }), 'The device no longer has access to this profile.'],
      [detail({ profile: { ...detail().profile, configVersion: 3 } }), 'The profile changed after the request. Ask the device to request again.'],
      [detail({ profile: { ...detail().profile, deletedAt: later } }), 'The profile changed after the request. Ask the device to request again.'],
      [detail({ release: release({ claim: null }) }), 'The details of this request were purged. Ask the device to request again.'],
      [detail({ secret: { releaseMode: 'off', currentVersion: 4, revoked: false }, effectiveMode: null, leaseWouldOpen: null }), 'This secret is not released to devices any more.'],
    ];
    for (const [variant, reason] of variants) {
      const { unmount } = render(<PendingReleases budget={unlimited} client={makeClient({ releaseGet: () => Promise.resolve(ok(variant)) })} pending={pendingOf(releaseId)} onDecided={() => undefined} />);
      const card = await screen.findByRole('article', { name: kubeCard });
      expect(within(card).getByText(reason)).toBeDefined();
      expect(within(card).getByText('Cannot approve', { selector: '.status-pill' })).toBeDefined();
      expect(within(card).queryByRole('button', { name: /^Approve/u })).toBeNull();
      expect(within(card).getByRole('button', { name: 'Dismiss request' })).toBeDefined();
      unmount();
    }
    render(<PendingReleases budget={unlimited} client={makeClient({ releaseGet: () => Promise.resolve(ok(detail({ release: release({ claim: null }) }))) })} pending={pendingOf(releaseId)} onDecided={() => undefined} />);
    await screen.findByRole('article', { name: kubeCard });
    expect(screen.queryByRole('group', { name: 'Untrusted device claims' })).toBeNull();
    expect(screen.queryByText('Approval rule')).toBeNull();
    expect(screen.getByRole('region', { name: 'Releases waiting for approval' }).querySelector('.count')?.textContent).toBe('0 to decide · 1 no longer valid');
  });

  it('says a release whose binding moved after the request has to be requested again, offers no approval or lease and sends nothing', async () => {
    const approve = vi.fn<ReleasesApi['releaseApprove']>(() => Promise.resolve(err(unexpected)));
    const moved = detail({ grant: { mode: 'lease', leaseSeconds: 28_800, leaseUntil: null, leaseLive: false }, bindingCurrent: false, leaseWouldOpen: null });
    render(<PendingReleases budget={unlimited} client={makeClient({ releaseApprove: approve, releaseGet: () => Promise.resolve(ok(moved)) })} pending={pendingOf(releaseId)} onDecided={() => undefined} />);

    const card = await screen.findByRole('article', { name: kubeCard });
    expect(within(card).getByText('The access settings changed after the request. Ask the device to request again.')).toBeDefined();
    expect(within(card).queryByRole('button', { name: /^Approve/u })).toBeNull();
    expect(within(card).queryByRole('checkbox')).toBeNull();
    expect(within(card).queryByText('Lease')).toBeNull();
    fireEvent.click(within(card).getByRole('button', { name: 'Dismiss request' }));
    expect(await within(card).findByText('not expected in this test')).toBeDefined();
    expect(approve).not.toHaveBeenCalled();
  });

  it("states the lease of today's settings on a card that can no longer be approved", async () => {
    const stale = detail({ bindingCurrent: false, leaseWouldOpen: null });
    render(<PendingReleases budget={unlimited} client={makeClient({ releaseGet: () => Promise.resolve(ok(stale)) })} pending={pendingOf(releaseId)} onDecided={() => undefined} />);

    const card = await screen.findByRole('article', { name: kubeCard });
    expect(within(card).getByRole('heading', { name: "Request, with today's settings", level: 4 })).toBeDefined();
    const trusted = within(card).getByRole('region', { name: 'Trusted labels' });
    expect(within(trusted).getByText('Release mode').nextElementSibling?.textContent).toBe('lease of 1\u00a0h');
  });

  it('puts the releases that can be approved before the ones that cannot', async () => {
    const stale = detail({ bindingCurrent: false, leaseWouldOpen: null });
    render(
      <PendingReleases
        budget={unlimited}
        client={makeClient({ releaseGet: (id) => Promise.resolve(ok(id === releaseId ? stale : approvalDetail)) })}
        pending={pendingOf(releaseId, secondReleaseId)}
        onDecided={() => undefined}
      />,
    );
    await screen.findByRole('article', { name: ghCard });
    expect(screen.getAllByRole('article').map((article) => article.getAttribute('aria-label'))).toEqual([ghCard, kubeCard]);
    expect(within(screen.getByRole('article', { name: kubeCard })).getByRole('heading', { name: "Request, with today's settings", level: 4 })).toBeDefined();
    expect(within(screen.getByRole('article', { name: kubeCard })).getByText('Cannot approve', { selector: '.status-pill' })).toBeDefined();
    expect(screen.getByRole('region', { name: 'Releases waiting for approval' }).querySelector('.count')?.textContent).toBe('1 to decide · 1 no longer valid');
  });

  it('shows loading, empty, list and detail errors, and the banner only while a release waits', async () => {
    const { rerender } = render(<PendingReleases budget={unlimited} client={makeClient()} pending={{ kind: 'loading' }} onDecided={() => undefined} />);
    expect(screen.getByText('Loading releases…')).toBeDefined();
    rerender(<PendingReleases budget={unlimited} client={makeClient()} pending={{ kind: 'error', error: internal('list failed') }} onDecided={() => undefined} />);
    expect(screen.getByText('list failed')).toBeDefined();
    rerender(<PendingReleases budget={unlimited} client={makeClient()} pending={{ kind: 'ready', value: [] }} onDecided={() => undefined} />);
    expect(screen.getByText('No device is waiting for a secret.')).toBeDefined();
    expect(screen.queryByRole('note', { name: 'Release banner' })).toBeNull();
    rerender(<PendingReleases budget={unlimited} client={makeClient({ releaseGet: () => Promise.resolve(err(internal('detail failed'))) })} pending={pendingOf(releaseId)} onDecided={() => undefined} />);
    expect(await screen.findByText('detail failed')).toBeDefined();
  });
});

describe('PendingReleaseRows', () => {
  const targetOnly = detail({ release: release({ claim: { freeArgs: [], hostname: 'device', cwd: '/', cliVersion: '0.1.0', subcommand: 'exec-credential' } }) });

  it('shows each waiting release as one row with a plain sentence, the decision and a link to the full card', async () => {
    const navigate = vi.fn<(to: string) => void>();
    const approve = vi.fn<ReleasesApi['releaseApprove']>(() => Promise.resolve(ok(detail({ release: release({ status: 'approved', collectableUntil: later }) }))));
    const stale = detail({ release: release({ id: secondReleaseId, profile: { id: profileId, name: 'registry-login' } }), bindingCurrent: false, leaseWouldOpen: null });
    const onDecided = vi.fn();
    render(
      <PendingReleaseRows
        budget={unlimited}
        client={makeClient({ releaseApprove: approve, releaseGet: (id) => Promise.resolve(ok(id === releaseId ? targetOnly : stale)) })}
        pending={pendingOf(secondReleaseId, releaseId)}
        onDecided={onDecided}
        navigate={navigate}
      />,
    );

    const row = await screen.findByRole('listitem', { name: kubeCard });
    expect(screen.getAllByRole('listitem').map((item) => item.getAttribute('aria-label'))).toEqual([kubeCard, 'Release registry-login for node-exec']);
    expect(within(row).getByText('Gives the secret kube-agent to a kubectl credential valid for 10m on node-exec, and lets it fetch again for 1h without asking.')).toBeDefined();
    fireEvent.click(within(row).getByRole('checkbox'));
    expect(within(row).getByText('Gives the secret kube-agent to a kubectl credential valid for 10m on node-exec, once.')).toBeDefined();
    const staleRow = screen.getByRole('listitem', { name: 'Release registry-login for node-exec' });
    expect(within(staleRow).getByText('The access settings changed after the request. Ask the device to request again.')).toBeDefined();
    expect(within(staleRow).queryByRole('button', { name: /^Approve/u })).toBeNull();
    fireEvent.click(within(row).getByRole('link', { name: 'Details' }));
    expect(navigate).toHaveBeenCalledWith('/releases');
    expect(screen.getAllByRole('note', { name: 'Release banner' })).toHaveLength(1);
    expect(screen.getByRole('region', { name: 'Releases waiting for approval' }).querySelector('.count')?.textContent).toBe('1 to decide · 1 no longer valid');
    fireEvent.click(within(row).getByRole('button', { name: 'Approve once' }));
    expect(await screen.findByText(/^Approved kube-test-1 for node-exec/u)).toBeDefined();
    expect(onDecided).toHaveBeenCalledTimes(1);
  });

  it('offers no approval in a row whose profile runs a command or whose device added arguments, only the way to the full card and Reject', async () => {
    const navigate = vi.fn<(to: string) => void>();
    const approve = vi.fn<ReleasesApi['releaseApprove']>(() => Promise.resolve(err(unexpected)));
    const reject = vi.fn<ReleasesApi['releaseReject']>(() => Promise.resolve(ok(release({ status: 'rejected', decidedBy: 'owner' }))));
    const withArgs = detail({
      release: release({ claim: { freeArgs: ['x'], hostname: 'device', cwd: '/', cliVersion: '0.1.0', subcommand: 'run' } }),
      profile: { ...approvalDetail.profile },
    });
    const added = detail({ release: release({ id: secondReleaseId, profile: { id: profileId, name: 'registry-login' }, claim: { freeArgs: ['x'], hostname: 'device', cwd: '/', cliVersion: '0.1.0', subcommand: 'run' } }) });
    render(
      <PendingReleaseRows
        budget={unlimited}
        client={makeClient({ releaseApprove: approve, releaseReject: reject, releaseGet: (id) => Promise.resolve(ok(id === releaseId ? withArgs : added)) })}
        pending={pendingOf(releaseId, secondReleaseId)}
        onDecided={() => undefined}
        navigate={navigate}
      />,
    );

    const row = await screen.findByRole('listitem', { name: kubeCard });
    const argsRow = await screen.findByRole('listitem', { name: 'Release registry-login for node-exec' });
    for (const item of [row, argsRow]) {
      expect(within(item).queryByRole('button', { name: /^Approve/u })).toBeNull();
      expect(within(item).queryByRole('checkbox')).toBeNull();
      expect(within(item).getByText(/Check the full command on its card before you approve\.$/u)).toBeDefined();
      expect(within(item).getByRole('button', { name: 'Details' }).className).toBe('primary');
    }
    expect(within(row).getByText(/^Asks for the secret kube-agent to run \/usr\/bin\/gh\./u)).toBeDefined();
    fireEvent.click(within(row).getByRole('button', { name: 'Details' }));
    expect(navigate).toHaveBeenCalledWith('/releases');
    fireEvent.click(within(row).getByRole('button', { name: 'Reject' }));
    expect(await screen.findByText('Request from node-exec for kube-test-1 rejected.')).toBeDefined();
    expect(reject).toHaveBeenCalledWith(releaseId);
    expect(approve).not.toHaveBeenCalled();
  });

  it('shows a row past the read budget as its trusted summary with approval disabled, and loads it on Show details', async () => {
    const get = vi.fn<ReleasesApi['releaseGet']>(() => Promise.resolve(ok(targetOnly)));
    let allowed = false;
    render(<PendingReleaseRows budget={{ take: () => allowed }} client={makeClient({ releaseGet: get })} pending={pendingOf(releaseId)} onDecided={() => undefined} navigate={noop} />);

    const row = await screen.findByRole('listitem', { name: kubeCard });
    expect(within(row).getByText(/^Asks for the secret kube-agent\. Details not loaded yet\./u)).toBeDefined();
    expect(within(row).queryByRole('button', { name: /^Approve/u })).toBeNull();
    expect(get).not.toHaveBeenCalled();
    allowed = true;
    fireEvent.click(within(row).getByRole('button', { name: 'Show details' }));
    await waitFor(() => {
      expect(within(screen.getByRole('listitem', { name: kubeCard })).getByRole('button', { name: 'Approve for 1h' })).toBeDefined();
    });
    expect(get).toHaveBeenCalledTimes(1);
  });

  it('says a row is loading while its details are on the way', () => {
    render(<PendingReleaseRows budget={unlimited} client={makeClient({ releaseGet: () => new Promise(() => undefined) })} pending={pendingOf(releaseId)} onDecided={() => undefined} navigate={noop} />);
    expect(within(screen.getByRole('listitem')).getByText('Loading release…')).toBeDefined();
  });

  it('renders nothing while nothing waits', () => {
    const { container } = render(<PendingReleaseRows budget={unlimited} client={makeClient()} pending={{ kind: 'ready', value: [] }} onDecided={() => undefined} navigate={noop} />);
    expect(container.textContent).toBe('');
  });
});

const releasesPage = (client: ReleasesApi, navigate: (to: string) => void = noop) =>
  render(<ReleasesPage budget={unlimited} navigate={navigate} client={client} pending={{ kind: 'ready', value: [] }} onDecided={() => undefined} />);

const changed = (profile: ReleaseProfilePublic, warnings: ReleaseProfileChangeOutput['warnings'] = []): ReleaseProfileChangeOutput => ({ profile, warnings });

describe('ReleasesPage profiles', () => {
  it('lists profiles with their command and the devices allowed, in words, with the way to the release settings of the secret', async () => {
    const navigate = vi.fn<(to: string) => void>();
    const waiting = { credentialId: '00000000-0000-4000-8000-000000000702', credential: 'node-build', mode: 'lease' as const, leaseSeconds: 7200, releasesPerDay: 20, leaseUntil: null, leaseConfigVersion: null, leaseLive: false, createdAt: at, removedAt: null };
    const asking = { ...waiting, credentialId: '00000000-0000-4000-8000-000000000703', credential: 'node-hub', mode: 'approval' as const, leaseSeconds: null };
    releasesPage(
      makeClient({
        releaseProfilesList: () =>
          Promise.resolve(
            ok([
              storedProfile({ grants: [...storedProfile().grants, waiting, asking] }),
              storedProfile({ id: '00000000-0000-4000-8000-000000000602', name: 'kube-test-1', description: '', target: { kind: 'kubectl_exec_credential', expirySeconds: 600 }, command: null, grants: [] }),
            ]),
          ),
      }),
      navigate,
    );

    const gh = await screen.findByRole('article', { name: 'Profile gh-fleet' });
    expect(within(gh).getByText('Secret').nextElementSibling?.textContent).toBe('fleet-test/kube-agent');
    expect(within(gh).getByText('Value goes into').nextElementSibling?.textContent).toBe('the environment variable GH_TOKEN');
    expect(within(gh).getByText('Command').nextElementSibling?.textContent).toBe('/usr/bin/gh api · no extra arguments · stops after 10m');
    expect(gh.textContent).toContain('gh on the fleet');
    expect(gh.textContent).not.toContain(profileId);
    const devices = within(within(gh).getByLabelText('Devices allowed for gh-fleet')).getAllByRole('listitem').map((item) => item.textContent);
    expect(devices[0]).toMatch(/^node-exec: can get it without asking until .*, up to 500 releases a day$/u);
    expect(devices.slice(1)).toEqual(['node-build: can get it without asking for 2h after you approve, up to 20 releases a day', 'node-hub: asks you every time, up to 20 releases a day']);
    expect(gh.textContent).not.toMatch(/\blease\b/u);
    const kube = screen.getByRole('article', { name: 'Profile kube-test-1' });
    expect(within(kube).getByText('Command').nextElementSibling?.textContent).toBe('no command');
    expect(within(kube).getByText('Devices allowed').nextElementSibling?.textContent).toBe('none yet');
    expect(within(kube).getByRole('link', { name: 'Allow a device on Secrets' })).toBeDefined();
    expect(within(gh).getByText('Devices allowed').closest('div')?.parentElement?.firstElementChild?.textContent).toMatch(/^Devices allowed/u);
    expect(screen.getByRole('region', { name: 'Release profiles' }).querySelector('.count')?.textContent).toBe('2 profiles');
    expect(within(gh).getByRole('link', { name: 'Manage devices on Secrets' }).closest('.actions')).not.toBeNull();
    fireEvent.click(within(gh).getByRole('link', { name: 'Manage devices on Secrets' }));
    expect(navigate).toHaveBeenCalledWith(`/secrets?release=${secretId}`);
    expect(screen.queryByRole('form', { name: 'Create release profile' })).toBeNull();
  });

  it('creates a profile, showing the argv_visible, stdout_read and free_args_any warnings in words before the confirm step', async () => {
    const create = vi.fn<ReleasesApi['releaseProfileCreate']>((input) =>
      Promise.resolve(ok(changed(storedProfile({ name: input.name, configVersion: 1 }), [{ reason: 'free_args_any', message: 'the device may append any arguments' }]))),
    );
    const list = vi.fn<ReleasesApi['releaseProfilesList']>(() => Promise.resolve(ok([])));
    releasesPage(
      makeClient({
        releaseProfileCreate: create,
        releaseProfilesList: list,
        secretsList: () => Promise.resolve(ok([secret({ id: basicSecretId, name: 'registry', placement: { kind: 'basic' }, releaseMode: undefined }), secret(), secret({ id: '00000000-0000-4000-8000-000000000503', name: 'gone', revokedAt: at })])),
      }),
    );

    const form = await screen.findByRole('form', { name: 'Create release profile' });
    expect(within(form).getByRole('heading', { name: 'New release profile' })).toBeDefined();
    const secretSelect = within(form).getByLabelText('Secret');
    expect([...secretSelect.querySelectorAll('option')].map((option) => option.textContent)).toEqual(['fleet-test/registry (release off — enable on Secrets)', 'fleet-test/kube-agent']);
    expect(secretSelect).toHaveProperty('value', secretId);
    expect(within(form).getByLabelText('Profile name').getAttribute('placeholder')).toBe('e.g. gh-issues');
    expect([...form.querySelectorAll('[aria-required="true"]')].map((field) => field.closest('.field')?.querySelector('label')?.textContent)).toEqual(['Profile name', 'Variable name', 'Executable']);
    expect([...form.querySelectorAll('.field-required')].map((mark) => mark.textContent)).toEqual(['required', 'required', 'required']);
    fireEvent.click(within(form).getByRole('button', { name: 'Review profile' }));
    expect([...form.querySelectorAll('[aria-invalid="true"]')].map((field) => field.closest('.field')?.querySelector('label')?.textContent)).toEqual(['Profile name', 'Variable name', 'Executable']);
    expect(within(form).getByText('Enter a profile name.')).toBeDefined();
    expect(within(form).getByText('Fix the 3 marked fields, then review again.')).toBeDefined();
    expect(document.activeElement).toBe(within(form).getByLabelText('Profile name'));
    type(within(form).getByLabelText('Profile name'), 'gh-fleet');
    expect(within(form).queryByText('Enter a profile name.')).toBeNull();
    expect(within(form).getByText('Enter the variable name, e.g. GH_TOKEN.')).toBeDefined();
    type(within(form).getByLabelText('Variable name'), 'GH_TOKEN');
    type(within(form).getByLabelText('Executable'), '/usr/bin/gh');
    expect(within(form).queryByRole('alert')).toBeNull();
    type(within(form).getByLabelText('Extra arguments'), 'any');
    expect(
      within(form).getByText('The device may add arguments after the fixed ones.'),
    ).toBeDefined();
    type(within(form).getByLabelText('Description'), 'gh on the fleet');
    fireEvent.click(within(form).getByRole('button', { name: 'Review profile' }));
    const summary = within(form).getByRole('region', { name: 'Profile to confirm' });
    expect(document.activeElement).toBe(within(summary).getByRole('heading', { name: 'Review gh-fleet (fleet-test/kube-agent)' }));
    expect([...summary.querySelectorAll('dt')].map((term) => `${term.textContent}: ${term.nextElementSibling?.textContent ?? ''}`)).toEqual([
      'Secret: fleet-test/kube-agent',
      'Value goes into: the environment variable GH_TOKEN',
      'Command: /usr/bin/gh · device may add arguments',
      'Description: gh on the fleet',
      'Program fingerprint (SHA-256): none',
      'Run limit: none',
      'Devices allowed: none yet. After you confirm, allow a device on Secrets.',
    ]);
    expect(summary.className).toBe('decision-section profile-summary');
    const review = within(form).getByRole('region', { name: 'Warnings before you confirm' });
    expect(review.textContent).toContain('While this device may get the secret without asking, it can run the command with any extra arguments, and you will not see them.');
    expect(summary.compareDocumentPosition(review) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(review.textContent).not.toContain('free_args_any');
    expect(create).not.toHaveBeenCalled();
    fireEvent.click(within(form).getByRole('button', { name: 'Confirm profile' }));
    expect(await within(form).findByText(/^Profile gh-fleet saved\./u)).toBeDefined();
    expect(within(form).getByRole('region', { name: 'Saved with warnings' }).textContent).toContain('it can run the command with any extra arguments');
    expect(create).toHaveBeenCalledWith({
      name: 'gh-fleet',
      secretId,
      target: { kind: 'env', name: 'GH_TOKEN' },
      command: { executable: '/usr/bin/gh', sha256: null, fixedArgs: [], freeArgs: 'any', maxRunSeconds: null },
      argvAcknowledged: false,
      description: 'gh on the fleet',
    });
    expect(within(form).getByLabelText('Profile name')).toHaveProperty('value', '');
    await waitFor(() => {
      expect(list).toHaveBeenCalledTimes(2);
    });

    type(within(form).getByLabelText('Profile name'), 'tool');
    type(within(form).getByLabelText('Target'), 'stdout');
    expect(within(form).queryByLabelText('Executable')).toBeNull();
    fireEvent.click(within(form).getByRole('button', { name: 'Review profile' }));
    expect(within(form).getByRole('region', { name: 'Warnings before you confirm' }).textContent).toContain('The profile prints the value');
    fireEvent.click(within(form).getByRole('button', { name: 'Back to editing' }));
    expect(document.activeElement).toBe(within(form).getByRole('button', { name: 'Review profile' }));
    type(within(form).getByLabelText('Target'), 'arg');
    type(within(form).getByLabelText('Executable'), '/usr/bin/tool');
    type(within(form).getByLabelText('Fixed arguments'), '\n--token={{ztab:value}}\n');
    fireEvent.click(within(form).getByRole('button', { name: 'Review profile' }));
    expect(within(form).getByText(/\(argv_unacknowledged\)\.$/u)).toBeDefined();
    fireEvent.click(within(form).getByLabelText(/^I accept that the value is visible/u));
    fireEvent.click(within(form).getByRole('button', { name: 'Review profile' }));
    expect(within(form).getByRole('region', { name: 'Warnings before you confirm' }).textContent).toContain('The value is passed as a command argument');

    type(within(form).getByLabelText('Secret'), basicSecretId);
    type(within(form).getByLabelText('Target'), 'git_credential');
    type(within(form).getByLabelText('Git host'), 'git.example.com');
    type(within(form).getByLabelText('Git username'), 'agent');
    fireEvent.click(within(form).getByRole('button', { name: 'Review profile' }));
    expect(within(form).getByText('Nothing to warn about in this profile.')).toBeDefined();
    create.mockResolvedValueOnce(err(conflict('Profile name taken', { reason: 'profile_name_taken' })));
    fireEvent.click(within(form).getByRole('button', { name: 'Confirm profile' }));
    expect(await within(form).findByText('Profile name taken')).toBeDefined();
    expect(create).toHaveBeenLastCalledWith(expect.objectContaining({ secretId: basicSecretId, target: { kind: 'git_credential', host: 'git.example.com', username: 'agent' }, command: null }));
  });

  it('marks the field a profile is refused for and moves focus to it', async () => {
    releasesPage(makeClient());
    const form = await screen.findByRole('form', { name: 'Create release profile' });
    type(within(form).getByLabelText('Profile name'), 'gh-fleet');
    fireEvent.click(within(form).getByRole('button', { name: 'Review profile' }));
    expect(within(form).getByText('Enter the full path of the program to run, e.g. /usr/bin/gh.')).toBeDefined();
    const executable = within(form).getByLabelText('Executable');
    expect(executable.getAttribute('aria-invalid')).toBe('true');
    expect(document.activeElement).toBe(within(form).getByLabelText('Variable name'));
    expect(within(form).getByText('Fix the 2 marked fields, then review again.')).toBeDefined();
    type(executable, '/usr/bin/gh');
    expect(within(form).getByText('Fix the marked field, then review again.')).toBeDefined();
    type(within(form).getByLabelText('Variable name'), 'GH_TOKEN');
    expect(within(form).queryByText('Fix the marked field, then review again.')).toBeNull();
  });

  it('keeps the new profile form behind its button once a profile exists and moves focus in and out of it', async () => {
    releasesPage(makeClient({ releaseProfilesList: () => Promise.resolve(ok([storedProfile()])) }));
    await screen.findByRole('article', { name: 'Profile gh-fleet' });
    expect(screen.queryByRole('form', { name: 'Create release profile' })).toBeNull();
    const heading = screen.getByRole('region', { name: 'Release profiles' }).querySelector('.content-heading');
    fireEvent.click(within(heading instanceof HTMLElement ? heading : document.body).getByRole('button', { name: 'New release profile' }));
    const form = screen.getByRole('form', { name: 'Create release profile' });
    expect(document.activeElement).toBe(within(form).getByLabelText('Profile name'));
    expect(screen.queryByRole('button', { name: 'New release profile' })).toBeNull();
    fireEvent.click(within(form).getByRole('button', { name: 'Cancel' }));
    expect(screen.queryByRole('form', { name: 'Create release profile' })).toBeNull();
    expect(document.activeElement).toBe(screen.getByRole('button', { name: 'New release profile' }));
  });

  it('without a usable secret shows one card that points to the Secrets page and no form', async () => {
    const navigate = vi.fn<(to: string) => void>();
    releasesPage(makeClient({ secretsList: () => Promise.resolve(ok([secret({ revokedAt: at })])) }), navigate);
    const card = await screen.findByText(/^Add a secret first: a release profile hands out exactly one secret\./u);
    expect(screen.queryByRole('form', { name: 'Create release profile' })).toBeNull();
    expect(screen.queryByText(/No release profile exists yet/u)).toBeNull();
    expect(screen.queryByRole('button', { name: 'New release profile' })).toBeNull();
    fireEvent.click(within(card).getByRole('link', { name: 'Go to Secrets' }));
    expect(navigate).toHaveBeenCalledWith('/secrets');
  });

  it('fills every target field of the form that opens by itself while no profile exists', async () => {
    releasesPage(makeClient());
    const form = await screen.findByRole('form', { name: 'Create release profile' });
    expect(screen.getByText(/A profile names one secret, the command a device may run with it/u)).toBeDefined();
    expect(document.activeElement).not.toBe(within(form).getByLabelText('Profile name'));
    for (const kind of ['file', 'stdin', 'kubectl_exec_credential'] as const) type(within(form).getByLabelText('Target'), kind);
    type(within(form).getByLabelText('Credential expiry'), '10m');
    type(within(form).getByLabelText('Target'), 'stdin');
    fireEvent.click(within(form).getByLabelText('Trailing newline after the value'));
    type(within(form).getByLabelText('Program fingerprint (SHA-256)'), 'f'.repeat(64));
    type(within(form).getByLabelText('Run limit'), '1h');
    type(within(form).getByLabelText('Target'), 'file');
    type(within(form).getByLabelText('Path variable name'), 'TOKEN_FILE');
    expect(within(form).getByLabelText('Path variable name')).toHaveProperty('value', 'TOKEN_FILE');
    expect(within(form).getByLabelText('Run limit').closest('.optional-fields')).not.toBeNull();
    expect(within(form).getByLabelText('Program fingerprint (SHA-256)').closest('.optional-fields')).not.toBeNull();
    expect(within(form).getByLabelText('Fixed arguments').tagName).toBe('TEXTAREA');
  });

  it('edits a profile and names the devices the change affects before the confirm step', async () => {
    const update = vi
      .fn<ReleasesApi['releaseProfileUpdate']>()
      .mockResolvedValueOnce(err(internal('update failed')))
      .mockResolvedValueOnce(ok(changed(storedProfile({ configVersion: 3 }), [{ reason: 'grants_affected', message: 'grants change', credentials: ['node-exec'] }])));
    releasesPage(makeClient({ releaseProfileUpdate: update, releaseProfilesList: () => Promise.resolve(ok([storedProfile()])) }));

    const card = await screen.findByRole('article', { name: 'Profile gh-fleet' });
    fireEvent.click(within(card).getByRole('button', { name: 'Edit profile' }));
    const form = within(card).getByRole('form', { name: 'Edit gh-fleet' });
    expect(within(form).queryByLabelText('Profile name')).toBeNull();
    expect(within(form).getByLabelText('Executable')).toHaveProperty('value', '/usr/bin/gh');
    expect(within(form).getByLabelText('Fixed arguments')).toHaveProperty('value', 'api');
    fireEvent.click(within(form).getByRole('button', { name: 'Review profile' }));
    expect(within(form).getByText('Nothing changed.')).toBeDefined();
    type(within(form).getByLabelText('Fixed arguments'), 'api\r\ngraphql');
    fireEvent.click(within(form).getByRole('button', { name: 'Review profile' }));
    expect(within(form).getByRole('region', { name: 'Warnings before you confirm' }).textContent).toContain(
      'This change ends the leases of these devices and refuses their approved releases that were not fetched yet: node-exec.',
    );
    fireEvent.click(within(form).getByRole('button', { name: 'Confirm profile' }));
    expect(await within(form).findByText('update failed')).toBeDefined();
    fireEvent.click(within(form).getByRole('button', { name: 'Review profile' }));
    fireEvent.click(within(form).getByRole('button', { name: 'Confirm profile' }));
    expect(await within(form).findByText(/^Profile gh-fleet saved\./u)).toBeDefined();
    expect(update).toHaveBeenLastCalledWith(profileId, { command: { executable: '/usr/bin/gh', sha256: null, fixedArgs: ['api', 'graphql'], freeArgs: 'none', maxRunSeconds: 600 } });
    type(within(form).getByLabelText('Run limit'), 'never');
    fireEvent.click(within(form).getByRole('button', { name: 'Review profile' }));
    expect(within(form).getByText(/^Run limit must be/u)).toBeDefined();
    expect(document.activeElement).toBe(within(form).getByLabelText('Run limit'));
    fireEvent.click(within(form).getByRole('button', { name: 'Cancel' }));
    expect(within(card).queryByRole('form', { name: 'Edit gh-fleet' })).toBeNull();
    expect(document.activeElement).toBe(within(card).getByRole('button', { name: 'Edit profile' }));
  });

  it('reads the profiles again after a decision, so a device card shows the window the approval opened', async () => {
    const listed = vi
      .fn<ReleasesApi['releaseProfilesList']>()
      .mockResolvedValueOnce(ok([storedProfile({ grants: [{ credentialId, credential: 'node-exec', mode: 'lease', leaseSeconds: 3600, releasesPerDay: 500, leaseUntil: null, leaseConfigVersion: 2, leaseLive: false, createdAt: at, removedAt: null }] })]))
      .mockResolvedValue(ok([storedProfile()]));
    const approve = vi.fn<ReleasesApi['releaseApprove']>(() => Promise.resolve(ok(detail({ release: release({ status: 'approved', openedLease: true, collectableUntil: later }), grant: { mode: 'lease', leaseSeconds: 3600, leaseUntil: later, leaseLive: true } }))));
    const onDecided = vi.fn();
    render(
      <ReleasesPage
        budget={unlimited}
        navigate={noop}
        client={makeClient({ releaseProfilesList: listed, releaseApprove: approve, releaseGet: () => Promise.resolve(ok(detail())) })}
        pending={pendingOf(releaseId)}
        onDecided={onDecided}
      />,
    );

    const gh = await screen.findByRole('article', { name: 'Profile gh-fleet' });
    expect(within(gh).getByText(/^node-exec: can get it without asking for 1h after you approve/u)).toBeDefined();
    const card = await screen.findByRole('article', { name: kubeCard });
    fireEvent.click(within(card).getByRole('button', { name: 'Approve for 1h' }));

    expect(await within(gh).findByText(/^node-exec: can get it without asking until /u)).toBeDefined();
    expect(listed).toHaveBeenCalledTimes(2);
    expect(onDecided).toHaveBeenCalledTimes(1);
  });

  it('shows profile and secret load errors', async () => {
    const { unmount } = releasesPage(makeClient({ releaseProfilesList: () => Promise.resolve(err(internal('profiles failed'))) }));
    expect(await screen.findByText('profiles failed')).toBeDefined();
    unmount();
    releasesPage(makeClient({ secretsList: () => Promise.resolve(err(internal('secrets failed'))) }));
    expect(await screen.findByText('secrets failed')).toBeDefined();
    expect(screen.queryByText(/No release profile exists yet/u)).toBeNull();
  });

  it('never renders or stores a value: no owner method returns one, and the fields it never shows stay out of the page', async () => {
    const onDecided = vi.fn();
    const carrying = release({ peer: plantedValue, clientRef: plantedValue });
    const get = vi.fn<ReleasesApi['releaseGet']>(() => Promise.resolve(ok(detail({ release: carrying }))));
    render(
      <ReleasesPage
        budget={unlimited}
        navigate={noop}
        client={makeClient({ releaseProfilesList: () => Promise.resolve(ok([storedProfile()])), releaseGet: get })}
        pending={{ kind: 'ready', value: [carrying] }}
        onDecided={onDecided}
      />,
    );
    await screen.findByRole('article', { name: kubeCard });
    expect(get.mock.calls[0]?.[0]).toBe(releaseId);
    await screen.findByRole('article', { name: 'Profile gh-fleet' });
    expect(screen.getByText('No page of this app ever shows a value.', { exact: false })).toBeDefined();
    fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
    expect(onDecided).toHaveBeenCalledTimes(1);
    for (const text of [document.body.innerHTML, inputValues(), storageText()]) expect(text).not.toContain(plantedValue);
    expect(Object.keys(makeClient()).filter((key) => /collect|request|registry/iu.test(key))).toEqual([]);
  });
});

interface Shown {
  detail: ReleaseDetailOutput;
  maxLeaseSeconds: number;
}

const boundText = ({ detail: shown, maxLeaseSeconds }: Shown): string => {
  if (shown.grant === null || shown.release.claim === null) throw new Error('the fixture is approvable');
  return releaseBindingText(
    releaseBindingOf(
      {
        credentialId: shown.release.credential.id,
        profileId: shown.release.profile.id,
        profileConfigVersion: shown.profile.configVersion,
        secretId: shown.release.secret.id,
        releaseMode: shown.secret.releaseMode,
        grant: shown.grant,
        claim: shown.release.claim,
      },
      { maxLeaseSeconds },
    ),
  );
};

const commandOf = (shown: ReleaseDetailOutput) => {
  if (shown.profile.command === null) throw new Error('the fixture runs a command');
  return shown.profile.command;
};

const ownerEdit =
  (edit: (shown: ReleaseDetailOutput) => ReleaseDetailOutput) =>
  (shown: Shown): Shown => ({ ...shown, detail: edit(shown.detail) });

const operatorBound =
  (maxLeaseSeconds: number) =>
  ({ detail: shown }: Shown): Shown => {
    const seconds = shown.grant === null ? null : releaseLeaseLength(shown.grant, { maxLeaseSeconds });
    return { maxLeaseSeconds, detail: { ...shown, leaseWouldOpen: shown.leaseWouldOpen === null || seconds === null ? null : { seconds } } };
  };

const ownerChanges: ReadonlyArray<readonly [string, (shown: Shown) => Shown]> = [
  ['a rotation or rollback', ownerEdit((shown) => ({ ...shown, secret: { ...shown.secret, currentVersion: shown.secret.currentVersion + 1 } }))],
  ['a pool move', ownerEdit((shown) => ({ ...shown, release: { ...shown.release, secret: { ...shown.release.secret, pool: 'moved-pool' } } }))],
  ['a target change', ownerEdit((shown) => ({ ...shown, profile: { ...shown.profile, target: { kind: 'env', name: 'OTHER_TOKEN' }, configVersion: shown.profile.configVersion + 1 } }))],
  ['an executable change', ownerEdit((shown) => ({ ...shown, profile: { ...shown.profile, command: { ...commandOf(shown), executable: '/opt/gh' }, configVersion: shown.profile.configVersion + 1 } }))],
  ['a fixed argument change', ownerEdit((shown) => ({ ...shown, profile: { ...shown.profile, command: { ...commandOf(shown), fixedArgs: ['repo'] }, configVersion: shown.profile.configVersion + 1 } }))],
  ['a release mode change', ownerEdit((shown) => ({ ...shown, secret: { ...shown.secret, releaseMode: 'approval' }, effectiveMode: 'approval', leaseWouldOpen: null }))],
  ['a grant mode change', ownerEdit((shown) => ({ ...shown, grant: { mode: 'approval', leaseSeconds: null, leaseUntil: null, leaseLive: false }, effectiveMode: 'approval', leaseWouldOpen: null }))],
  ['a lease length change', ownerEdit((shown) => ({ ...shown, grant: { mode: 'lease', leaseSeconds: 1800, leaseUntil: null, leaseLive: false }, leaseWouldOpen: { seconds: 1800 } }))],
  ['a raised lease bound', operatorBound(28_800)],
  ['a lowered lease bound', operatorBound(600)],
];

const cardLanes = async (shown: ReleaseDetailOutput) => {
  const view = render(<PendingReleases budget={unlimited} client={makeClient({ releaseGet: () => Promise.resolve(ok(shown)) })} pending={pendingOf(releaseId)} onDecided={() => undefined} />);
  const card = await screen.findByRole('article', { name: kubeCard });
  const pairsOf = (name: string): Map<string, string> =>
    new Map([...within(card).getByRole('region', { name }).querySelectorAll('dt')].map((term) => [term.textContent, term.nextElementSibling?.textContent ?? '']));
  const controls: [string, string][] = [
    ['Approve button', within(card).queryByRole('button', { name: /^Approve/u })?.textContent ?? ''],
    ['Lease choice', within(card).queryByRole('checkbox')?.closest('label')?.textContent ?? ''],
  ];
  const lanes = { trusted: new Map([...pairsOf('Trusted labels'), ...controls]), information: pairsOf('Not part of the approval') };
  view.unmount();
  return lanes;
};

describe('the trusted lane of the approval card (N-8)', () => {
  const shown: Shown = {
    detail: detail({ profile: approvalDetail.profile, grant: { mode: 'lease', leaseSeconds: 28_800, leaseUntil: null, leaseLive: false }, leaseWouldOpen: { seconds: 3600 } }),
    maxLeaseSeconds: 3600,
  };

  it('shows the pool and the version only in the group that is not part of the approval', async () => {
    const lanes = await cardLanes(shown.detail);
    expect([...lanes.information.keys()]).toEqual(['Pool', 'Secret version', 'Requested', 'Expires']);
    expect([...lanes.trusted.keys()]).toEqual(['Device', 'Profile', 'Secret', 'Value goes into', 'Command', 'Release mode', 'Approve button', 'Lease choice']);
  });

  it.each(ownerChanges)('after %s between render and approve, every changed trusted label changes the hash', async (change, apply) => {
    const before = await cardLanes(shown.detail);
    const changed = apply(shown);
    const after = await cardLanes(changed.detail);
    const differing = [...after.trusted].filter(([label, value]) => before.trusted.get(label) !== value);
    const shownDifferently = differing.length + [...after.information].filter(([label, value]) => before.information.get(label) !== value).length;
    expect(shownDifferently, `${change} shows on the card`).toBeGreaterThan(0);
    for (const [label] of differing) expect(boundText(changed) !== boundText(shown), `${label} after ${change}`).toBe(true);
  });
});
