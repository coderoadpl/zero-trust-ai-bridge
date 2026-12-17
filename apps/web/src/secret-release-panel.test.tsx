import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { useState } from 'react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import type { ReleaseGrantOutput, ReleaseProfilePublic, ReleasePublic, SecretPublic } from '#core/contract/index.js';
import { conflict, err, internal, ok } from '#core/domain/index.js';

import { SecretReleasePanel, type SecretReleaseApi } from './secret-release-panel.js';
import { SecretsPage, type SecretsApi } from './secrets-page.js';

const noop = (): undefined => undefined;

const secretId = '00000000-0000-4000-8000-000000000501';
const otherSecretId = '00000000-0000-4000-8000-000000000509';
const profileId = '00000000-0000-4000-8000-000000000601';
const helperProfileId = '00000000-0000-4000-8000-000000000602';
const credentialId = '00000000-0000-4000-8000-000000000701';
const approvalCredentialId = '00000000-0000-4000-8000-000000000702';
const at = '2026-11-20T08:00:00.000Z';
const later = '2026-11-20T09:00:00.000Z';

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

const grant = (overrides: Partial<ReleaseProfilePublic['grants'][number]> = {}): ReleaseProfilePublic['grants'][number] => ({
  credentialId,
  credential: 'node-exec',
  mode: 'lease',
  leaseSeconds: 3600,
  releasesPerDay: 500,
  leaseUntil: later,
  leaseConfigVersion: 1,
  leaseLive: true,
  createdAt: at,
  removedAt: null,
  ...overrides,
});

const profile = (overrides: Partial<ReleaseProfilePublic> = {}): ReleaseProfilePublic => ({
  id: profileId,
  name: 'kube-test-1',
  description: '',
  secret: { id: secretId, pool: 'fleet-test', name: 'kube-agent' },
  target: { kind: 'kubectl_exec_credential', expirySeconds: 600 },
  command: null,
  argvAcknowledged: false,
  configVersion: 1,
  createdAt: at,
  updatedAt: at,
  deletedAt: null,
  grants: [
    grant(),
    grant({ credentialId: approvalCredentialId, credential: 'node-build', mode: 'approval', leaseSeconds: null, leaseUntil: null, leaseConfigVersion: null, leaseLive: false }),
    grant({ credentialId: '00000000-0000-4000-8000-000000000703', credential: 'removed-device', removedAt: at }),
    grant({ credentialId: '00000000-0000-4000-8000-000000000704', credential: 'idle-device', leaseUntil: null, leaseConfigVersion: null, leaseLive: false }),
  ],
  ...overrides,
});

const gh = profile({
  id: helperProfileId,
  name: 'gh-fleet',
  target: { kind: 'env', name: 'GH_TOKEN' },
  command: { executable: '/usr/bin/gh', sha256: null, fixedArgs: [], freeArgs: 'any', maxRunSeconds: null },
  grants: [],
});

const foreign = profile({ id: '00000000-0000-4000-8000-000000000609', name: 'other', secret: { id: otherSecretId, pool: 'fleet-test', name: 'other' } });

const releaseOf = (id: string, createdAt: string, overrides: Partial<ReleasePublic> = {}): ReleasePublic => ({
  id,
  credential: { id: credentialId, name: 'node-exec' },
  profile: { id: profileId, name: 'kube-test-1' },
  secret: { id: secretId, pool: 'fleet-test', name: 'kube-agent' },
  profileConfigVersion: 1,
  status: 'collected',
  clientRef: null,
  claim: null,
  peer: '127.0.0.1',
  bindingHash: 'a'.repeat(64),
  decidedBy: 'owner',
  openedLease: true,
  createdAt,
  decidedAt: createdAt,
  collectableUntil: null,
  collectedAt: createdAt,
  expiresAt: null,
  secretVersion: 4,
  refusal: null,
  report: null,
  ...overrides,
});

const older = releaseOf('00000000-0000-4000-8000-000000000811', '2026-11-20T07:00:00.000Z');
const newer = releaseOf('00000000-0000-4000-8000-000000000812', '2026-11-20T08:30:00.000Z', { decidedBy: 'lease', openedLease: false, status: 'collect_expired', secretVersion: null });

const makeClient = (overrides: Partial<SecretReleaseApi> = {}): SecretReleaseApi => ({
  releaseProfilesList: () => Promise.resolve(ok([profile(), gh, foreign])),
  releasesList: (input) => Promise.resolve(ok(input?.profile === profileId ? [older, newer] : [])),
  releaseGrantEndLease: () => Promise.resolve(err(internal('not expected'))),
  releaseGrantPut: () => Promise.resolve(err(internal('not expected'))),
  secretUpdate: () => Promise.resolve(err(internal('not expected'))),
  ...overrides,
});

afterEach(() => {
  vi.restoreAllMocks();
});


const modeNames = { off: /^Off/u, approval: /^Ask every time/u, lease: /^Lease/u } as const;

const chooseMode = (scope: HTMLElement, mode: keyof typeof modeNames) => {
  fireEvent.click(within(scope).getByRole('radio', { name: modeNames[mode] }));
};

describe('SecretReleasePanel', () => {
  it('says You rejected it on a rejected release and marks a waiting one with its own pill', async () => {
    const rejected = releaseOf('00000000-0000-4000-8000-000000000813', '2026-11-20T09:00:00.000Z', { status: 'rejected', openedLease: false, collectedAt: null, secretVersion: null });
    const pending = releaseOf('00000000-0000-4000-8000-000000000814', '2026-11-20T09:30:00.000Z', { status: 'pending', decidedBy: null, decidedAt: null, openedLease: false, collectedAt: null, secretVersion: null });
    render(
      <SecretReleasePanel
        navigate={noop}
        client={makeClient({ releasesList: (input) => Promise.resolve(ok(input?.profile === profileId ? [rejected, pending] : [])) })}
        secret={secret()}
        onChanged={() => undefined}
      />,
    );

    const history = await screen.findByRole('table', { name: 'Recent requests' });
    const [, waiting, refused] = within(history).getAllByRole('row');
    expect(waiting?.querySelector('.status-pill')?.className).toBe('status-pill status-pending');
    expect(within(waiting ?? history).getByRole('link', { name: 'Decide in Releases' })).toBeDefined();
    expect(refused?.querySelector('.status-pill')?.className).toBe('status-pill status-ended');
    expect(refused?.querySelector('.history-who')?.textContent).toBe('You rejected it');
  });

  it('lists the profiles of the secret, the credentials granted each, live leases and recent releases', async () => {
    render(<SecretReleasePanel navigate={noop} client={makeClient()} secret={secret()} onChanged={() => undefined} />);

    const kube = await screen.findByRole('group', { name: 'Profile kube-test-1' });
    expect(kube.textContent).toContain('kube-test-1 hands the value over as a kubectl credential valid for 10m');
    const grants = within(kube).getByRole('table', { name: 'Grants of kube-test-1' });
    const rows = within(grants).getAllByRole('row').map((row) => row.textContent);
    expect(rows[0]).toBe('DeviceAccessMax per dayLease');
    expect(rows[1]).toMatch(/^node-execAccess: lease of 1\u00a0hMax 500\/dayLease: Lease active until .*End lease$/u);
    expect(rows[2]).toMatch(/^node-buildAccess: asks youMax 500\/dayLease: —Lease length.*Let node-build use the lease \(1\u00a0h, up to 500\/day\)Or from a terminal/u);
    expect(rows[3]).toBe('idle-deviceAccess: lease of 1\u00a0hMax 500/dayLease: no live lease');
    expect([...grants.querySelectorAll('.phone-only')].map((label) => label.textContent).slice(0, 4)).toEqual(['Access: ', 'Max ', '/day', 'Lease: ']);
    expect(within(grants).getAllByRole('button', { name: 'End lease' }).map((button) => button.className)).toEqual(['secondary lease-end']);
    expect(rows).toHaveLength(4);
    expect(screen.getByRole('group', { name: 'Profile gh-fleet' }).textContent).toContain('gh-fleet runs /usr/bin/gh with the value in $GH_TOKEN');
    expect(screen.getByText('No device holds a grant for this profile.')).toBeDefined();
    expect(screen.queryByRole('group', { name: 'Profile other' })).toBeNull();
    const history = screen.getByRole('table', { name: 'Recent requests' });
    const historyRows = within(history).getAllByRole('row').slice(1).map((row) => within(row).getAllByRole('cell').slice(1).map((cell) => cell.textContent));
    expect(historyRows).toEqual([
      ['node-exec\u00a0· kube-test-1', '—', 'Approved, not fetched in time', 'Allowed by your lease'],
      ['node-exec\u00a0· kube-test-1', 'v4', 'Delivered', 'You allowed it and started a lease'],
    ]);
    expect(history.querySelector('.history-version--none')?.textContent).toBe('—');
    expect([...history.querySelectorAll('.history-status .status-pill')].map((pill) => pill.className)).toEqual(['status-pill status-ended', 'status-pill status-collected']);
    expect(within(history).getAllByRole('columnheader').map((cell) => cell.textContent)).toContain('Decided by');
    expect(screen.getByText('kube-test-1 hands the value over as a kubectl credential valid for 10m').className).toBe('profile-line');
  });

  it('ends a live lease and reloads, and shows a failed end', async () => {
    const endLease = vi
      .fn<SecretReleaseApi['releaseGrantEndLease']>()
      .mockResolvedValueOnce(err(conflict('Lease already ended')))
      .mockResolvedValueOnce(ok({ profile: profile(), grant: grant({ leaseLive: false, leaseUntil: null, leaseConfigVersion: null }) } satisfies ReleaseGrantOutput));
    const list = vi.fn<SecretReleaseApi['releaseProfilesList']>(() => Promise.resolve(ok([profile()])));
    render(<SecretReleasePanel navigate={noop} client={makeClient({ releaseGrantEndLease: endLease, releaseProfilesList: list })} secret={secret()} onChanged={() => undefined} />);

    fireEvent.click(await screen.findByRole('button', { name: 'End lease' }));
    expect(await screen.findByText('Lease already ended')).toBeDefined();
    list.mockImplementation(() => Promise.resolve(ok([profile({ grants: [grant({ leaseLive: false, leaseUntil: null, leaseConfigVersion: null })] })])));
    fireEvent.click(screen.getByRole('button', { name: 'End lease' }));
    expect(await screen.findByText('Lease of node-exec on kube-test-1 ended.')).toBeDefined();
    expect(endLease).toHaveBeenLastCalledWith(profileId, credentialId);
    await waitFor(() => {
      expect(screen.queryByRole('button', { name: 'End lease' })).toBeNull();
    });
  });

  it('states what release means before the confirm step and saves the mode alone', async () => {
    const update = vi
      .fn<SecretReleaseApi['secretUpdate']>()
      .mockResolvedValueOnce(ok({ secret: secret(), warnings: [] }))
      .mockResolvedValueOnce(ok({ secret: secret({ releaseMode: 'approval' }), warnings: [] }));
    const onChanged = vi.fn();
    render(<SecretReleasePanel navigate={noop} client={makeClient({ secretUpdate: update })} secret={secret()} onChanged={onChanged} />);

    await screen.findByRole('group', { name: 'Profile kube-test-1' });
    const form = screen.getByRole('form', { name: 'Release mode of fleet-test/kube-agent' });
    expect(within(form).queryByRole('button', { name: 'Review release mode' })).toBeNull();
    chooseMode(form, 'approval');
    expect(within(form).getByText('A device you gave access asks you each time it needs the value.')).toBeDefined();
    expect(within(form).getAllByRole('radio').map((radio) => radio.closest('label')?.querySelector('strong')?.textContent)).toEqual(['Off', 'Ask every time', 'Lease']);
    expect([...form.querySelectorAll('.mode-current')].map((tag) => tag.closest('label')?.querySelector('strong')?.textContent)).toEqual(['Lease']);
    expect(form.querySelector('.mode-current')?.textContent).toBe(' (current)');
    expect(within(form).getByText('No device can get this value, even with a profile and access.')).toBeDefined();
    fireEvent.click(within(form).getByRole('button', { name: 'Review release mode' }));
    const notice = await within(form).findByRole('region', { name: 'Before you confirm the release mode' });
    await waitFor(() => {
      expect(document.activeElement).toBe(within(notice).getByRole('heading', { name: 'What changes' }));
    });
    const lines = within(notice).getAllByRole('listitem').map((item) => item.textContent);
    expect(lines).toEqual([
      'node-exec (kube-test-1): asks you every time; its live lease ends now.',
      'node-build (kube-test-1): asks you every time.',
      'idle-device (kube-test-1): asks you every time.',
      'Lowering the mode ends the leases of this secret and refuses the releases it no longer admits.',
    ]);
    expect(update).toHaveBeenCalledWith(secretId, { releaseMode: 'approval', dryRun: true });
    fireEvent.click(within(form).getByRole('button', { name: 'Confirm release mode' }));
    const saved = await within(form).findByRole('region', { name: 'Saved: devices ask you every time.' });
    expect(saved.className).toBe('notice success');
    await waitFor(() => {
      expect(document.activeElement).toBe(saved);
    });
    expect(update).toHaveBeenLastCalledWith(secretId, { releaseMode: 'approval' });
    expect(onChanged).toHaveBeenCalledWith(secret({ releaseMode: 'approval' }));
  });

  it('says above the confirm that granted devices can read the value and keep copies, for every mode but off', async () => {
    const copies = 'Devices granted this secret can read its value. Revoking it here does not revoke copies; revoke at the provider.';
    const update = vi.fn<SecretReleaseApi['secretUpdate']>(() => Promise.resolve(ok({ secret: secret(), warnings: [] })));
    for (const [current, chosen, shown] of [
      [undefined, 'lease', true],
      ['lease', 'approval', true],
      ['lease', 'off', false],
    ] as const) {
      const { unmount } = render(<SecretReleasePanel navigate={noop} client={makeClient({ secretUpdate: update })} secret={secret({ releaseMode: current })} onChanged={() => undefined} />);
      await screen.findByRole('group', { name: 'Profile kube-test-1' });
      const form = screen.getByRole('form', { name: 'Release mode of fleet-test/kube-agent' });
      chooseMode(form, chosen);
      fireEvent.click(within(form).getByRole('button', { name: 'Review release mode' }));
      const notice = await within(form).findByRole('region', { name: 'Before you confirm the release mode' });
      const sentence = within(notice).queryByText(copies);
      if (shown) {
        expect(sentence, chosen).not.toBeNull();
        expect((sentence?.compareDocumentPosition(within(notice).getByRole('button', { name: 'Confirm release mode' })) ?? 0) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
      } else {
        expect(sentence, chosen).toBeNull();
      }
      unmount();
    }
  });

  it('raises a mode from off without the lowering note, and shows refused dry runs and saves', async () => {
    const update = vi
      .fn<SecretReleaseApi['secretUpdate']>()
      .mockResolvedValueOnce(err(conflict('Secret is revoked', { reason: 'secret_revoked' })))
      .mockResolvedValueOnce(ok({ secret: secret({ releaseMode: undefined }), warnings: [] }))
      .mockResolvedValueOnce(ok({ secret: secret({ releaseMode: undefined }), warnings: [] }))
      .mockResolvedValueOnce(err(internal('save failed')));
    render(<SecretReleasePanel navigate={noop} client={makeClient({ secretUpdate: update })} secret={secret({ releaseMode: undefined })} onChanged={() => undefined} />);

    await screen.findByRole('group', { name: 'Profile kube-test-1' });
    const form = screen.getByRole('form', { name: 'Release mode of fleet-test/kube-agent' });
    expect(within(form).getByRole('radio', { name: modeNames.off })).toHaveProperty('checked', true);
    expect(within(form).getAllByRole('radio')).toHaveLength(3);
    chooseMode(form, 'lease');
    fireEvent.click(within(form).getByRole('button', { name: 'Review release mode' }));
    expect(await within(form).findByText('Secret is revoked')).toBeDefined();
    fireEvent.click(within(form).getByRole('button', { name: 'Review release mode' }));
    const notice = await within(form).findByRole('region', { name: 'Before you confirm the release mode' });
    expect(within(notice).getAllByRole('listitem').map((item) => item.textContent)).toEqual([
      'node-exec (kube-test-1): one approval can open a lease of 1\u00a0h.',
      'node-build (kube-test-1): still asks every time; after you confirm, you can let it use the lease.',
      'idle-device (kube-test-1): one approval can open a lease of 1\u00a0h.',
    ]);
    expect(within(notice).queryByRole('link')).toBeNull();
    expect(within(notice).queryByRole('button', { name: /^Let /u })).toBeNull();
    expect(notice.querySelector('code.command-block')).toBeNull();
    expect(screen.queryByRole('button', { name: /^Let node-build use the lease/u })).toBeNull();
  });

  it('builds the lease command of an asking device with its cap', async () => {
    render(<SecretReleasePanel navigate={noop} client={makeClient()} secret={secret()} onChanged={() => undefined} />);
    const grants = await screen.findByRole('table', { name: 'Grants of kube-test-1' });
    const command = grants.querySelector('code.command-block');
    expect(command?.textContent).toBe('ztab release grant kube-test-1 --cred node-build --mode lease --lease 1h --per-day 500');
    expect([...(command?.querySelectorAll('.nowrap-token') ?? [])].map((arg) => arg.textContent)).toEqual([
      'ztab',
      'release',
      'grant',
      'kube-test-1',
      '--cred',
      'node-build',
      '--mode',
      'lease',
      '--lease',
      '1h',
      '--per-day',
      '500',
    ]);
    expect(within(grants).getByRole('button', { name: 'Copy the command for node-build' }).textContent).toBe('Copy');
  });

  it('cancels a lease review and reports a failed save', async () => {
    const update = vi
      .fn<SecretReleaseApi['secretUpdate']>()
      .mockResolvedValueOnce(ok({ secret: secret({ releaseMode: undefined }), warnings: [] }))
      .mockResolvedValueOnce(ok({ secret: secret({ releaseMode: undefined }), warnings: [] }))
      .mockResolvedValueOnce(err(internal('save failed')));
    render(<SecretReleasePanel navigate={noop} client={makeClient({ secretUpdate: update })} secret={secret({ releaseMode: undefined })} onChanged={() => undefined} />);
    await screen.findByRole('group', { name: 'Profile kube-test-1' });
    const form = screen.getByRole('form', { name: 'Release mode of fleet-test/kube-agent' });
    chooseMode(form, 'lease');
    fireEvent.click(within(form).getByRole('button', { name: 'Review release mode' }));
    await within(form).findByRole('region', { name: 'Before you confirm the release mode' });
    expect(within(form).getByText('One approval opens a time window for devices set to use a lease; they fetch again without asking until it ends. Devices set to ask still ask each time.')).toBeDefined();
    fireEvent.click(within(form).getByRole('button', { name: 'Cancel' }));
    expect(within(form).queryByRole('region', { name: 'Before you confirm the release mode' })).toBeNull();
    await waitFor(() => {
      expect(document.activeElement).toBe(within(form).getByRole('button', { name: 'Review release mode' }));
    });
    fireEvent.click(within(form).getByRole('button', { name: 'Review release mode' }));
    fireEvent.click(await within(form).findByRole('button', { name: 'Confirm release mode' }));
    expect(await within(form).findByText('save failed')).toBeDefined();
  });

  it('keeps the lease command as the next step after Lease is saved, with the device cap and a quoted name, and clears it on a new mode', async () => {
    const asking = profile({
      grants: [
        grant({ credentialId: approvalCredentialId, credential: "mac pro's", mode: 'approval', releasesPerDay: 40, leaseSeconds: null, leaseUntil: null, leaseConfigVersion: null, leaseLive: false }),
      ],
    });
    const update = vi.fn<SecretReleaseApi['secretUpdate']>().mockResolvedValue(ok({ secret: secret(), warnings: [] }));
    const writeText = vi.fn<(text: string) => Promise<void>>().mockResolvedValueOnce(undefined).mockRejectedValueOnce(new Error('denied'));
    Object.defineProperty(navigator, 'clipboard', { configurable: true, value: { writeText } });
    render(
      <SecretReleasePanel
        navigate={noop}
        client={makeClient({ secretUpdate: update, releaseProfilesList: () => Promise.resolve(ok([asking])) })}
        secret={secret({ releaseMode: 'approval' })}
        onChanged={() => undefined}
      />,
    );

    await screen.findByRole('group', { name: 'Profile kube-test-1' });
    const form = screen.getByRole('form', { name: 'Release mode of fleet-test/kube-agent' });
    chooseMode(form, 'lease');
    fireEvent.click(within(form).getByRole('button', { name: 'Review release mode' }));
    fireEvent.click(await within(form).findByRole('button', { name: 'Confirm release mode' }));
    const saved = await within(form).findByRole('region', { name: 'Lease allowed' });
    expect(saved.textContent).toContain('Lease allowed for this secret. 1 device still asks every time.');
    expect(saved.className).toContain('notice stale');
    const next = within(saved).getByRole('region', { name: 'Let it use the lease' });
    expect(within(next).getByRole('heading', { name: 'Let it use the lease:' })).toBeDefined();
    const line = "ztab release grant kube-test-1 --cred 'mac pro'\\''s' --mode lease --lease 1h --per-day 40";
    expect(within(next).getByRole('listitem').textContent).toBe(`mac pro's (kube-test-1)Lease length15 min1 h4 h8 h1 dayLet mac pro's use the lease (1\u00a0h, up to 40/day)Or from a terminal${line}Copy`);
    expect(saved.textContent).not.toContain('After you confirm');
    fireEvent.click(within(next).getByRole('button', { name: "Copy the command for mac pro's" }));
    expect(await within(next).findByText('Copied the command')).toBeDefined();
    expect(writeText).toHaveBeenCalledWith(line);
    fireEvent.click(within(next).getByRole('button', { name: "Copy the command for mac pro's" }));
    expect(await within(next).findByText('Copy failed')).toBeDefined();
    Object.defineProperty(navigator, 'clipboard', { configurable: true, value: undefined });
    fireEvent.click(within(next).getByRole('button', { name: "Copy the command for mac pro's" }));
    expect(await within(next).findByText('Copy is unavailable here; select the command instead.')).toBeDefined();
    chooseMode(form, 'off');
    expect(within(form).queryByRole('region', { name: 'Let it use the lease' })).toBeNull();
    expect(within(form).queryByRole('region', { name: 'Lease allowed' })).toBeNull();
  });

  it('lets an asking device use the lease from the page with the length the owner picks', async () => {
    const asking = profile({
      grants: [grant({ credentialId: approvalCredentialId, credential: 'node-build', mode: 'approval', releasesPerDay: 40, leaseSeconds: null, leaseUntil: null, leaseConfigVersion: null, leaseLive: false })],
    });
    const put = vi.fn<SecretReleaseApi['releaseGrantPut']>(() => Promise.resolve(ok({ profile: asking, grant: grant({ credentialId: approvalCredentialId, credential: 'node-build', mode: 'lease', leaseSeconds: 14_400 }) })));
    const onLeasesChanged = vi.fn();
    render(
      <SecretReleasePanel
        navigate={noop}
        client={makeClient({ releaseGrantPut: put, releaseProfilesList: () => Promise.resolve(ok([asking])) })}
        secret={secret({ releaseMode: 'lease' })}
        onChanged={() => undefined}
        onLeasesChanged={onLeasesChanged}
      />,
    );
    const grants = await screen.findByRole('table', { name: 'Grants of kube-test-1' });
    fireEvent.change(within(grants).getByLabelText('Lease length'), { target: { value: '14400' } });
    fireEvent.click(within(grants).getByRole('button', { name: 'Let node-build use the lease (4\u00a0h, up to 40/day)' }));
    expect(await screen.findByText('node-build now uses a lease of 4 h on kube-test-1.')).toBeDefined();
    expect(put).toHaveBeenCalledWith(profileId, approvalCredentialId, { mode: 'lease', leaseSeconds: 14_400, releasesPerDay: 40 });
    expect(onLeasesChanged).toHaveBeenCalled();
  });

  it('shows no Review button once the saved mode is the one selected', async () => {
    const update = vi.fn<SecretReleaseApi['secretUpdate']>().mockResolvedValue(ok({ secret: secret(), warnings: [] }));
    const Saving = () => {
      const [current, setCurrent] = useState(secret({ releaseMode: 'approval' }));
      return <SecretReleasePanel navigate={noop} client={makeClient({ secretUpdate: update })} secret={current} onChanged={setCurrent} />;
    };
    render(<Saving />);

    await screen.findByRole('group', { name: 'Profile kube-test-1' });
    const form = screen.getByRole('form', { name: 'Release mode of fleet-test/kube-agent' });
    chooseMode(form, 'lease');
    fireEvent.click(within(form).getByRole('button', { name: 'Review release mode' }));
    fireEvent.click(await within(form).findByRole('button', { name: 'Confirm release mode' }));
    expect(await within(form).findByRole('region', { name: /^Lease (is on\.|allowed)$/u })).toBeDefined();
    expect(within(form).queryByRole('button', { name: 'Review release mode' })).toBeNull();
  });

  it('shows no next step when the saved mode is not Lease', async () => {
    const update = vi.fn<SecretReleaseApi['secretUpdate']>().mockResolvedValueOnce(ok({ secret: secret(), warnings: [] })).mockResolvedValueOnce(ok({ secret: secret({ releaseMode: 'approval' }), warnings: [] }));
    render(<SecretReleasePanel navigate={noop} client={makeClient({ secretUpdate: update })} secret={secret({ releaseMode: 'approval' })} onChanged={() => undefined} />);

    await screen.findByRole('group', { name: 'Profile kube-test-1' });
    const form = screen.getByRole('form', { name: 'Release mode of fleet-test/kube-agent' });
    chooseMode(form, 'lease');
    fireEvent.click(within(form).getByRole('button', { name: 'Review release mode' }));
    fireEvent.click(await within(form).findByRole('button', { name: 'Confirm release mode' }));
    expect(await within(form).findByRole('region', { name: 'Saved: devices ask you every time.' })).toBeDefined();
    expect(within(form).queryByRole('region', { name: 'Let it use the lease' })).toBeNull();
  });

  it('offers the lease only while the saved mode is Lease, keeps one control per device and turns green once every device uses it, with focus on the green notice', async () => {
    const askingGrant = grant({ credentialId: approvalCredentialId, credential: 'node-build', mode: 'approval', releasesPerDay: 40, leaseSeconds: null, leaseUntil: null, leaseConfigVersion: null, leaseLive: false });
    const asking = profile({ grants: [askingGrant] });
    const leased = profile({ grants: [{ ...askingGrant, mode: 'lease', leaseSeconds: 3600 }] });
    const list = vi.fn<SecretReleaseApi['releaseProfilesList']>(() => Promise.resolve(ok([asking])));
    const update = vi.fn<SecretReleaseApi['secretUpdate']>().mockResolvedValue(ok({ secret: secret({ releaseMode: 'lease' }), warnings: [] }));
    const put = vi.fn<SecretReleaseApi['releaseGrantPut']>(() => Promise.resolve(ok({ profile: leased, grant: { ...askingGrant, mode: 'lease', leaseSeconds: 3600 } })));
    const Saving = () => {
      const [current, setCurrent] = useState(secret({ releaseMode: 'approval' }));
      return <SecretReleasePanel navigate={noop} client={makeClient({ secretUpdate: update, releaseProfilesList: list, releaseGrantPut: put })} secret={current} onChanged={setCurrent} />;
    };
    render(<Saving />);

    const grants = await screen.findByRole('table', { name: 'Grants of kube-test-1' });
    expect(within(grants).queryByRole('button', { name: /^Let node-build use the lease/u })).toBeNull();
    const form = screen.getByRole('form', { name: 'Release mode of fleet-test/kube-agent' });
    chooseMode(form, 'lease');
    fireEvent.click(within(form).getByRole('button', { name: 'Review release mode' }));
    fireEvent.click(await within(form).findByRole('button', { name: 'Confirm release mode' }));
    const saved = await within(form).findByRole('region', { name: 'Lease allowed' });
    expect(screen.getAllByRole('button', { name: /^Let node-build use the lease/u })).toHaveLength(1);
    expect(within(saved).getByRole('button', { name: /^Let node-build use the lease/u })).toBeDefined();
    list.mockImplementation(() => Promise.resolve(ok([leased])));
    fireEvent.click(within(saved).getByRole('button', { name: /^Let node-build use the lease/u }));
    const leaseOn = await within(form).findByRole('region', { name: 'Lease is on.' });
    await waitFor(() => {
      expect(document.activeElement).toBe(leaseOn);
    });
    expect(within(form).queryByRole('region', { name: 'Lease allowed' })).toBeNull();
    expect(screen.getByText('node-build now uses a lease of 1 h on kube-test-1.')).toBeDefined();
    expect(screen.queryByRole('button', { name: /^Let node-build use the lease/u })).toBeNull();
  });

  it('shows load errors of the profiles and of the release history, and the empty states', async () => {
    const { unmount } = render(<SecretReleasePanel navigate={noop} client={makeClient({ releaseProfilesList: () => Promise.resolve(err(internal('profiles failed'))) })} secret={secret()} onChanged={() => undefined} />);
    expect(await screen.findByText('profiles failed')).toBeDefined();
    unmount();
    const second = render(<SecretReleasePanel navigate={noop} client={makeClient({ releasesList: () => Promise.resolve(err(internal('history failed'))) })} secret={secret()} onChanged={() => undefined} />);
    expect(await screen.findByText('history failed')).toBeDefined();
    second.unmount();
    render(<SecretReleasePanel navigate={noop} client={makeClient({ releaseProfilesList: () => Promise.resolve(ok([])) })} secret={secret({ revokedAt: at })} onChanged={() => undefined} />);
    expect(await screen.findByText('No release profile uses this secret. Create one on the Releases page.')).toBeDefined();
    expect(screen.getByText('No device has asked for this secret yet.')).toBeDefined();
    chooseMode(document.body, 'off');
    expect(screen.getByRole('button', { name: 'Review release mode' })).toHaveProperty('disabled', true);
  });
});

describe('SecretReleasePanel pending releases', () => {
  it('links a pending release to the Releases page', async () => {
    const pending = releaseOf('00000000-0000-4000-8000-000000000813', '2026-11-20T09:30:00.000Z', { decidedBy: null, openedLease: false, status: 'pending', secretVersion: null });
    const navigate = vi.fn<(to: string) => void>();
    render(
      <SecretReleasePanel
        navigate={navigate}
        client={makeClient({ releasesList: (input) => Promise.resolve(ok(input?.profile === profileId ? [pending] : [])) })}
        secret={secret()}
        onChanged={() => undefined}
      />,
    );
    const history = await screen.findByRole('table', { name: 'Recent requests' });
    expect(within(history).getByText('Waiting for you')).toBeDefined();
    expect(within(history).getAllByRole('row')[1]?.querySelector('.history-who')?.textContent).toBe('Decide in Releases');
    expect(within(history).getAllByRole('row')[1]?.querySelector('.history-status a')).toBeNull();
    fireEvent.click(within(history).getByRole('link', { name: 'Decide in Releases' }));
    expect(navigate).toHaveBeenCalledWith('/releases');
  });
});

describe('SecretsPage release column', () => {
  it('shows the release mode of every secret and opens the release tab', async () => {
    const client: SecretsApi = {
      ...makeClient({ releaseProfilesList: () => Promise.resolve(ok([profile(), gh])) }),
      secretPoolsList: () => Promise.resolve(ok([])),
      secretPoolCreate: () => Promise.resolve(err(internal('not expected'))),
      secretPoolDelete: () => Promise.resolve(err(internal('not expected'))),
      secretsList: () => Promise.resolve(ok([secret(), secret({ id: otherSecretId, name: 'plain', releaseMode: undefined })])),
      secretCreate: () => Promise.resolve(err(internal('not expected'))),
      secretRotate: () => Promise.resolve(err(internal('not expected'))),
      secretRollback: () => Promise.resolve(err(internal('not expected'))),
      secretRevoke: () => Promise.resolve(err(internal('not expected'))),
      secretUsage: () => Promise.resolve(err(internal('not expected'))),
    };
    render(<SecretsPage navigate={noop} client={client} />);

    const leased = await screen.findByRole('article', { name: 'fleet-test/kube-agent' });
    expect(within(leased).getByText('Devices: ask or lease')).toBeDefined();
    expect(within(leased).getByText(/^On a device until/u).className).toBe('status-pill status-approved');
    expect(screen.getByRole('region', { name: 'Secret list' }).querySelector('.heading-line')?.textContent).toBe('Stored secrets2 secrets · 1 on a device now');
    expect(within(screen.getByRole('article', { name: 'fleet-test/plain' })).queryByText(/^On a device until/u)).toBeNull();
    const plain = screen.getByRole('article', { name: 'fleet-test/plain' });
    expect(within(plain).getByText('Devices: off')).toBeDefined();
    fireEvent.click(within(leased).getByRole('button', { name: /^Show details/u }));
    fireEvent.click(within(leased).getByRole('tab', { name: 'Devices' }));
    expect(await within(leased).findByRole('region', { name: 'Release of fleet-test/kube-agent' })).toBeDefined();
    expect(await within(leased).findByRole('group', { name: 'Profile kube-test-1' })).toBeDefined();
  });
});

describe('SecretsPage release deep link', () => {
  it('opens the release tab of the linked secret and reloads the live leases after a lease ends', async () => {
    const scroll = vi.fn();
    Object.defineProperty(HTMLElement.prototype, 'scrollIntoView', { configurable: true, value: scroll });
    const live = profile({ grants: [grant()] });
    const ended = profile({ grants: [grant({ leaseLive: false, leaseUntil: null, leaseConfigVersion: null })] });
    const list = vi.fn<SecretReleaseApi['releaseProfilesList']>(() => Promise.resolve(ok([live])));
    const client: SecretsApi = {
      ...makeClient({ releaseProfilesList: list, releaseGrantEndLease: () => Promise.resolve(ok({ profile: ended, grant: grant({ leaseLive: false }) })) }),
      secretPoolsList: () => Promise.resolve(ok([])),
      secretPoolCreate: () => Promise.resolve(err(internal('not expected'))),
      secretPoolDelete: () => Promise.resolve(err(internal('not expected'))),
      secretsList: () => Promise.resolve(ok([secret()])),
      secretCreate: () => Promise.resolve(err(internal('not expected'))),
      secretRotate: () => Promise.resolve(err(internal('not expected'))),
      secretRollback: () => Promise.resolve(err(internal('not expected'))),
      secretRevoke: () => Promise.resolve(err(internal('not expected'))),
      secretUsage: () => Promise.resolve(err(internal('not expected'))),
    };
    render(<SecretsPage navigate={noop} client={client} openRelease={secretId} />);

    const card = await screen.findByRole('article', { name: 'fleet-test/kube-agent' });
    expect(within(card).getByRole('tab', { name: 'Devices' }).getAttribute('aria-selected')).toBe('true');
    await waitFor(() => {
      expect(scroll).toHaveBeenCalled();
    });
    expect(within(card).getByText(/^On a device until/u)).toBeDefined();
    list.mockImplementation(() => Promise.resolve(ok([ended])));
    fireEvent.click(await within(card).findByRole('button', { name: 'End lease' }));
    await waitFor(() => {
      expect(within(card).queryByText(/^On a device until/u)).toBeNull();
    });
    Reflect.deleteProperty(HTMLElement.prototype, 'scrollIntoView');
  });
});
