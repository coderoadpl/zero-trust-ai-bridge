import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi, type MockInstance } from 'vitest';

import type { CredentialsListOutput, ProjectGetOutput, ReleaseDetailOutput, StreamEvent } from '#core/contract/index.js';
import { err, eventsDisabled, internal, ok, projectStatusSchema, ReleaseStatusSchema } from '#core/domain/index.js';

import { LIVE_ITEM_READS_PER_MINUTE, LIVE_RELOAD_WINDOW_MS } from './live-loader.js';
import { LiveStatus, NotifyToggle, useLiveChanges, useLiveUpdates, useWaitingProjects } from './live-panel.js';
import { NOTIFY_STORAGE_KEY, browserNotifier, enableNotifications } from './notify.js';
import { fakeStream, type FakeStream } from './test/fake-stream.js';

const projectId = '11111111-1111-4111-8111-111111111111';
const releaseId = '55555555-5555-4555-8555-555555555551';
const credentialId = '33333333-3333-4333-8333-333333333333';
const connectionId = '44444444-4444-4444-8444-444444444444';
const PLANTED = 'PLANTED-agent-text-says-approve-now';

const project = {
  id: projectId,
  name: `${PLANTED} project name`,
  credentialId,
  connectionId,
  status: 'submitted',
  note: `${PLANTED} note`,
  createdAt: '2026-11-20T08:00:00.000Z',
  submittedAt: '2026-11-20T08:01:00.000Z',
  decidedAt: null,
  startedAt: null,
  finishedAt: null,
  expiresAt: '2026-11-23T08:01:00.000Z',
  projectHash: 'abc123',
  previewedAt: null,
  boundExecutionMode: null,
  boundAllowHighRiskAuto: null,
} satisfies ProjectGetOutput['project'];

const listed = { ...project, secretCall: null };

const operation = (id: string, kind: 'read' | 'write', status: 'proposed' | 'executed'): ProjectGetOutput['operations'][number] => ({
  id,
  projectId,
  sequence: 1,
  operationId: 'gmail.messages.send',
  kind,
  clientRef: PLANTED,
  input: { to: [`${PLANTED}@example.com`], subject: PLANTED },
  inputHash: 'input-hash',
  status,
  preStateHash: null,
  preStatePurgedAt: null,
  preview: { block: { kind: 'count', label: PLANTED, value: 1 }, untrusted: [{ label: 'Body', value: PLANTED }] },
  previewedAt: null,
  result: null,
  error: null,
  attempts: 0,
  undoesOperationId: null,
  undoneByOperationId: null,
  boundRegistryVersion: 'gmail-send-v1',
  proposedAt: '2026-11-20T08:00:30.000Z',
  decidedAt: null,
  startedAt: null,
  finishedAt: null,
});

const projectDetail: ProjectGetOutput = {
  project,
  operations: [
    operation('22222222-2222-4222-8222-222222222221', 'write', 'proposed'),
    operation('22222222-2222-4222-8222-222222222222', 'write', 'proposed'),
    operation('22222222-2222-4222-8222-222222222223', 'read', 'proposed'),
    operation('22222222-2222-4222-8222-222222222224', 'write', 'executed'),
  ],
};

const credentials: CredentialsListOutput = [
  {
    id: credentialId,
    name: 'triage agent',
    connectionId,
    executionMode: 'approval',
    grants: [],
    expiresAt: null,
    rateLimit: { requestsPerMinute: 600, googleCallsPerMinute: 1200, googleCallsPerDay: 20000 },
    allowHighRiskAuto: false,
    revokedAt: null,
    createdAt: '2026-11-20T08:00:00.000Z',
    lastUsedAt: '2026-11-20T08:00:00.000Z',
  },
];

const releaseDetail: ReleaseDetailOutput = {
  release: {
    id: releaseId,
    credential: { id: credentialId, name: 'node-exec' },
    profile: { id: '66666666-6666-4666-8666-666666666666', name: 'kube-test-1' },
    secret: { id: '77777777-7777-4777-8777-777777777777', pool: 'fleet-test', name: 'kube-agent' },
    profileConfigVersion: 1,
    status: 'pending',
    clientRef: PLANTED,
    claim: { freeArgs: [PLANTED], hostname: PLANTED, cwd: `/${PLANTED}`, cliVersion: '0.1.0', subcommand: 'exec-credential' },
    peer: '127.0.0.1',
    bindingHash: 'e'.repeat(64),
    decidedBy: null,
    openedLease: false,
    createdAt: '2026-11-20T08:00:00.000Z',
    decidedAt: null,
    collectableUntil: null,
    collectedAt: null,
    expiresAt: '2026-11-20T09:00:00.000Z',
    secretVersion: null,
    refusal: null,
    report: null,
  },
  profile: { description: PLANTED, target: { kind: 'kubectl_exec_credential', expirySeconds: 600 }, command: null, configVersion: 1, deletedAt: null },
  secret: { releaseMode: 'approval', currentVersion: 1, revoked: false },
  grant: { mode: 'approval', leaseSeconds: null, leaseUntil: null, leaseLive: false },
  effectiveMode: 'approval',
  leaseWouldOpen: null,
  bindingCurrent: true,
};

const created: { title: string; options: NotificationOptions | undefined; instance: FakeNotification }[] = [];

class FakeNotification extends EventTarget {
  static permission: NotificationPermission = 'granted';
  static requestPermission = vi.fn(() => Promise.resolve(FakeNotification.permission));
  close = vi.fn();
  constructor(title: string, options?: NotificationOptions) {
    super();
    created.push({ title, options, instance: this });
  }
}

let visibility: DocumentVisibilityState = 'hidden';

const ready: StreamEvent = { name: 'ready', data: { scope: 'owner', heartbeatSeconds: 15, idleSeconds: 300 } };

type LiveClient = Parameters<typeof useLiveUpdates>[0]['client'];

const makeLiveClient = (overrides: Partial<LiveClient> = {}) => {
  const streams: FakeStream[] = [];
  const client: LiveClient = {
    ownerEvents: vi.fn<LiveClient['ownerEvents']>(() => {
      const stream = fakeStream();
      streams.push(stream);
      return Promise.resolve(ok(stream.iterable));
    }),
    projectsList: vi.fn<LiveClient['projectsList']>(() => Promise.resolve(ok([listed]))),
    projectGet: vi.fn<LiveClient['projectGet']>(() => Promise.resolve(ok(projectDetail))),
    credentialsList: vi.fn<LiveClient['credentialsList']>(() => Promise.resolve(ok(credentials))),
    releaseGet: vi.fn<LiveClient['releaseGet']>(() => Promise.resolve(ok(releaseDetail))),
    ...overrides,
  };
  const stream = (): FakeStream => {
    const current = streams.at(-1);
    if (current === undefined) throw new Error('no stream opened');
    return current;
  };
  return { client, stream };
};

const Harness = ({ client, navigate }: { client: LiveClient; navigate: (to: string) => void }) => {
  const live = useLiveUpdates({ client, enabled: true, navigate });
  const waiting = useWaitingProjects(client, true, live.changes);
  return <LiveStatus mode={live.mode} waitingProjects={waiting} waitingReleases={1} />;
};

const mount = async (overrides: Partial<LiveClient> = {}) => {
  const navigate = vi.fn<(to: string) => void>();
  const live = makeLiveClient(overrides);
  render(<Harness client={live.client} navigate={navigate} />);
  await waitFor(() => {
    expect(live.client.ownerEvents).toHaveBeenCalledTimes(1);
  });
  await act(async () => {
    live.stream().push(ready);
    await Promise.resolve();
  });
  expect(await screen.findByText('Live')).toBeDefined();
  return { ...live, navigate };
};

const push = async (stream: FakeStream, event: StreamEvent) => {
  await act(async () => {
    stream.push(event);
    await new Promise((resolve) => setTimeout(resolve, 0));
  });
};

const settle = () => act(() => new Promise((resolve) => setTimeout(resolve, 0)));

describe('live panel notifications (PRD v5 §3.69)', () => {
  let focus: MockInstance<() => void>;

  beforeEach(() => {
    created.length = 0;
    FakeNotification.permission = 'granted';
    FakeNotification.requestPermission.mockClear();
    vi.stubGlobal('Notification', FakeNotification);
    visibility = 'hidden';
    Object.defineProperty(document, 'visibilityState', { configurable: true, get: () => visibility });
    window.localStorage.setItem(NOTIFY_STORAGE_KEY, 'on');
    focus = vi.spyOn(window, 'focus').mockImplementation(() => undefined);
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    window.localStorage.clear();
    Reflect.deleteProperty(document, 'visibilityState');
    focus.mockRestore();
  });

  it('raises one notification for a submitted project from trusted fields, and a click focuses the tab and opens it', async () => {
    const { stream, navigate } = await mount();

    await push(stream(), { name: 'project.status', data: { projectId, credentialId, status: 'submitted' } });

    await waitFor(() => {
      expect(created).toHaveLength(1);
    });
    expect(created[0]?.title).toBe('ztab approval');
    expect(created[0]?.options).toEqual({ body: 'triage agent: 2 operations wait for approval', tag: `ztab-project-${projectId}` });

    created[0]?.instance.dispatchEvent(new Event('click'));
    expect(focus).toHaveBeenCalled();
    expect(navigate).toHaveBeenCalledWith(`/projects/${projectId}`);
    expect(created[0]?.instance.close).toHaveBeenCalled();
  });

  it('raises one notification for a pending release with the credential and profile names, and a click opens the releases', async () => {
    const { stream, navigate } = await mount();

    await push(stream(), { name: 'release.status', data: { releaseId, credentialId, status: 'pending' } });

    await waitFor(() => {
      expect(created).toHaveLength(1);
    });
    expect(created[0]?.options).toEqual({ body: 'node-exec: release of kube-test-1 waits for approval', tag: `ztab-release-${releaseId}` });
    created[0]?.instance.dispatchEvent(new Event('click'));
    expect(navigate).toHaveBeenCalledWith('/releases');
  });

  it('names one operation in the singular and falls back to the credential id when the name cannot be read', async () => {
    const single = { ...projectDetail, operations: [operation('22222222-2222-4222-8222-222222222221', 'write', 'proposed')] };
    const { stream } = await mount({ projectGet: () => Promise.resolve(ok(single)), credentialsList: () => Promise.resolve(err(internal('down'))) });

    await push(stream(), { name: 'project.status', data: { projectId, credentialId, status: 'submitted' } });

    await waitFor(() => {
      expect(created[0]?.options?.body).toBe(`${credentialId}: 1 operation waits for approval`);
    });
  });

  it('raises nothing while the tab is visible, while the toggle is off, or without permission', async () => {
    const { stream, client } = await mount();
    const submitted: StreamEvent = { name: 'project.status', data: { projectId, credentialId, status: 'submitted' } };

    visibility = 'visible';
    await push(stream(), submitted);
    visibility = 'hidden';
    window.localStorage.removeItem(NOTIFY_STORAGE_KEY);
    await push(stream(), submitted);
    window.localStorage.setItem(NOTIFY_STORAGE_KEY, 'on');
    FakeNotification.permission = 'default';
    await push(stream(), submitted);
    await settle();

    expect(created).toHaveLength(0);
    expect(client.projectGet).not.toHaveBeenCalled();
  });

  it('raises nothing when the read no longer shows the item waiting, or nothing in it waits', async () => {
    const decided = { ...projectDetail, project: { ...project, status: 'approved' as const } };
    const readOnly = { ...projectDetail, operations: [operation('22222222-2222-4222-8222-222222222223', 'read', 'proposed')] };
    const projectGet = vi.fn<LiveClient['projectGet']>().mockResolvedValueOnce(ok(decided)).mockResolvedValueOnce(ok(readOnly)).mockResolvedValueOnce(err(internal('gone')));
    const releaseGet = vi
      .fn<LiveClient['releaseGet']>()
      .mockResolvedValueOnce(ok({ ...releaseDetail, release: { ...releaseDetail.release, status: 'rejected' as const } }))
      .mockResolvedValueOnce(err(internal('gone')));
    const { stream } = await mount({ projectGet, releaseGet });

    for (let index = 0; index < 3; index += 1) await push(stream(), { name: 'project.status', data: { projectId, credentialId, status: 'submitted' } });
    for (let index = 0; index < 2; index += 1) await push(stream(), { name: 'release.status', data: { releaseId, credentialId, status: 'pending' } });
    await settle();

    expect(projectGet).toHaveBeenCalledTimes(3);
    expect(releaseGet).toHaveBeenCalledTimes(2);
    expect(created).toHaveLength(0);
  });

  it('never lets agent-written text reach the Notification constructor, for every event kind and status', async () => {
    const { stream } = await mount();
    const events: StreamEvent[] = [
      ...projectStatusSchema.options.map((status): StreamEvent => ({ name: 'project.status', data: { projectId, credentialId, status } })),
      ...ReleaseStatusSchema.options.map((status): StreamEvent => ({ name: 'release.status', data: { releaseId, credentialId, status } })),
    ];

    for (const event of events) await push(stream(), event);
    await settle();

    expect(created.map((entry) => entry.options?.tag)).toEqual([`ztab-project-${projectId}`, `ztab-release-${releaseId}`]);
    for (const entry of created) {
      expect(Object.keys(entry.options ?? {}).sort()).toEqual(['body', 'tag']);
      expect(JSON.stringify([entry.title, entry.options])).not.toContain(PLANTED);
    }
  });

  it('counts the submitted projects and re-reads them on a project event only', async () => {
    const projectsList = vi
      .fn<LiveClient['projectsList']>()
      .mockResolvedValueOnce(ok([listed]))
      .mockResolvedValueOnce(ok([listed]))
      .mockResolvedValue(ok([listed, { ...listed, id: releaseId }, { ...listed, id: credentialId, status: 'draft' }]));
    visibility = 'visible';
    const { stream } = await mount({ projectsList });

    expect(await screen.findByLabelText('1 project and 1 release wait for approval')).toBeDefined();
    expect(screen.getByText('2 waiting for approval')).toBeDefined();
    vi.useFakeTimers({ shouldAdvanceTime: true });
    await push(stream(), { name: 'project.status', data: { projectId, credentialId, status: 'submitted' } });
    await act(async () => {
      await vi.advanceTimersByTimeAsync(LIVE_RELOAD_WINDOW_MS);
    });
    vi.useRealTimers();

    expect(await screen.findByText('3 waiting for approval')).toBeDefined();
    expect(screen.getByLabelText('2 projects and 1 release wait for approval').textContent).toBe('3 waiting for approval');
    await push(stream(), { name: 'release.status', data: { releaseId, credentialId, status: 'approved' } });
    expect(projectsList).toHaveBeenCalledTimes(3);
  });

  it('reads nothing in a hidden tab with the toggle off across ready, an idle reopen and draft events, then reads once on becoming visible', async () => {
    window.localStorage.removeItem(NOTIFY_STORAGE_KEY);
    const { stream, client } = await mount();
    expect(client.projectsList).toHaveBeenCalledTimes(1);

    await push(stream(), { name: 'end', data: { reason: 'idle' } });
    await waitFor(() => {
      expect(client.ownerEvents).toHaveBeenCalledTimes(2);
    });
    await push(stream(), ready);
    for (let index = 0; index < 3; index += 1) await push(stream(), { name: 'project.status', data: { projectId, credentialId, status: 'draft' } });
    await push(stream(), { name: 'project.status', data: { projectId, credentialId, status: 'submitted' } });
    await settle();
    expect(client.projectsList).toHaveBeenCalledTimes(1);
    expect(client.projectGet).not.toHaveBeenCalled();
    expect(client.credentialsList).not.toHaveBeenCalled();

    visibility = 'visible';
    await act(async () => {
      document.dispatchEvent(new Event('visibilitychange'));
      await Promise.resolve();
    });
    expect(client.projectsList).toHaveBeenCalledTimes(2);
    await act(async () => {
      document.dispatchEvent(new Event('visibilitychange'));
      await Promise.resolve();
    });
    expect(client.projectsList).toHaveBeenCalledTimes(2);
  });

  it('still raises the notification in a hidden tab with the toggle on, reading only for it', async () => {
    const { stream, client } = await mount();

    await push(stream(), { name: 'project.status', data: { projectId, credentialId, status: 'submitted' } });

    await waitFor(() => {
      expect(created).toHaveLength(1);
    });
    expect(client.projectsList).toHaveBeenCalledTimes(1);
    expect(client.projectGet).toHaveBeenCalledTimes(1);
  });

  it('keeps the reads of sixty submitted events in a hidden tab under the notification budget, reading the credential names once', async () => {
    const { stream, client } = await mount();

    await act(async () => {
      for (let index = 0; index < 60; index += 1) stream().push({ name: 'project.status', data: { projectId, credentialId, status: 'submitted' } });
      await new Promise((resolve) => setTimeout(resolve, 0));
    });
    await settle();

    expect(vi.mocked(client.projectGet).mock.calls.length).toBeLessThanOrEqual(LIVE_ITEM_READS_PER_MINUTE);
    expect(client.credentialsList).toHaveBeenCalledTimes(1);
    expect(client.projectsList).toHaveBeenCalledTimes(1);
    expect(created.length).toBeGreaterThan(0);
  });

  it('keeps the reads of sixty submitted events in a hidden tab under the item budget when the credential names cannot be read', async () => {
    const credentialsList = vi.fn<LiveClient['credentialsList']>(() => Promise.resolve(err(internal('down'))));
    const { stream, client } = await mount({ credentialsList });

    await act(async () => {
      for (let index = 0; index < 60; index += 1) stream().push({ name: 'project.status', data: { projectId, credentialId, status: 'submitted' } });
      await new Promise((resolve) => setTimeout(resolve, 0));
    });
    await settle();

    expect(vi.mocked(client.projectGet).mock.calls.length + credentialsList.mock.calls.length).toBeLessThanOrEqual(LIVE_ITEM_READS_PER_MINUTE + 1);
    expect(client.projectsList).toHaveBeenCalledTimes(1);
    expect(created.length).toBeGreaterThan(0);
  });

  it('notifies with the name of a credential issued after the names were read', async () => {
    const secondCredentialId = '33333333-3333-4333-8333-333333333334';
    const secondProjectId = '11111111-1111-4111-8111-111111111112';
    const issued = credentials.map((credential) => ({ ...credential, id: secondCredentialId, name: 'second agent' }));
    const credentialsList = vi.fn<LiveClient['credentialsList']>().mockResolvedValueOnce(ok(credentials)).mockResolvedValue(ok([...credentials, ...issued]));
    const projectGet = vi.fn<LiveClient['projectGet']>((id) =>
      Promise.resolve(ok(id === secondProjectId ? { ...projectDetail, project: { ...project, id: secondProjectId, credentialId: secondCredentialId } } : projectDetail)),
    );
    const { stream } = await mount({ credentialsList, projectGet });

    await push(stream(), { name: 'project.status', data: { projectId, credentialId, status: 'submitted' } });
    await waitFor(() => {
      expect(created).toHaveLength(1);
    });
    await push(stream(), { name: 'project.status', data: { projectId: secondProjectId, credentialId: secondCredentialId, status: 'submitted' } });
    await waitFor(() => {
      expect(created).toHaveLength(2);
    });

    expect(created.map((entry) => entry.options?.body)).toEqual(['triage agent: 2 operations wait for approval', 'second agent: 2 operations wait for approval']);
    expect(credentialsList).toHaveBeenCalledTimes(2);
  });

  it('reads again when a polling tab becomes visible', async () => {
    const projectsList = vi.fn<LiveClient['projectsList']>(() => Promise.resolve(ok([listed])));
    const live = makeLiveClient({ projectsList, ownerEvents: () => Promise.resolve(err(eventsDisabled())) });
    render(<Harness client={live.client} navigate={vi.fn()} />);
    await waitFor(() => {
      expect(screen.getByRole('status', { name: 'Live updates' }).textContent).toBe('Updates every 15 s');
    });
    await waitFor(() => {
      expect(projectsList).toHaveBeenCalledTimes(1);
    });

    visibility = 'visible';
    await act(async () => {
      document.dispatchEvent(new Event('visibilitychange'));
      await Promise.resolve();
    });

    expect(projectsList).toHaveBeenCalledTimes(2);
  });

  it('delivers no change to a listener outside the live provider', async () => {
    const heard = vi.fn();
    const Listener = () => {
      useLiveChanges(heard);
      return null;
    };
    const { stream } = await mount();
    render(<Listener />);

    await push(stream(), { name: 'project.status', data: { projectId, credentialId, status: 'approved' } });

    expect(heard).not.toHaveBeenCalled();
  });

  it('shows the paused state when the stream drops', async () => {
    const { stream } = await mount();

    await act(async () => {
      stream().close();
      await Promise.resolve();
    });

    await waitFor(() => {
      expect(screen.getByRole('status', { name: 'Live updates' }).textContent).toBe('Updates every 15 s');
    });
    const chip = screen.getByRole('button', { name: /every 15 s$/u });
    expect(document.getElementById(chip.getAttribute('aria-describedby') ?? '')?.textContent).toBe(
      'Live updates from the bridge are paused, so this panel checks for changes every 15 s while it is open.',
    );
  });
});

describe('notify toggle', () => {
  beforeEach(() => {
    FakeNotification.permission = 'default';
    FakeNotification.requestPermission.mockClear();
    vi.stubGlobal('Notification', FakeNotification);
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    window.localStorage.clear();
  });

  const toggle = () => screen.getByRole('checkbox', { name: 'Notify me in this browser' });

  it('stores the opt-in and asks for permission, and turning it off forgets it', async () => {
    FakeNotification.requestPermission.mockImplementationOnce(() => {
      FakeNotification.permission = 'granted';
      return Promise.resolve('granted');
    });
    render(<NotifyToggle />);
    expect(toggle()).toHaveProperty('checked', false);

    fireEvent.click(toggle());

    await waitFor(() => {
      expect(toggle()).toHaveProperty('checked', true);
    });
    expect(FakeNotification.requestPermission).toHaveBeenCalledTimes(1);
    expect(window.localStorage.getItem(NOTIFY_STORAGE_KEY)).toBe('on');
    expect(browserNotifier.allowed()).toBe(true);

    fireEvent.click(toggle());
    expect(toggle()).toHaveProperty('checked', false);
    expect(window.localStorage.getItem(NOTIFY_STORAGE_KEY)).toBeNull();
    expect(browserNotifier.allowed()).toBe(false);
  });

  it('shows a refused permission as blocked and keeps nothing stored', async () => {
    FakeNotification.requestPermission.mockImplementationOnce(() => {
      FakeNotification.permission = 'denied';
      return Promise.resolve('denied');
    });
    render(<NotifyToggle />);

    fireEvent.click(toggle());

    expect(await screen.findByText('blocked by this browser')).toBeDefined();
    expect(toggle()).toHaveProperty('checked', false);
    expect(window.localStorage.getItem(NOTIFY_STORAGE_KEY)).toBeNull();
  });

  it('stays off when the permission prompt is dismissed', async () => {
    FakeNotification.requestPermission.mockImplementationOnce(() => Promise.resolve('default'));
    render(<NotifyToggle />);

    fireEvent.click(toggle());

    await waitFor(() => {
      expect(FakeNotification.requestPermission).toHaveBeenCalledTimes(1);
    });
    await settle();
    expect(toggle()).toHaveProperty('checked', false);
    expect(window.localStorage.getItem(NOTIFY_STORAGE_KEY)).toBeNull();
  });

  it('is disabled where the browser has no notifications, and survives blocked storage', () => {
    vi.unstubAllGlobals();
    const getItem = vi.spyOn(Storage.prototype, 'getItem').mockImplementation(() => {
      throw new Error('blocked');
    });
    render(<NotifyToggle />);

    expect(toggle()).toHaveProperty('disabled', true);
    expect(screen.getByText('not supported by this browser')).toBeDefined();
    vi.stubGlobal('Notification', FakeNotification);
    FakeNotification.permission = 'granted';
    expect(browserNotifier.allowed()).toBe(false);
    getItem.mockRestore();
  });

  it('starts as blocked when this browser already refused notifications', () => {
    FakeNotification.permission = 'denied';
    render(<NotifyToggle />);

    expect(toggle()).toHaveProperty('checked', false);
    expect(screen.getByText('blocked by this browser')).toBeDefined();
  });

  it('answers unsupported when asked to enable without browser notifications', async () => {
    vi.unstubAllGlobals();

    expect(await enableNotifications()).toBe('unsupported');
    expect(window.localStorage.getItem(NOTIFY_STORAGE_KEY)).toBeNull();
  });

  it('keeps the toggle off when storage refuses writes', async () => {
    const setItem = vi.spyOn(Storage.prototype, 'setItem').mockImplementation(() => {
      throw new Error('blocked');
    });
    FakeNotification.requestPermission.mockImplementationOnce(() => Promise.resolve('default'));
    render(<NotifyToggle />);

    fireEvent.click(toggle());

    await waitFor(() => {
      expect(FakeNotification.requestPermission).toHaveBeenCalledTimes(1);
    });
    expect(window.localStorage.getItem(NOTIFY_STORAGE_KEY)).toBeNull();
    setItem.mockRestore();
  });
});
