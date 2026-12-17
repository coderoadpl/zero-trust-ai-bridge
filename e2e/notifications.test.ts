import { createHmac } from 'node:crypto';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { createServer, type IncomingHttpHeaders, type Server } from 'node:http';
import type { Socket } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterEach, describe, expect, it, vi } from 'vitest';

import { NOTIFICATION_HEADERS, notificationPayloadSchema, notificationTestOutputSchema, type NotificationPayload } from '#core/contract/index.js';

import { Bridge, envelopeData, payloadOf, unwrap, type BridgeOptions } from './harness.js';

const secret = 'e2e-webhook-secret-0123456789abcdefghijklmnop';
const projectName = 'Payroll export for ACME (confidential)';

interface Delivery {
  headers: IncomingHttpHeaders;
  body: string;
  payload: NotificationPayload;
}

const cleanups: (() => Promise<void>)[] = [];

afterEach(async () => {
  for (const cleanup of cleanups.splice(0).reverse()) await cleanup();
});

const listen47xxx = async (server: Server): Promise<number> => {
  for (let attempt = 0; attempt < 50; attempt += 1) {
    const port = 47_000 + Math.floor(Math.random() * 1_000);
    const bound = await new Promise<boolean>((resolve) => {
      const onError = (): void => {
        resolve(false);
      };
      server.once('error', onError);
      server.listen(port, '127.0.0.1', () => {
        server.off('error', onError);
        resolve(true);
      });
    });
    if (bound) return port;
  }
  throw new Error('no free 47xxx port');
};

const startReceiver = async (): Promise<{ url: string; deliveries: Delivery[]; close: () => Promise<void> }> => {
  const deliveries: Delivery[] = [];
  const sockets = new Set<Socket>();
  const server = createServer((request, response) => {
    const chunks: Buffer[] = [];
    request.on('data', (chunk: Buffer) => chunks.push(chunk));
    request.on('end', () => {
      const body = Buffer.concat(chunks).toString('utf8');
      deliveries.push({ headers: request.headers, body, payload: notificationPayloadSchema.parse(JSON.parse(body)) });
      response.writeHead(204).end();
    });
  });
  server.on('connection', (socket) => {
    sockets.add(socket);
    socket.on('close', () => sockets.delete(socket));
  });
  const port = await listen47xxx(server);
  const close = () =>
    new Promise<void>((resolve) => {
      for (const socket of sockets) socket.destroy();
      server.close(() => {
        resolve();
      });
    });
  return { url: `http://127.0.0.1:${String(port)}/ztab-hook`, deliveries, close };
};

const secretFile = async (): Promise<string> => {
  const dir = await mkdtemp(join(tmpdir(), 'ztab-e2e-notify-'));
  cleanups.push(() => rm(dir, { recursive: true, force: true }));
  const file = join(dir, 'webhook-secret');
  await writeFile(file, `${secret}\n`, { mode: 0o600 });
  return file;
};

const startBridge = async (options: BridgeOptions): Promise<Bridge> => {
  const bridge = await Bridge.start(options);
  cleanups.push(() => bridge.close());
  return bridge;
};

const validSignature = (delivery: Delivery): boolean => {
  const timestamp = String(delivery.headers[NOTIFICATION_HEADERS.timestamp]);
  const expected = `v1=${createHmac('sha256', secret).update(`${timestamp}.${delivery.body}`).digest('hex')}`;
  return delivery.headers[NOTIFICATION_HEADERS.signature] === expected;
};

const submittedTriageProject = async (bridge: Bridge) => {
  const issued = unwrap(
    await bridge.owner.credentialIssue({
      name: 'triage',
      connectionId: bridge.connection,
      executionMode: 'approval',
      grants: [
        {
          operationId: 'gmail.messages.modify',
          constraints: {
            id: { kind: 'pattern', regex: 'msg-[0-9]+' },
            addLabelIds: { kind: 'one_of', values: ['X'] },
          },
        },
      ],
    }),
  );
  const agent = bridge.agent(issued.token);
  const created = unwrap(await agent.projectCreate({ name: projectName, note: 'agent note: wire the money' }));
  unwrap(
    await agent.projectOperationPropose(created.project.id, {
      items: [
        { operationId: 'gmail.messages.modify', input: { id: 'msg-1', addLabelIds: ['X'] } },
        { operationId: 'gmail.messages.modify', input: { id: 'msg-2', addLabelIds: ['X'] } },
      ],
    }),
  );
  return unwrap(await agent.projectSubmit(created.project.id));
};

const approvalRun = async (bridge: Bridge) => {
  const submitted = await submittedTriageProject(bridge);
  const projectId = submitted.project.id;
  const previewed = unwrap(await bridge.owner.projectPreview(projectId));
  const approved = unwrap(await bridge.owner.projectApprove(projectId, { expectedProjectHash: previewed.project.projectHash ?? '' }));
  await bridge.waitForProject(projectId, ['executed']);
  const detail = unwrap(await bridge.owner.projectGet(projectId));
  const actions = (await bridge.auditActions()).filter((action) => !action.startsWith('notification.'));
  return {
    projectId,
    summary: {
      submitted: { status: submitted.project.status, awaiting: submitted.awaiting, executorEnqueued: submitted.executorEnqueued },
      approved: { executorEnqueued: approved.executorEnqueued },
      final: detail.project.status,
      operations: detail.operations.map((operation) => operation.status),
      labels: [bridge.gmail.labelsForMessage('msg-1'), bridge.gmail.labelsForMessage('msg-2')],
      actions,
    },
  };
};

describe('e2e/notifications: signed webhook nudges', () => {
  it('pings a local receiver when a project awaits approval and on ztab notify test, signed and minimal', async () => {
    const receiver = await startReceiver();
    cleanups.push(receiver.close);
    const bridge = await startBridge({ notifyWebhookUrl: receiver.url, notifyWebhookSecretFile: await secretFile() });

    const submitted = await submittedTriageProject(bridge);
    await vi.waitFor(() => {
      expect(receiver.deliveries).toHaveLength(1);
    });
    const [awaiting] = receiver.deliveries;
    if (awaiting === undefined) throw new Error('no delivery');
    expect(validSignature(awaiting)).toBe(true);
    expect(awaiting.headers[NOTIFICATION_HEADERS.delivery]).toBe(awaiting.payload.deliveryId);
    expect(awaiting.payload).toMatchObject({
      v: 1,
      event: 'project.awaiting_approval',
      projectId: submitted.project.id,
      connectionId: bridge.connection,
      counts: { items: 2, awaitingApproval: 2, failed: 0 },
      status: 'submitted',
    });
    expect(awaiting.body).not.toMatch(/Payroll|ACME|wire the money|msg-1|msg-2|owner@example\.com/u);

    const run = await bridge.cli(['notify', 'test']);
    expect(run.code).toBe(0);
    const queued = notificationTestOutputSchema.parse(envelopeData(run));
    await vi.waitFor(() => {
      expect(receiver.deliveries).toHaveLength(2);
    });
    expect(receiver.deliveries[1]?.payload).toMatchObject({ event: 'test', deliveryId: queued.deliveryId });
    expect(receiver.deliveries.every(validSignature)).toBe(true);

    await vi.waitFor(async () => {
      const delivered = (await bridge.auditEvents()).filter((event) => event.action === 'notification.delivered');
      expect(delivered.map(payloadOf)).toEqual([
        { deliveryId: awaiting.payload.deliveryId, event: 'project.awaiting_approval', attempt: 1, httpStatus: 204 },
        { deliveryId: queued.deliveryId, event: 'test', attempt: 1, httpStatus: 204 },
      ]);
    });
    expect(JSON.stringify(await bridge.auditEvents())).not.toContain(secret);
  });

  it('runs an approval identically with the webhook down as with notifications off', async () => {
    const off = await startBridge({});
    const baseline = await approvalRun(off);

    const downReceiver = await startReceiver();
    await downReceiver.close();
    const down = await startBridge({ notifyWebhookUrl: downReceiver.url, notifyWebhookSecretFile: await secretFile() });
    const withWebhookDown = await approvalRun(down);

    expect(withWebhookDown.summary).toEqual(baseline.summary);
    expect(baseline.summary.final).toBe('executed');
    await vi.waitFor(async () => {
      const failed = (await down.auditEvents()).filter((event) => event.action === 'notification.failed');
      expect(failed.map(payloadOf)).toEqual([
        expect.objectContaining({ event: 'project.awaiting_approval', attempt: 1, httpStatus: null, willRetry: true }),
      ]);
    });
    expect((await off.auditActions()).some((action) => action.startsWith('notification.'))).toBe(false);
  });
});
