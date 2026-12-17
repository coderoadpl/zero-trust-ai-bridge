import { chmod, mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterEach, describe, expect, it, vi } from 'vitest';

import type { GmailApiPort } from '#adapters/google/gmail-api.js';
import type { JsonObject } from '#core/domain/index.js';

import { Bridge, unwrap } from './harness.js';

let bridge: Bridge | null = null;
let root: string | null = null;

afterEach(async () => {
  await bridge?.close();
  if (root !== null) await rm(root, { recursive: true, force: true });
  bridge = null;
  root = null;
});

const gate = () => {
  let open = (): void => {};
  const opened = new Promise<void>((resolve) => {
    open = resolve;
  });
  return { open, opened };
};

describe('e2e/backup: a backup taken while a project executes', () => {
  it('records the archived audit head so the backup restores to manifest.auditHead', async () => {
    root = await mkdtemp(join(tmpdir(), 'ztab-e2e-backup-'));
    await chmod(root, 0o700);
    const auditAnchorFile = join(root, 'audit.anchor');
    const running = await Bridge.start({ backupDir: join(root, 'backups'), auditAnchorFile });
    bridge = running;
    const issued = unwrap(
      await running.owner.credentialIssue({
        name: 'backup-race',
        connectionId: running.connection,
        executionMode: 'approval',
        grants: [{ operationId: 'gmail.messages.modify', constraints: {} }],
      }),
    );
    const agent = running.agent(issued.token);
    const created = unwrap(await agent.projectCreate({ name: 'backup during execution' }));
    unwrap(
      await agent.projectOperationPropose(created.project.id, {
        items: ['msg-1', 'msg-2', 'msg-3'].map((id) => ({ operationId: 'gmail.messages.modify', input: { id, addLabelIds: ['X'] } })),
      }),
    );
    unwrap(await agent.projectSubmit(created.project.id));
    const previewed = unwrap(await running.owner.projectPreview(created.project.id));

    const secondCall = gate();
    const resume = gate();
    const gmail: GmailApiPort = running.gmail;
    const modify = gmail.modifyMessage.bind(gmail);
    let modifyCalls = 0;
    vi.spyOn(gmail, 'modifyMessage').mockImplementation(async (input: JsonObject) => {
      modifyCalls += 1;
      if (modifyCalls === 2) {
        secondCall.open();
        await resume.opened;
      }
      return modify(input);
    });

    unwrap(await running.owner.projectApprove(created.project.id, { expectedProjectHash: previewed.project.projectHash ?? '' }));
    await secondCall.opened;
    expect((await running.app.projects.findById(created.project.id))?.status).toBe('executing');

    const backupRequest = running.owner.backupCreate();
    resume.open();
    const backup = unwrap(await backupRequest);
    await running.waitForProject(created.project.id, ['executed']);
    const liveHead = await running.app.auditEvents.verifyChain();
    expect(liveHead.ok && liveHead.value.seq).toBeGreaterThanOrEqual(backup.manifest.auditHead.seq);

    const anchorTail = (await readFile(auditAnchorFile, 'utf8')).trim().split('\n').at(-1);
    expect(anchorTail).toBe(JSON.stringify(backup.manifest.auditHead));
    await expect(running.restoreOffline(['--from', backup.directory])).resolves.toMatchObject({
      ok: true,
      value: { applied: false, forced: false, restoredHead: backup.manifest.auditHead },
    });
  });
});
