import { chmod, mkdtemp, readFile, rm, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';

import { auditContainment } from './audit-check.js';
import { driveBootstrap, driveWorker, driveWorkspaceTrash, gmailCreator, gmailWorker, sharedAuto } from './grants.js';
import { dryRun, flagsSchema, plan, remaining } from './plan.js';
import { confirm, confirmTyped, type Prompt } from './prompt.js';
import { renderReport } from './report.js';
import { rewriteObserved } from './scope-matrix.js';
import { loadState, newState, reconcileAction, saveState, statePath, stateSchema, transition } from './state.js';
import { driveRestored, expiryBracket, gmailRestored, historyChanged, idStable, sharingInherited } from './verdicts.js';

const flags = flagsSchema.parse({});

describe('live kit plan', () => {
  it('lists effects and compensation without running commands', () => {
    const steps = plan(flags);
    expect(steps.map((item) => item.id)).toContain('G7');
    expect(steps.map((item) => item.id)).not.toContain('D6');
    expect(dryRun(steps)).toContain('compensation:');
    expect(remaining(steps, { G1: 'done' }).map((item) => item.id)).not.toContain('G1');
    expect(plan(flagsSchema.parse({ withDocReplace: true, withSharing: true, withDriveFile: true, withRevocation: true })).map((item) => item.id)).toEqual(expect.arrayContaining(['D6', 'D7e', 'F1-F4', 'R1']));
  });
});

describe('live kit state', () => {
  it('round trips private state and refuses an unknown schema version', async () => {
    const root = await mkdtemp(join(tmpdir(), 'ztab-live-state-'));
    try {
      const state = transition(newState(flags, new Date().toISOString()), 'G1', 'in_progress', new Date().toISOString());
      await saveState(root, state);
      expect(await loadState(root)).toEqual(state);
      expect((await stat(join(root, '.live-check'))).mode & 0o777).toBe(0o700);
      expect((await stat(statePath(root))).mode & 0o777).toBe(0o600);
      await chmod(statePath(root), 0o600);
      await writeFile(statePath(root), JSON.stringify({ ...state, schemaVersion: 2 }));
      await expect(loadState(root)).rejects.toThrow();
      expect(stateSchema.safeParse({ ...state, schemaVersion: 2 }).success).toBe(false);
      expect(reconcileAction(state.steps.G1 ?? { status: 'pending', attempt: 1, observations: {} }, 'executed', true)).toBe('complete');
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });
});

describe('live kit grants', () => {
  it('constrains recipients, kit ids, workspace writes and the bootstrap', () => {
    const first = gmailCreator('owner@example.com');
    expect(first.constraints).toContain('gmail.messages.send:to=owner@example.com');
    expect(first.constraints.some((item) => item.includes(':cc='))).toBe(false);
    const second = gmailWorker('owner@example.com', 'Label_6', ['msg-1'], ['thr-1']);
    expect(second.constraints).toContain('gmail.messages.modify:id=msg-1|msg-1');
    expect(second.constraints).toContain('gmail.messages.list:includeSpamTrash!=false');
    const bootstrap = driveBootstrap();
    expect(bootstrap.wholeDrive).toBe(true);
    expect(bootstrap.operations).toEqual(['drive.files.create']);
    const workspaceTrash = driveWorkspaceTrash('folder-A');
    expect(workspaceTrash).toMatchObject({ wholeDrive: true, operations: ['drive.files.trash'], constraints: ['drive.files.trash:fileId=folder-A'] });
    const worker = driveWorker('folder-A');
    expect(worker.constraints.filter((item) => item.includes(':within=')).every((item) => item.endsWith('folder-A'))).toBe(true);
    expect([first, second, bootstrap, worker].every((item) => item.mode === 'approval')).toBe(true);
    expect(sharedAuto('C').mode).toBe('auto');
  });
});

describe('live kit observations', () => {
  it('rewrites only observed matrix rows and rejects unknown operations', async () => {
    const source = await readFile(join(process.cwd(), 'docs', 'scope-matrix.md'), 'utf8');
    const changed = rewriteObserved(source, [{ operationId: 'gmail.labels.list', outcome: 'granted', status: 200, errorCode: null, at: '2026-10-27T00:00:00.000Z' }]);
    expect(changed.replace('| `gmail.labels.list` | `gmail.readonly` | granted | 200 | — | 2026-10-27T00:00:00.000Z |', '| `gmail.labels.list` | `gmail.readonly` | not probed | — | — | — |')).toBe(source);
    expect(() => rewriteObserved(source, [{ operationId: 'unknown', outcome: 'granted', status: 200, errorCode: null, at: '2026-10-27T00:00:00.000Z' }])).toThrow('Unknown');
  });

  it('compares restoration and history without depending on label order', () => {
    const before = { id: 'msg-1', threadId: 'thr-1', labelIds: ['INBOX', 'X'], historyId: '1' };
    expect(gmailRestored(before, { ...before, labelIds: ['X', 'INBOX'], historyId: '2' })).toBe(true);
    expect(gmailRestored(before, { ...before, labelIds: ['X'] })).toBe(false);
    expect(driveRestored({ id: 'f', name: 'f', parents: ['A'], trashed: false }, { id: 'f', name: 'f', parents: ['A'], trashed: false })).toBe(true);
    expect(idStable([before, { ...before, historyId: '3' }])).toBe('yes');
    expect(historyChanged(before, { ...before, historyId: '2' })).toBe('yes');
    expect(sharingInherited([true, true, true])).toBe('yes');
    expect(expiryBracket([{ at: '2026-10-25', expired: false }, { at: '2026-10-27', expired: true }])).toEqual({ after: '2026-10-25', by: '2026-10-27' });
  });

  it('flags foreign and out-of-set writes and ignores probes', () => {
    const event = (callKind: string, connectionId: string, fileId: string) => ({ action: 'google.call', callKind, subject: { connectionId }, payload: { request: { method: 'files.updateMetadata', fileId } } });
    expect(auditContainment([event('probe', 'foreign', 'outside')], new Set(['inside']), new Set(['mine']))).toEqual([]);
    expect(auditContainment([event('execute', 'foreign', 'outside')], new Set(['inside']), new Set(['mine']))).toHaveLength(2);
  });
});

describe('live kit confirmation and report', () => {
  it('defaults to No and requires exact typed text', async () => {
    const answers = ['', 'y', 'owner@example.com', 'replace'];
    const prompt: Prompt = { answer: () => Promise.resolve(answers.shift() ?? ''), show: () => {} };
    await expect(confirm(prompt, 'Continue?')).resolves.toBe(false);
    await expect(confirm(prompt, 'Continue?')).resolves.toBe(true);
    await expect(confirmTyped(prompt, 'Send?', 'owner@example.com')).resolves.toBe(true);
    await expect(confirmTyped(prompt, 'Replace?', 'REPLACE')).resolves.toBe(false);
  });

  it('renders all twelve questions without account data, tokens or raw ids', () => {
    const state = newState(flags, '2026-10-27T00:00:00.000Z');
    state.accountEmail = 'owner@example.com';
    state.bridgeVersion = 'Bearer access-secret';
    state.bridgeSha = 'owner@example.com';
    state.resources.file = '123e4567-e89b-12d3-a456-426614174000';
    state.steps.G5 = { status: 'done', attempt: 1, observations: { status: 'Bearer access-secret' } };
    state.observations['consent-gmail'] = { interstitial: 'yes', descriptions: 'owner@example.com', restricted: 'no' };
    state.observations.secret = 'ztab_123e4567-e89b-42d3-a456-426614174000_abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNO';
    const report = renderReport(state);
    expect(report.match(/^## Q\d+/gmu)).toHaveLength(12);
    expect(report).not.toContain('owner@example.com');
    expect(report).not.toContain(state.resources.file);
    expect(report).not.toContain('ztab_');
    expect(report).not.toContain('access-secret');
    expect(report).toContain('[REDACTED]');
  });
});
