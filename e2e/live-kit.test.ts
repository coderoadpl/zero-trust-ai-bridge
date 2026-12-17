import { copyFile, mkdtemp, mkdir, readFile, rm, stat } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterEach, describe, expect, it, vi } from 'vitest';
import type { z } from 'zod';

import { connectionsListOutputSchema, credentialIssueOutputSchema, credentialsListOutputSchema, looseEnvelopeSchema, projectCreateOutputSchema, projectGetOutputSchema, projectOperationProposeOutputSchema } from '#core/contract/index.js';

import { runCli } from '../apps/cli/src/cli.js';
import { main } from '../scripts/live-check.js';
import { KitStop, LiveEngine } from '../scripts/live/engine.js';
import type { ZtabRunner, ZtabResult } from '../scripts/live/ztab.js';
import { credentialArgs, gmailCreator } from '../scripts/live/grants.js';
import { flagsSchema } from '../scripts/live/plan.js';
import type { Prompt } from '../scripts/live/prompt.js';
import { loadState, newState, savePrivate, saveState, tokenPath } from '../scripts/live/state.js';
import { Bridge, type BridgeOptions } from './harness.js';

let bridge: Bridge | null = null;
let root = '';
let cliQueue = Promise.resolve();

afterEach(async () => {
  await cliQueue;
  await bridge?.close();
  if (root !== '') await rm(root, { recursive: true, force: true });
  bridge = null;
  root = '';
});

const harness = async (options: BridgeOptions = {}): Promise<{ ztab: ZtabRunner; prompt: Prompt; calls: string[]; messages: string[]; gmailConnection: string; driveConnection: string }> => {
  root = await mkdtemp(join(tmpdir(), 'ztab-e2e-live-kit-'));
  await mkdir(join(root, 'docs'));
  await copyFile(join(process.cwd(), 'docs', 'scope-matrix.md'), join(root, 'docs', 'scope-matrix.md'));
  bridge = await Bridge.start({ backupDir: join(root, 'backups'), auditAnchorFile: join(root, 'audit.anchor'), ownerGlobalRequestsPerMinute: 1000, globalRequestsPerMinute: 1000, ...options });
  const gmailConnection = await bridge.addConnection({ label: 'ztab-live-gmail', accountEmail: 'owner@example.com', providers: ['gmail'] });
  const driveConnection = await bridge.addConnection({ label: 'ztab-live-drive', accountEmail: 'owner@example.com', providers: ['drive'] });
  const current = bridge;
  current.gmailFor(gmailConnection).failWith('drafts.create', { code: 'provider_error', message: 'Invalid probe draft recipient' });
  current.gmailFor(gmailConnection).failWith('messages.send', { code: 'provider_error', message: 'Invalid probe send recipient' });
  const calls: string[] = [];
  const messages: string[] = [];
  const ztab: ZtabRunner = {
    run: <T>(args: readonly string[], schema: z.ZodType<T>, tokenFile?: string): Promise<ZtabResult<T>> => {
      const result = cliQueue.then(async (): Promise<ZtabResult<T>> => {
        calls.push(args.join(' '));
        const token = tokenFile === undefined ? undefined : (await readFile(tokenFile, 'utf8')).trim();
        const stdout: string[] = [];
        const exitCode = process.exitCode;
        const log = vi.spyOn(console, 'log').mockImplementation((line: unknown) => { stdout.push(String(line)); });
        const error = vi.spyOn(console, 'error').mockImplementation(() => {});
        try {
          process.exitCode = 0;
          await runCli(['node', 'ztab', '--json', ...args], { env: current.cliEnv(token) });
          const envelope = looseEnvelopeSchema.parse(JSON.parse(stdout.join('\n')));
          if (!envelope.ok) return { ok: false, error: envelope.error };
          const parsed = schema.safeParse(envelope.data);
          return parsed.success ? { ok: true, value: parsed.data } : { ok: false, diagnostic: `Invalid payload for ${args.join(' ')}` };
        } finally {
          log.mockRestore();
          error.mockRestore();
          process.exitCode = exitCode;
        }
      });
      cliQueue = result.then(() => {}, () => {});
      return result;
    },
  };
  const prompt: Prompt = {
    show: (message) => { messages.push(message); },
    answer: async (question) => {
      if (question.includes('Share only folder S') || question.includes('Remove sharing from S')) {
        const folder = current.driveFor(driveConnection).stateSnapshot().files.find((item) => item.name === 'S');
        if (folder !== undefined) await current.driveFor(driveConnection).setShared(folder.id, question.includes('Share only'));
      }
      return (
        question.includes('Publishing status') ? 'testing' :
          question.includes('When was Testing set') ? new Date().toISOString() :
            question.includes('Type owner@example.com') ? 'owner@example.com' :
              question.includes('Type REPLACE') ? 'REPLACE' : 'y'
      );
    },
  };
  return { ztab, prompt, calls, messages, gmailConnection, driveConnection };
};

describe('live kit against fake bridge', () => {
  it('dry run makes no CLI calls', async () => {
    const { ztab, prompt, calls } = await harness();
    expect(await main([], { ztab, prompt, repoRoot: root, now: () => new Date().toISOString(), allowFake: true })).toBe(0);
    expect(calls).toEqual([]);
  });

  it('refuses required-step skips and fake providers without allowFake', async () => {
    const { ztab, prompt, calls, messages } = await harness();
    const flags = flagsSchema.parse({});
    await saveState(root, newState(flags, new Date().toISOString()));
    const deps = { ztab, prompt, repoRoot: root, now: () => new Date().toISOString(), allowFake: true };
    expect(await main(['--execute', '--skip', 'T1'], deps)).toBe(3);
    expect(messages.at(-1)).toContain('Cannot skip required safety step T1');
    expect(calls).toEqual([]);
    expect(await main(['--execute'], { ...deps, allowFake: false })).toBe(3);
    expect(messages.at(-1)).toContain('providers must be real');
  }, 600_000);

  it('maps a forbidden bridge envelope to exit 1', async () => {
    const { ztab, prompt, messages } = await harness();
    const forbidden: ZtabRunner = {
      run: async <T>(args: readonly string[], schema: z.ZodType<T>, tokenFile?: string): Promise<ZtabResult<T>> =>
        args.includes('health') ? { ok: false, error: { code: 'forbidden', message: 'kill switch denied the call' } } : ztab.run(args, schema, tokenFile),
    };
    expect(await main(['--execute'], { ztab: forbidden, prompt, repoRoot: root, now: () => new Date().toISOString(), allowFake: true })).toBe(1);
    expect(messages.at(-1)).toContain('kill switch denied');
  }, 600_000);

  it('refuses cc on the owner-addressed Gmail credential', async () => {
    const { ztab, gmailConnection } = await harness();
    const expiry = new Date(Date.now() + 60 * 60_000).toISOString();
    const issued = await ztab.run(['--as-owner', ...credentialArgs(gmailCreator('owner@example.com'), gmailConnection, expiry)], credentialIssueOutputSchema);
    if (issued.value === undefined) throw new Error('Credential issuance failed');
    await savePrivate(tokenPath(root), `${issued.value.token}\n`);
    const project = await ztab.run(['project', 'create', '--name', 'ztab-live-cc-probe'], projectCreateOutputSchema, tokenPath(root));
    if (project.value === undefined) throw new Error('Project creation failed');
    const proposed = await ztab.run(['op', 'propose', 'gmail.messages.send', '--project', project.value.project.id, '--input', JSON.stringify({ to: ['owner@example.com'], cc: ['other@example.com'], subject: '[ztab-live-test] cc probe', body: 'Probe' })], projectOperationProposeOutputSchema, tokenPath(root));
    expect(proposed.ok).toBe(false);
    expect(proposed.error?.code).toBe('constraint_violation');
    expect(proposed.error?.details).toMatchObject({ reason: 'unconstrained_present' });
  }, 600_000);

  it('runs guided default phases through the CLI and cleans up', async () => {
    const { ztab, prompt, calls, messages, gmailConnection, driveConnection } = await harness();
    const code = await main(['--execute'], { ztab, prompt, repoRoot: root, now: () => new Date().toISOString(), allowFake: true });
    expect(code, `${messages.slice(-3).join('\n').slice(-3000)}\n${calls.slice(-12).join('\n')}`).toBe(0);
    expect(calls).toContain('--as-owner audit verify');
    expect(await readFile(join(root, 'docs', 'scope-matrix.md'), 'utf8')).toContain('granted');
    expect(await readFile(join(root, 'docs', `live-results-${new Date().toISOString().slice(0, 10)}.md`), 'utf8')).not.toContain('owner@example.com');
    expect(bridge?.gmailFor(gmailConnection).mailbox.labels.some((item) => item.name === 'ztab-live-test')).toBe(false);
    expect(bridge?.gmailFor(gmailConnection).mailbox.sent[0]?.labelIds).toContain('TRASH');
    expect(bridge?.gmailFor(gmailConnection).mailbox.sent[0]?.to).toEqual(['owner@example.com']);
    expect(bridge?.driveFor(driveConnection).stateSnapshot().files.find((item) => item.name === 'ztab-live-test')?.trashed).toBe(true);
    expect((await loadState(root))?.steps.T1workspace?.status).toBe('done');
    expect(calls.some((call) => call.includes('propose drive.files.trash') && call.includes('T1workspace'))).toBe(true);
    const credentials = await ztab.run(['--as-owner', 'cred', 'list'], credentialsListOutputSchema);
    expect(credentials.value?.filter((credential) => credential.name.startsWith('ztab-live-')).every((credential) => credential.revokedAt !== null)).toBe(true);
    await expect(stat(join(root, '.live-check', 'agent-token'))).rejects.toThrow();
  }, 600_000);

  it('resumes after No without proposing a second send', async () => {
    const { ztab, prompt, calls, messages, gmailConnection } = await harness();
    let declined = false;
    const stoppedPrompt: Prompt = {
      show: (message) => { prompt.show(message); },
      answer: (question) => {
        if (!declined && question.includes('Send the fixed message')) {
          declined = true;
          return Promise.resolve('');
        }
        return prompt.answer(question);
      },
    };
    const deps = { ztab, prompt: stoppedPrompt, repoRoot: root, now: () => new Date().toISOString(), allowFake: true };
    expect(await main(['--execute'], deps)).toBe(1);
    expect(bridge?.gmailFor(gmailConnection).mailbox.sent).toHaveLength(0);
    const proposalsBefore = calls.filter((call) => call.includes('propose gmail.messages.send')).length;
    const code = await main(['--execute'], deps);
    expect(code, `${messages.slice(-3).join('\n')}\n${calls.slice(-10).join('\n')}`).toBe(0);
    expect(calls.filter((call) => call.includes('propose gmail.messages.send'))).toHaveLength(proposalsBefore);
    expect(bridge?.gmailFor(gmailConnection).mailbox.sent).toHaveLength(1);
  }, 600_000);

  it('re-proposes a declined project after expiry and reissues an expired credential', async () => {
    const { ztab, prompt, calls, messages, gmailConnection } = await harness();
    let declined = false;
    const stoppedPrompt: Prompt = {
      show: (message) => { prompt.show(message); },
      answer: (question) => {
        if (!declined && question.includes('Send the fixed message')) {
          declined = true;
          return Promise.resolve('');
        }
        return prompt.answer(question);
      },
    };
    let currentTime = new Date().toISOString();
    const now = () => currentTime;
    const deps = { ztab, prompt: stoppedPrompt, repoRoot: root, now, allowFake: true };
    expect(await main(['--execute'], deps)).toBe(1);
    const state = await loadState(root);
    if (state === null) throw new Error('Missing live state');
    const oldProjectId = state.steps.G2?.projectId;
    if (oldProjectId === undefined || bridge === null) throw new Error('Missing stopped project');
    currentTime = new Date(Date.now() + 73 * 3_600_000).toISOString();
    bridge.app.clock.nowIso = now;
    const expired = await ztab.run(['--as-owner', 'project', 'show', oldProjectId], projectGetOutputSchema);
    expect(expired.value?.project.status).toBe('expired');
    const code = await main(['--execute'], deps);
    expect(code, `${messages.slice(-3).join('\n')}\n${calls.slice(-10).join('\n')}`).toBe(0);
    expect(calls.filter((call) => call.includes('propose gmail.messages.send'))).toHaveLength(2);
    expect((await loadState(root))?.steps.G2?.attempt).toBe(2);
    expect(bridge.gmailFor(gmailConnection).mailbox.sent).toHaveLength(1);
  }, 360_000);

  it.each(['Execute separately approved project B', 'Approve project A separately'])(
    'recreates G7 A after its credential expires at the %s decision', async (decision) => {
      const { ztab, prompt, messages, calls } = await harness();
      let declined = false;
      const stoppedPrompt: Prompt = {
        show: (message) => { prompt.show(message); },
        answer: (question) => {
          if (!declined && question.includes(decision)) {
            declined = true;
            return Promise.resolve('');
          }
          return prompt.answer(question);
        },
      };
      let currentTime = new Date().toISOString();
      const now = () => currentTime;
      const deps = { ztab, prompt: stoppedPrompt, repoRoot: root, now, allowFake: true };
      expect(await main(['--execute'], deps)).toBe(1);
      const oldProjectId = (await loadState(root))?.steps.G7A?.projectId;
      expect(oldProjectId).toBeDefined();
      currentTime = new Date(Date.now() + 3 * 3_600_000).toISOString();
      if (bridge === null) throw new Error('Fake bridge did not start');
      bridge.app.clock.nowIso = now;
      const code = await main(['--execute'], deps);
      expect(code, `${messages.slice(-3).join('\n')}\n${calls.slice(-10).join('\n')}`).toBe(0);
      expect((await loadState(root))?.steps.G7A?.attempt).toBe(2);
      expect((await loadState(root))?.steps.G7A?.projectId).not.toBe(oldProjectId);
    }, 360_000);

  it('reconciles an executed G8a after a stop before saving and a credential reissue', async () => {
    const { ztab, prompt, messages, calls } = await harness();
    let stopped = false;
    const interrupted: ZtabRunner = {
      run: async <T>(args: readonly string[], schema: z.ZodType<T>, tokenFile?: string): Promise<ZtabResult<T>> => {
        const result = await ztab.run(args, schema, tokenFile);
        const state = await loadState(root);
        if (!stopped && args[1] === 'project' && args[2] === 'approve' && args[3] === state?.steps.G8a?.projectId) {
          stopped = true;
          throw new Error('Injected process stop after G8a execution');
        }
        return result;
      },
    };
    let currentTime = new Date().toISOString();
    const now = () => currentTime;
    const deps = { ztab: interrupted, prompt, repoRoot: root, now, allowFake: true };
    expect(await main(['--execute'], deps)).toBe(4);
    expect((await loadState(root))?.steps.G8a?.status).toBe('in_progress');
    currentTime = new Date(Date.now() + 3 * 3_600_000).toISOString();
    if (bridge === null) throw new Error('Fake bridge did not start');
    bridge.app.clock.nowIso = now;
    const code = await main(['--execute'], deps);
    expect(code, `${messages.slice(-3).join('\n')}\n${calls.slice(-10).join('\n')}`).toBe(0);
    expect(calls.filter((call) => call.includes('propose gmail.messages.trash') && call.includes('-G8a-a'))).toHaveLength(1);
  }, 360_000);

  it('tears down after G8a already trashed the message', async () => {
    const { ztab, prompt, messages } = await harness();
    let stopped = false;
    const interrupted: ZtabRunner = {
      run: async <T>(args: readonly string[], schema: z.ZodType<T>, tokenFile?: string): Promise<ZtabResult<T>> => {
        const state = await loadState(root);
        if (!stopped && args[1] === 'op' && args[2] === 'undo' && args[3] === state?.steps.G1?.operationId && state?.steps.G8a?.status === 'done') {
          stopped = true;
          throw new KitStop(4, 'Injected stop before G1 undo');
        }
        return ztab.run(args, schema, tokenFile);
      },
    };
    const deps = { ztab: interrupted, prompt, repoRoot: root, now: () => new Date().toISOString(), allowFake: true };
    expect(await main(['--execute'], deps)).toBe(4);
    expect((await loadState(root))?.steps.G8a?.status).toBe('done');
    const code = await main(['--teardown'], deps);
    expect(code, messages.slice(-3).join('\n')).toBe(0);
  }, 360_000);

  it('recreates an undecidable G7 A on rerun', async () => {
    const { ztab, prompt, messages, calls } = await harness();
    let injected = false;
    let oldProjectId: string | undefined;
    const interrupted: ZtabRunner = {
      run: async <T>(args: readonly string[], schema: z.ZodType<T>, tokenFile?: string): Promise<ZtabResult<T>> => {
        const result = await ztab.run(args, schema, tokenFile);
        const state = await loadState(root);
        if (!injected && result.ok && args[1] === 'project' && args[2] === 'approve' && args[3] === state?.steps.G7A?.projectId) {
          injected = true;
          oldProjectId = state?.steps.G7A?.projectId;
          const replaced = schema.safeParse(JSON.parse(JSON.stringify(result.value).replace('"stale_target"', '"credential_expired"')));
          if (!replaced.success) throw new Error('Could not alter the fake decision');
          return { ok: true, value: replaced.data };
        }
        return result;
      },
    };
    const deps = { ztab: interrupted, prompt, repoRoot: root, now: () => new Date().toISOString(), allowFake: true };
    expect(await main(['--execute'], deps)).toBe(4);
    expect(messages.at(-1)).toBe('G7 A could not be decided; rerun.');
    expect((await loadState(root))?.steps.G7A?.attempt).toBe(2);
    expect((await loadState(root))?.steps.G7A?.projectId).toBeUndefined();
    const code = await main(['--execute'], deps);
    expect(code, `${messages.slice(-3).join('\n')}\n${calls.slice(-10).join('\n')}`).toBe(0);
    expect((await loadState(root))?.steps.G7A?.projectId).not.toBe(oldProjectId);
  }, 360_000);

  it('tears down a stopped run before the send', async () => {
    const { ztab, prompt, gmailConnection } = await harness();
    const stoppedPrompt: Prompt = {
      show: (message) => { prompt.show(message); },
      answer: (question) => question.includes('Send the fixed message') ? Promise.resolve('') : prompt.answer(question),
    };
    const deps = { ztab, prompt: stoppedPrompt, repoRoot: root, now: () => new Date().toISOString(), allowFake: true };
    expect(await main(['--execute'], deps)).toBe(1);
    expect(await main(['--teardown'], deps)).toBe(0);
    expect(bridge?.gmailFor(gmailConnection).mailbox.labels.some((item) => item.name === 'ztab-live-test')).toBe(false);
    await expect(stat(join(root, '.live-check', 'agent-token'))).rejects.toThrow();
  }, 600_000);

  it('skips a declined send and continues with Drive cleanup', async () => {
    const { ztab, prompt, gmailConnection, driveConnection } = await harness();
    const stoppedPrompt: Prompt = {
      show: (message) => { prompt.show(message); },
      answer: (question) => question.includes('Send the fixed message') ? Promise.resolve('') : prompt.answer(question),
    };
    const deps = { ztab, prompt: stoppedPrompt, repoRoot: root, now: () => new Date().toISOString(), allowFake: true };
    expect(await main(['--execute'], deps)).toBe(1);
    expect(await main(['--execute', '--skip', 'G2'], deps)).toBe(0);
    expect((await loadState(root))?.steps.G2?.status).toBe('skipped');
    expect(bridge?.gmailFor(gmailConnection).mailbox.sent).toHaveLength(0);
    expect(bridge?.gmailFor(gmailConnection).mailbox.labels.some((item) => item.name === 'ztab-live-test')).toBe(false);
    expect(bridge?.driveFor(driveConnection).stateSnapshot().files.find((item) => item.name === 'ztab-live-test')?.trashed).toBe(true);
  }, 600_000);

  it('refuses to adopt a pre-existing kit label', async () => {
    const { ztab, prompt, gmailConnection, messages } = await harness();
    bridge?.gmailFor(gmailConnection).mailbox.labels.push({ id: 'Label_existing', name: 'ztab-live-test', messagesTotal: 0 });
    const code = await main(['--execute'], { ztab, prompt, repoRoot: root, now: () => new Date().toISOString(), allowFake: true });
    expect(code).toBe(4);
    expect(messages.at(-1)).toContain('conflict');
    expect(bridge?.gmailFor(gmailConnection).mailbox.labels.filter((item) => item.name === 'ztab-live-test')).toHaveLength(1);
    expect(bridge?.gmailFor(gmailConnection).mailbox.sent).toHaveLength(0);
  }, 600_000);

  it('refuses to adopt a pre-existing kit workspace', async () => {
    const { ztab, prompt, driveConnection } = await harness();
    const created = await bridge?.driveFor(driveConnection).createFile({ name: 'ztab-live-test', mimeType: 'application/vnd.google-apps.folder', parents: ['root'] });
    expect(created?.ok).toBe(true);
    const code = await main(['--execute'], { ztab, prompt, repoRoot: root, now: () => new Date().toISOString(), allowFake: true });
    expect(code).toBe(3);
    expect(bridge?.driveFor(driveConnection).stateSnapshot().files.filter((item) => item.name === 'ztab-live-test')).toHaveLength(1);
  }, 600_000);

  it('stops with a manual remedy when undo does not restore Gmail labels', async () => {
    const { ztab, prompt, messages, gmailConnection } = await harness();
    const altered: ZtabRunner = {
      run: async <T>(args: readonly string[], schema: z.ZodType<T>, tokenFile?: string): Promise<ZtabResult<T>> => {
        const result = await ztab.run(args, schema, tokenFile);
        const state = await loadState(root);
        const messageId = state?.resources.message;
        if (args[1] === 'op' && args[2] === 'undo' && args[3] === state?.steps.G4a?.operationId && messageId !== undefined) {
          bridge?.gmailFor(gmailConnection).setMessageLabels(messageId, ['BROKEN']);
        }
        return result;
      },
    };
    const code = await main(['--execute'], { ztab: altered, prompt, repoRoot: root, now: () => new Date().toISOString(), allowFake: true });
    expect(code).toBe(2);
    expect(messages.at(-1)).toContain('restore the saved snapshot manually');
  }, 600_000);

  it('trashes a workspace kept for later when teardown is requested', async () => {
    const { ztab, prompt, driveConnection } = await harness();
    const deps = { ztab, prompt, repoRoot: root, now: () => new Date().toISOString(), allowFake: true };
    expect(await main(['--execute', '--keep-workspace'], deps)).toBe(0);
    expect(bridge?.driveFor(driveConnection).stateSnapshot().files.find((item) => item.name === 'ztab-live-test')?.trashed).toBe(false);
    expect(await main(['--teardown'], deps)).toBe(0);
    expect(bridge?.driveFor(driveConnection).stateSnapshot().files.find((item) => item.name === 'ztab-live-test')?.trashed).toBe(true);
  }, 600_000);

  it('records an expiry watch without a live account', async () => {
    const { ztab, prompt, gmailConnection, driveConnection } = await harness();
    const state = newState(flagsSchema.parse({}), new Date().toISOString());
    state.connections = { gmail: gmailConnection, drive: driveConnection };
    state.publishingStatus = 'testing';
    state.testingSince = new Date().toISOString();
    await saveState(root, state);
    expect(await main(['--phase', 'expiry'], { ztab, prompt, repoRoot: root, now: () => new Date().toISOString(), allowFake: true })).toBe(0);
    const after = await loadState(root);
    expect(after?.steps.E1?.status).toBe('done');
    expect(after?.observations.expiry).toHaveLength(1);
  }, 600_000);

  it('probes surviving connections after revoking a fake throwaway connection', async () => {
    const { ztab, prompt, gmailConnection, driveConnection } = await harness();
    const state = newState(flagsSchema.parse({ withRevocation: true }), new Date().toISOString());
    state.connections = { gmail: gmailConnection, drive: driveConnection };
    await saveState(root, state);
    const current = bridge;
    if (current === null) throw new Error('Fake bridge did not start');
    const wrapped: ZtabRunner = {
      run: async <T>(args: readonly string[], schema: z.ZodType<T>, tokenFile?: string, echoStderr?: (line: string) => void): Promise<ZtabResult<T>> => {
        if (args.join(' ') === 'google connect --label ztab-live-revoke') {
          const id = await current.addConnection({ label: 'ztab-live-revoke', accountEmail: 'owner@example.com', providers: ['gmail'] });
          const listed = await ztab.run(['--as-owner', 'google', 'list'], connectionsListOutputSchema);
          const connection = listed.value?.find((item) => item.id === id);
          return connection === undefined ? { ok: false, diagnostic: 'Missing fake throwaway connection' } : { ok: true, value: schema.parse({ connection }) };
        }
        return ztab.run(args, schema, tokenFile, echoStderr);
      },
    };
    const engine = await LiveEngine.open({ ztab: wrapped, prompt, repoRoot: root, now: () => new Date().toISOString(), allowFake: true }, state.flags);
    await engine.revocation();
    expect((await loadState(root))?.steps.R1?.status).toBe('done');
  }, 600_000);

  it('completes Doc replace and sharing against the fake Drive', async () => {
    const { ztab, prompt, messages, calls, driveConnection } = await harness();
    const code = await main(['--execute', '--with-doc-replace', '--with-sharing'], { ztab, prompt, repoRoot: root, now: () => new Date().toISOString(), allowFake: true });
    const state = await loadState(root);
    expect(code, JSON.stringify({ messages: messages.slice(-3), calls: calls.slice(-10), steps: Object.entries(state?.steps ?? {}).filter(([, value]) => value.status === 'in_progress') })).toBe(0);
    expect(bridge?.driveFor(driveConnection).stateSnapshot().files.find((item) => item.name === 'S')?.shared).toBe(false);
  }, 600_000);

  it('undoes and verifies every dummy if shared auto create unexpectedly executes', async () => {
    const { ztab, prompt, messages, driveConnection } = await harness();
    const changedPrompt: Prompt = {
      show: (message) => { prompt.show(message); },
      answer: async (question) => {
        if (question.includes('Probe whether auto create under shared C')) {
          const folder = bridge?.driveFor(driveConnection).stateSnapshot().files.find((item) => item.name === 'S');
          if (folder !== undefined) await bridge?.driveFor(driveConnection).setShared(folder.id, false);
        }
        return prompt.answer(question);
      },
    };
    const code = await main(['--execute', '--with-sharing'], { ztab, prompt: changedPrompt, repoRoot: root, now: () => new Date().toISOString(), allowFake: true });
    expect(code, messages.slice(-3).join('\n')).toBe(0);
    const state = await loadState(root);
    expect(state?.dummyIds).toHaveLength(1);
    expect(state?.observations.sharingAuto).toBe('unexpectedly allowed');
    expect(bridge?.driveFor(driveConnection).stateSnapshot().files.find((item) => item.id === state?.dummyIds[0])?.trashed).toBe(true);
  }, 600_000);
});
