import { AsyncLocalStorage } from 'node:async_hooks';
import { createHash, randomBytes, X509Certificate } from 'node:crypto';
import { EventEmitter, once } from 'node:events';
import { readFileSync, renameSync, unlinkSync, writeFileSync } from 'node:fs';
import { chmod, link, mkdir, mkdtemp, open, readFile, readlink, rename, rm, symlink, writeFile } from 'node:fs/promises';
import { createServer as createHttpsServer } from 'node:https';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { isDeepStrictEqual } from 'node:util';

import { describe, expect, expectTypeOf, it, vi, type MockInstance } from 'vitest';

import * as approvalSeal from '#adapters/crypto/v7-approval-seal.ts';
import { openV7Approval, sealV7Approval } from '#adapters/crypto/v7-approval-seal.ts';
import { v7ApprovalAuthority, v7Nonce } from '#adapters/crypto/v7-approval.ts';
import * as hpke from '#adapters/crypto/v7-hpke.ts';
import * as localFiles from '#adapters/crypto/v7-local-store.ts';
import * as processLock from '#adapters/crypto/v7-process-lock.ts';
import { v7WireObjectId } from '#adapters/crypto/v7-object-id.ts';
import { sealV7EffectPermit } from '#adapters/v7-executor/effect-permit.ts';
import { acknowledgeV7AgentReceiptInSession, acknowledgeV7DeliveryInSession, concludeV7PolledDeliveryInSession, isV7RejectedDelivery, pollV7DeliveryInSession, prepareV7ScopedRead, readV7PollRotationInSession,
  rotateV7PollPassInSession, sendV7MailInSession, v7DeliveryRejection, withSeat, withV7PassSeat, type V7PolledDelivery, type V7SeatSession } from '#adapters/v7-executor/effect-runtime.ts';
import * as storedVersions from '#adapters/crypto/v7-record.ts';
import * as effectRuntime from '#adapters/v7-executor/effect-runtime.ts';
import { maxObservationCoverageMs } from '#adapters/v7-executor/seat-record.ts';
import { sealV7StoredVersion } from '#adapters/crypto/v7-record.ts';
import { openV7MailboxPersistence } from '#adapters/v7-store/mailbox.ts';
import * as scopedRead from '#adapters/http/v7-scoped-read.ts';
import { v7Digest, v7PrivateKey, v7PublicKey, v7Sign } from '#adapters/crypto/v7-credentials.ts';
import { EXIT_CODE_BY_ERROR_CODE } from '#core/contract/http-status.ts';
import { createV7MailboxClient } from '#core/client/v7-mailbox.ts';
import { v7AgentReceiptHistoryLimit, v7ApprovalChallengeSchema, v7ApprovalDecisionSchema, v7ApprovalReceiptSchema, v7DeviceTimeoutMs, v7EffectDeadline, v7IntentMs, v7OpaqueApprovalSchema, v7OwnerReviewPinSchema, v7ReceiptRecoveryDeadline, v7ReviewMs, type V7ApprovalReceipt } from '#core/contract/v7-approval.ts';
import { v7CompiledRead, v7ExecutorArgsSchema, v7OwnerFixtureSchema } from '#core/contract/v7-enrollment.ts';
import { v7MailboxLimits, v7MailboxRequestTimeoutMs, v7MailRecordSchema, v7ReceiptDispatchSchema, type V7Inbox, type V7MailRecord } from '#core/contract/v7-mailbox.ts';
import { v7HeaderBytes, v7TrialStaticHeader } from '#core/contract/v7-record.ts';
import { encodeV7ExecutorRelayConfig, v7ExecutorRelayConfigMaxBytes } from '#core/contract/v7-relay.ts';
import { v7FixturePeerSchema, type V7ReadOutcome } from '#core/contract/v7-scoped-read.ts';
import { seatHead, v7SeatFile, v7SeatSchema, type V7SeatState } from '#core/contract/v7-seat.ts';
import { v7CanonicalBytes, v7ConsoleStatus } from '#core/contract/v7-wire.ts';
import { conflict, credentialExpired, type AppError } from '#core/domain/errors.ts';
import { err, ok, type Result } from '#core/domain/result.ts';

import { buildV7Relay } from '../apps/control-plane/src/app.ts';
import { parseV7RelayEnv } from '../apps/control-plane/src/config.ts';
import { captureCommand, runCommand } from './v7-command.ts';
import { runV7Participant } from '../apps/executor/src/composition.ts';
import { runV7AgentReceiptPass, runV7ApprovalInSession, runV7PollPass, runV7ScheduledPass, settleV7AgentDeliveryInSession, settleV7PolledDeliveryInSession,
  type V7AgentArgs, type V7ApprovalArgs } from '../apps/executor/src/approval/composition.ts';
import { runV7Owner } from '../apps/owner/src/command.ts';
import { createV7FixtureAuthority, provisionV7FixturePeer, startV7FixtureProvider } from '../scripts/v7-fixture-provider.ts';
import { assertV7CredentialAbsent, assertV7CustodyFiles } from '../scripts/v7-smoke-custody.ts';
import { selfSignedCertificate } from './self-signed-certificate.js';
import { makeV7Fixture, ownerTool, repoRoot, runV7Process, v7DeviceTool } from '../scripts/v7-fixture.ts';
import { expectDurableOrder, powerCutExit, publishedTo, readTrace, runTracedExecutor, traceRequest, type FailedSync, type PowerCut } from './v7-power-cut.ts';

vi.mock('node:fs/promises', { spy: true });

const throughSimulatedRead = async <T>(read: () => V7ReadOutcome, run: () => Promise<T>) => {
  const boundary = vi.spyOn(scopedRead, 'sendV7ScopedRead').mockImplementation(async (_peer, _token, _deadline, _current, authorize) => {
    const signal = new AbortController().signal;
    const opened = { connection: false, request: false };
    await authorize(signal, () => {
      opened.connection = true;
      return undefined;
    });
    if (opened.connection) await authorize(signal, () => {
      opened.request = true;
      return 'request-issued';
    });
    return opened.request ? read() : { status: 'failed' };
  });
  try { return await run(); } finally { boundary.mockRestore(); }
};
const reservedSeat = (bytes: Uint8Array) => {
  const seat = v7SeatSchema.safeParse(JSON.parse(new TextDecoder().decode(bytes)));
  return seat.success && seatHead(seat.data.body)?.approvalJournal?.decision?.phase === 'reserved';
};
const storedReservation = (path: string) => {
  try { return reservedSeat(readFileSync(path)); } catch { return false; }
};
const afterReservation = async <T>(hook: () => void, run: () => Promise<T>) => {
  const replace = localFiles.replaceV7Bytes;
  let pending = true;
  const boundary = vi.spyOn(localFiles, 'replaceV7Bytes').mockImplementation(async (...args) => {
    const before = storedReservation(join(args[0], args[1]));
    const result = await replace(...args);
    if (pending && result.ok && !before && reservedSeat(args[2])) {
      pending = false;
      hook();
    }
    return result;
  });
  try { return await run(); } finally { boundary.mockRestore(); }
};
const stopAfterExport = (failure: unknown) => {
  const publish = localFiles.publishV7Bytes;
  return vi.spyOn(localFiles, 'publishV7Bytes').mockImplementationOnce(async (...args) => {
    await publish(...args);
    throw failure;
  });
};

const value = <T>(result: Result<T, AppError>) => {
  if (!result.ok) throw new Error(result.error.code);
  return result.value;
};
const read = async (path: string): Promise<unknown> => JSON.parse(await readFile(path, 'utf8'));
const save = (path: string, data: unknown) => writeFile(path, v7CanonicalBytes(data), { mode: 0o600 });
const seatPath = (directory: string) => join(directory, v7SeatFile);
const changesSeatState = (directory: string, name: string, bytes: Uint8Array) => !isDeepStrictEqual(
  v7SeatSchema.parse(JSON.parse(readFileSync(join(directory, name), 'utf8'))).body.state,
  v7SeatSchema.parse(JSON.parse(Buffer.from(bytes).toString())).body.state);
const readSeat = async (directory: string) => v7SeatSchema.parse(await read(seatPath(directory)));
const headView = (document: unknown) => {
  const head = seatHead(v7SeatSchema.parse(document).body);
  if (!head) throw new Error('Expected enrolled seat');
  return head;
};
const readHead = async (directory: string) => headView(await read(seatPath(directory)));
const deviceView = async (directory: string) => (await readSeat(directory)).body.identity;
const readAgent = async (directory: string) => {
  const { state } = (await readSeat(directory)).body;
  if (state.phase !== 'agent' && state.phase !== 'agent-export') throw new Error('Expected enrolled agent seat');
  return state;
};
const settledAgent = async (directory: string) => {
  const state = await readAgent(directory);
  return state.phase === 'agent' ? state : state.before;
};
const settlesReceipt = (bytes: Uint8Array) => {
  const { state } = v7SeatSchema.parse(JSON.parse(Buffer.from(bytes).toString('utf8'))).body;
  return state.phase === 'agent' && state.lastSigned !== null;
};
const blockedSeat = { error: { code: 'approval_invalid', details: 're-enroll' } };
const notYetValid = { ok: false, error: { code: 'conflict', message: 'V7 approval input is not yet valid', details: 'delivery-deferred' } };


const receiptDispatch = (receipt: V7MailRecord, deadline: number) => v7ReceiptDispatchSchema.parse({ format: 7, receipt, deadline });
const mailboxAuth = () => {
  const token = randomBytes(32);
  return { token: token.toString('base64url'), hash: createHash('sha256').update(token).digest('base64url') };
};

const stoppedClockDeviceTool = (...args: string[]) => runV7Process(process.execPath,
  ['--import', 'data:text/javascript,const at=Date.now();Date.now=()=>at', join(repoRoot, 'apps/executor/src/main.ts'), ...args], { timeout: v7DeviceTimeoutMs });

const fixture = async (directory: string, timedMailbox: boolean) => {
  const { owner, executor, agent, id, archive, sentinel, configuration } = await makeV7Fixture(directory, { ownerTool, v7DeviceTool: stoppedClockDeviceTool });
  const pin = await stoppedClockDeviceTool('pin-static', executor, archive, id);
  for (const text of [pin.stdout, pin.stderr]) assertV7CredentialAbsent(text, sentinel);
  const authority = await createV7FixtureAuthority(join(directory, 'journal-ca'));
  const leaf = await authority.leaf('intended');
  await provisionV7FixturePeer(executor, { format: 7, address: '127.0.0.1', port: 443, spki: leaf.spki, ca: leaf.ca });
  const head = await readHead(executor);
  const device = await deviceView(agent);
  const ownerDevice = v7OwnerFixtureSchema.parse(await read(join(owner, 'owner.json')));
  const trust = v7ApprovalAuthority(head.roster, head.grant);
  const start = head.clockFloor;
  let now = start;
  const clock = () => now;
  const setTime = (offset: number) => { now = start + offset; };
  const invoke = vi.fn<() => V7ReadOutcome>(() => ({ status: 'ok', projection: { status: 'healthy', count: 1 } }));
  const auth = { agent: mailboxAuth(), owner: mailboxAuth(), executor: mailboxAuth() };
  const origin = 'https://approval-v7.invalid';
  const env = parseV7RelayEnv({ ...configuration, ZTAB_V7_ORIGIN: origin, ZTAB_V7_DATA: directory,
    ZTAB_V7_MAIL_AGENT_SHA256: auth.agent.hash, ZTAB_V7_MAIL_OWNER_SHA256: auth.owner.hash, ZTAB_V7_MAIL_EXECUTOR_SHA256: auth.executor.hash });
  if (!env.success) throw new Error('Invalid v7 mailbox env');
  const relayEnv = env.data;
  const bootRelay = async () => buildV7Relay(relayEnv, { put: () => Promise.resolve(false), get: () => Promise.resolve(undefined) },
    { accepts: () => false }, vi.fn(), timedMailbox ? await openV7MailboxPersistence(directory) : undefined, timedMailbox ? clock : undefined);
  let relay = await bootRelay();
  const restartRelay = async () => {
    relay.closeMailbox();
    relay = await bootRelay();
  };
  const wire: string[] = [];
  const receiptPosts: { before?: (body: string) => void; after?: (status: number) => void } = {};
  const request: typeof fetch = async (input, init) => {
    const inbound = new Request(input, init);
    inbound.headers.set('Host', new URL(inbound.url).host);
    const body = await inbound.clone().text();
    wire.push(body);
    const receiptPost = inbound.method === 'POST' && new URL(inbound.url).pathname === '/v7/inbox/receipts';
    if (receiptPost) receiptPosts.before?.(body);
    const response = await relay.request(inbound);
    if (receiptPost) receiptPosts.after?.(response.status);
    wire.push(await response.clone().text());
    return response;
  };
  const mailbox = (role: keyof typeof auth) => createV7MailboxClient({ origin, token: auth[role].token }, request);
  const transfer = async (inbox: V7Inbox, sender: keyof typeof auth, receiver: keyof typeof auth, source: string) => {
    const record = v7MailRecordSchema.parse(await read(source));
    const current = inbox === 'receipts' ? await readHead(executor) : undefined;
    const entry = current?.receiptOutbox?.find(({ receipt }) => receipt.id === record.id);
    if (inbox === 'receipts' && !entry) throw new Error('Missing fixture receipt dispatch cutoff');
    expect(value(await mailbox(sender).send(inbox, entry ? receiptDispatch(record, entry.deadline) : record)).status).toBe('queued');
    const { record: received, delivery } = value(await mailbox(receiver).poll(inbox));
    if (delivery === null) throw new Error('Delivery missing');
    expect(received).toEqual(record);
    const destination = join(directory, `received-${inbox}-${v7Nonce()}.json`);
    await save(destination, received);
    return { record, destination, ack: async () => { expect(value(await mailbox(receiver).ack(inbox, record.id, delivery)).status).toBe('acked'); } };
  };
  const participant = (args: string[], afterReserve?: () => void) => {
    const parsed = v7ExecutorArgsSchema.parse(args);
    if (parsed[0] === 'self-test') throw new Error('Expected fixture command');
    const run = () => throughSimulatedRead(invoke, () => runV7Participant(parsed, clock));
    return afterReserve ? afterReservation(afterReserve, run) : run();
  };
  const review = async (...args: string[]) => {
    const out = vi.fn();
    const err = vi.fn();
    const code = await runV7Owner(args, out, err, clock);
    return { code, out, err };
  };
  const renew = async (...participants: string[]) => {
    expect((await review('issue', owner, 'software-fixture')).code).toBe(0);
    for (const dir of participants) value(await participant(['accept', dir, join(owner, 'roster.json'), join(owner, 'grant.json')]));
  };
  const purpose = 'synthetic review contains a private purpose';
  const intentInput = join(directory, 'input.json');
  const intentFile = join(directory, 'intent.json');
  await save(intentInput, { format: 7, purpose });
  const submit = async (target = intentFile) => {
    value(await participant(['intent', agent, intentInput, target]));
    const item = await transfer('intents', 'agent', 'executor', target);
    value(await participant(['receive-intent', executor, item.destination]));
    value(await participant(['receive-intent', executor, item.destination]));
    await item.ack();
    return item;
  };
  const open = async (intent: V7MailRecord) => {
    const file = join(directory, `review-${v7Nonce()}.json`);
    expect((await review('review-open', owner, intent.id, file)).code).toBe(0);
    const item = await transfer('review-opens', 'owner', 'executor', file);
    const output = join(directory, `challenge-${v7Nonce()}.json`);
    const result = await participant(['receive-review', executor, item.destination, output]);
    await item.ack();
    return { output, result, input: item.destination };
  };
  const decision = async (challenge: string, choice: 'approve' | 'deny' = 'approve') => {
    const item = await transfer('challenges', 'executor', 'owner', challenge);
    const preview = await review('review', owner, item.destination);
    expect(preview.code).toBe(0);
    expect(preview.out).toHaveBeenCalledWith(expect.stringContaining(purpose));
    await item.ack();
    const output = join(directory, `decision-${v7Nonce()}.json`);
    expect((await review('review-decide', owner, item.destination, item.record.id, choice, output)).code).toBe(0);
    return { ...await transfer('decisions', 'owner', 'executor', output), preview: preview.out };
  };
  const receipt = async (path: string, cli = false) => {
    const item = await transfer('receipts', 'executor', 'agent', path);
    const result = cli ? (await v7DeviceTool('receive-receipt', agent, item.destination)).stdout.trim() :
      value(await participant(['receive-receipt', agent, item.destination]));
    await item.ack();
    return result;
  };
  return { owner, executor, agent, directory, archive, id, trust, device, ownerDevice, sentinel, wire, purpose, setTime, start, transfer,
    submit, open, decision, review, renew, participant, receipt, mailbox, invoke, restartRelay, receiptPosts, relayFetch: request, executorToken: auth.executor.token, agentToken: auth.agent.token,
    close: () => { relay.closeMailbox(); } };
};

type Fixture = Awaited<ReturnType<typeof fixture>>;
const finishDenied = async (f: Fixture, record: V7MailRecord, name: string, acknowledge = true) => {
  const challenge = await f.open(record);
  value(challenge.result);
  const decision = await f.decision(challenge.output, 'deny');
  const path = join(f.directory, name);
  value(await f.participant(['receive-decision', f.executor, decision.destination, path]));
  if (acknowledge) await decision.ack();
  return { path, decision };
};

const pollAt = (f: Fixture, at: number) => pollPass(f, () => at);

const trial = async (run: (fixture: Fixture) => Promise<void>, timedMailbox = false) => {
  const directory = await mkdtemp(join(tmpdir(), 'ztab-v7-approval-'));
  try {
    const ready = await fixture(directory, timedMailbox);
    try { await run(ready); } finally { ready.close(); }
  } finally {
    await rm(directory, { force: true, recursive: true });
  }
};

const laterIntent = (f: Fixture, issuedAt = f.start) => {
  const { tenant } = f.trust.coordinates;
  const { keys, proposal } = f.device;
  const signer = v7PrivateKey(tenant, 'agent-signing', keys.signing, proposal.signing);
  const target = v7PublicKey(tenant, 'executor-recipient', f.trust.executor.recipient);
  if (!signer || !target) throw new Error('Missing fixture authority');
  const intent = v7Sign('job-intent', tenant, { ...f.trust.request, job: v7Nonce(), purpose: f.purpose,
    operation: v7CompiledRead.operation, operationVersion: v7CompiledRead.operationVersion, projection: v7CompiledRead.projection,
    args: {}, issuedAt, expiresAt: f.trust.deadline }, signer);
  return sealV7Approval('intent', tenant, intent, signer, target);
};

describe('v7 approval journal through an opaque mailbox', () => {
  it.each(['missing', 'legacy', 'symlink'] as const)('refuses to report or export when the enrolled state is %s', (loss) => trial(async (f) => {
    const path = seatPath(f.agent);
    expect(await settledAgent(f.agent)).toMatchObject({ active: null, lastSigned: null });
    const input = join(f.directory, 'input.json');
    const original = join(f.directory, 'intent.json');
    const next = join(f.directory, 'next-intent.json');
    value(await f.participant(['intent', f.agent, input, original]));
    const exported = await readFile(original);
    const saved = join(f.directory, 'saved-seat.json');
    const savedBytes = await readFile(path);
    await rename(path, saved);
    if (loss === 'symlink') await symlink(saved, path);
    const legacy = { format: 9, intentId: null, receipt: null, received: [] };
    if (loss === 'legacy') await save(path, legacy);
    const refusal = {
      code: EXIT_CODE_BY_ERROR_CODE.approval_invalid, stdout: '',
      stderr: 'executor: approval_invalid\nInvalid local v7 approval state; re-enroll with fresh state\n',
    };
    await expect(v7DeviceTool('receipt-status', f.agent)).rejects.toMatchObject(refusal);
    await expect(v7DeviceTool('intent', f.agent, input, next)).rejects.toMatchObject(refusal);
    expect(await readFile(original)).toEqual(exported);
    if (loss === 'missing') await expect(readFile(path)).rejects.toMatchObject({ code: 'ENOENT' });
    if (loss === 'legacy') expect(await read(path)).toEqual(legacy);
    if (loss === 'symlink') expect(await readlink(path)).toBe(saved);
    expect(await readFile(saved)).toEqual(savedBytes);
    await expect(readFile(next)).rejects.toMatchObject({ code: 'ENOENT' });
  }), 25_000);

  const interruptAgentPublication = async (f: Fixture, output: string) => {
    const publish = localFiles.publishV7Bytes;
    const stop = vi.spyOn(localFiles, 'publishV7Bytes').mockImplementation((...args) => {
      if (args[0] === output) throw new Error('Interrupted before export');
      return publish(...args);
    });
    try {
      await expect(f.participant(['intent', f.agent, join(f.directory, 'input.json'), output])).rejects.toThrow('Interrupted before export');
    } finally { stop.mockRestore(); }
    const prepared = await readSeat(f.agent);
    if (prepared.body.state.phase !== 'agent-export') throw new Error('Expected durable prepare');
    return { prepared, pending: prepared.body.state };
  };

  it('refuses automatic recovery when an interrupted export loses its authoritative record', () => trial(async (f) => {
    const output = join(f.directory, 'interrupted-intent.json');
    await interruptAgentPublication(f, output);
    const state = seatPath(f.agent);
    const previous = await readFile(state);
    const detached = join(f.directory, 'detached-state.json');
    await rename(state, detached);
    expect(await f.participant(['checkpoint', f.agent])).toMatchObject(blockedSeat);
    expect(await f.participant(['resume-intent', f.agent, output])).toMatchObject(blockedSeat);
    expect(await readFile(detached)).toEqual(previous);
    await expect(readFile(state)).rejects.toMatchObject({ code: 'ENOENT' });
    await expect(readFile(output)).rejects.toMatchObject({ code: 'ENOENT' });
  }), 25_000);

  it('refuses incomplete or mismatched transition evidence before resume and retains the exact prepared order', () => trial(async (f) => {
    const output = join(f.directory, 'checkpointed-intent.json');
    const { prepared, pending } = await interruptAgentPublication(f, output);
    const state = seatPath(f.agent);
    const variants = [
      { ...pending, base: { ...pending.base, pin: v7Nonce() } },
      { ...pending, target: { ...pending.target, export: { ...pending.target.export, inputDigest: v7Nonce() } } },
      { ...pending, preparedAtGeneration: pending.preparedAtGeneration + 1 },
    ];
    for (const variant of variants) {
      const invalid = { ...prepared, body: { ...prepared.body, state: variant } };
      expect(v7SeatSchema.safeParse(invalid).success).toBe(true);
      await save(state, invalid);
      expect(await f.participant(['resume-intent', f.agent, output])).toMatchObject(blockedSeat);
      expect(await f.participant(['checkpoint', f.agent])).toMatchObject(blockedSeat);
      expect(await read(state)).toEqual(invalid);
      await expect(readFile(output)).rejects.toMatchObject({ code: 'ENOENT' });
    }
    await save(state, prepared);
    expect(await f.participant(['checkpoint', f.agent])).toMatchObject({ error: { code: 'forbidden' } });
    const restored = await runV7Process(process.execPath,
      ['--import', `data:text/javascript,Date.now=()=>${f.start}`, join(repoRoot, 'apps/executor/src/main.ts'), 'resume-intent', f.agent, output], { timeout: 8000 });
    expect(restored.stdout.trim()).toBe(`intent=${pending.target.export.mail.id}`);
    expect(await read(output)).toEqual(pending.target.export.mail);
    expect(await readAgent(f.agent)).toMatchObject({ phase: 'agent', active: pending.target.export });
  }), 25_000);

  it('carries an interrupted export across renewal without rebasing its original authority', () => trial(async (f) => {
    const output = join(f.directory, 'prepared-across-renewal');
    const { pending } = await interruptAgentPublication(f, output);
    const { export: remembered } = pending.target;
    f.setTime(1);
    expect(value(await f.participant(['open', f.agent]))).toBe('epoch=1 pending=intent');
    expect(await readAgent(f.agent)).toEqual(pending);
    await f.renew(f.agent);
    const after = await settledAgent(f.agent);
    expect(after.grant.body.header.epoch).toBe(2);
    expect(after.active).toEqual(remembered);
    expect(value(await f.participant(['resume-intent', f.agent, output]))).toBe(`intent=${remembered.mail.id}`);
    expect(await read(output)).toEqual(remembered.mail);
    expect(await settledAgent(f.agent)).toEqual(after);
  }), 25_000);

  it('refuses a second active pin with a conflicting expiry at the state boundary', () => trial(async (f) => {
    await f.submit();
    const seat = await readSeat(f.agent);
    const active = (await settledAgent(f.agent)).active;
    if (!active) throw new Error('Missing fixture pin');
    const alternate = { ...active, intent: { ...active.intent, expiresAt: active.intent.expiresAt - 100 } };
    const conflicting = { ...seat, body: { ...seat.body, state: { ...seat.body.state, secondActive: alternate } } };
    expect(v7SeatSchema.safeParse(conflicting).success).toBe(false);
    await save(seatPath(f.agent), conflicting);
    f.setTime(v7ReceiptRecoveryDeadline(alternate.intent.expiresAt) - f.start);
    const next = join(f.directory, 'next-intent.json');
    expect(await f.participant(['resume-intent', f.agent, next])).toMatchObject(blockedSeat);
    expect(await read(seatPath(f.agent))).toEqual(conflicting);
    await expect(readFile(next)).rejects.toMatchObject({ code: 'ENOENT' });
  }), 25_000);

  it('validates the signed seat before displaying the last verified receipt', () => trial(async (f) => {
    const { record } = await f.submit();
    const { path } = await finishDenied(f, record, 'refusal-receipt');
    expect(await f.receipt(path)).toBe('receipt=denied');
    const seat = await readSeat(f.agent);
    const state = await settledAgent(f.agent);
    if (!state.lastSigned) throw new Error('Missing signed fixture receipt');
    for (const change of [{ outcome: { status: 'failed' } }, { grant: v7Nonce() }]) {
      const unverified = v7SeatSchema.parse({ ...seat, body: { ...seat.body, state: { ...state, lastSigned: { ...state.lastSigned, ...change } } } });
      await save(seatPath(f.agent), unverified);
      await expect(v7DeviceTool('receipt-status', f.agent)).rejects.toMatchObject({
        code: EXIT_CODE_BY_ERROR_CODE.approval_invalid, stdout: '',
        stderr: 'executor: approval_invalid\nInvalid local v7 approval state; re-enroll with fresh state\n',
      });
      expect(await read(seatPath(f.agent))).toEqual(unverified);
    }
  }), 25_000);

  it.skipIf(process.getuid?.() === 0)('refuses a valid local signing request when custody is inaccessible but creates a verifiable review when restored', () => trial(async (f) => {
    const { record } = await f.submit();
    const missing = join(f.directory, 'no-signed-output.json');
    await chmod(f.owner, 0o000);
    try {
      const denied = await f.review('review-open', f.owner, record.id, missing);
      expect(denied.code).toBe(EXIT_CODE_BY_ERROR_CODE.forbidden);
      expect(denied.err).toHaveBeenCalledWith('owner: forbidden\n');
      expect(denied.out).not.toHaveBeenCalled();
      await expect(readFile(missing)).rejects.toMatchObject({ code: 'ENOENT' });
    } finally { await chmod(f.owner, 0o700); }
    const challenge = await f.open(record);
    value(challenge.result);
    expect(v7MailRecordSchema.parse(await read(challenge.output)).kind).toBe('challenge');
    expect(f.invoke).not.toHaveBeenCalled();
  }), 25_000);

  it.each([undefined, 'dispatch'])('reuses durable output bytes on the same path (%s)', (format) => trial(async (f) => {
    const { record } = await f.submit();
    const challenge = await f.open(record);
    value(challenge.result);
    const pinnedChallenge = await readFile(challenge.output);
    expect(value(await f.participant(['receive-review', f.executor, challenge.input, challenge.output]))).toMatch(/^challenge=/u);
    expect(await readFile(challenge.output)).toEqual(pinnedChallenge);
    const foreign = { occupied: true };
    const badChallenge = join(f.directory, 'occupied-challenge');
    await save(badChallenge, foreign);
    expect(await f.participant(['receive-review', f.executor, challenge.input, badChallenge])).toMatchObject({ error: { code: 'conflict' } });
    expect(await read(badChallenge)).toEqual(foreign);
    const decision = await f.decision(challenge.output);
    const output = join(f.directory, 'durable-output.json');
    const command = ['receive-decision', f.executor, decision.destination, output, ...(format ? [format] : [])];
    const received = value(await f.participant(command));
    const pinnedReceipt = await readFile(output);
    expect(value(await f.participant(command))).toBe(received);
    expect(await readFile(output)).toEqual(pinnedReceipt);
    const badReceipt = join(f.directory, 'occupied-receipt');
    await save(badReceipt, foreign);
    expect(await f.participant(['receive-decision', f.executor, decision.destination, badReceipt, ...(format ? [format] : [])]))
      .toMatchObject({ error: { code: 'conflict' } });
    expect(await read(badReceipt)).toEqual(foreign);
    expect(f.invoke).toHaveBeenCalledOnce();
  }), 25_000);

  it.each([undefined, 'dispatch'])('does not re-export a receipt if the refreshed clock cannot commit (%s)', (format) => trial(async (f) => {
    const decision = await approvedRead(f);
    const first = join(f.directory, 'original-receipt');
    value(await f.participant(['receive-decision', f.executor, decision.destination, first]));
    const earlier = await readSeat(f.executor);
    const next = join(f.directory, 'retry-receipt');
    f.setTime(1);
    const store = vi.spyOn(localFiles, 'replaceV7Bytes').mockResolvedValueOnce(err(conflict('injected replay conflict')));
    try {
      expect(await f.participant(['receive-decision', f.executor, decision.destination, next, ...(format ? [format] : [])]))
        .toMatchObject({ error: { code: 'conflict' } });
    } finally { store.mockRestore(); }
    expect(await readSeat(f.executor)).toEqual(earlier);
    await expect(readFile(next)).rejects.toMatchObject({ code: 'ENOENT' });
    expect(f.invoke).toHaveBeenCalledOnce();
  }), 25_000);

  it.each([undefined, 'dispatch'])('keeps a reserved fallback unpublished while the clock is rolled back (%s)', (format) => trial(async (f) => {
    const decision = await approvedRead(f);
    const output = join(f.directory, 'rolled-back-fallback');
    const command = ['receive-decision', f.executor, decision.destination, output, ...(format ? [format] : [])];
    f.setTime(1);
    const refused = await f.participant(command, () => { f.setTime(0); });
    expect(refused).toMatchObject({ error: { code: 'conflict' } });
    expect(!refused.ok && isV7RejectedDelivery(refused.error)).toBe(false);
    await expect(readFile(output)).rejects.toMatchObject({ code: 'ENOENT' });
    const journal = (await readHead(f.executor)).approvalJournal;
    const expiry = journal?.challenge?.binding.expiresAt;
    if (!journal?.decision || expiry === undefined) throw new Error('Missing reserved fallback');
    expect(journal.decision.phase).toBe('reserved');
    f.setTime(expiry - f.start);
    expect(value(await f.participant(command))).toBe(`receipt=${journal.decision.receipt.id}`);
    expect(await read(output)).toEqual(format
      ? receiptDispatch(journal.decision.receipt, v7ReceiptRecoveryDeadline(journal.expiresAt)) : journal.decision.receipt);
    expect(f.invoke).not.toHaveBeenCalled();
  }), 25_000);

  it('starts review only after delayed open, ignores wake hints, invokes once and returns the identical receipt on redelivery', () => trial(async (f) => {
    const { record } = await f.submit();
    const status = () => f.participant(['receipt-status', f.agent]);
    expect(value(await status())).toBe('{"executorConnectivity":"unknown","lastSigned":null}');
    const fake = join(f.directory, 'wake.json');
    await save(fake, { type: 'approved', status: 'approved', id: record.id });
    expect(await f.participant(['receive-decision', f.executor, fake, join(f.directory, 'no-receipt')])).toMatchObject({ ok: false });
    expect(value(await f.mailbox('owner').poll('challenges')).record).toBeNull();
    expect(f.invoke).not.toHaveBeenCalled();
    f.setTime(5 * 60_000);
    const challenge = await f.open(record);
    value(challenge.result);
    const decision = await f.decision(challenge.output);
    const { clockFloor } = (await readSeat(f.executor)).body;
    const unreachable = await passRelay(f);
    await unreachable.close();
    expect(await runPollPassAt(f.executor, unreachable.link, () => clockFloor)).toMatchObject({ ok: false });
    expect(unreachable.requests).toEqual([]);
    expect(value(await f.mailbox('agent').poll('receipts')).record).toBeNull();
    expect(f.invoke).not.toHaveBeenCalled();
    const first = join(f.directory, 'receipt.json');
    const duplicate = join(f.directory, 'duplicate-receipt.json');
    value(await f.participant(['receive-decision', f.executor, decision.destination, first]));
    value(await f.participant(['receive-decision', f.executor, decision.destination, duplicate]));
    expect(await readFile(first)).toEqual(await readFile(duplicate));
    await decision.ack();
    expect(await f.receipt(first)).toBe('receipt=ok');
    const signedStatus = value(await status());
    expect(signedStatus).toContain('"executorConnectivity":"unknown","lastSigned":{"intentId":');
    value(await f.participant(['intent', f.agent, join(f.directory, 'input.json'), join(f.directory, 'next-intent.json')]));
    expect(value(await status())).toBe(signedStatus);
    expect(f.invoke).toHaveBeenCalledTimes(1);
    const transmitted = f.wire.join('\n');
    for (const privateValue of [f.sentinel, f.purpose, f.trust.request.secret, f.trust.genesis.signing, 'fixture.invalid', 'approved']) {
      expect(transmitted).not.toContain(privateValue);
    }
  }), 25_000);

  it('polls review and decision lanes while a second intent remains unacknowledged', () => trial(async (f) => {
    const first = await f.submit();
    const secondPath = join(f.directory, 'second-intent');
    const second = await laterIntent(f);
    await save(secondPath, second);
    value(await f.mailbox('agent').send('intents', second));
    const failure = vi.fn();
    expect(await runCommand(['receive-intent', f.executor, secondPath], vi.fn(), failure, () => f.start)).not.toBe(0);
    expect(failure).toHaveBeenCalledWith(expect.stringContaining('delivery=journal-occupied'));
    const request = join(f.directory, 'poll-review');
    expect((await f.review('review-open', f.owner, first.record.id, request)).code).toBe(0);
    value(await f.mailbox('owner').send('review-opens', v7MailRecordSchema.parse(await read(request))));
    const mailbox = f.mailbox('executor');
    expect(value(await pollAt(f, f.start))).toBe(1);
    expect(value(await mailbox.poll('intents')).record).toEqual(second);
    const challenge = join(f.directory, 'poll-challenge');
    const challengeRecord = value(await f.mailbox('owner').poll('challenges')).record;
    expect(challengeRecord).not.toBeNull();
    await save(challenge, challengeRecord);
    await f.decision(challenge);
    expect(value(await pollAt(f, f.start))).toBe(1);
    expect(value(await mailbox.poll('intents')).record).toEqual(second);
    expect(value(await f.mailbox('agent').poll('receipts')).record).toMatchObject({ kind: 'receipt' });
  }), 25_000);

  it('polls a reserved decision after grant expiry despite an unconfirmed later intent', () => trial(async (f) => {
    const first = await f.submit();
    f.setTime(13 * 60_000);
    const challenge = await f.open(first.record);
    value(challenge.result);
    const decision = await f.decision(challenge.output);
    const receiptPath = join(f.directory, 'unpublished-receipt.json');
    await expect(f.participant(['receive-decision', f.executor, decision.destination, receiptPath], () => { throw new Error('simulated stop'); }))
      .rejects.toThrow('simulated stop');
    const reserved = (await readHead(f.executor)).approvalJournal?.decision;
    expect(reserved?.phase).toBe('reserved');
    const second = await laterIntent(f);
    value(await f.mailbox('agent').send('intents', second));
    f.setTime(f.trust.deadline - f.start);
    const preload = `data:text/javascript,Date.now=()=>${f.trust.deadline}`;
    const tool = (...args: string[]) => runV7Process(process.execPath,
      ['--import', preload, join(repoRoot, 'apps/executor/src/main.ts'), ...args], { timeout: 8000 });
    const mailbox = f.mailbox('executor');
    expect(await pollPass(f, () => f.trust.deadline)).toMatchObject({ error: { code: 'interrupted' } });
    expect(value(await mailbox.poll('intents')).record).toEqual(second);
    expect(value(await mailbox.poll('decisions')).record).toBeNull();
    const delivered = value(await f.mailbox('agent').poll('receipts')).record;
    expect(delivered).toEqual(reserved?.receipt);
    await save(receiptPath, delivered);
    expect((await tool('receive-receipt', f.agent, receiptPath)).stdout.trim()).toBe('receipt=uncertain_outcome');
    expect(f.invoke).not.toHaveBeenCalled();
  }, true), 25_000);

  it('republishes the exact sealed receipt after a persistent relay restart without redelivering the decision', () => trial(async (f) => {
    const first = await f.submit();
    const challenge = await f.open(first.record);
    value(challenge.result);
    const decision = await f.decision(challenge.output);
    const original = join(f.directory, 'original-outbox-receipt.json');
    value(await f.participant(['receive-decision', f.executor, decision.destination, original]));
    const bytes = await readFile(original);
    const record = v7MailRecordSchema.parse(await read(original));
    const mailbox = f.mailbox('executor');
    const agent = f.mailbox('agent');
    const poll = (at: number) => pollAt(f, at);
    expect(value(await poll(f.start))).toBe(1);
    expect(value(await mailbox.poll('decisions')).record).toBeNull();
    await f.restartRelay();
    expect(value(await mailbox.poll('decisions')).record).toBeNull();
    expect(value(await agent.poll('receipts')).record).toBeNull();
    expect(value(await poll(f.start))).toBe(0);
    const delivered = value(await agent.poll('receipts'));
    expect(delivered.record).toEqual(record);
    expect(Buffer.from(v7CanonicalBytes(delivered.record))).toEqual(bytes);
    const path = join(f.directory, 'recovered-outbox-receipt.json');
    await save(path, delivered.record);
    expect(value(await f.participant(['receive-receipt', f.agent, path]))).toBe('receipt=ok');
    expect(f.invoke).toHaveBeenCalledOnce();
    const deadline = v7ReceiptRecoveryDeadline(f.trust.deadline);
    f.setTime(deadline - f.start);
    await f.restartRelay();
    expect(value(await poll(deadline))).toBe(0);
    expect(value(await agent.poll('receipts')).record).toBeNull();
    expect(f.invoke).toHaveBeenCalledOnce();
  }, true), 25_000);

  it('acknowledges exact retransmissions after relay deduplication expires without changing the new pin', () => trial(async (f) => {
    const first = await f.submit();
    const firstExport = (await settledAgent(f.agent)).active;
    const { path: a } = await finishDenied(f, first.record, 'receipt-a');
    expect(await f.receipt(a)).toBe('receipt=denied');
    const statusPath = seatPath(f.agent);
    const firstPin = firstExport?.intent;
    if (!firstPin) throw new Error('Missing first intent pin');
    f.setTime(1);
    await f.renew(f.executor, f.agent);
    await rename(join(f.directory, 'intent.json'), join(f.directory, 'intent-a'));
    const second = await f.submit();
    const { path: b } = await finishDenied(f, second.record, 'receipt-b');
    const last = await settledAgent(f.agent);
    expect(last).toMatchObject({ active: { mail: { id: second.record.id } }, lastSigned: { intentId: first.record.id } });
    const [old, next] = await Promise.all([read(a), read(b)]).then((records) => records.map((record) => v7MailRecordSchema.parse(record)));
    if (!old || !next) throw new Error('Missing sealed receipts');
    const sender = f.mailbox('executor');
    const receiver = f.mailbox('agent');
    const lastDispatch = v7ReceiptRecoveryDeadline(firstPin.expiresAt);
    const secondPin = (await settledAgent(f.agent)).active?.intent;
    if (!secondPin) throw new Error('Missing second intent pin');
    const nextDispatch = v7ReceiptRecoveryDeadline(secondPin.expiresAt);
    expect(value(await sender.send('receipts', receiptDispatch(old, lastDispatch))).status).toBe('acked');
    f.setTime(v7MailboxLimits.ttlMs);
    expect(value(await sender.send('receipts', receiptDispatch(old, lastDispatch))).status).toBe('queued');
    expect(value(await sender.send('receipts', receiptDispatch(next, nextDispatch))).status).toBe('queued');
    const head = value(await receiver.poll('receipts'));
    if (!head.record) throw new Error('Missing retransmission');
    expect(head.record).toEqual(old);
    const delivery = join(f.directory, 'receipt-delivery');
    await save(delivery, head.record);
    expect(value(await f.participant(['receive-receipt', f.agent, delivery]))).toBe('receipt=duplicate');
    expect(await settledAgent(f.agent)).toEqual(last);
    expect(value(await receiver.ack('receipts', head.record.id, head.delivery)).status).toBe('acked');
    const following = value(await receiver.poll('receipts'));
    if (!following.record) throw new Error('Missing following receipt');
    expect(following.record).toEqual(next);
    await save(delivery, following.record);
    expect(value(await f.participant(['receive-receipt', f.agent, delivery]))).toBe('receipt=denied');
    expect(value(await receiver.ack('receipts', following.record.id, following.delivery)).status).toBe('acked');
    expect(await settledAgent(f.agent)).toMatchObject({ active: null, lastSigned: { intentId: second.record.id } });
    const observed = await readFile(statusPath);
    f.setTime(2 * v7MailboxLimits.ttlMs);
    const altered = { ...old, payload: next.payload };
    expect(value(await sender.send('receipts', receiptDispatch(altered, nextDispatch))).status).toBe('queued');
    const alteredDelivery = value(await receiver.poll('receipts'));
    expect(alteredDelivery.record).toEqual(altered);
    await save(delivery, alteredDelivery.record);
    expect(await f.participant(['receive-receipt', f.agent, delivery])).toMatchObject({ ok: false });
    expect(await readFile(statusPath)).toEqual(observed);
    const expiry = lastDispatch + v7MailboxLimits.ttlMs;
    f.setTime(expiry - f.start - 1);
    expect(value(await f.participant(['receive-receipt', f.agent, a]))).toBe('receipt=duplicate');
    const readings = [expiry - 1, expiry - 2];
    expect(await runV7Participant(['receive-receipt', f.agent, a], () => readings.shift() ?? expiry))
      .toMatchObject({ error: { code: 'conflict' } });
    f.setTime(expiry - f.start);
    expect(await f.participant(['receive-receipt', f.agent, a])).toMatchObject({ ok: false });
  }, true), 25_000);

  it.each(['actual', 'forecast'] as const)('re-prepares the receipt outbox at the confirmed cutoff with %s coverage', (coverage) => trial(async (f) => {
    if (coverage === 'forecast') await f.renew(f.executor, f.agent);
    const first = await f.submit();
    const { path: a } = await finishDenied(f, first.record, 'outbox-a');
    expect(await f.receipt(a)).toBe('receipt=denied');
    f.setTime(coverage === 'actual' ? 1 : 96);
    await f.renew(f.executor, f.agent);
    await rename(join(f.directory, 'intent.json'), join(f.directory, 'outbox-intent-a'));
    const second = await f.submit();
    await finishDenied(f, second.record, 'outbox-b');
    const outbox = [...(await readHead(f.executor)).receiptOutbox ?? []].sort((x, y) => x.deadline - y.deadline);
    const [early, late] = outbox;
    if (outbox.length !== 2 || !early || !late || early.deadline >= late.deadline) throw new Error('Expected two distinct receipt cutoffs');
    let now = early.deadline - (coverage === 'actual' ? 1 : 140);
    const original = localFiles.replaceV7Bytes;
    const increments = [8, 8, 114];
    const store = vi.spyOn(localFiles, 'replaceV7Bytes').mockImplementation(async (...args) => {
      if (args[0] === f.executor && coverage === 'actual') now = early.deadline;
      const saved = await original(...args);
      if (saved.ok && args[0] === f.executor && coverage === 'forecast') now += increments.shift() ?? 0;
      return saved;
    });
    const fs = await vi.importActual<{ open: typeof open }>('node:fs/promises');
    let confirmations = 0;
    let armed = false;
    const opened = vi.mocked(open).mockImplementation(async (...args) => {
      const handle = await fs.open(...args);
      if (args[0] === seatPath(f.executor) && armed && ++confirmations === 2) now = early.deadline;
      return handle;
    });
    const respond = (url: string) => {
      if (url === '/v7/inbox/decisions' && coverage === 'forecast') armed = true;
      return undefined;
    };
    const sent: PassRelay['posted'] = [];
    try {
      expect(value(await pollPass(f, () => now, { respond }, sent))).toBe(0);
      if (coverage === 'forecast') {
        expect(confirmations).toBeGreaterThanOrEqual(2);
        expect((await readSeat(f.executor)).body.clockFloor).toBeGreaterThan(late.deadline);
      }
      expect(now).toBe(early.deadline);
    } finally { opened.mockRestore(); store.mockRestore(); }
    const kept = { format: 7, receipt: late.receipt, deadline: late.deadline };
    expect(sent).toEqual([{ url: '/v7/inbox/receipts', body: kept }]);
  }), 25_000);

  it('retains a valid delivery that could not be evaluated without its local checkpoint', () => trial(async (f) => {
    const output = join(f.directory, 'pending-intent');
    value(await f.participant(['intent', f.agent, join(f.directory, 'input.json'), output]));
    const intent = v7MailRecordSchema.parse(await read(output));
    const agent = f.mailbox('agent');
    const mailbox = f.mailbox('executor');
    value(await agent.send('intents', intent));
    const head = seatPath(f.executor);
    const backup = join(f.executor, 'original-head.json');
    await rename(head, backup);
    const requests: string[] = [];
    expect(await pollPass(f, () => f.start, {}, [], requests)).toMatchObject({ error: { code: 'approval_invalid', details: 're-enroll' } });
    expect(requests).toEqual([]);
    expect(value(await mailbox.poll('intents')).record).toEqual(intent);
    await rename(backup, head);
    expect(value(await pollAt(f, f.start))).toBe(1);
    expect(await readHead(f.executor)).toMatchObject({ approvalJournal: { intent } });
    expect(value(await mailbox.poll('intents')).record).toBeNull();
    const invalid = { ...intent, id: v7Nonce(), payload: 'AA' };
    value(await agent.send('intents', invalid));
    expect(value(await pollAt(f, f.start))).toBe(1);
    expect(value(await agent.send('intents', invalid)).status).toBe('acked');
  }), 25_000);

  it('issues a fresh challenge while the intent is live but refuses a delayed old decision', () => trial(async (f) => {
    const { record } = await f.submit();
    const challenge = await f.open(record);
    value(challenge.result);
    const old = await f.decision(challenge.output);
    f.setTime(60_000);
    const expired = join(f.directory, 'expired.json');
    expect(await f.participant(['receive-decision', f.executor, old.destination, expired])).toMatchObject({ error: { code: 'credential_expired' } });
    await old.ack();
    const fresh = await f.open(record);
    value(fresh.result);
    expect(await readFile(fresh.output)).not.toEqual(await readFile(challenge.output));
    expect(await f.participant(['receive-decision', f.executor, old.destination, expired])).toMatchObject({ error: { code: 'approval_invalid' } });
    const deny = await f.decision(fresh.output, 'deny');
    const receipt = join(f.directory, 'denied.json');
    value(await f.participant(['receive-decision', f.executor, deny.destination, receipt]));
    await deny.ack();
    expect(await f.receipt(receipt)).toBe('receipt=denied');
    expect(f.invoke).not.toHaveBeenCalled();
  }), 25_000);

  it('recovers the reserved outcome after a CLI restart beyond expiry without invoking', () => trial(async (f) => {
    const { record } = await f.submit();
    const challenge = await f.open(record);
    value(challenge.result);
    const decision = await f.decision(challenge.output);
    const receipt = join(f.directory, 'uncertain.json');
    const headFile = seatPath(f.executor);
    const before = await readSeat(f.executor);
    await expect(f.participant(['receive-decision', f.executor, decision.destination, receipt], () => { throw new Error('simulated stop'); }))
      .rejects.toThrow('simulated stop');
    expect(f.invoke).not.toHaveBeenCalled();
    await expect(readFile(receipt)).rejects.toMatchObject({ code: 'ENOENT' });
    const signedReservation = await readSeat(f.executor);
    const reserved = await readHead(f.executor);
    expect(reserved.approvalJournal?.decision?.phase).toBe('reserved');
    const expires = f.trust.deadline;
    const replay = join(f.directory, 'recovered-uncertain.json');
    const damaged = { ...signedReservation, body: { ...signedReservation.body, state: before.body.state } };
    await save(headFile, damaged);
    expect(await runV7Participant(['receive-decision', f.executor, decision.destination, replay], () => expires))
      .toMatchObject(blockedSeat);
    expect(await read(headFile)).toEqual(damaged);
    await expect(readFile(replay)).rejects.toMatchObject({ code: 'ENOENT' });
    await save(headFile, signedReservation);
    value(await runV7Participant(['receive-decision', f.executor, decision.destination, replay], () => expires));
    expect(v7MailRecordSchema.parse(await read(replay))).toEqual(reserved.approvalJournal?.decision?.receipt);
    const preload = `data:text/javascript,Date.now=()=>${expires}`;
    const tool = (...args: string[]) => runV7Process(process.execPath,
      ['--import', preload, join(repoRoot, 'apps/executor/src/main.ts'), ...args], { timeout: 8000 });
    expect((await tool('receive-decision', f.executor, decision.destination, receipt)).stdout).toContain('receipt=');
    expect(v7MailRecordSchema.parse(await read(receipt))).toEqual(reserved.approvalJournal?.decision?.receipt);
    expect((await tool('receive-receipt', f.agent, receipt)).stdout.trim()).toBe('receipt=uncertain_outcome');
    expect(f.invoke).not.toHaveBeenCalled();
  }), 25_000);

  it('does not invoke after a reservation when an updated clock cannot be persisted', () => trial(async (f) => {
    const decision = await approvedRead(f);
    const path = join(f.directory, 'not-published-after-reserve');
    const original = localFiles.replaceV7Bytes;
    const store = vi.spyOn(localFiles, 'replaceV7Bytes').mockImplementationOnce(async (...args) => {
      const reserved = await original(...args);
      f.setTime(1);
      return reserved;
    }).mockImplementationOnce(() => Promise.resolve(err(conflict('injected state conflict'))));
    try {
      expect(await f.participant(['receive-decision', f.executor, decision.destination, path]))
        .toMatchObject({ error: { code: 'conflict' } });
    } finally { store.mockRestore(); }
    expect((await readHead(f.executor)).approvalJournal?.decision?.phase).toBe('reserved');
    expect(f.invoke).not.toHaveBeenCalled();
    await expect(readFile(path)).rejects.toMatchObject({ code: 'ENOENT' });
  }), 25_000);

  it('refuses inconsistent authenticated journal or outbox evidence without releasing a reserved decision', () => trial(async (f) => {
    const { record } = await f.submit();
    const challenge = await f.open(record);
    value(challenge.result);
    const decision = await f.decision(challenge.output);
    const output = join(f.directory, 'reserved-output');
    await expect(f.participant(['receive-decision', f.executor, decision.destination, output], () => { throw new Error('stop after reserve'); }))
      .rejects.toThrow('stop after reserve');
    const original = await readSeat(f.executor);
    const { body } = original;
    const { state, identity } = body;
    if (state.phase !== 'executor' || !state.journal?.challenge || !state.journal.decision) throw new Error('Missing executor journal');
    const { journal } = state;
    const { challenge: shown, decision: reserved } = journal;
    const entry = state.outbox[0];
    if (!entry || !shown || !reserved) throw new Error('Missing receipt evidence');
    const signer = v7PrivateKey(f.trust.coordinates.tenant, 'executor-signing', identity.keys.signing, identity.proposal.signing);
    if (!signer) throw new Error('Missing fixture signer');
    const changed = [
      { ...state, staticObjectId: null },
      { ...state, journal: { ...journal, intent: { ...journal.intent, payload: 'AA' } } },
      { ...state, journal: { ...journal, job: v7Nonce() } },
      { ...state, journal: { ...journal, expiresAt: journal.expiresAt + 1 } },
      { ...state, journal: { ...journal, challenge: null } },
      { ...state, journal: { ...journal, challenge: { ...shown, binding: { ...shown.binding, issuedAt: body.clockFloor + 1 } } } },
      { ...state, journal: { ...journal, challenge: { ...shown, binding: { ...shown.binding, stateDigest: v7Nonce() } } } },
      { ...state, journal: { ...journal, challenge: { ...shown, mail: { ...shown.mail, payload: 'AA' } } } },
      { ...state, journal: { ...journal, decision: { ...reserved, receipt: { ...reserved.receipt, payload: 'AA' } } } },
      { ...state, outbox: [] },
      { ...state, outbox: [entry, entry] },
      { ...state, outbox: [{ ...entry, binding: { ...entry.binding, grant: v7Nonce() } }] },
      { ...state, outbox: [{ ...entry, binding: { ...entry.binding, issuedAt: body.clockFloor + 1 } }] },
      { ...state, outbox: [{ ...entry, deadline: entry.binding.expiresAt - 1 }] },
      { ...state, outbox: [{ ...entry, receipt: { ...entry.receipt, payload: 'AA' } }] },
      { ...state, outbox: [{ ...entry, decisionDigest: v7Nonce() }] },
      { ...state, outbox: [{ ...entry, deadline: entry.deadline + 1 }] },
      { ...state, outbox: [{ ...entry, binding: { ...entry.binding, nonce: v7Nonce() } }] },
    ];
    const file = seatPath(f.executor);
    for (const candidate of changed) {
      const modified = { ...body, state: candidate };
      const { signature } = v7Sign(original.kind, f.trust.coordinates.tenant, { format: original.format, ...modified }, signer);
      const invalid = v7SeatSchema.parse({ ...original, body: modified, signature });
      await save(file, invalid);
      expect(await f.participant(['receive-decision', f.executor, decision.destination, output])).toMatchObject(blockedSeat);
      expect(await read(file)).toEqual(invalid);
      await expect(readFile(output)).rejects.toMatchObject({ code: 'ENOENT' });
    }
    await save(file, original);
    expect(value(await f.participant(['receive-decision', f.executor, decision.destination, output]))).toBe(`receipt=${reserved.receipt.id}`);
    expect(await read(output)).toEqual(reserved.receipt);
    expect(f.invoke).not.toHaveBeenCalled();
  }), 25_000);

  it('persists a challenge expiry observed before a clock rollback and never reserves the decision', () => trial(async (f) => {
    const { record } = await f.submit();
    const challenge = await f.open(record);
    value(challenge.result);
    const decision = await f.decision(challenge.output);
    const output = join(f.directory, 'no-after-rollback');
    const args = ['receive-decision', f.executor, decision.destination, output] as const;
    const expires = f.start + 60_000;
    const readings = [f.start, expires, f.start];
    expect(await throughSimulatedRead(f.invoke, () => runV7Participant([...args], () => readings.shift() ?? f.start)))
      .toMatchObject({ error: { code: 'conflict' } });
    expect(await readHead(f.executor)).toMatchObject({ clockFloor: expires, approvalJournal: { decision: null } });
    expect(await f.participant([...args])).toMatchObject({ error: { code: 'conflict' } });
    f.setTime(f.trust.deadline - f.start);
    expect(await f.participant([...args])).toMatchObject({ error: { code: 'credential_expired' } });
    await expect(readFile(output)).rejects.toMatchObject({ code: 'ENOENT' });
    expect(f.invoke).not.toHaveBeenCalled();
  }), 25_000);

  it.each(['outbox', 'decision'] as const)('rejects a stale accepted receipt whose %s POST reaches the relay late', (source) => trial(async (f) => {
    const first = await f.submit();
    const firstExport = (await settledAgent(f.agent)).active;
    const { path: a, decision } = await finishDenied(f, first.record, 'delayed-a');
    expect(await f.receipt(a)).toBe('receipt=denied');
    const old = v7MailRecordSchema.parse(await read(a));
    if (!firstExport) throw new Error('Missing fixture pin');
    const cutoff = v7ReceiptRecoveryDeadline(firstExport.intent.expiresAt);
    const duplicateDeadline = v7ReceiptRecoveryDeadline(cutoff);
    const readAt = cutoff - 5_000;
    f.setTime(readAt - f.start - 1);
    await f.renew(f.executor, f.agent);
    await rename(join(f.directory, 'intent.json'), join(f.directory, 'delayed-intent-a'));
    const second = await f.submit();
    const { path: b } = await finishDenied(f, second.record, 'delayed-b');
    const next = v7MailRecordSchema.parse(await read(b));
    const pinned = await settledAgent(f.agent);
    if (!pinned.active) throw new Error('Missing replacement pin');
    f.setTime(readAt - f.start);
    if (source === 'decision') expect(value(await f.mailbox('owner').send('decisions', decision.record)).status).toBe('queued');
    const observed: number[] = [];
    let delayed = false;
    f.receiptPosts.before = (body) => {
      const dispatch = v7ReceiptDispatchSchema.parse(JSON.parse(body));
      if (dispatch.receipt.id !== old.id || delayed) return;
      expect(dispatch.deadline).toBe(cutoff);
      delayed = true;
      f.setTime(duplicateDeadline - f.start);
    };
    f.receiptPosts.after = (status) => { observed.push(status); };
    const pass = await pollAt(f, readAt);
    if (source === 'outbox') expect(pass).toMatchObject({ ok: true });
    else expect(pass).toMatchObject({ error: { code: 'not_found' } });
    expect(delayed).toBe(true);
    expect(observed[0]).toBe(401);
    const receiver = f.mailbox('agent');
    const delivery = value(await receiver.poll('receipts'));
    if (!delivery.record) throw new Error('Missing replacement receipt');
    expect(delivery.record).toEqual(next);
    await save(b, delivery.record);
    expect(value(await f.participant(['receive-receipt', f.agent, b]))).toBe('receipt=denied');
    expect(value(await receiver.ack('receipts', delivery.record.id, delivery.delivery)).status).toBe('acked');
    expect(await settledAgent(f.agent)).toMatchObject({ active: null, lastSigned: { intentId: second.record.id } });
  }, true), 25_000);

  it('retires a never-received receipt at its recovery cutoff even with relay TTL remaining', () => trial(async (f) => {
    const first = await f.submit();
    const { path: a } = await finishDenied(f, first.record, 'unseen-a');
    const firstOrder = (await settledAgent(f.agent)).active;
    if (!firstOrder) throw new Error('Missing fixture pin');
    const cutoff = v7ReceiptRecoveryDeadline(firstOrder.intent.expiresAt);
    const receiver = f.mailbox('agent');
    f.setTime(cutoff - f.start - 1);
    expect(value(await pollAt(f, cutoff - 5_000))).toBe(0);
    const delivered = value(await receiver.poll('receipts'));
    if (!delivered.record) throw new Error('Missing first receipt');
    expect(delivered.record).toEqual(await read(a));
    f.setTime(cutoff - f.start);
    expect(value(await receiver.poll('receipts')).record).toBeNull();
    expect(await receiver.ack('receipts', delivered.record.id, delivered.delivery)).toMatchObject({ error: { code: 'not_found' } });
    const lastSigned = () => f.participant(['receipt-status', f.agent]);
    expect(JSON.parse(value(await lastSigned()))).toMatchObject({ lastSigned: null });
    f.setTime(cutoff - f.start + 1);
    await f.renew(f.executor, f.agent);
    await rename(join(f.directory, 'intent.json'), join(f.directory, 'unseen-intent-a'));
    const second = await f.submit();
    const { path: b } = await finishDenied(f, second.record, 'unseen-b');
    expect(await f.receipt(b)).toBe('receipt=denied');
    expect(JSON.parse(value(await lastSigned()))).toMatchObject({ lastSigned: { intentId: second.record.id } });
  }, true), 25_000);

  it('refuses pre-release advanced receipt state with an empty ACK history', () => trial(async (f) => {
    const first = await f.submit();
    const { path: a } = await finishDenied(f, first.record, 'pre-release-a');
    expect(await f.receipt(a)).toBe('receipt=denied');
    await f.renew(f.executor, f.agent);
    await rename(join(f.directory, 'intent.json'), join(f.directory, 'first-intent'));
    await f.submit();
    const statusPath = seatPath(f.agent);
    const current = await readSeat(f.agent);
    await save(statusPath, { ...current, format: 7, body: { ...current.body, state: { ...current.body.state, received: [] } } });
    const before = await readFile(statusPath);
    expect(await f.participant(['receive-receipt', f.agent, a])).toMatchObject({ error: {
      code: 'approval_invalid', message: 'Invalid local v7 approval state; re-enroll with fresh state',
    } });
    const stderr = vi.fn();
    expect(await runCommand(['receipt-status', f.agent], vi.fn(), stderr)).toBe(EXIT_CODE_BY_ERROR_CODE.approval_invalid);
    expect(stderr).toHaveBeenCalledWith(expect.stringContaining('re-enroll with fresh state'));
    expect(await readFile(statusPath)).toEqual(before);
  }), 25_000);

  it('accepts a published result delivered after expiry and only re-exports its exact decision', () => trial(async (f) => {
    const { record } = await f.submit();
    const challenge = await f.open(record);
    value(challenge.result);
    const decision = await f.decision(challenge.output);
    const output = join(f.directory, 'published-receipt');
    const result = () => f.participant(['receive-decision', f.executor, decision.destination, output]);
    value(await result());
    const receipt = v7MailRecordSchema.parse(await read(output));
    value(await f.mailbox('executor').send('receipts', receiptDispatch(receipt, v7ReceiptRecoveryDeadline(f.trust.deadline))));
    f.setTime(f.trust.deadline - f.start);
    const replay = join(f.directory, 'late-replay');
    value(await f.participant(['receive-decision', f.executor, decision.destination, replay]));
    expect(await readFile(replay)).toEqual(await readFile(output));
    const changed = join(f.directory, 'altered-decision');
    await save(changed, { ...decision.record, payload: 'AA' });
    expect(await f.participant(['receive-decision', f.executor, changed, join(f.directory, 'no-replay')])).toMatchObject({ ok: false });
    const deliver = value(await f.mailbox('agent').poll('receipts'));
    expect(deliver.record).toEqual(receipt);
    const incoming = join(f.directory, 'late-delivery');
    await save(incoming, deliver.record);
    expect(value(await f.participant(['receive-receipt', f.agent, incoming]))).toBe('receipt=ok');
    expect(f.invoke).toHaveBeenCalledOnce();
  }), 25_000);

  it.each(['reserved', 'completed'] as const)('recovers only the original %s outcome after both participants renew', (phase) => trial(async (f) => {
    const first = await f.submit();
    const challenge = await f.open(first.record);
    value(challenge.result);
    const old = await f.decision(challenge.output);
    const { tenant } = f.trust.coordinates;
    const executor = await deviceView(f.executor);
    const signer = v7PrivateKey(tenant, 'executor-signing', executor.keys.signing, f.trust.executor.signing);
    const reviewer = v7PrivateKey(tenant, 'owner-signing', f.ownerDevice.keys.signing, f.trust.genesis.signing);
    const target = v7PublicKey(tenant, 'executor-recipient', f.trust.executor.recipient);
    const reply = v7PublicKey(tenant, 'agent-reply', f.trust.agent.recipient);
    const recipient = v7PrivateKey(tenant, 'executor-recipient', executor.keys.recipient, f.trust.executor.recipient);
    if (!signer || !reviewer || !target || !reply || !recipient) throw new Error('Missing fixture authority');
    const oldDecision = value(await openV7Approval(old.record, 'decision', tenant, v7ApprovalDecisionSchema,
      { purpose: 'owner-signing', spki: f.trust.genesis.signing }, recipient));
    const unused = join(f.directory, 'unconsumed-old-decision.json');
    await save(unused, await sealV7Approval('decision', tenant, { ...oldDecision, decision: 'deny' }, reviewer, target));
    const original = join(f.directory, 'original-historical-receipt.json');
    const args = ['receive-decision', f.executor, old.destination, original];
    if (phase === 'reserved') {
      await expect(f.participant(args, () => { throw new Error('simulated stop'); })).rejects.toThrow('simulated stop');
    } else value(await f.participant(args));
    const oldHead = await readHead(f.executor);
    const sealed = oldHead.approvalJournal?.decision?.receipt;
    if (!sealed) throw new Error('Missing original receipt');
    const no = join(f.directory, 'unconsumed-receipt.json');
    expect(await f.participant(['receive-decision', f.executor, unused, no])).toMatchObject({ error: { code: 'approval_invalid', details: 'rejected' } });
    await expect(readFile(no)).rejects.toMatchObject({ code: 'ENOENT' });
    f.setTime(1);
    await f.renew(f.executor, f.agent);
    const advanced = await readHead(f.executor);
    expect(advanced.approvalJournal).toBeUndefined();
    expect(advanced.receiptOutbox?.map(({ receipt }) => receipt)).toEqual([sealed]);
    const recovered = join(f.directory, 'recovered-historical-receipt.json');
    const forged = join(f.directory, 'substituted-old-decision.json');
    await save(forged, { ...old.record, payload: 'AA' });
    for (const path of [unused, forged]) {
      expect(await f.participant(['receive-decision', f.executor, path, recovered])).toMatchObject({ error: { code: 'approval_invalid' } });
      await expect(readFile(recovered)).rejects.toMatchObject({ code: 'ENOENT' });
    }
    value(await f.participant(['receive-decision', f.executor, old.destination, recovered]));
    expect(await readFile(recovered)).toEqual(Buffer.from(v7CanonicalBytes(sealed)));
    const { binding } = oldDecision;
    const wrong = await sealV7Approval('receipt', tenant, { ...f.trust.request, job: binding.job, intentId: binding.intentId,
      intentDigest: v7Nonce(), decisionId: old.record.id, sequence: 1, previous: null, signedAt: f.start,
      outcome: { status: 'denied' },
    }, signer, reply);
    const wrongPath = join(f.directory, 'mismatched-historical-receipt.json');
    await save(wrongPath, wrong);
    expect(await f.participant(['receive-receipt', f.agent, wrongPath])).toMatchObject({ error: { code: 'approval_invalid' } });
    const status = phase === 'reserved' ? 'uncertain_outcome' : 'ok';
    expect(await f.receipt(recovered)).toBe(`receipt=${status}`);
    expect(JSON.parse(value(await f.participant(['receipt-status', f.agent])))).toMatchObject({ lastSigned: {
      intentId: first.record.id, outcome: { status },
    } });
    if (phase === 'reserved') {
      const again = join(f.directory, 'ineligible-historical-replay.json');
      const args = ['receive-decision', f.executor, old.destination, again] satisfies V7ApprovalArgs;
      const times = [f.start + 1, f.start];
      const outbox = join(f.directory, 'checked-recovery-outbox.json');
      const advancedSeat = await readFile(seatPath(f.executor));
      const inSeat = async <T>(clock: () => number, task: (seat: V7SeatSession) => Promise<Result<T, AppError>>) => {
        await writeFile(seatPath(f.executor), advancedSeat);
        try {
          return await withSeat(f.executor, clock, task);
        } finally { await writeFile(seatPath(f.executor), advancedSeat); }
      };
      const list = () => inSeat(() => f.start + 1, (seat) => runV7ApprovalInSession(['receipt-outbox', f.executor, outbox], seat));
      const [oldReceipt] = advanced.receiptOutbox ?? [];
      if (!oldReceipt) throw new Error('Missing recovery entry');
      const saturated = Array.from({ length: 4 }, () => ({ ...oldReceipt, decisionId: v7Nonce() }));
      const journal = oldHead.approvalJournal;
      if (!journal) throw new Error('Missing committed journal');
      const withJournal = (current: V7SeatState) => current.phase === 'executor' ? { ...current, journal, outbox: saturated } : current;
      expect(await inSeat(() => f.start + 1, (seat) => seat.save(withJournal(seat.current().record.body.state))))
        .toMatchObject({ error: { code: 'approval_invalid' } });
      expect(await readFile(seatPath(f.executor))).toEqual(advancedSeat);
      await expect(readFile(outbox)).rejects.toMatchObject({ code: 'ENOENT' });
      expect(value(await list())).toBe('receipts=1');
      expect(await read(outbox)).toEqual({ format: 7, receipts: [receiptDispatch(sealed, oldReceipt.deadline)] });
      const readHook = vi.spyOn(effectRuntime, 'prepareV7ScopedReadInSession');
      try {
        expect(await inSeat(() => times.shift() ?? f.start, (seat) => runV7ApprovalInSession(args, seat))).toMatchObject({ error: { code: 'conflict' } });
        expect(readHook).not.toHaveBeenCalled();
      } finally { readHook.mockRestore(); }
      f.setTime(v7ReceiptRecoveryDeadline(f.trust.deadline) - f.start);
      expect(await f.participant(args)).toMatchObject({ error: { code: 'credential_expired', details: 'rejected' } });
      const statusPath = seatPath(f.agent);
      const accepted = await settledAgent(f.agent);
      const signed = await readSeat(f.agent);
      expect(value(await f.participant(['receive-receipt', f.agent, recovered]))).toBe('receipt=duplicate');
      expect(await settledAgent(f.agent)).toEqual(accepted);
      const updated = await readSeat(f.agent);
      await save(statusPath, { ...updated, body: { ...updated.body, state: { ...accepted, lastSigned: null, received: [] } } });
      expect(await f.participant(['receive-receipt', f.agent, recovered])).toMatchObject({ error: { code: 'approval_invalid', details: 're-enroll' } });
      expect(updated.body.generation).toBeGreaterThanOrEqual(signed.body.generation);
      await save(statusPath, updated);
      await expect(readFile(again)).rejects.toMatchObject({ code: 'ENOENT' });
    }
    expect(f.invoke).toHaveBeenCalledTimes(phase === 'reserved' ? 0 : 1);
  }), 25_000);

  it('rejects unknown signers, authentic target/reply substitution and an independently expired intent', () => trial(async (f) => {
    const { trust, device, ownerDevice } = f;
    const { tenant } = trust.coordinates;
    const agent = v7PrivateKey(tenant, 'agent-signing', device.keys.signing, device.proposal.signing);
    const foreign = v7PrivateKey(tenant, 'owner-signing', ownerDevice.keys.signing, trust.genesis.signing);
    const executor = v7PublicKey(tenant, 'executor-recipient', trust.executor.recipient);
    if (!agent || !foreign || !executor) throw new Error('Missing fixture authority');
    const intent = { ...trust.request, job: v7Nonce(), operation: v7CompiledRead.operation, operationVersion: v7CompiledRead.operationVersion,
      projection: v7CompiledRead.projection, args: {}, purpose: f.purpose, issuedAt: f.start, expiresAt: f.start + 10_000 };
    const write = async (changes: Partial<typeof intent>, signer = agent) => {
      const record = await sealV7Approval('intent', tenant, v7Sign('job-intent', tenant, { ...intent, ...changes }, signer), signer, executor);
      const path = join(f.directory, `${record.id}.json`);
      await save(path, record);
      return { record, path };
    };
    for (const options of [await write({}, foreign), await write({ reply: v7Nonce() }), await write({ executor: trust.genesis.ownerId }),
      await write({ issuedAt: f.start + 1 })]) {
      expect(await f.participant(['receive-intent', f.executor, options.path])).toMatchObject({ ok: false });
    }
    const short = await write({});
    value(await f.participant(['receive-intent', f.executor, short.path]));
    f.setTime(10_000);
    expect((await f.open(short.record)).result).toMatchObject({ error: { code: 'credential_expired' } });
    expect(f.invoke).not.toHaveBeenCalled();
  }), 25_000);

  it('distinguishes final review refusals from not-yet-evaluable deliveries', () => trial(async (f) => {
    const { record } = await f.submit();
    const { trust, start } = f;
    const { tenant } = trust.coordinates;
    const signer = v7PrivateKey(tenant, 'owner-signing', f.ownerDevice.keys.signing, trust.genesis.signing);
    const target = v7PublicKey(tenant, 'executor-recipient', trust.executor.recipient);
    if (!signer || !target) throw new Error('Missing fixture authority');
    const request = { ...trust.coordinates, intentId: record.id, requestNonce: v7Nonce(), issuedAt: start, expiresAt: start + 10_000 };
    const inbound = join(f.directory, 'review-delivery');
    const output = join(f.directory, 'not-exported');
    const review = async (changed: Partial<typeof request>) => {
      await save(inbound, await sealV7Approval('review-open', tenant, { ...request, ...changed }, signer, target));
      return f.participant(['receive-review', f.executor, inbound, output]);
    };
    expect(await review({ executor: trust.coordinates.owner })).toMatchObject({ error: { code: 'approval_invalid', details: 'rejected' } });
    expect(await review({ intentId: v7Nonce() })).toMatchObject({ error: { code: 'approval_invalid' } });
    expect(await review({ expiresAt: start + v7ReviewMs + 1 })).toMatchObject({ error: { code: 'approval_invalid', details: 'rejected' } });
    expect(await review({ issuedAt: start - 1, expiresAt: start })).toMatchObject({ error: { code: 'credential_expired', details: 'rejected' } });
    await expect(readFile(output)).rejects.toMatchObject({ code: 'ENOENT' });
    await save(inbound, await sealV7Approval('review-open', tenant, { ...request, issuedAt: start + 1 }, signer, target));
    expect(await f.participant(['receive-review', f.executor, inbound, output])).toEqual(notYetValid);
    await expect(readFile(output)).rejects.toMatchObject({ code: 'ENOENT' });
    f.setTime(1);
    expect(value(await f.participant(['receive-review', f.executor, inbound, output]))).toMatch(/^challenge=/u);
    expect(v7MailRecordSchema.parse(await read(output)).kind).toBe('challenge');
  }), 25_000);

  it('retries an intent whose signed interval has not started and accepts the same bytes at its start', () => trial(async (f) => {
    const target = join(f.directory, 'early-intent.json');
    value(await runV7Participant(['intent', f.agent, join(f.directory, 'input.json'), target], () => f.start + 5));
    const item = await f.transfer('intents', 'agent', 'executor', target);
    expect(await f.participant(['receive-intent', f.executor, item.destination])).toEqual(notYetValid);
    expect((await readHead(f.executor)).approvalJournal).toBeUndefined();
    f.setTime(5);
    expect(value(await f.participant(['receive-intent', f.executor, item.destination]))).toBe(`pending=${item.record.id}`);
    expect((await readHead(f.executor)).approvalJournal?.intent).toEqual(item.record);
  }), 25_000);

  it('retries the same authenticated decision bytes at decidedAt without an early receipt or rejection', () => trial(async (f) => {
    const { record } = await f.submit();
    const challenge = await f.open(record);
    value(challenge.result);
    f.setTime(1);
    const decision = await f.decision(challenge.output, 'deny');
    const receipt = join(f.directory, 'future-decision-receipt');
    const args = ['receive-decision', f.executor, decision.destination, receipt] as const;
    const deliver = () => f.participant([...args]);
    f.setTime(0);
    expect(await deliver()).toEqual(notYetValid);
    expect((await readHead(f.executor)).approvalJournal?.decision).toBeNull();
    await expect(readFile(receipt)).rejects.toMatchObject({ code: 'ENOENT' });
    f.setTime(1);
    expect(value(await deliver())).toMatch(/^receipt=/u);
    expect((await readHead(f.executor)).approvalJournal?.decision?.id).toBe(decision.record.id);
    expect(f.invoke).not.toHaveBeenCalled();
  }), 25_000);

  it('refuses substituted decisions and invalidates a signed approval immediately on a higher pinned epoch', () => trial(async (f) => {
    const { record } = await f.submit();
    const challenge = await f.open(record);
    value(challenge.result);
    const item = await f.decision(challenge.output);
    const { trust, ownerDevice, device } = f;
    const { tenant } = trust.coordinates;
    const executorDevice = await deviceView(f.executor);
    const recipient = v7PrivateKey(tenant, 'executor-recipient', executorDevice.keys.recipient, trust.executor.recipient);
    const target = v7PublicKey(tenant, 'executor-recipient', trust.executor.recipient);
    const signer = v7PrivateKey(tenant, 'owner-signing', ownerDevice.keys.signing, trust.genesis.signing);
    const wrongSigner = v7PrivateKey(tenant, 'agent-signing', device.keys.signing, trust.agent.signing);
    if (!recipient || !target || !signer || !wrongSigner) throw new Error('Missing fixture authority');
    const signed = value(await openV7Approval(item.record, 'decision', tenant, v7ApprovalDecisionSchema,
      { purpose: 'owner-signing', spki: trust.genesis.signing }, recipient));
    const bad = join(f.directory, 'bad-decision.json');
    const receipt = join(f.directory, 'must-not-execute.json');
    for (const [key, changed] of [[wrongSigner, signed], [signer, { ...signed, binding: { ...signed.binding, reply: v7Nonce() } }],
      [signer, { ...signed, binding: { ...signed.binding, executor: trust.genesis.ownerId } }],
      [signer, { ...signed, decidedAt: f.start + 1 }], [signer, { ...signed, decidedAt: f.start - 1 }]] as const) {
      await save(bad, await sealV7Approval('decision', tenant, changed, key, target));
      expect(await f.participant(['receive-decision', f.executor, bad, receipt])).toMatchObject({ ok: false });
    }
    expect((await f.review('issue', f.owner, 'software-fixture')).code).toBe(0);
    value(await f.participant(['accept', f.executor, join(f.owner, 'roster.json'), join(f.owner, 'grant.json')]));
    expect(await f.participant(['receive-decision', f.executor, item.destination, receipt])).toMatchObject({ error: { code: 'approval_invalid' } });
    expect(f.invoke).not.toHaveBeenCalled();
  }), 25_000);

  it('retains the shown challenge and clock floor when a new review export collides', () => trial(async (f) => {
    const first = await f.submit();
    const challenge = await f.open(first.record);
    value(challenge.result);
    expect((await f.review('review', f.owner, challenge.output)).code).toBe(0);
    const shown = v7MailRecordSchema.parse(await read(challenge.output));
    const occupied = join(f.directory, 'occupied-review.json');
    await save(occupied, { occupied: true });
    f.setTime(1);
    const failed = await f.review('review-open', f.owner, first.record.id, occupied);
    expect(failed.code).toBe(EXIT_CODE_BY_ERROR_CODE.conflict);
    expect(await read(occupied)).toEqual({ occupied: true });
    expect(await read(join(f.owner, 'approval-review.json'))).toMatchObject({ shown: shown.id, clockFloor: f.start + 1 });
    const oversizedPath = 'a'.repeat(4096);
    const times = [f.start + 1, f.start + v7ReviewMs];
    const failedOpen = await runV7Owner(['review-open', f.owner, first.record.id, oversizedPath], vi.fn(), vi.fn(),
      () => times.shift() ?? f.start + v7ReviewMs);
    expect(failedOpen).toBe(EXIT_CODE_BY_ERROR_CODE.approval_invalid);
    const observed = v7OwnerReviewPinSchema.parse(await read(join(f.owner, 'approval-review.json')));
    expect(observed).toMatchObject({ shown: shown.id, decision: null, clockFloor: f.start + v7ReviewMs });
    expect(observed.pending).toBeUndefined();
    const decided = join(f.directory, 'original-challenge-decision.json');
    f.setTime(1);
    expect((await f.review('review-decide', f.owner, challenge.output, shown.id, 'deny', decided)).code).toBe(EXIT_CODE_BY_ERROR_CODE.credential_expired);
    await expect(readFile(decided)).rejects.toMatchObject({ code: 'ENOENT' });
  }), 25_000);

  it('commits the exact staged review after interruption between publication and pin update', () => trial(async (f) => {
    const first = await f.submit();
    const open = join(f.directory, 'recover-review-open.json');
    const pin = join(f.owner, 'approval-review.json');
    const publish = localFiles.publishV7Bytes;
    const interrupt = vi.spyOn(localFiles, 'publishV7Bytes').mockImplementationOnce(async (...args) => {
      expect((await publish(...args)).ok).toBe(true);
      throw new Error('simulated stop');
    });
    try {
      expect((await f.review('review-open', f.owner, first.record.id, open)).code).toBe(EXIT_CODE_BY_ERROR_CODE.internal);
    } finally { interrupt.mockRestore(); }
    const bytes = await readFile(open);
    const original = v7MailRecordSchema.parse(await read(open));
    expect(await read(pin)).toMatchObject({ reviewId: null, pending: { mail: original } });
    const displaced = join(f.directory, 'different-review-export.json');
    expect((await f.review('review-open', f.owner, first.record.id, displaced)).code).toBe(EXIT_CODE_BY_ERROR_CODE.conflict);
    expect((await f.review('review-open', f.owner, v7Nonce(), open)).code).toBe(EXIT_CODE_BY_ERROR_CODE.conflict);
    await expect(readFile(displaced)).rejects.toMatchObject({ code: 'ENOENT' });
    f.setTime(1);
    await rename(open, displaced);
    await save(open, { occupied: true });
    expect((await f.review('review-open', f.owner, first.record.id, open)).code).toBe(EXIT_CODE_BY_ERROR_CODE.conflict);
    expect(await read(open)).toEqual({ occupied: true });
    expect(await read(pin)).toMatchObject({ reviewId: null, pending: { mail: original } });
    await rename(displaced, open);
    const retried = await f.review('review-open', f.owner, first.record.id, open);
    expect(retried.code).toBe(0);
    expect(retried.out).toHaveBeenCalledWith(`review-open=${original.id}\n`);
    expect(await readFile(open)).toEqual(bytes);
    const committed = v7OwnerReviewPinSchema.parse(await read(pin));
    expect(committed.reviewId).toBe(original.id);
    expect(committed.pending).toBeUndefined();
    const challenge = join(f.directory, 'recovered-review-challenge.json');
    value(await f.participant(['receive-review', f.executor, open, challenge]));
    expect((await f.review('review', f.owner, challenge)).code).toBe(0);
  }), 25_000);

  it('pins the preview and re-exports only the identical choice after a fresh CLI preview', () => trial(async (f) => {
    const { record } = await f.submit();
    const no = join(f.directory, 'no');
    const bogus = join(f.directory, 'bogus.json');
    await save(bogus, { ...record, kind: 'challenge' });
    expect((await f.review('review', f.owner, bogus)).code).not.toBe(0);
    expect(await f.participant(['receive-intent', f.agent, bogus])).toMatchObject({ ok: false });
    expect(await f.participant(['receive-receipt', f.executor, bogus])).toMatchObject({ ok: false });
    expect(await f.participant(['receipt-status', f.executor])).toMatchObject({ ok: false });
    expect(await f.participant(['intent', f.executor, bogus, no])).toMatchObject({ ok: false });
    expect(await f.participant(['receive-intent', f.executor, bogus])).toMatchObject({ ok: false });
    const review = join(f.directory, 'review-request.json');
    expect((await f.review('review-open', f.owner, record.id, review)).code).toBe(0);
    expect((await f.review('review', f.owner, bogus)).code).not.toBe(0);
    expect((await f.review('review', f.owner, no)).code).not.toBe(0);
    const challenge = join(f.directory, 'first.json');
    const duplicate = join(f.directory, 'retry.json');
    value(await f.participant(['receive-review', f.executor, review, challenge]));
    value(await f.participant(['receive-review', f.executor, review, duplicate]));
    expect(await readFile(duplicate)).toEqual(await readFile(challenge));
    const offer = v7MailRecordSchema.parse(await read(challenge));
    expect((await f.review('review-decide', f.owner, challenge, offer.id, 'approve', no)).code).not.toBe(0);
    expect((await f.review('review', f.owner, challenge)).code).toBe(0);
    expect((await f.review('review-decide', f.owner, challenge, v7Nonce(), 'approve', no)).code).not.toBe(0);
    const declined = join(f.directory, 'declined.json');
    expect((await f.review('review-decide', f.owner, challenge, offer.id, 'deny', declined)).code).toBe(0);
    expect((await f.review('review-decide', f.owner, challenge, offer.id, 'approve', no)).code).not.toBe(0);
    await ownerTool('review', f.owner, challenge);
    await expect(ownerTool('review-decide', f.owner, challenge, offer.id, 'approve', no)).rejects.toMatchObject({ stdout: '' });
    const retried = join(f.directory, 'retried-denial.json');
    await ownerTool('review-decide', f.owner, challenge, offer.id, 'deny', retried);
    expect(await readFile(retried)).toEqual(await readFile(declined));
    await ownerTool('review-decide', f.owner, challenge, offer.id, 'deny', retried);
    f.setTime(Date.now() - f.start);
    expect((await f.review('review', f.owner, challenge)).code).toBe(0);
    expect((await f.review('review-decide', f.owner, challenge, offer.id, 'deny', retried)).code).toBe(0);
    expect((await f.review('review-decide', f.owner, challenge, offer.id, 'deny', challenge)).code).not.toBe(0);
    expect(v7MailRecordSchema.parse(await read(challenge))).toEqual(offer);
    expect((await f.review('review-decide', f.owner, challenge, offer.id, 'deny', no)).code).toBe(0);
    expect(await readFile(no)).toEqual(await readFile(declined));
    await rm(no);
    const result = join(f.directory, 'denial.json');
    value(await f.participant(['receive-decision', f.executor, declined, result]));
    value(await f.participant(['receive-receipt', f.agent, result]));
    value(await f.participant(['receive-receipt', f.agent, result]));
    expect(await f.participant(['receive-receipt', f.agent, bogus])).toMatchObject({ ok: false });
    expect(await f.participant(['receive-review', f.executor, review, no])).toMatchObject({ error: { code: 'approval_invalid' } });
    expect(f.invoke).not.toHaveBeenCalled();
    await expect(readFile(no)).rejects.toMatchObject({ code: 'ENOENT' });
    f.setTime(f.trust.deadline - f.start);
    expect((await f.review('review-decide', f.owner, challenge, offer.id, 'deny', no)).code).toBe(0);
    expect(await readFile(no)).toEqual(await readFile(declined));
  }), 25_000);

  it('refuses clock changes and journal write failures at the stage where they occur', () => trial(async (f) => {
    const loadSeat = (directory: string) => readFile(seatPath(directory));
    const executorSeat = await loadSeat(f.executor);
    const t = f.start;
    const late = f.trust.deadline;
    const recheck = (times: number[]) => {
      let i = 0;
      return () => times[i++] ?? t;
    };
    const saveFail = () => Promise.resolve(err(conflict('checkpoint failed')));
    const saveThrows = vi.fn(() => Promise.reject(new Error('checkpoint unavailable')));
    const actualReplace = localFiles.replaceV7Bytes;
    const open = join(f.directory, 'custom-open.json');
    const no = join(f.directory, 'never-execute.json');
    const statusPath = seatPath(f.agent);
    const emptyStatus = await readFile(statusPath);
    const { record, destination } = await f.submit();
    const intentArgs: V7ApprovalArgs = ['receive-intent', f.executor, destination];
    type SeatFault = (spy: MockInstance<typeof localFiles.replaceV7Bytes>) => void;
    const run = async (args: V7ApprovalArgs, times: number[], fault?: SeatFault, base = executorSeat, directory = f.executor) => {
      const kept = await loadSeat(directory);
      await writeFile(seatPath(directory), base);
      const writes = vi.spyOn(localFiles, 'replaceV7Bytes');
      fault?.(writes);
      try {
        return await withSeat(directory, recheck([t, ...times]), (seat) => runV7ApprovalInSession(args, seat));
      } finally {
        writes.mockRestore();
        await writeFile(seatPath(directory), kept);
      }
    };
    const failing: SeatFault = (spy) => { spy.mockImplementation(saveFail); };
    const reseat = async (base: Buffer, state: (current: V7SeatState) => V7SeatState) => {
      const kept = await loadSeat(f.executor);
      await writeFile(seatPath(f.executor), base);
      try {
        const saved = await withSeat(f.executor, () => t, (seat) => seat.save(state(seat.current().record.body.state)));
        return { saved, unchanged: (await loadSeat(f.executor)).equals(base) };
      } finally { await writeFile(seatPath(f.executor), kept); }
    };
    const unstorable = { saved: { error: { code: 'approval_invalid' } }, unchanged: true };
    const staticObject = (id: string | null) => (current: V7SeatState) => current.phase === 'executor' ? { ...current, staticObjectId: id } : current;
    const tampered = (base: Buffer) => {
      const seat = v7SeatSchema.parse(JSON.parse(base.toString('utf8')));
      const { keys } = seat.body.identity;
      return Buffer.from(v7CanonicalBytes({ ...seat, body: { ...seat.body, identity: { ...seat.body.identity, keys: { ...keys, recipient: keys.signing } } } }));
    };
    const expired = { error: { code: 'credential_expired' } };
    const refused = { ok: false };
    const outboxArgs: V7ApprovalArgs = ['receipt-outbox', f.executor, no];
    expect(await run(outboxArgs, [t], undefined, await loadSeat(f.agent), f.agent)).toMatchObject(refused);
    expect(await run(outboxArgs, [t + 1], failing)).toMatchObject({ error: { code: 'conflict' } });
    await expect(readFile(no)).rejects.toMatchObject({ code: 'ENOENT' });
    expect(await run(intentArgs, [late])).toMatchObject({ error: { code: 'conflict' } });
    expect(await run(intentArgs, [late, late, late])).toMatchObject(expired);
    expect(await run(intentArgs, [t - 1])).toMatchObject({ error: { code: 'conflict' } });
    expect(await run(intentArgs, [t, late])).toMatchObject({ error: { code: 'conflict' } });
    expect(await run(intentArgs, [t, late, late, late])).toMatchObject(expired);
    expect(await run(intentArgs, [t, late], failing)).toMatchObject({ error: { code: 'conflict' } });
    expect(await run(intentArgs, [t], failing)).toMatchObject({ error: { code: 'conflict' } });
    await expect(run(intentArgs, [t, t + 1], (spy) => { spy.mockImplementation(saveThrows); })).rejects.toThrow('checkpoint unavailable');
    expect(saveThrows).toHaveBeenCalled();
    expect(await reseat(executorSeat, staticObject(null))).toMatchObject(unstorable);
    expect(await run(intentArgs, [t], undefined, tampered(executorSeat))).toMatchObject(refused);
    const intentFile = join(f.directory, 'input.json');
    const savedStatus = await readFile(statusPath);
    await writeFile(statusPath, emptyStatus);
    const tryAgent = (args: V7AgentArgs, times = [t]) => runV7Participant(args, recheck(times));
    expect(await tryAgent(['intent', f.agent, no, no])).toMatchObject(refused);
    expect(await tryAgent(['intent', f.agent, intentFile, no], [t, late])).toMatchObject({ error: { code: 'conflict' } });
    await writeFile(statusPath, emptyStatus);
    expect(await tryAgent(['intent', f.agent, intentFile, no], [t, late, late])).toMatchObject(expired);
    await writeFile(statusPath, emptyStatus);
    const fault = vi.spyOn(localFiles, 'replaceV7Bytes').mockImplementation(saveFail);
    try {
      expect(await tryAgent(['intent', f.agent, intentFile, no], [t, t + 1, t + 1])).toMatchObject({ error: { code: 'conflict' } });
    } finally { fault.mockRestore(); }
    expect(await tryAgent(['intent', f.agent, intentFile, join(f.directory, 'a'.repeat(4100))])).toMatchObject({ error: { code: 'approval_invalid' } });
    const authentic = await readSeat(f.agent);
    await save(statusPath, { ...authentic, body: { ...authentic.body, identity: { ...authentic.body.identity, keys: (await deviceView(f.executor)).keys } } });
    expect(await tryAgent(['intent', f.agent, intentFile, no])).toMatchObject(blockedSeat);
    await writeFile(statusPath, emptyStatus);
    expect(await tryAgent(['receive-receipt', f.agent, no])).toMatchObject(refused);
    await save(statusPath, { invalid: true });
    expect(await tryAgent(['intent', f.agent, intentFile, no])).toMatchObject(blockedSeat);
    expect(await tryAgent(['receipt-status', f.agent])).toMatchObject(blockedSeat);
    expect(await tryAgent(['receive-receipt', f.agent, no])).toMatchObject(blockedSeat);
    await rename(statusPath, join(f.directory, 'malformed-seat.json'));
    expect(await tryAgent(['receive-receipt', f.agent, no])).toMatchObject(blockedSeat);
    await writeFile(statusPath, savedStatus, { mode: 0o600 });
    expect((await f.review('review-open', f.owner, record.id, open)).code).toBe(0);
    const pending = await loadSeat(f.executor);
    const otherIntent = join(f.directory, 'other-intent.json');
    await save(otherIntent, await laterIntent(f));
    expect(await run(['receive-intent', f.executor, otherIntent], [t], undefined, pending)).toMatchObject({ error: { code: 'conflict' } });
    await writeFile(statusPath, savedStatus);
    expect(await run(['receive-review', f.executor, destination, no], [t], undefined, pending)).toMatchObject(refused);
    const reviewArgs: V7ApprovalArgs = ['receive-review', f.executor, open, no];
    const rolledBack = { error: { code: 'conflict' } };
    expect(await run(reviewArgs, [t, late], undefined, pending)).toMatchObject(rolledBack);
    expect(await run(reviewArgs, [t, late, late, late], undefined, pending)).toMatchObject(expired);
    const terminalExpiry = { error: { code: 'credential_expired', details: 'rejected' } };
    expect(await run(reviewArgs, [t, t + 60_000], undefined, pending)).toMatchObject(rolledBack);
    expect(await run(reviewArgs, [t, t + 60_000, t + 60_000, t + 60_000], undefined, pending)).toMatchObject(terminalExpiry);
    expect(await run(reviewArgs, [t, t, t + 60_000], undefined, pending)).toMatchObject(rolledBack);
    expect(await run(reviewArgs, [t, t, t, t + 60_000], undefined, pending)).toMatchObject(rolledBack);
    expect(await run(reviewArgs, [t, t, t, t + 60_000, t + 60_000, t + 60_000], undefined, pending)).toMatchObject(expired);
    expect(await run(reviewArgs, [t, t, t + 1, t], undefined, pending)).toMatchObject({ error: { code: 'conflict' } });
    expect(await run(reviewArgs, [t], failing, pending)).toMatchObject({ error: { code: 'conflict' } });
    const challenge = join(f.directory, 'challenge-for-faults.json');
    value(await f.participant(['receive-review', f.executor, open, challenge]));
    const issued = await loadSeat(f.executor);
    const decision = await f.decision(challenge);
    const currentDecision: V7ApprovalArgs = ['receive-decision', f.executor, decision.destination, no];
    expect(await run(currentDecision, [t, late], undefined, issued)).toMatchObject(rolledBack);
    expect(await run(currentDecision, [t, late, late, late], undefined, issued)).toMatchObject(terminalExpiry);
    expect(await reseat(issued, staticObject(v7Nonce()))).toMatchObject(unstorable);
    expect(await run(currentDecision, [t, t + 1, t], undefined, issued)).toMatchObject({ error: { code: 'conflict' } });
    expect(await run(currentDecision, [t, t, t + 60_000], undefined, issued)).toMatchObject(rolledBack);
    expect(await run(currentDecision, [t, t, t + 60_000, t + 60_000, t + 60_000], undefined, issued)).toMatchObject(expired);
    expect(await run(currentDecision, [t], failing, issued)).toMatchObject({ error: { code: 'conflict' } });
    expect(f.invoke).not.toHaveBeenCalled();
    const cutoff = t + 60_000;
    const afterCutoff = [[[t, t, t, cutoff], rolledBack], [[t, t, t, cutoff, cutoff], expired], [[t, t, t, cutoff, cutoff, cutoff, cutoff], expired],
      [[t, t, t, cutoff, cutoff, cutoff, cutoff, cutoff, cutoff], expired]] as const;
    for (const [times, refusal] of afterCutoff) {
      expect(await run(currentDecision, [...times], undefined, issued)).toMatchObject(refusal);
      await expect(readFile(no)).rejects.toMatchObject({ code: 'ENOENT' });
    }
    let partial = 0;
    const single = await run(currentDecision, [t], (spy) => {
      spy.mockImplementation((...args) => ++partial === 1 ? actualReplace(...args) : saveFail());
    }, issued);
    expect(partial).toBe(1);
    expect(f.invoke).not.toHaveBeenCalled();
    expect(single).toEqual(ok(`receipt=${v7MailRecordSchema.parse(await read(no)).id}`));
    await rm(no);
  }), 25_000);

  it('refuses to show or sign a preview while local authority, the pinned review or its clock is invalid', () => trial(async (f) => {
    const { record } = await f.submit();
    const pin = join(f.owner, 'approval-review.json');
    const doc = join(f.owner, 'owner.json');
    const no = join(f.directory, 'no-owner-output.json');
    const tryOpen = (...times: number[]) => runV7Owner(['review-open', f.owner, record.id, no], vi.fn(), vi.fn(), () => times.shift() ?? f.start);
    expect(await runV7Owner(['review-open', f.agent, record.id, no], vi.fn(), vi.fn(), () => f.start)).not.toBe(0);
    await save(doc, { ...f.ownerDevice, issuer: null });
    expect(await tryOpen()).not.toBe(0);
    await save(doc, { ...f.ownerDevice, staticRecord: null });
    expect(await tryOpen()).not.toBe(0);
    await save(doc, { ...f.ownerDevice, keys: { ...f.ownerDevice.keys, recipient: f.ownerDevice.keys.signing } });
    expect(await tryOpen()).not.toBe(0);
    await save(doc, { ...f.ownerDevice, keys: { ...f.ownerDevice.keys, signing: f.ownerDevice.keys.recipient } });
    expect(await tryOpen()).not.toBe(0);
    await save(doc, f.ownerDevice);
    await save(pin, { invalid: true });
    expect(await tryOpen()).not.toBe(0);
    await rm(pin);
    expect(await tryOpen(f.start, f.start - 1)).not.toBe(0);
    expect(await tryOpen(f.start, Number.NaN)).toBe(EXIT_CODE_BY_ERROR_CODE.credential_expired);
    const challenge = await f.open(record);
    value(challenge.result);
    const offer = v7MailRecordSchema.parse(await read(challenge.output));
    const oldPin = v7OwnerReviewPinSchema.parse(await read(pin));
    const legacyPin = { ...oldPin };
    delete legacyPin.decision;
    await save(pin, legacyPin);
    expect((await f.review('review', f.owner, challenge.output)).code).not.toBe(0);
    await save(pin, oldPin);
    expect(await runV7Owner(['review', f.owner, challenge.output], vi.fn(), vi.fn(), () => f.start - 1)).not.toBe(0);
    const freshOpen = join(f.directory, 'new-review-open.json');
    expect((await f.review('review-open', f.owner, record.id, freshOpen)).code).toBe(0);
    expect((await f.review('review', f.owner, challenge.output)).code).not.toBe(0);
    expect(await f.participant(['receive-review', f.executor, freshOpen, no])).toMatchObject({ error: { code: 'approval_invalid' } });
    await save(pin, oldPin);
    expect((await f.review('review', f.owner, challenge.output)).code).toBe(0);
    const shifts = [f.start, f.start, f.start + 60_000];
    expect(await runV7Owner(['review-decide', f.owner, challenge.output, offer.id, 'approve', no], vi.fn(), vi.fn(), () => shifts.shift() ?? f.start)).not.toBe(0);
    f.setTime(60_000);
    expect((await f.review('review', f.owner, challenge.output)).code).not.toBe(0);
    expect(await tryOpen(f.start + 60_000, f.start + 120_000)).not.toBe(0);
    expect(await tryOpen(f.trust.deadline)).not.toBe(0);
    expect(await tryOpen(f.start)).toBe(EXIT_CODE_BY_ERROR_CODE.credential_expired);
    expect(f.invoke).not.toHaveBeenCalled();
    await expect(readFile(no)).rejects.toMatchObject({ code: 'ENOENT' });
  }), 25_000);

  it('retains the authenticated decision when planner snapshots are edited before a floor CAS', () => trial(async (f) => {
    const { record } = await f.submit();
    const { path } = await finishDenied(f, record, 'unchanged-seat-decision');
    const receipt = await readFile(path);
    const before = await readSeat(f.executor);
    const floor = before.body.clockFloor;
    const changeView = (view: typeof before.body.state) => {
      if (view.phase !== 'executor' || !view.journal?.decision) throw new Error('Missing fixture decision');
      view.journal.decision.recordDigest = 'A'.repeat(43);
      const entry = view.outbox.find(({ decisionId }) => decisionId === view.journal?.decision?.id);
      if (!entry) throw new Error('Missing fixture receipt');
      entry.decisionDigest = view.journal.decision.recordDigest;
    };
    value(await withSeat(f.executor, () => floor + 1, async (seat) => {
      changeView(seat.current().record.body.state);
      seat.sample();
      return seat.commitObservation();
    }));
    const after = value(await withSeat(f.executor, () => floor + 1, (seat) => Promise.resolve(ok(seat.current().record))));
    expect(after.body.clockFloor).toBe(floor + 1);
    expect(after.body.state).toEqual(before.body.state);
    expect(await readFile(path)).toEqual(receipt);
  }), 25_000);

  it('keeps one unresolved intent, permits exact re-export and verifies the original signed receipt', () => trial(async (f) => {
    const first = await f.submit();
    const path = join(f.directory, 'intent.json');
    const bytes = await readFile(path);
    const next = join(f.directory, 'new-intent.json');
    const input = join(f.directory, 'input.json');
    expect(await f.participant(['intent', f.agent, input, next])).toMatchObject({ error: { code: 'conflict' } });
    await expect(readFile(next)).rejects.toMatchObject({ code: 'ENOENT' });
    await rm(path);
    expect(value(await f.participant(['intent', f.agent, input, path]))).toBe(`intent=${first.record.id}`);
    expect(await readFile(path)).toEqual(bytes);
    await save(path, { occupied: true });
    expect(await f.participant(['intent', f.agent, input, path])).toMatchObject({ error: { code: 'conflict' } });
    expect(await read(path)).toEqual({ occupied: true });
    await writeFile(path, bytes);
    await save(input, { format: 7, purpose: 'another operation' });
    expect(await f.participant(['intent', f.agent, input, path])).toMatchObject({ error: { code: 'conflict' } });
    expect(await readFile(path)).toEqual(bytes);
    expect(await settledAgent(f.agent)).toMatchObject({ active: { mail: { id: first.record.id } } });
    const challenge = await f.open(first.record);
    value(challenge.result);
    const choice = await f.decision(challenge.output);
    const receipt = join(f.directory, 'kept-receipt');
    value(await f.participant(['receive-decision', f.executor, choice.destination, receipt]));
    expect(await f.receipt(receipt)).toBe('receipt=ok');
    expect(JSON.parse(value(await f.participant(['receipt-status', f.agent])))).toMatchObject({ lastSigned: {
      intentId: first.record.id, outcome: { status: 'ok' },
    } });
    expect(await f.participant(['intent', f.agent, input, path])).toMatchObject({ error: { code: 'conflict' } });
    expect(await readFile(path)).toEqual(bytes);
    expect(value(await f.participant(['intent', f.agent, input, next]))).not.toBe(`intent=${first.record.id}`);
  }), 25_000);

  it.each(['occupied', 'published'] as const)('keeps the prepared slot if the %s export cannot be settled', (stage) => trial(async (f) => {
    const path = join(f.directory, 'prepared-export');
    const input = join(f.directory, 'input.json');
    const authority = seatPath(f.agent);
    if (stage === 'occupied') await save(path, { occupied: true });
    expect(await f.participant(['intent', f.agent, input, authority])).toMatchObject({ error: { code: 'validation' } });
    const original = localFiles.replaceV7Bytes;
    const store = vi.spyOn(localFiles, 'replaceV7Bytes').mockImplementation((...args) => {
      const { state } = v7SeatSchema.parse(JSON.parse(Buffer.from(args[2]).toString())).body;
      if (state.phase === 'agent' && changesSeatState(args[0], args[1], args[2])) return Promise.resolve(err(conflict('injected settlement conflict')));
      return original(...args);
    });
    try {
      expect(await f.participant(['intent', f.agent, input, path])).toMatchObject({ error: { code: 'conflict', message: 'injected settlement conflict' } });
    } finally { store.mockRestore(); }
    const prepared = await readAgent(f.agent);
    if (prepared.phase !== 'agent-export') throw new Error('Missing prepared export');
    if (stage === 'occupied') {
      expect(await read(path)).toEqual({ occupied: true });
      await rename(path, join(f.directory, 'preserved-output'));
    } else expect(await read(path)).toEqual(prepared.target.export.mail);
    const now = f.start - 1;
    expect(await runV7Participant(['resume-intent', f.agent, path], () => now)).toMatchObject({ error: { code: 'conflict' } });
    expect(value(await f.participant(['resume-intent', f.agent, path]))).toBe(`intent=${prepared.target.export.mail.id}`);
    expect(await read(path)).toEqual(prepared.target.export.mail);
    expect(await readAgent(f.agent)).toMatchObject({ phase: 'agent', active: prepared.target.export });
  }), 25_000);

  it.each(['replaced', 'removed', 'unchanged'] as const)('confirms an existing resume export only while it remains %s', (change) => trial(async (f) => {
    const path = join(f.directory, 'resume-with-existing-output');
    const crashed = new Error('Synthetic stop after publishing the intent');
    const crash = stopAfterExport(crashed);
    await expect(runV7Participant(['intent', f.agent, join(f.directory, 'input.json'), path], () => f.start)).rejects.toBe(crashed);
    crash.mockRestore();
    const prepared = await readAgent(f.agent);
    if (prepared.phase !== 'agent-export') throw new Error('Missing prepared export');
    const actual = await vi.importActual<{ open: typeof open }>('node:fs/promises');
    let syncs = 0;
    const hook = vi.mocked(open).mockImplementation(async (name, flags, mode) => {
      const handle = await actual.open(name, flags, mode);
      if (name === path) {
        const sync = handle.sync.bind(handle);
        vi.spyOn(handle, 'sync').mockImplementation(async () => {
          await sync();
          syncs++;
          if (change !== 'unchanged') {
            await rename(path, `${path}.saved`);
            if (change === 'replaced') await writeFile(path, await readFile(`${path}.saved`), { mode: 0o600 });
          }
        });
      }
      return handle;
    });
    try {
      const resumed = await f.participant(['resume-intent', f.agent, path]);
      if (change === 'unchanged') {
        expect(value(resumed)).toBe(`intent=${prepared.target.export.mail.id}`);
        expect(await readAgent(f.agent)).toMatchObject({ phase: 'agent', active: prepared.target.export });
      } else {
        expect(resumed).toMatchObject({ error: { code: 'conflict' } });
        expect(await readAgent(f.agent)).toEqual(prepared);
      }
      expect(syncs).toBe(1);
    } finally { hook.mockRestore(); }
  }), 25_000);

  it.each(['missing', 'unchanged'] as const)('checks a newly linked intent after directory sync: %s', (file) => trial(async (f) => {
    const output = join(f.directory, 'fresh-output');
    const hook = await atOutputSync(output, async () => {
      if (file === 'missing') await rm(output);
    });
    const out = vi.fn();
    try {
      const code = await runCommand(['intent', f.agent, join(f.directory, 'input.json'), output], out, vi.fn(), () => f.start);
      if (file === 'missing') {
        expect(code).toBe(EXIT_CODE_BY_ERROR_CODE.conflict);
        expect(out).not.toHaveBeenCalled();
        expect(await readAgent(f.agent)).toMatchObject({ phase: 'agent-export' });
      } else {
        expect(code).toBe(0);
        const state = await settledAgent(f.agent);
        expect(await read(output)).toEqual(state.active?.mail);
        expect(out).toHaveBeenCalledExactlyOnceWith(`intent=${state.active?.mail.id}\n`);
      }
    } finally { hook(); }
  }), 25_000);

  it.each(['before activation', 'before result', 'unchanged'] as const)('rechecks an existing export %s', (boundary) => trial(async (f) => {
    const output = join(f.directory, 'existing-output');
    const failure = new Error('Synthetic stop after linking the intent');
    const interrupted = stopAfterExport(failure);
    try {
      await expect(runV7Participant(['intent', f.agent, join(f.directory, 'input.json'), output], () => f.start)).rejects.toBe(failure);
    } finally { interrupted.mockRestore(); }
    const prepared = await readAgent(f.agent);
    if (prepared.phase !== 'agent-export') throw new Error('Missing prepared intent');
    const replace = localFiles.replaceV7Bytes;
    const hook = vi.spyOn(localFiles, 'replaceV7Bytes').mockImplementation(async (directory, name, bytes, compare, admit, gate) => {
      const body = v7SeatSchema.parse(JSON.parse(Buffer.from(bytes).toString('utf8'))).body;
      if (directory !== f.agent || body.state.phase !== 'agent' || !body.state.active) return replace(directory, name, bytes, compare, admit, gate);
      const saved = await replace(directory, name, bytes, async () => {
        const compared = await compare();
        if (compared.ok && boundary === 'before activation') await rm(output);
        return compared;
      }, admit, gate);
      if (saved.ok && boundary === 'before result') await rm(output);
      return saved;
    });
    const out = vi.fn();
    try {
      const code = await runCommand(['resume-intent', f.agent, output], out, vi.fn(), () => f.start);
      expect(code).toBe(boundary === 'unchanged' ? 0 : EXIT_CODE_BY_ERROR_CODE.conflict);
      if (boundary === 'before activation') expect(await readAgent(f.agent)).toEqual(prepared);
      else expect(await readAgent(f.agent)).toMatchObject({ phase: 'agent', active: prepared.target.export });
      if (boundary === 'unchanged') {
        expect(out).toHaveBeenCalledExactlyOnceWith(`intent=${prepared.target.export.mail.id}\n`);
        expect(await read(output)).toEqual(prepared.target.export.mail);
      } else expect(out).not.toHaveBeenCalled();
    } finally { hook.mockRestore(); }
  }), 25_000);

  it('persists expiry while refusing an additional intent under an expired executor lease', () => trial(async (f) => {
    const { destination } = await f.submit();
    const before = await readSeat(f.executor);
    f.setTime(f.trust.deadline - f.start);
    expect(await f.participant(['receive-intent', f.executor, destination])).toMatchObject({ error: { code: 'credential_expired' } });
    const after = await readSeat(f.executor);
    expect(after.body.clockFloor).toBe(f.trust.deadline);
    expect(after.body.state).toEqual(before.body.state);
    expect(f.invoke).not.toHaveBeenCalled();
  }), 25_000);

  it('does not publish an intent if its lease expires during preparation', () => trial(async (f) => {
    const output = join(f.directory, 'expired-intent');
    const args = ['intent', f.agent, join(f.directory, 'input.json'), output] as const;
    const sample = (times: number[]) => () => times.shift() ?? f.trust.deadline;
    const initial = await readSeat(f.agent);
    const rollback = vi.fn(() => f.start - 1).mockReturnValueOnce(f.start);
    expect(await runV7Participant([...args], rollback)).toMatchObject({ error: { code: 'conflict' } });
    const before = await readSeat(f.agent);
    expect(before.body).toMatchObject({ state: initial.body.state, clockFloor: f.start });
    const store = vi.spyOn(localFiles, 'replaceV7Bytes').mockResolvedValueOnce(err(conflict('injected observation conflict')));
    try {
      expect(await runV7Participant([...args], sample([f.start, f.start, f.trust.deadline])))
        .toMatchObject({ error: { code: 'conflict' } });
    } finally { store.mockRestore(); }
    expect(await readSeat(f.agent)).toEqual(before);
    const response = await runV7Participant([...args], sample([f.start, f.start, f.trust.deadline]));
    expect(response).toMatchObject({ error: { code: 'credential_expired' } });
    expect((await readSeat(f.agent)).body).toMatchObject({ clockFloor: f.trust.deadline, state: { phase: 'agent', active: null } });
    expect(await runV7Participant([...args], () => f.trust.deadline)).toMatchObject({ error: { code: 'credential_expired' } });
    await expect(readFile(output)).rejects.toMatchObject({ code: 'ENOENT' });
  }), 25_000);

  it('keeps the prepared export when its recovery cutoff arrives at activation rename', () => trial(async (f) => {
    const output = join(f.directory, 'unactivated-intent.json');
    const input = join(f.directory, 'input.json');
    const deadline = v7ReceiptRecoveryDeadline(Math.min(f.trust.deadline, f.start + v7IntentMs));
    let now = f.start;
    const original = localFiles.replaceV7Bytes;
    const store = vi.spyOn(localFiles, 'replaceV7Bytes').mockImplementation((directory, name, bytes, compare, admit, gate) =>
      original(directory, name, bytes, async () => {
        const checked = await compare();
        if (checked.ok && directory === f.agent) {
          const { state } = v7SeatSchema.parse(JSON.parse(Buffer.from(bytes).toString('utf8'))).body;
          if (state.phase === 'agent' && state.active) {
            expect(await read(output)).toEqual(state.active.mail);
            now = deadline;
          }
        }
        return checked;
      }, admit, gate));
    const out = vi.fn();
    try {
      expect(await runCommand(['intent', f.agent, input, output], out, vi.fn(), () => now))
        .toBe(EXIT_CODE_BY_ERROR_CODE.credential_expired);
    } finally { store.mockRestore(); }
    expect(out).not.toHaveBeenCalled();
    const saved = await readSeat(f.agent);
    expect(saved.body.clockFloor).toBeGreaterThanOrEqual(deadline);
    const { state } = saved.body;
    if (state.phase !== 'agent-export') throw new Error('Pending export was not retained');
    const bytes = await readFile(output);
    expect(bytes.equals(v7CanonicalBytes(state.target.export.mail))).toBe(true);
    const trace = join(f.directory, 'activation-resume.trace');
    expect(await runTracedExecutor(trace, ['resume-intent', f.agent, output], { now: f.start }))
      .toEqual({ code: EXIT_CODE_BY_ERROR_CODE.conflict, stdout: '' });
    expect(await readTrace(trace)).toEqual([]);
    expect(await readFile(output)).toEqual(bytes);
    expect(await readSeat(f.agent)).toEqual(saved);
  }), 25_000);

  it.each([['intent', 'deadline'], ['resume-intent', 'deadline'], ['intent', 'rollback']] as const)('%s does not link its export when the clock hits a %s while the file is prepared', (command, boundary) => trial(async (f) => {
    const output = join(f.directory, `deadline-${command}.json`);
    const input = join(f.directory, 'input.json');
    if (command === 'resume-intent') {
      value(await f.participant(['intent', f.agent, input, output]));
      await rename(output, join(f.directory, 'removed-export.json'));
    }
    const preparedAt = command === 'intent' ? f.start : f.start + 1;
    const deadline = Math.min(f.trust.deadline, f.start + v7IntentMs);
    const publish = localFiles.publishV7Bytes;
    let now = preparedAt;
    const during = vi.spyOn(localFiles, 'publishV7Bytes').mockImplementation(async (...args) => {
      if (args[0] === output) now = boundary === 'deadline' ? deadline : preparedAt - 1;
      return publish(...args);
    });
    const out = vi.fn();
    const stderr = vi.fn();
    try {
      const args = command === 'intent' ? ['intent', f.agent, input, output] : ['resume-intent', f.agent, output];
      expect(await runCommand(args, out, stderr, () => now))
        .toBe(EXIT_CODE_BY_ERROR_CODE[boundary === 'deadline' ? 'credential_expired' : 'conflict']);
    } finally { during.mockRestore(); }
    expect(out).not.toHaveBeenCalled();
    await expect(readFile(output)).rejects.toMatchObject({ code: 'ENOENT' });
    const seat = await readSeat(f.agent);
    expect(seat.body.clockFloor).toBe(boundary === 'deadline' ? deadline : preparedAt);
    const { state } = seat.body;
    const slot = state.phase === 'agent-export' ? state.target.export : state.phase === 'agent' ? state.active : null;
    if (!slot) throw new Error('Expired export lost its slot');
    expect(slot.intent.expiresAt).toBe(deadline);
    const lost = join(f.directory, 'unlinked-intent.json');
    await save(lost, slot.mail);
    const item = await f.transfer('intents', 'agent', 'executor', lost);
    value(await f.participant(['receive-intent', f.executor, item.destination]));
    await item.ack();
    const { path } = await finishDenied(f, slot.mail, 'unlinked-intent-receipt');
    f.setTime(deadline - f.start);
    expect(await f.receipt(path)).toBe('receipt=denied');
    expect(await settledAgent(f.agent)).toMatchObject({ active: null, lastSigned: { intentId: slot.mail.id } });
    await expect(readFile(output)).rejects.toMatchObject({ code: 'ENOENT' });
  }), 25_000);

  it.each(['intent', 'receipt'] as const)('issues the %s link in the continuation of its last clock check', (kind) => trial(async (f) => {
    const output = join(f.directory, `linked-${kind}.json`);
    const target = async () => {
      if (kind === 'intent') {
        return { args: ['intent', f.agent, join(f.directory, 'input.json'), output], deadline: Math.min(f.trust.deadline, f.start + v7IntentMs) };
      }
      const { record } = await f.submit();
      const challenge = await f.open(record);
      value(challenge.result);
      const decision = await f.decision(challenge.output, 'deny');
      const expiresAt = (await readHead(f.executor)).approvalJournal?.expiresAt;
      if (expiresAt === undefined) throw new Error('Missing fixture journal');
      return { args: ['receive-decision', f.executor, decision.destination, output], deadline: v7ReceiptRecoveryDeadline(expiresAt) };
    };
    const { args, deadline } = await target();
    let now = f.start;
    let samples = 0;
    const publish = localFiles.publishV7Bytes;
    const during = vi.spyOn(localFiles, 'publishV7Bytes').mockImplementation((...params) => {
      if (params[0] === output) samples = 1;
      return publish(...params);
    });
    const { link: realLink } = await vi.importActual<{ link: typeof link }>('node:fs/promises');
    const linkedAt: number[] = [];
    vi.mocked(link).mockImplementation((existing, created) => {
      if (created === output) linkedAt.push(now);
      return realLink(existing, created);
    });
    const clock = () => {
      if (samples && ++samples === 3) queueMicrotask(() => { now = deadline; });
      return now;
    };
    try {
      await runCommand(args, vi.fn(), vi.fn(), clock);
    } finally {
      during.mockRestore();
      vi.mocked(link).mockReset();
    }
    expect(samples).toBeGreaterThanOrEqual(3);
    expect(linkedAt).toEqual([f.start]);
  }), 25_000);

  it('only retires an expired slot when resume names its pinned destination', () => trial(async (f) => {
    await f.submit();
    const { active } = await settledAgent(f.agent);
    if (!active) throw new Error('Missing fixture order');
    const bytes = await readFile(seatPath(f.agent));
    const pin = (await v7DeviceTool('checkpoint', f.agent)).stdout;
    const exported = await readFile(active.path);
    const cutoff = v7ReceiptRecoveryDeadline(active.intent.expiresAt);
    const other = join(f.directory, 'other-pinned-destination');
    const resume = (output: string) => runV7Process(process.execPath,
      ['--import', `data:text/javascript,Date.now=()=>${cutoff}`, join(repoRoot, 'apps/executor/src/main.ts'),
        'resume-intent', f.agent, output], { timeout: 8000 });
    const refused = { code: EXIT_CODE_BY_ERROR_CODE.conflict, stdout: '' };
    await expect(resume(other)).rejects.toMatchObject(refused);
    expect((await readFile(seatPath(f.agent))).equals(bytes)).toBe(true);
    expect((await v7DeviceTool('checkpoint', f.agent)).stdout).toBe(pin);
    await expect(readFile(other)).rejects.toMatchObject({ code: 'ENOENT' });
    expect(await readFile(active.path)).toEqual(exported);
    await expect(resume(active.path)).rejects.toMatchObject(refused);
    expect((await readSeat(f.agent)).body).toMatchObject({ clockFloor: cutoff, state: { active: null, lastSigned: null } });
    expect((await v7DeviceTool('checkpoint', f.agent)).stdout).not.toBe(pin);
    expect(await readFile(active.path)).toEqual(exported);
  }), 25_000);

  it('keeps the active intent if retirement cannot commit, then retires it at its original cutoff', () => trial(async (f) => {
    await f.submit();
    const original = await readSeat(f.agent);
    const { active } = await settledAgent(f.agent);
    if (!active) throw new Error('Missing fixture order');
    const path = active.path;
    await rename(path, join(f.directory, 'old-expired-intent'));
    const cutoff = v7ReceiptRecoveryDeadline(active.intent.expiresAt);
    f.setTime(cutoff - f.start);
    const store = vi.spyOn(localFiles, 'replaceV7Bytes').mockResolvedValueOnce(err(conflict('injected state conflict')));
    try {
      expect(await f.participant(['resume-intent', f.agent, path])).toMatchObject({ error: { code: 'conflict', message: 'injected state conflict' } });
    } finally { store.mockRestore(); }
    expect(await readSeat(f.agent)).toEqual(original);
    expect(await f.participant(['resume-intent', f.agent, path])).toMatchObject({ error: { code: 'conflict' } });
    expect((await readSeat(f.agent)).body).toMatchObject({ clockFloor: cutoff, state: { active: null, lastSigned: null } });
    const retired = await readSeat(f.agent);
    expect(await f.participant(['resume-intent', f.agent, path])).toMatchObject({ error: { code: 'conflict' } });
    expect(await readSeat(f.agent)).toEqual(retired);
    await expect(readFile(path)).rejects.toMatchObject({ code: 'ENOENT' });
  }), 25_000);

  it('retires the unresolved slot at the receipt deadline without inventing an outcome', () => trial(async (f) => {
    const first = await f.submit();
    const retireAt = v7ReceiptRecoveryDeadline(f.trust.deadline);
    const next = join(f.directory, 'after-retirement.json');
    const submit = () => f.participant(['intent', f.agent, join(f.directory, 'input.json'), next]);
    f.setTime(retireAt - f.start - 1);
    await f.renew(f.agent);
    expect(await f.participant(['intent', f.agent, join(f.directory, 'input.json'), join(f.directory, 'intent.json')]))
      .toMatchObject({ error: { code: 'credential_expired' } });
    expect(await submit()).toMatchObject({ error: { code: 'conflict' } });
    f.setTime(retireAt - f.start);
    expect(value(await submit())).not.toBe(`intent=${first.record.id}`);
    expect(value(await f.participant(['receipt-status', f.agent]))).toBe('{"executorConnectivity":"unknown","lastSigned":null}');
    expect(f.invoke).not.toHaveBeenCalled();
  }), 25_000);

  it.each(['same path', 'occupied path'] as const)('recovers the published intent after an interrupted export: %s', (recovery) => trial(async (f) => {
    const input = join(f.directory, 'input.json');
    const path = join(f.directory, 'restart-intent');
    const at = Date.now();
    const crash = stopAfterExport(new Error('simulated stop'));
    await expect(runV7Participant(['intent', f.agent, input, path], () => at)).rejects.toThrow('simulated stop');
    crash.mockRestore();
    const published = await readFile(path);
    const next = v7MailRecordSchema.parse(await read(path));
    expect(await readAgent(f.agent)).toMatchObject({ phase: 'agent-export', target: { export: { mail: next } } });
    const other = join(f.directory, 'different-intent');
    const moved = join(f.directory, 'transferred-intent');
    f.setTime(Date.now() - f.start);
    if (recovery === 'occupied path') {
      await rename(path, moved);
      await save(path, { occupied: true });
      expect(await f.participant(['intent', f.agent, input, path])).toMatchObject({ error: { code: 'conflict' } });
      expect(await f.participant(['intent', f.agent, input, other])).toMatchObject({ error: { code: 'conflict' } });
      await expect(readFile(other)).rejects.toMatchObject({ code: 'ENOENT' });
      expect(await read(path)).toEqual({ occupied: true });
      expect(await readAgent(f.agent)).toMatchObject({ phase: 'agent-export', target: { export: { mail: next } } });
      expect(await readFile(moved)).toEqual(published);
    } else {
      expect((await stoppedClockDeviceTool('intent', f.agent, input, path)).stdout.trim()).toBe(`intent=${next.id}`);
      expect(await readFile(path)).toEqual(published);
      expect(await readAgent(f.agent)).toMatchObject({ phase: 'agent', active: { mail: { id: next.id } } });
    }
    f.setTime(Date.now() - f.start);
    expect(value(await f.participant(['receive-intent', f.executor, recovery === 'occupied path' ? moved : path]))).toBe(`pending=${next.id}`);
    const retry = await f.open(next);
    const decision = await f.decision(retry.output, 'deny');
    const receipt = join(f.directory, 'first-denial');
    value(await f.participant(['receive-decision', f.executor, decision.destination, receipt]));
    expect(await f.receipt(receipt)).toBe('receipt=denied');
    expect(await readAgent(f.agent)).toMatchObject({ phase: 'agent', active: null, lastSigned: { intentId: next.id, outcome: { status: 'denied' } } });
    if (recovery === 'occupied path') expect(await read(path)).toEqual({ occupied: true });
    const later = join(f.directory, 'again-after-stop');
    const time = Date.now();
    const laterCrash = stopAfterExport(new Error('simulated stop'));
    await expect(runV7Participant(['intent', f.agent, input, later], () => time)).rejects.toThrow('simulated stop');
    laterCrash.mockRestore();
    const publishedLater = v7MailRecordSchema.parse(await read(later));
    if (recovery === 'same path') {
      const resumed = await runV7Participant(['intent', f.agent, input, later], () => time);
      expect(value(resumed)).toBe(`intent=${publishedLater.id}`);
    } else {
      const prepared = await readAgent(f.agent);
      if (prepared.phase !== 'agent-export') throw new Error('Missing staged intent');
      const pending = prepared.target.export;
      const submit = (output: string) => f.participant(['intent', f.agent, input, output]);
      const retiredAt = v7ReceiptRecoveryDeadline(pending.intent.expiresAt);
      f.setTime(pending.intent.expiresAt - f.start);
      await f.renew(f.agent);
      expect(await submit(later)).toMatchObject({ error: { code: 'credential_expired' } });
      f.setTime(retiredAt - f.start - 1);
      expect(await submit(other)).toMatchObject({ error: { code: 'conflict' } });
      f.setTime(retiredAt - f.start);
      await f.renew(f.agent);
      expect(value(await submit(other))).not.toBe(`intent=${publishedLater.id}`);
      expect(await read(later)).toEqual(publishedLater);
      expect(await settledAgent(f.agent)).toMatchObject({ lastSigned: { intentId: next.id } });
    }
  }), 25_000);

  it.each(['intent', 'resume-intent'] as const)('re-exports only the active intent via %s and refuses a second order', (command) => trial(async (f) => {
    const { destination } = await f.submit();
    const { active } = await settledAgent(f.agent);
    if (!active) throw new Error('Missing active order');
    const statusPath = seatPath(f.agent);
    const before = await readFile(statusPath);
    const bytes = await readFile(active.path);
    const other = join(f.directory, 'other-intent.json');
    const input = join(f.directory, 'input.json');
    const reexport = (output: string) => command === 'intent' ? f.participant(['intent', f.agent, input, output]) :
      f.participant(['resume-intent', f.agent, output]);
    await rename(active.path, join(f.directory, 'original-active-intent'));
    expect(await reexport(other)).toMatchObject({ error: { code: 'conflict' } });
    if (command === 'intent') {
      const original = await read(input);
      await save(input, { format: 7, purpose: 'different input' });
      expect(await reexport(active.path)).toMatchObject({ error: { code: 'conflict' } });
      await save(input, original);
    } else await rename(input, join(f.directory, 'original-input'));
    expect(value(await reexport(active.path))).toBe(`intent=${active.mail.id}`);
    expect(await readFile(active.path)).toEqual(bytes);
    expect(await readFile(active.path)).toEqual(await readFile(destination));
    await rename(active.path, join(f.directory, 'reexported-active-intent'));
    const occupied = { occupied: true };
    await save(active.path, occupied);
    expect(await reexport(active.path)).toMatchObject({ error: { code: 'conflict' } });
    expect(await read(active.path)).toEqual(occupied);
    expect(await readFile(statusPath)).toEqual(before);
  }), 25_000);

  it('ACKs B before a redelivered A without restoring A or displacing the last verified result', () => trial(async (f) => {
    const first = await f.submit();
    const { active } = await settledAgent(f.agent);
    if (!active) throw new Error('Missing A');
    const { path: a } = await finishDenied(f, first.record, 'first-receipt');
    const secondPath = join(f.directory, 'next-intent');
    expect(await f.participant(['intent', f.agent, join(f.directory, 'input.json'), secondPath])).toMatchObject({ error: { code: 'conflict' } });
    expect(await f.receipt(a)).toBe('receipt=denied');
    f.setTime(1);
    await f.renew(f.executor, f.agent);
    const second = await f.submit(secondPath);
    const { path: b } = await finishDenied(f, second.record, 'second-receipt');
    const { active: next } = await settledAgent(f.agent);
    if (!next) throw new Error('Missing B');
    const old = v7MailRecordSchema.parse(await read(a));
    const fresh = v7MailRecordSchema.parse(await read(b));
    const sender = f.mailbox('executor');
    const receiver = f.mailbox('agent');
    f.setTime(v7MailboxLimits.ttlMs + 1);
    expect(value(await sender.send('receipts', receiptDispatch(fresh, v7ReceiptRecoveryDeadline(next.intent.expiresAt)))).status).toBe('queued');
    expect(value(await sender.send('receipts', receiptDispatch(old, v7ReceiptRecoveryDeadline(active.intent.expiresAt)))).status).toBe('queued');
    for (const [wanted, result] of [[fresh, 'denied'], [old, 'duplicate']] as const) {
      const polled = value(await receiver.poll('receipts'));
      if (polled.delivery === null) throw new Error('Missing queued receipt');
      expect(polled.record).toEqual(wanted);
      const path = join(f.directory, `incoming-${wanted.id}.json`);
      await save(path, polled.record);
      expect(value(await f.participant(['receive-receipt', f.agent, path]))).toBe(`receipt=${result}`);
      expect(value(await receiver.ack('receipts', wanted.id, polled.delivery)).status).toBe('acked');
      expect(await readAgent(f.agent)).toMatchObject({ phase: 'agent', active: null, lastSigned: { intentId: second.record.id } });
    }
    expect((await settledAgent(f.agent)).received).toHaveLength(2);
    expect(value(await receiver.poll('receipts')).record).toBeNull();
    expect(f.invoke).not.toHaveBeenCalled();
  }, true), 25_000);

  it.each(['ID-only active', 'authority-less pending', 'digest-less export', 'wrong version'] as const)(
    'refuses a pre-release approval pin (%s) instead of recovering it', (shape) => trial(async (f) => {
      const { record } = await f.submit();
      const statusPath = seatPath(f.agent);
      const current = await readSeat(f.agent);
      const exported = (await settledAgent(f.agent)).active;
      if (!exported) throw new Error('Missing fixture pin');
      const { job, digest, issuedAt, expiresAt } = exported.intent;
      const { path, mail, intent } = exported;
      const staged = { ...exported, mail: { ...mail, id: v7Nonce() } };
      const changed = (active: unknown) => ({ ...current, body: { ...current.body, state: { ...current.body.state, active } } });
      const invalid = {
        'ID-only active': changed(record.id),
        'authority-less pending': changed({ ...staged, intent: { job, digest, issuedAt, expiresAt } }),
        'digest-less export': changed({ path, mail, intent }),
        'wrong version': { ...current, format: 8 },
      }[shape];
      await save(statusPath, invalid);
      const before = await readFile(statusPath);
      const output = join(f.directory, 'intent.json');
      await rename(output, join(f.directory, 'original-intent'));
      const failure = { error: { code: 'approval_invalid', message: 'Invalid local v7 approval state; re-enroll with fresh state' } };
      expect(await f.participant(['resume-intent', f.agent, output])).toMatchObject(failure);
      expect(await f.participant(['intent', f.agent, join(f.directory, 'input.json'), output])).toMatchObject(failure);
      expect(await readFile(statusPath)).toEqual(before);
      await expect(readFile(output)).rejects.toMatchObject({ code: 'ENOENT' });
    }), 25_000);

  it('refuses a prior journal version before an executor approval command runs', () => trial(async (f) => {
    await f.submit();
    const headPath = seatPath(f.executor);
    const seat = await readSeat(f.executor);
    if (seat.body.state.phase !== 'executor') throw new Error('Missing executor journal');
    await save(headPath, { ...seat, body: { ...seat.body, state: { ...seat.body.state, journal: { ...seat.body.state.journal, format: 7 } } } });
    const before = await readFile(headPath);
    expect(await f.participant(['receipt-outbox', f.executor, join(f.directory, 'outbox')])).toMatchObject({ error: {
      code: 'approval_invalid', message: 'Invalid local v7 approval state; re-enroll with fresh state',
    } });
    expect(await readFile(headPath)).toEqual(before);
  }), 25_000);

  it('updates signed status only for the chosen intent and does not accept conflicting or future receipts', () => trial(async (f) => {
    const { record } = await f.submit();
    const { trust, start } = f;
    const { tenant } = trust.coordinates;
    const executor = await deviceView(f.executor);
    const signer = v7PrivateKey(tenant, 'executor-signing', executor.keys.signing, trust.executor.signing);
    const audience = v7PublicKey(tenant, 'agent-reply', trust.agent.recipient);
    if (!signer || !audience) throw new Error('Missing fixture authority');
    const delivery = join(f.directory, 'receipt-delivery.json');
    const pin = (await settledAgent(f.agent)).active?.intent;
    if (!pin) throw new Error('Missing fixture intent pin');
    const template: V7ApprovalReceipt = { ...trust.request, job: pin.job, intentId: record.id, intentDigest: pin.digest,
      decisionId: v7Nonce(), sequence: 1, previous: null, signedAt: start, outcome: { status: 'ok', projection: { status: 'healthy', count: 1 } } };
    const custody = async (changed: Partial<V7ApprovalReceipt> = {}, clocks?: number[]) => {
      await save(delivery, await sealV7Approval('receipt', tenant, { ...template, ...changed }, signer, audience));
      if (!clocks) return f.participant(['receive-receipt', f.agent, delivery]);
      return runV7Participant(['receive-receipt', f.agent, delivery], () => clocks.shift() ?? start);
    };
    for (const changed of [{ intentId: v7Nonce() }, { reply: v7Nonce() }, { intentDigest: v7Nonce() }, { job: v7Nonce() }, { signedAt: trust.grant.body.header.issuedAt - 1 }]) {
      expect(await custody(changed)).toMatchObject({ error: { code: 'approval_invalid' } });
    }
    const held = await readSeat(f.agent);
    expect(await custody({ signedAt: start + 1 }, [start, start, start])).toMatchObject({ error: { code: 'conflict' } });
    expect((await readSeat(f.agent)).body).toMatchObject({ state: held.body.state, clockFloor: start });
    expect(await custody({ signedAt: trust.deadline }, [trust.deadline, trust.deadline])).toMatchObject({ error: { code: 'approval_invalid' } });
    expect(await custody({}, [start, start, start - 1])).toMatchObject({ error: { code: 'conflict' } });
    const statusPath = seatPath(f.agent);
    const current = await readSeat(f.agent);
    await save(statusPath, { ...current, body: { ...current.body, state: { ...current.body.state, active: null } } });
    expect(await custody()).toMatchObject(blockedSeat);
    await save(statusPath, current);
    expect(await custody()).toMatchObject({ ok: true });
    const exact = join(f.directory, 'verified-receipt');
    await save(exact, await read(delivery));
    expect(await custody({ outcome: { status: 'denied' } })).toMatchObject({ error: { code: 'approval_invalid' } });
    const status = value(await f.participant(['receipt-status', f.agent]));
    expect(status).toContain('"status":"ok","projection":{"status":"healthy","count":1}');
    expect(value(await f.participant(['receive-receipt', f.agent, exact]))).toBe('receipt=duplicate');
    expect(f.invoke).not.toHaveBeenCalled();
  }), 25_000);

  it.each(['first', 'first then rollback', 'last', 'rollback before cutoff'] as const)('persists an authenticated receipt refusal on the %s clock sample', (boundary) => trial(async (f) => {
    const { record } = await f.submit();
    const { path } = await finishDenied(f, record, 'expired-receipt');
    const active = (await settledAgent(f.agent)).active;
    if (!active) throw new Error('Missing fixture order');
    const cutoff = v7ReceiptRecoveryDeadline(active.intent.expiresAt);
    const executor = await deviceView(f.executor);
    const { tenant } = f.trust.coordinates;
    const signer = v7PrivateKey(tenant, 'executor-signing', executor.keys.signing, f.trust.executor.signing);
    const reply = v7PublicKey(tenant, 'agent-reply', f.trust.agent.recipient);
    if (!signer || !reply) throw new Error('Missing fixture authority');
    const foreign = join(f.directory, 'foreign-receipt');
    await save(foreign, await sealV7Approval('receipt', tenant, { ...active.intent.authority, job: v7Nonce(),
      intentId: active.mail.id, intentDigest: active.intent.digest, decisionId: v7Nonce(), sequence: 1, previous: null,
      signedAt: f.start, outcome: { status: 'denied' } }, signer, reply));
    const receive = (input: string, samples: number[]) => runV7Process(process.execPath,
      ['--import', `data:text/javascript,const times=${JSON.stringify(samples)};Date.now=()=>times.length>1?times.shift():times[0]`,
        join(repoRoot, 'apps/executor/src/main.ts'), 'receive-receipt', f.agent, input], { timeout: 8000 });
    const bytes = await readFile(seatPath(f.agent));
    const before = await settledAgent(f.agent);
    const observed = boundary === 'rollback before cutoff' ? cutoff - 1 : cutoff;
    const times = { first: [cutoff], 'first then rollback': [cutoff, cutoff - 1], last: [cutoff - 1, cutoff - 1, cutoff],
      'rollback before cutoff': [observed, observed - 1] }[boundary];
    const code = boundary.includes('rollback') ? 'conflict' : 'credential_expired';
    await expect(receive(foreign, times)).rejects.toMatchObject({ code: EXIT_CODE_BY_ERROR_CODE.approval_invalid, stdout: '' });
    expect((await readFile(seatPath(f.agent))).equals(bytes)).toBe(true);
    await expect(receive(path, times)).rejects.toMatchObject({ code: EXIT_CODE_BY_ERROR_CODE[code], stdout: '' });
    const expired = await readSeat(f.agent);
    expect(expired.body.clockFloor).toBe(observed);
    expect(expired.body.state).toMatchObject({ active, lastSigned: before.lastSigned, received: before.received });
    await expect(receive(path, [observed - 1])).rejects.toMatchObject({ code: EXIT_CODE_BY_ERROR_CODE.conflict, stdout: '' });
    expect(await readSeat(f.agent)).toEqual(expired);
  }), 25_000);

  it('persists an authenticated duplicate ACK cutoff without changing agent custody', () => trial(async (f) => {
    const { record } = await f.submit();
    const { path } = await finishDenied(f, record, 'duplicate-cutoff');
    expect(await f.receipt(path)).toBe('receipt=denied');
    const before = await settledAgent(f.agent);
    const deadline = before.received[0]?.deadline;
    if (deadline === undefined) throw new Error('Missing fixture ACK deadline');
    const receive = (at: number) => runV7Process(process.execPath,
      ['--import', `data:text/javascript,Date.now=()=>${at}`, join(repoRoot, 'apps/executor/src/main.ts'),
        'receive-receipt', f.agent, path], { timeout: 8000 });
    await expect(receive(deadline)).rejects.toMatchObject({ stdout: '' });
    expect((await readSeat(f.agent)).body.clockFloor).toBe(deadline);
    expect(await settledAgent(f.agent)).toEqual(before);
    await expect(receive(deadline - 1)).rejects.toMatchObject({ code: EXIT_CODE_BY_ERROR_CODE.conflict, stdout: '' });
    expect(await settledAgent(f.agent)).toEqual(before);
  }), 25_000);

  it('prepares an intent at actual time below the rechecked predecessor floor', () => trial(async (f) => {
    const output = join(f.directory, 'prepared-below-coverage-floor');
    const input = join(f.directory, 'input.json');
    const before = await readSeat(f.agent);
    let now = f.start + 1_000;
    const actual = localFiles.replaceV7Bytes;
    const store = vi.spyOn(localFiles, 'replaceV7Bytes').mockImplementation((seat, name, bytes, compare, admit, gate) =>
      actual(seat, name, bytes, async () => {
        const checked = await compare();
        if (checked.ok && seat === f.agent && changesSeatState(seat, name, bytes)) now = Math.min(now + 12, f.start + 1_039);
        return checked;
      }, admit, gate));
    const stopped = new Error('Stopped after the intent was linked');
    try {
      const crash = stopAfterExport(stopped);
      await expect(runV7Participant(['intent', f.agent, input, output], () => now)).rejects.toBe(stopped);
      crash.mockRestore();
    } finally { store.mockRestore(); }
    const pending = await readAgent(f.agent);
    if (pending.phase !== 'agent-export') throw new Error('Missing fixture prepare');
    expect(pending.base.clockFloor).toBeGreaterThan(now);
    expect(pending.base.generation).toBeGreaterThan(before.body.generation);
    expect(pending.target.preparedAt).toBeLessThan(pending.base.clockFloor);
    expect(await runV7Participant(['resume-intent', f.agent, output], () => now)).toMatchObject({ error: { code: 'conflict' } });
    const floor = (await readSeat(f.agent)).body.clockFloor;
    expect(value(await runV7Participant(['resume-intent', f.agent, output], () => floor))).toBe(`intent=${pending.target.export.mail.id}`);
  }), 25_000);

  it.each(['grant renewal', 'receipt settlement'] as const)('retains a live entry when %s forecasts past its cutoff', (operation) => trial(async (f) => {
    const first = await f.submit();
    const prior = await finishDenied(f, first.record, 'receipt-live-below-forecast');
    expect(await f.receipt(prior.path)).toBe('receipt=denied');
    const agent = operation === 'receipt settlement';
    const directory = agent ? f.agent : f.executor;
    const history = (await settledAgent(f.agent)).received.at(0);
    const queued = (await readHead(f.executor)).receiptOutbox?.at(0);
    if (!history || !queued) throw new Error('Missing fixture entry');
    const cutoff = agent ? history.deadline : queued.deadline;
    let args: string[];
    if (agent) {
      f.setTime(v7MailboxLimits.ttlMs + 1_000);
      await f.renew(f.executor, f.agent);
      const next = await f.submit(join(f.directory, 'order-below-forecast'));
      const receipt = await finishDenied(f, next.record, 'new-receipt-below-forecast');
      args = ['receive-receipt', directory, receipt.path];
    } else {
      f.setTime(cutoff - f.start - 40);
      expect((await f.review('issue', f.owner, 'software-fixture')).code).toBe(0);
      args = ['accept', directory, join(f.owner, 'roster.json'), join(f.owner, 'grant.json')];
    }
    let now = cutoff - 40;
    const actual = localFiles.replaceV7Bytes;
    const store = vi.spyOn(localFiles, 'replaceV7Bytes').mockImplementation((seat, name, bytes, compare, admit, gate) =>
      actual(seat, name, bytes, async () => {
        const checked = await compare();
        if (checked.ok && seat === directory && changesSeatState(seat, name, bytes)) now = Math.min(now + 12, cutoff - 1);
        return checked;
      }, admit, gate));
    const out = vi.fn();
    try {
      expect(await runCommand(args, out, vi.fn(), () => now)).toBe(0);
    } finally { store.mockRestore(); }
    expect(now).toBe(cutoff - 1);
    expect((await readSeat(directory)).body.clockFloor).toBeGreaterThan(cutoff);
    if (agent) expect((await settledAgent(directory)).received).toContainEqual(history);
    else expect((await readHead(directory)).receiptOutbox).toContainEqual(queued);
    const restarted = await runCommand(['open', directory], vi.fn(), vi.fn(), () => now);
    expect(restarted).toBe(EXIT_CODE_BY_ERROR_CODE.conflict);
  }), 25_000);

  it.each(['unchanged', 'changed', 'expired'] as const)('protects agent ACK after receipt settlement: %s', (boundary) => trial(async (f) => {
    const { record } = await f.submit();
    const { path } = await finishDenied(f, record, 'agent-ack-receipt');
    const receipt = v7MailRecordSchema.parse(await read(path));
    const entry = (await readHead(f.executor)).receiptOutbox?.at(0);
    if (!entry) throw new Error('Missing fixture receipt');
    value(await f.mailbox('executor').send('receipts', receiptDispatch(receipt, entry.deadline)));
    const mailbox = f.mailbox('agent');
    const { record: received, delivery } = value(await mailbox.poll('receipts'));
    if (!received) throw new Error('Missing fixture delivery');
    expect(received).toEqual(receipt);
    const relay = await passRelay(f, {}, f.agentToken);
    const acks = () => relay.requests.filter((request) => request.endsWith('/receipts/ack'));
    const delivered = { record: received, delivery };
    const settled = value(await withSeat(f.agent, () => f.start, (seat) => settleV7AgentDeliveryInSession(seat, delivered)));
    expect(settled.status).toBe('receipt=denied');
    const proofDeadline = (await settledAgent(f.agent)).received.at(0)?.deadline;
    if (!proofDeadline) throw new Error('Missing original receipt proof deadline');
    let now = f.start;
    if (boundary === 'expired') now = proofDeadline;
    if (boundary === 'changed') {
      f.setTime(1);
      await f.renew(f.agent);
      now += 1;
    }
    const differentLease = { ...delivered, delivery: v7Nonce() };
    const acknowledge = (lease: typeof delivered, clock: () => number) =>
      withSeat(f.agent, clock, (seat) => acknowledgeV7AgentReceiptInSession(seat, relay.link, lease, settled.proof));
    try {
      expect(await acknowledge(differentLease, () => f.start)).toMatchObject({ error: { code: 'conflict' } });
      expect(acks()).toEqual([]);
      const result = await acknowledge(delivered, () => now);
      if (boundary === 'unchanged') {
        expect(result).toMatchObject({ ok: true, value: { ok: true, value: { status: 'acked' } } });
        expect(acks()).toHaveLength(1);
      } else {
        expect(now).toBeGreaterThan(f.start);
        expect(result).toMatchObject({ ok: false });
        expect(acks()).toEqual([]);
      }
      expect((await settledAgent(f.agent)).received.at(0)?.deadline).toBe(proofDeadline);
    } finally { await relay.close(); }
  }), 25_000);

  it.each(['record', 'directory'] as const)('does not ACK a visible but unconfirmed settled receipt after reopen: %s fsync', (target) => trial(async (f) => {
    const { record } = await f.submit();
    const { path } = await finishDenied(f, record, 'receipt-before-reopen');
    const receipt = v7MailRecordSchema.parse(await read(path));
    const entry = (await readHead(f.executor)).receiptOutbox?.at(0);
    if (!entry) throw new Error('Missing fixture receipt');
    value(await f.mailbox('executor').send('receipts', receiptDispatch(receipt, entry.deadline)));
    const mailbox = f.mailbox('agent');
    const { record: received, delivery } = value(await mailbox.poll('receipts'));
    if (!received) throw new Error('Missing fixture delivery');
    const delivered = { record: received, delivery };
    const relay = await passRelay(f, {}, f.agentToken);
    const acks = () => relay.requests.filter((request) => request.endsWith('/receipts/ack'));
    const settle = () => withSeat(f.agent, () => f.start, (seat) => settleV7AgentDeliveryInSession(seat, delivered));
    const receiptProofDeadline = v7ReceiptRecoveryDeadline(entry.deadline);
    const interrupted = Object.assign(new Error('Synthetic interrupted settlement sync'), { code: 'EIO' });
    const denied = Object.assign(new Error('Synthetic failure confirming the reopened record'), { code: 'EIO' });
    const actual = await vi.importActual<{ open: typeof open }>('node:fs/promises');
    let mode: 'interrupt' | 'deny' | 'allow' = 'interrupt';
    const devices = vi.mocked(open).mockImplementation(async (name, flags, modeBits) => {
      const handle = await actual.open(name, flags, modeBits);
      if (mode === 'interrupt' && name === f.agent || mode === 'deny' && name === (target === 'record' ? seatPath(f.agent) : f.agent)) {
        const sync = handle.sync.bind(handle);
        vi.spyOn(handle, 'sync').mockImplementation(async () => {
          if (mode === 'interrupt' && (await settledAgent(f.agent)).lastSigned?.intentId === record.id) throw interrupted;
          if (mode === 'deny') throw denied;
          await sync();
        });
      }
      return handle;
    });
    try {
      await expect(settle()).rejects.toBe(interrupted);
      const visible = await readSeat(f.agent);
      expect(visible.body.state).toMatchObject({ active: null, lastSigned: { intentId: record.id }, received: [{ deadline: receiptProofDeadline }] });
      expect(acks()).toEqual([]);
      mode = 'deny';
      await expect(settle()).rejects.toBe(denied);
      expect(acks()).toEqual([]);
      expect(await readSeat(f.agent)).toEqual(visible);
      mode = 'allow';
      const recovered = value(await settle());
      expect(recovered.status).toBe('receipt=duplicate');
      expect(await withSeat(f.agent, () => f.start, (seat) => acknowledgeV7AgentReceiptInSession(seat, relay.link, delivered, recovered.proof)))
        .toMatchObject({ ok: true, value: { ok: true } });
      expect(acks()).toEqual(['POST /v7/inbox/receipts/ack']);
      expect(relay.requests).toEqual(acks());
      expect(await readSeat(f.agent)).toEqual(visible);
    } finally {
      devices.mockRestore();
      await relay.close();
    }
  }), 25_000);

  it('does not ACK a verified receipt until its resolution commits', () => trial(async (f) => {
    const { record } = await f.submit();
    const { path } = await finishDenied(f, record, 'receipt-awaiting-commit');
    const before = await readSeat(f.agent);
    const store = vi.spyOn(localFiles, 'replaceV7Bytes').mockResolvedValueOnce(err(conflict('injected receipt conflict')));
    try {
      const out = vi.fn();
      const stderr = vi.fn();
      const result = await runCommand(['receive-receipt', f.agent, path], out, stderr, () => f.start);
      expect(result).toBe(EXIT_CODE_BY_ERROR_CODE.conflict);
      expect(out).not.toHaveBeenCalled();
      expect(stderr).toHaveBeenCalledWith('executor: conflict\n');
    } finally { store.mockRestore(); }
    expect(await readSeat(f.agent)).toEqual(before);
    expect(value(await f.participant(['receive-receipt', f.agent, path]))).toBe('receipt=denied');
    expect(await settledAgent(f.agent)).toMatchObject({ active: null, lastSigned: { intentId: record.id } });
  }), 25_000);

  it.each(['cutoff', 'rollback'] as const)('does not settle the first receipt when the %s arrives before its record replacement', (boundary) => trial(async (f) => {
    const { record } = await f.submit();
    const { path } = await finishDenied(f, record, 'held-first-settlement');
    const before = await settledAgent(f.agent);
    if (!before.active) throw new Error('Missing fixture order');
    const cutoff = v7ReceiptRecoveryDeadline(before.active.intent.expiresAt);
    let now = f.start + 1;
    const original = localFiles.replaceV7Bytes;
    const store = vi.spyOn(localFiles, 'replaceV7Bytes').mockImplementation((...args) => {
      if (args[0] === f.agent && settlesReceipt(args[2])) now = boundary === 'cutoff' ? cutoff : f.start;
      return original(...args);
    });
    const out = vi.fn();
    try {
      expect(await runCommand(['receive-receipt', f.agent, path], out, vi.fn(), () => now))
        .toBe(EXIT_CODE_BY_ERROR_CODE[boundary === 'cutoff' ? 'credential_expired' : 'conflict']);
    } finally { store.mockRestore(); }
    expect(out).not.toHaveBeenCalled();
    expect(await settledAgent(f.agent)).toMatchObject({ active: before.active, lastSigned: null });
    if (boundary === 'cutoff') {
      expect((await readSeat(f.agent)).body.clockFloor).toBe(cutoff);
      return;
    }
    const retried = vi.fn();
    expect(await runCommand(['receive-receipt', f.agent, path], retried, vi.fn(), () => f.start + 1)).toBe(0);
    expect(retried).toHaveBeenCalledWith(expect.stringContaining('receipt=denied'));
    expect(await settledAgent(f.agent)).toMatchObject({ active: null, lastSigned: { intentId: record.id } });
  }), 25_000);

  it('persists the higher receipt observation on rollback before settlement and fences a new process', () => trial(async (f) => {
    const { record } = await f.submit();
    const { path } = await finishDenied(f, record, 'receipt-after-export-deadline');
    const before = await settledAgent(f.agent);
    if (!before.active) throw new Error('Missing fixture order');
    const output = before.active.path;
    await rename(output, join(f.directory, 'held-intent'));
    const observed = before.active.intent.expiresAt + 1;
    let now = observed;
    const original = localFiles.replaceV7Bytes;
    const store = vi.spyOn(localFiles, 'replaceV7Bytes').mockImplementation((directory, name, bytes, compare, admit, gate) =>
      original(directory, name, bytes, async () => {
        const checked = await compare();
        if (checked.ok && directory === f.agent && settlesReceipt(bytes)) now = f.start;
        return checked;
      }, admit, gate));
    const out = vi.fn();
    try {
      expect(await runCommand(['receive-receipt', f.agent, path], out, vi.fn(), () => now)).toBe(EXIT_CODE_BY_ERROR_CODE.conflict);
    } finally { store.mockRestore(); }
    expect(out).not.toHaveBeenCalled();
    expect(await settledAgent(f.agent)).toEqual(before);
    const retry = ['--import', `data:text/javascript,Date.now=()=>${f.start}`, join(repoRoot, 'apps/executor/src/main.ts'), 'resume-intent', f.agent, output];
    await expect(runV7Process(process.execPath, retry, { timeout: 8000 })).rejects.toMatchObject({ code: EXIT_CODE_BY_ERROR_CODE.conflict, stdout: '' });
    expect((await readSeat(f.agent)).body.clockFloor).toBeGreaterThanOrEqual(observed);
    await expect(readFile(output)).rejects.toMatchObject({ code: 'ENOENT' });
  }), 25_000);

  it('persists receipt rollback before comparing the signed time and leaves a foreign receipt untouched', () => trial(async (f) => {
    const { record } = await f.submit();
    const signedAt = f.start + 1_000;
    f.setTime(1_000);
    const { path } = await finishDenied(f, record, 'receipt-signed-after-local-time');
    const incoming = v7MailRecordSchema.parse(await read(path));
    const { tenant } = f.trust.coordinates;
    const executor = await deviceView(f.executor);
    const receiver = v7PrivateKey(tenant, 'agent-reply', f.device.keys.recipient, f.device.proposal.recipient);
    const signer = v7PrivateKey(tenant, 'executor-signing', executor.keys.signing, executor.proposal.signing);
    const recipient = v7PublicKey(tenant, 'agent-reply', f.device.proposal.recipient);
    if (!receiver || !signer || !recipient) throw new Error('Missing fixture authority');
    const receipt = value(await openV7Approval(incoming, 'receipt', tenant, v7ApprovalReceiptSchema,
      { purpose: 'executor-signing', spki: f.trust.executor.signing }, receiver));
    expect(receipt.signedAt).toBe(signedAt);
    const foreign = join(f.directory, 'unrelated-signed-receipt');
    await save(foreign, await sealV7Approval('receipt', tenant, { ...receipt, intentId: v7Nonce() }, signer, recipient));
    const before = await readSeat(f.agent);
    const rollback = () => vi.fn(() => signedAt - 2).mockReturnValueOnce(signedAt - 1);
    expect(await runV7Participant(['receive-receipt', f.agent, foreign], rollback())).toMatchObject({ error: { code: 'approval_invalid' } });
    expect(await readSeat(f.agent)).toEqual(before);
    expect(await runV7Participant(['receive-receipt', f.agent, path], rollback())).toMatchObject({ error: { code: 'conflict' } });
    expect((await readSeat(f.agent)).body).toMatchObject({ state: before.body.state, clockFloor: signedAt - 1 });
    expect(await runV7Participant(['receive-receipt', f.agent, path], () => signedAt - 2)).toMatchObject({ error: { code: 'conflict' } });
  }), 25_000);

  it('compares the signed receipt time with the authenticated post-open sample', () => trial(async (f) => {
    const { record } = await f.submit();
    const signedAt = f.start + 1_000;
    f.setTime(1_000);
    const { path } = await finishDenied(f, record, 'receipt-signed-before-post-open-sample');
    const incoming = v7MailRecordSchema.parse(await read(path));
    const { tenant } = f.trust.coordinates;
    const executor = await deviceView(f.executor);
    const receiver = v7PrivateKey(tenant, 'agent-reply', f.device.keys.recipient, f.device.proposal.recipient);
    const signer = v7PrivateKey(tenant, 'executor-signing', executor.keys.signing, executor.proposal.signing);
    const recipient = v7PublicKey(tenant, 'agent-reply', f.device.proposal.recipient);
    if (!receiver || !signer || !recipient) throw new Error('Missing fixture authority');
    const receipt = value(await openV7Approval(incoming, 'receipt', tenant, v7ApprovalReceiptSchema,
      { purpose: 'executor-signing', spki: f.trust.executor.signing }, receiver));
    expect(receipt.signedAt).toBe(signedAt);
    const foreign = join(f.directory, 'foreign-receipt-post-open');
    await save(foreign, await sealV7Approval('receipt', tenant, { ...receipt, intentId: v7Nonce() }, signer, recipient));
    const before = await settledAgent(f.agent);
    if (!before.active) throw new Error('Missing fixture order');
    const output = before.active.path;
    await rename(output, join(f.directory, 'held-post-open-intent'));
    const later = before.active.intent.expiresAt + 1;
    expect(later).toBeLessThan(v7ReceiptRecoveryDeadline(before.active.intent.expiresAt));
    const opening = () => vi.fn(() => later).mockReturnValueOnce(signedAt - 1);
    expect(await runV7Participant(['receive-receipt', f.agent, path], () => signedAt - 1)).toMatchObject({ error: { code: 'conflict' } });
    const future = await readSeat(f.agent);
    expect(future.body).toMatchObject({ clockFloor: signedAt - 1, state: { active: before.active, lastSigned: before.lastSigned } });
    const bytes = await readFile(seatPath(f.agent));
    expect(await runV7Participant(['receive-receipt', f.agent, foreign], opening())).toMatchObject({ error: { code: 'approval_invalid' } });
    expect((await readFile(seatPath(f.agent))).equals(bytes)).toBe(true);
    expect(value(await runV7Participant(['receive-receipt', f.agent, path], opening()))).toBe('receipt=denied');
    const settled = await readSeat(f.agent);
    expect(settled.body).toMatchObject({ clockFloor: later, state: { phase: 'agent', active: null, lastSigned: { intentId: record.id, signedAt } } });
    const retry = ['--import', `data:text/javascript,Date.now=()=>${signedAt - 1}`, join(repoRoot, 'apps/executor/src/main.ts'), 'resume-intent', f.agent, output];
    await expect(runV7Process(process.execPath, retry, { timeout: 8000 })).rejects.toMatchObject({ code: EXIT_CODE_BY_ERROR_CODE.conflict, stdout: '' });
    await expect(readFile(output)).rejects.toMatchObject({ code: 'ENOENT' });
    expect((await readSeat(f.agent)).body.clockFloor).toBe(later);
  }), 25_000);

  it.each(['receipt', 'decision'] as const)('persists the post-fsync observation of a future %s refusal before restart', (kind) => trial(async (f) => {
    const { record } = await f.submit();
    const challenge = await f.open(record);
    value(challenge.result);
    f.setTime(1_000);
    const decision = await f.decision(challenge.output, 'deny');
    const receipt = join(f.directory, 'future-refusal-receipt');
    const executorArgs = ['receive-decision', f.executor, decision.destination, receipt] as const;
    if (kind === 'receipt') value(await f.participant([...executorArgs]));
    const directory = kind === 'receipt' ? f.agent : f.executor;
    const args = kind === 'receipt' ? ['receive-receipt', directory, receipt] as const : executorArgs;
    const before = await readSeat(directory);
    const high = f.start + 1_100;
    let now = f.start + 500;
    let syncs = 0;
    const clock = vi.fn(() => now);
    const files = await vi.importActual<{ open: typeof open }>('node:fs/promises');
    const hook = vi.mocked(open).mockImplementation(async (path, flags, mode) => {
      const handle = await files.open(path, flags, mode);
      if (path === directory) {
        const sync = handle.sync.bind(handle);
        vi.spyOn(handle, 'sync').mockImplementation(async () => {
          await sync();
          if (++syncs === 1) now = high;
        });
      }
      return handle;
    });
    const stdout = vi.fn();
    try {
      expect(await runCommand([...args], stdout, vi.fn(), () => {
        expect(syncs).toBeLessThan(2);
        return clock();
      })).toBe(EXIT_CODE_BY_ERROR_CODE.conflict);
    } finally { hook.mockRestore(); }
    expect(syncs).toBe(2);
    expect(clock).toHaveLastReturnedWith(high);
    expect(stdout).not.toHaveBeenCalled();
    const restart = ['--import', `data:text/javascript,Date.now=()=>${f.start + 750}`,
      join(repoRoot, 'apps/executor/src/main.ts'), 'open', directory];
    await expect(runV7Process(process.execPath, restart, { timeout: 8000 })).rejects.toMatchObject({
      code: EXIT_CODE_BY_ERROR_CODE.conflict, stdout: '',
    });
    expect((await readSeat(directory)).body).toMatchObject({ clockFloor: high, state: before.body.state });
    if (kind === 'decision') await expect(readFile(receipt)).rejects.toMatchObject({ code: 'ENOENT' });
  }), 25_000);

  it.each(['rollback', 'stable'] as const)('confirms a first receipt expiry after its observation write: %s', (clock) => trial(async (f) => {
    const { record } = await f.submit();
    const { path } = await finishDenied(f, record, `receipt-expiry-${clock}`);
    const before = await settledAgent(f.agent);
    if (!before.active) throw new Error('Missing fixture order');
    const cutoffAt = v7ReceiptRecoveryDeadline(before.active.intent.expiresAt);
    let now = cutoffAt;
    let observedWrites = 0;
    const actual = await vi.importActual<{ open: typeof open }>('node:fs/promises');
    const files = vi.mocked(open).mockImplementation(async (name, flags, mode) => {
      const handle = await actual.open(name, flags, mode);
      if (name === f.agent) {
        const sync = handle.sync.bind(handle);
        vi.spyOn(handle, 'sync').mockImplementation(async () => {
          await sync();
          observedWrites++;
          if (clock === 'rollback') now = cutoffAt - 1;
        });
      }
      return handle;
    });
    try {
      const result = await runV7Participant(['receive-receipt', f.agent, path], () => now);
      expect(result).toMatchObject({ ok: false, error: { code: clock === 'rollback' ? 'conflict' : 'credential_expired' } });
      expect(observedWrites).toBe(1);
    } finally { files.mockRestore(); }
    expect((await readSeat(f.agent)).body).toMatchObject({ clockFloor: cutoffAt, state: { active: before.active, lastSigned: before.lastSigned } });
  }), 25_000);

  it('covers the post-CAS settlement sample even if the command stops after directory fsync', () => trial(async (f) => {
    const { record } = await f.submit();
    const { path } = await finishDenied(f, record, 'settlement-floor');
    const later = f.start + 2;
    let now = f.start;
    let stopped = false;
    const original = localFiles.replaceV7Bytes;
    const store = vi.spyOn(localFiles, 'replaceV7Bytes').mockImplementation(async (directory, name, bytes, compare, admit) => {
      const settling = directory === f.agent && settlesReceipt(bytes);
      const written = await original(directory, name, bytes, async () => {
        const checked = await compare();
        if (checked.ok && settling) now = later;
        return checked;
      }, admit);
      if (written.ok && settling) {
        stopped = true;
        throw new Error('Stopped after durable settlement');
      }
      return written;
    });
    const out = vi.fn();
    try {
      expect(await runCommand(['receive-receipt', f.agent, path], out, vi.fn(), () => now)).toBe(EXIT_CODE_BY_ERROR_CODE.internal);
    } finally { store.mockRestore(); }
    expect(stopped).toBe(true);
    expect(out).not.toHaveBeenCalled();
    const restart = (at: number) => runV7Process(process.execPath,
      ['--import', `data:text/javascript,Date.now=()=>${at}`, join(repoRoot, 'apps/executor/src/main.ts'), 'receive-receipt', f.agent, path], { timeout: 8000 });
    await expect(restart(later - 1)).rejects.toMatchObject({ code: EXIT_CODE_BY_ERROR_CODE.conflict, stdout: '' });
    expect((await readSeat(f.agent)).body).toMatchObject({ clockFloor: later, state: { active: null, lastSigned: { intentId: record.id } } });
    expect((await restart(later)).stdout.trim()).toBe('receipt=duplicate');
  }), 25_000);

  it.each(['proof deadline', 'rollback'] as const)('keeps a durable first settlement without an ACK at the %s', (boundary) => trial(async (f) => {
    const { record } = await f.submit();
    const { path } = await finishDenied(f, record, 'held-first-ack');
    const before = await settledAgent(f.agent);
    if (!before.active) throw new Error('Missing fixture order');
    const proofDeadline = v7ReceiptRecoveryDeadline(v7ReceiptRecoveryDeadline(before.active.intent.expiresAt));
    let now = f.start + 1;
    let held = false;
    const original = localFiles.replaceV7Bytes;
    const store = vi.spyOn(localFiles, 'replaceV7Bytes').mockImplementation(async (...args) => {
      const written = await original(...args);
      if (!held && written.ok && args[0] === f.agent && settlesReceipt(args[2])) {
        held = true;
        now = boundary === 'proof deadline' ? proofDeadline : f.start;
      }
      return written;
    });
    const out = vi.fn();
    try {
      expect(await runCommand(['receive-receipt', f.agent, path], out, vi.fn(), () => now))
        .toBe(EXIT_CODE_BY_ERROR_CODE[boundary === 'proof deadline' ? 'credential_expired' : 'conflict']);
    } finally { store.mockRestore(); }
    expect(held).toBe(true);
    expect(out).not.toHaveBeenCalled();
    const settled = await settledAgent(f.agent);
    expect(settled).toMatchObject({ active: null, lastSigned: { intentId: record.id }, received: [{ deadline: proofDeadline }] });
    const restarted = vi.fn();
    const code = await runCommand(['receive-receipt', f.agent, path], restarted, vi.fn(),
      () => boundary === 'rollback' ? f.start + 1 : proofDeadline);
    if (boundary === 'rollback') {
      expect(code).toBe(0);
      expect(restarted).toHaveBeenCalledWith(expect.stringContaining('receipt=duplicate'));
    } else {
      expect(code).toBe(EXIT_CODE_BY_ERROR_CODE.credential_expired);
      expect(restarted).not.toHaveBeenCalled();
    }
    expect(await settledAgent(f.agent)).toEqual(settled);
  }), 25_000);

  it('checks the current handle before ACKing an exact duplicate at fixed time', () => trial(async (f) => {
    const first = await f.submit();
    const { path } = await finishDenied(f, first.record, 'first-denial');
    expect(await f.receipt(path)).toBe('receipt=denied');
    const stable = await f.participant(['checkpoint', f.agent]);
    const pin = value(stable).slice('checkpoint='.length);
    const archive = join(f.directory, 'seat-copy.json');
    const later = join(f.directory, 'comparison-seat');
    expect(value(await f.participant(['backup', f.agent, archive, pin]))).toBe('backup=verified');
    expect(value(await f.participant(['restore', later, archive, pin]))).toMatch(/^epoch=1 checkpoint=/u);
    const replacement = await readFile(seatPath(later));
    const clock = vi.fn(() => f.start).mockImplementationOnce(() => {
      renameSync(seatPath(later), seatPath(f.agent));
      return f.start;
    });
    const stdout = vi.fn();
    const stderr = vi.fn();
    const code = await runCommand(['receive-receipt', f.agent, path], stdout, stderr, clock);
    expect(code).toBe(EXIT_CODE_BY_ERROR_CODE.conflict);
    expect(stdout).not.toHaveBeenCalled();
    expect(stderr).toHaveBeenCalledWith('executor: conflict\n');
    expect(await readFile(seatPath(f.agent))).toEqual(replacement);
  }), 25_000);

  it('refuses to prepare at full live ACK capacity and uses the first naturally expired slot', () => trial(async (f) => {
    const { tenant } = f.trust.coordinates;
    const executor = await deviceView(f.executor);
    const signer = v7PrivateKey(tenant, 'executor-signing', executor.keys.signing, f.trust.executor.signing);
    const audience = v7PublicKey(tenant, 'agent-reply', f.trust.agent.recipient);
    if (!signer || !audience) throw new Error('Missing fixture authority');
    const issue = async (index: number) => {
      const output = join(f.directory, `intent-${index}`);
      expect(value(await f.participant(['intent', f.agent, join(f.directory, 'input.json'), output]))).toMatch(/^intent=/u);
      const { active } = await settledAgent(f.agent);
      if (!active) throw new Error('Missing capacity fixture order');
      const receipt = join(f.directory, `proof-${index}`);
      await save(receipt, await sealV7Approval('receipt', tenant, { ...active.intent.authority, job: active.intent.job,
        intentId: active.mail.id, intentDigest: active.intent.digest, decisionId: v7Nonce(), sequence: 1, previous: null,
        signedAt: active.intent.issuedAt, outcome: { status: 'denied' } }, signer, audience));
      expect(value(await f.participant(['receive-receipt', f.agent, receipt]))).toBe('receipt=denied');
      return receipt;
    };
    const proofs = [await issue(0)];
    f.setTime(1);
    await f.renew(f.agent);
    for (let index = 1; index < v7AgentReceiptHistoryLimit; index += 1) proofs.push(await issue(index));
    const saturated = await settledAgent(f.agent);
    expect(saturated.active).toBeNull();
    expect(saturated.received).toHaveLength(v7AgentReceiptHistoryLimit);
    const full = await readFile(seatPath(f.agent));
    const next = join(f.directory, 'blocked-intent');
    expect(await f.participant(['intent', f.agent, join(f.directory, 'input.json'), next])).toMatchObject({ error: { code: 'conflict' } });
    for (const path of proofs) expect(value(await f.participant(['receive-receipt', f.agent, path]))).toBe('receipt=duplicate');
    expect(await readFile(seatPath(f.agent))).toEqual(full);
    await expect(readFile(next)).rejects.toMatchObject({ code: 'ENOENT' });
    const expired = saturated.received[0];
    if (!expired) throw new Error('Missing first receipt deadline');
    f.setTime(expired.deadline - f.start);
    await f.renew(f.agent);
    await issue(v7AgentReceiptHistoryLimit);
    const updated = await settledAgent(f.agent);
    expect(updated.received).toHaveLength(v7AgentReceiptHistoryLimit);
    expect(updated.received.slice(0, -1)).toEqual(saturated.received.slice(1));
    expect(updated.active).toBeNull();
  }), 25_000);
});

const approvedRead = async (f: Fixture) => {
  const { record } = await f.submit();
  const challenge = await f.open(record);
  value(challenge.result);
  return f.decision(challenge.output);
};

const receiveScopedDecision = async (f: Fixture, decision: Awaited<ReturnType<typeof approvedRead>>, expected: string, cli = true) => {
  const sealed = join(f.directory, 'scoped-read-receipt.json');
  const command = ['receive-decision', f.executor, decision.destination, sealed] as const;
  if (cli) {
    const result = await v7DeviceTool(...command);
    for (const text of [result.stdout, result.stderr]) assertV7CredentialAbsent(text, f.sentinel);
    expect(result.stdout).toMatch(/^receipt=[A-Za-z0-9_-]+\n$/u);
    expect(result.stderr).toBe('');
  } else {
    expect(value(await runV7Participant([...command], Date.now))).toMatch(/^receipt=[A-Za-z0-9_-]+$/u);
  }
  expect(await f.receipt(sealed, true)).toBe(`receipt=${expected}`);
  const status = (await v7DeviceTool('receipt-status', f.agent)).stdout;
  expect(status.includes(f.sentinel)).toBe(false);
  expect(status).not.toContain('private-response-marker');
  expect(status).not.toContain('fixture.invalid');
  return { status, sealed };
};

const fixtureProvider = async (f: Fixture, options: {
  label?: string; status?: number; location?: string; mode?: 'mismatched' | 'private-address' | 'reflected-field' | 'oversized' | 'interrupted';
  onRequest?: () => void | Promise<void>;
  onConnect?: () => void;
} = {}) => {
  const authority = await createV7FixtureAuthority(join(f.directory, options.label ?? 'provider-only'));
  const intended = await authority.leaf('intended');
  const actual = options.mode === 'mismatched' ? await authority.leaf('other') : intended;
  const provider = await startV7FixtureProvider(actual, (request, response) => {
    const respond = () => {
      if (options.mode === 'interrupted') {
        request.socket.destroy();
        return;
      }
      response.writeHead(options.status ?? 200, { 'Content-Type': 'application/json', 'X-Request-Id': request.headers.authorization ?? '',
        ...(options.location ? { Location: options.location } : {}) });
      response.end(JSON.stringify({ status: options.mode === 'reflected-field' ? request.headers.authorization : 'degraded', count: 417,
        private: options.mode === 'oversized' ? 'P'.repeat(16_384) : 'private-response-marker', reflected: request.headers.authorization }));
    };
    const ready = options.onRequest?.();
    if (ready) void ready.then(respond, () => request.socket.destroy());
    else respond();
  }, options.mode === 'private-address' ? '127.0.0.2' : undefined, options.onConnect);
  try {
    await save(join(f.executor, 'fixture-peer.json'), { ...provider.peer, spki: intended.spki });
    return provider;
  } catch (error) {
    await provider.close();
    throw error;
  }
};

const atOutputSync = async (name: string, arrive: (path: string) => Promise<void>) => {
  const fs = await vi.importActual<{ open: typeof open; link: typeof link }>('node:fs/promises');
  let published: string | undefined;
  const linkSpy = vi.mocked(link).mockImplementation(async (from, to) => {
    await fs.link(from, to);
    if (typeof to === 'string' && to.endsWith(name)) published = to;
  });
  const openSpy = vi.mocked(open).mockImplementation(async (...args) => {
    const handle = await fs.open(...args);
    const output = published;
    if (output && args[0] === dirname(output)) {
      published = undefined;
      const sync = handle.sync.bind(handle);
      vi.spyOn(handle, 'sync').mockImplementationOnce(async () => {
        await arrive(output);
        await sync();
      });
    }
    return handle;
  });
  return () => { linkSpy.mockRestore(); openSpy.mockRestore(); };
};

describe('v7 poller effect boundaries', () => {
  it.each([
    ['past deadline', [100, 76_100]],
    ['invalid deadline', [Infinity, 100]],
    ['invalid sample', [100, 100, NaN]],
    ['invalid start', [100, NaN]],
    ['negative start', [100, -1]],
    ['decreasing sample', [100, 100, 99]],
  ] as const)('refuses a pass before taking the seat on %s', async (_label, readings) => {
    const samples = [...readings];
    const clock = vi.spyOn(performance, 'now').mockImplementation(() => samples.length > 1 ? samples.shift() ?? NaN : samples[0] ?? NaN);
    const lock = vi.spyOn(processLock, 'acquireV7ProcessLock');
    try {
      expect(await runPollPassAt('/missing-v7-seat', { relay: null, token: null }, () => 1)).toMatchObject({ ok: false, error: { code: 'interrupted' } });
      expect(lock).not.toHaveBeenCalled();
    } finally { lock.mockRestore(); clock.mockRestore(); }
  });

  it.each(['observation', 'issue', 'return'] as const)('fails closed at the monotonic command limit before %s', (boundary) => trial(async (f) => {
    const before = await readSeat(f.executor);
    const deadline = 3_000;
    let elapsed = 1_000;
    let sampled = 0;
    const commandClock = vi.spyOn(performance, 'now').mockImplementation(() => elapsed);
    const wall = () => {
      sampled++;
      if ((boundary === 'observation' && sampled === 1) || (boundary === 'issue' && sampled === 2)) elapsed = deadline;
      return before.body.clockFloor;
    };
    const issue = vi.fn(() => {
      if (boundary === 'return') elapsed = deadline;
      return 'confirmed';
    });
    try {
      const result = await withSeat(f.executor, wall, (seat) => seat.resultGate(v7EffectDeadline())(issue), deadline);
      expect(result).toMatchObject({ ok: false, error: { code: 'interrupted' } });
      expect(issue).toHaveBeenCalledTimes(boundary === 'return' ? 1 : 0);
      expect(await readSeat(f.executor)).toEqual(before);
    } finally { commandClock.mockRestore(); }
  }), 25_000);

  it('a current pass can advance its observation and finish a gated provider read', () => trial(async (f) => {
    const provider = await fixtureProvider(f);
    try {
      await approvedRead(f);
      const before = await readSeat(f.executor);
      const observed = before.body.clockFloor + 1;
      const sent: PassRelay['posted'] = [];
      expect(value(await pollPass(f, () => observed, {}, sent))).toBe(1);
      expect(provider.connections.attempts).toBe(1);
      expect(provider.requests).toHaveLength(1);
      const after = await readSeat(f.executor);
      expect(after.body.clockFloor).toBe(observed);
      expect(after.body.generation).toBeGreaterThan(before.body.generation);
      expect(v7ReceiptDispatchSchema.parse(sent[0]?.body)).toHaveProperty('receipt.kind', 'receipt');
    } finally { await provider.close(); }
  }), 25_000);

  it('persists the observed expiry when the command stops during the floor fsync', () => trial(async (f) => {
    const record = await laterIntent(f);
    const file = join(f.directory, 'intent-at-budget-stop.json');
    await save(file, record);
    const before = await readSeat(f.executor);
    const expired = f.start + v7IntentMs + 1;
    expect(before.body.clockFloor).toBeLessThan(expired - 2);
    let elapsed = 1_000;
    let blocked = false;
    const clock = vi.spyOn(performance, 'now').mockImplementation(() => elapsed);
    const fs = await vi.importActual<{ open: typeof open }>('node:fs/promises');
    const opened = vi.mocked(open).mockImplementation(async (path, flags, mode) => {
      const handle = await fs.open(path, flags, mode);
      if (!blocked && typeof path === 'string' && path.startsWith(join(f.executor, '.pending-')) && flags === 'wx') {
        const sync = handle.sync.bind(handle);
        vi.spyOn(handle, 'sync').mockImplementationOnce(async () => {
          await sync();
          blocked = true;
          elapsed += 8_001;
        });
      }
      return handle;
    });
    try {
      const out = vi.fn();
      const error = vi.fn();
      expect(await runCommand(['receive-intent', f.executor, file], out, error, () => expired, 77_000))
        .toBe(EXIT_CODE_BY_ERROR_CODE.interrupted);
      expect(out).not.toHaveBeenCalled();
      expect(error).toHaveBeenCalledExactlyOnceWith('executor: interrupted\n');
      expect(blocked).toBe(true);
      const stored = await readSeat(f.executor);
      expect(stored.body).toEqual({ ...before.body, generation: before.body.generation + 1, clockFloor: expired });
      expect(stored.signature).not.toBe(before.signature);
      const reopen = (time: number) => withSeat(f.executor, () => time, (seat) => seat.gate(v7EffectDeadline())(() => true));
      expect(await reopen(expired)).toEqual(ok(true));
      expect(await reopen(expired - 2)).toMatchObject({ error: { code: 'conflict', message: 'Local v7 clock would roll back' } });
    } finally { opened.mockRestore(); clock.mockRestore(); }
  }), 25_000);

  it('publishes terminal rejection evidence before a lock release that crosses the command limit', () => trial(async (f) => {
    const file = join(f.directory, 'rejected-at-release.json');
    const intent = await laterIntent(f);
    const wire = v7OpaqueApprovalSchema.parse(JSON.parse(Buffer.from(intent.payload, 'base64url').toString('utf8')));
    const invalid = { ...intent, payload: Buffer.from(v7CanonicalBytes({ ...wire, signature: 'A'.repeat(86) })).toString('base64url') };
    await save(file, invalid);
    const args = ['receive-intent', f.executor, file] as const;
    const baseline = await runV7Participant([...args], () => f.start);
    if (baseline.ok || !v7DeliveryRejection(baseline.error)) throw new Error('Expected confirmed terminal rejection');
    let elapsed = 1_000;
    const clock = vi.spyOn(performance, 'now').mockImplementation(() => elapsed);
    const acquire = processLock.acquireV7ProcessLock;
    const lock = vi.spyOn(processLock, 'acquireV7ProcessLock').mockImplementation(async (directory) => {
      const acquired = await acquire(directory);
      if (!acquired.ok) return acquired;
      return ok({ marker: acquired.value.marker, release: async () => {
        await acquired.value.release();
        elapsed += 8_001;
      } });
    });
    const out = vi.fn();
    const error = vi.fn();
    try {
      const code = await runCommand(args, out, error, () => f.start, 77_000);
      expect(elapsed).toBe(9_001);
      expect(out).not.toHaveBeenCalled();
      expect(error).toHaveBeenCalledOnce();
      expect(error.mock.calls[0]?.[0]).toMatch(/^executor: [a-z_]+\nrejection=\{.*\}\ndelivery=rejected\n$/u);
      expect(code).toBe(EXIT_CODE_BY_ERROR_CODE[baseline.error.code]);
    } finally { lock.mockRestore(); clock.mockRestore(); }
  }), 25_000);

  const plantAtEmission = async (f: Fixture, attack: 'seat identity change' | 'clock rollback') => {
    const stale = await readFile(seatPath(f.executor));
    value(await rotateAt(f, 1, () => f.start));
    const state = { now: f.start, planted: 0 };
    const plant = () => {
      state.planted += 1;
      if (attack === 'clock rollback') state.now = f.start - 1;
      else {
        const swap = join(f.directory, 'emission-stale-seat.json');
        writeFileSync(swap, stale, { mode: 0o600 });
        renameSync(swap, seatPath(f.executor));
      }
    };
    return { state, plant };
  };

  it.each(['seat identity change', 'clock rollback'] as const)('withholds standalone rejection evidence on a %s at emission', (attack) => trial(async (f) => {
    const file = join(f.directory, 'rejected-at-emission.json');
    const intent = await laterIntent(f);
    const wire = v7OpaqueApprovalSchema.parse(JSON.parse(Buffer.from(intent.payload, 'base64url').toString('utf8')));
    await save(file, { ...intent, payload: Buffer.from(v7CanonicalBytes({ ...wire, signature: 'A'.repeat(86) })).toString('base64url') });
    const args = ['receive-intent', f.executor, file] as const;
    const baseline = await captureCommand(args, () => f.start);
    expect(baseline.err).toMatch(/^executor: [a-z_]+\nrejection=\{.*\}\ndelivery=rejected\n$/u);
    const plain = baseline.err.split('\n')[0] ?? '';
    const { state, plant } = await plantAtEmission(f, attack);
    const reject = effectRuntime.v7RejectDelivery;
    const planted = vi.spyOn(effectRuntime, 'v7RejectDelivery').mockImplementation((...parameters) => {
      const rejected = reject(...parameters);
      plant();
      return rejected;
    });
    try {
      const result = await captureCommand(args, () => state.now);
      expect(state.planted).toBe(1);
      expect(plain).not.toBe('executor: conflict');
      expect(result).toEqual({ code: EXIT_CODE_BY_ERROR_CODE.conflict, out: '', err: 'executor: conflict\n' });
    } finally { planted.mockRestore(); }
  }), 25_000);

  it.each([undefined, 'dispatch'] as const)('reports the emission refusal, not the expired rejection, on a rollback at emission (%s)', (format) => trial(async (f) => {
    const { record } = await f.submit();
    const challenge = await f.open(record);
    value(challenge.result);
    const old = await f.decision(challenge.output);
    const expiry = f.start + 60_000;
    const rejected: string[] = [];
    const state = { now: expiry };
    const reject = effectRuntime.v7RejectDelivery;
    const planted = vi.spyOn(effectRuntime, 'v7RejectDelivery').mockImplementation((...parameters) => {
      rejected.push(parameters[2].error.code);
      state.now = expiry - 1;
      return reject(...parameters);
    });
    const output = join(f.directory, 'expired-decision.json');
    try {
      const result = await captureCommand(['receive-decision', f.executor, old.destination, output, ...format ? [format] : []], () => state.now);
      expect(rejected).toEqual(['credential_expired']);
      expect(result).toEqual({ code: EXIT_CODE_BY_ERROR_CODE.conflict, out: '', err: 'executor: conflict\n' });
    } finally { planted.mockRestore(); }
    await expect(readFile(output)).rejects.toMatchObject({ code: 'ENOENT' });
  }), 25_000);

  const expiredAtEmission = { code: EXIT_CODE_BY_ERROR_CODE.credential_expired, out: '', err: 'executor: credential_expired\n' };
  const farFuture = (f: Fixture) => f.trust.deadline + 400 * 86_400_000;
  const expireAtStatus = (advance: () => void) => {
    const confirm = effectRuntime.confirmV7SeatStatus;
    const planted = { count: 0 };
    const spy = vi.spyOn(effectRuntime, 'confirmV7SeatStatus').mockImplementation((gate, format, output) => confirm(gate, (permit) => {
      const status = format(permit);
      planted.count += 1;
      advance();
      return status;
    }, output));
    return { planted, restore: () => { spy.mockRestore(); } };
  };

  it('withholds an open checkpoint whose grant expires before emission', () => trial(async (f) => {
    const state = { now: f.start, planted: 0 };
    const status = effectRuntime.v7SeatStatus;
    const planted = vi.spyOn(effectRuntime, 'v7SeatStatus').mockImplementation((...parameters) => {
      state.planted += 1;
      state.now = f.trust.deadline + 3;
      return status(...parameters);
    });
    try {
      expect(await captureCommand(['open', f.executor], () => state.now)).toEqual(expiredAtEmission);
      expect(state.planted).toBe(1);
    } finally { planted.mockRestore(); }
  }), 25_000);

  it('withholds an exported intent line whose intent expires before emission', () => trial(async (f) => {
    const state = { now: f.start };
    const output = join(f.directory, 'late-intent.json');
    const { planted, restore } = expireAtStatus(() => { state.now = farFuture(f); });
    try {
      expect(await captureCommand(['intent', f.agent, join(f.directory, 'input.json'), output], () => state.now)).toEqual(expiredAtEmission);
      expect(planted.count).toBe(1);
    } finally { restore(); }
  }), 25_000);

  it('withholds a receipt line whose receipt deadline passes before emission', () => trial(async (f) => {
    const { record } = await f.submit();
    const challenge = await f.open(record);
    value(challenge.result);
    const decision = await f.decision(challenge.output, 'deny');
    const state = { now: f.start };
    const { planted, restore } = expireAtStatus(() => { state.now = farFuture(f); });
    try {
      const result = await captureCommand(['receive-decision', f.executor, decision.destination, join(f.directory, 'late-receipt.json')], () => state.now);
      expect(result).toEqual(expiredAtEmission);
      expect(planted.count).toBe(1);
    } finally { restore(); }
  }), 25_000);

  it.each(['seat identity change', 'clock rollback'] as const)('withholds a standalone success line on a %s at emission', (attack) => trial(async (f) => {
    expect(await captureCommand(['open', f.executor], () => f.start)).toMatchObject({ code: 0, err: '' });
    const { state, plant } = await plantAtEmission(f, attack);
    const status = effectRuntime.v7SeatStatus;
    const planted = vi.spyOn(effectRuntime, 'v7SeatStatus').mockImplementation((...parameters) => {
      const line = status(...parameters);
      plant();
      return line;
    });
    try {
      const result = await captureCommand(['open', f.executor], () => state.now);
      expect(state.planted).toBe(1);
      expect(result).toEqual({ code: EXIT_CODE_BY_ERROR_CODE.conflict, out: '', err: 'executor: conflict\n' });
    } finally { planted.mockRestore(); }
  }), 25_000);

  const terminalRun = async (run: Parameters<typeof effectRuntime.runV7TerminalCommand>[0]) => {
    const lines: string[] = [];
    const capture = (line: string | Uint8Array) => {
      lines.push(String(line));
      return true;
    };
    const out = vi.spyOn(process.stdout, 'write').mockImplementation(capture);
    const error = vi.spyOn(process.stderr, 'write').mockImplementation(capture);
    try {
      const code = await effectRuntime.runV7TerminalCommand(run);
      return { code, lines, out: out.mock.calls.length };
    } finally { out.mockRestore(); error.mockRestore(); }
  };

  it('concludes an unconcluded, non-text or thrown standalone result without its value', () => trial(async (f) => {
    const internalLine = { code: EXIT_CODE_BY_ERROR_CODE.internal, lines: ['executor: internal\n'], out: 0 };
    expect(await terminalRun(() => Promise.resolve(ok('unconcluded')))).toEqual(internalLine);
    expect(await terminalRun(() => Promise.reject(new Error('thrown')))).toEqual(internalLine);
    expect(await terminalRun(() => Promise.resolve(err(conflict('plain'))))).toEqual({
      code: EXIT_CODE_BY_ERROR_CODE.conflict, lines: ['executor: conflict\n'], out: 0 });
    expect(await terminalRun((clock, terminal) => withSeat(f.executor, clock, () => Promise.resolve(ok({ value: 'not text' })),
      undefined, undefined, terminal))).toEqual(internalLine);
    for (const unbound of [ok<unknown>('unbound'), ok<unknown>({ value: 'not text' })]) {
      const observed = (await readSeat(f.executor)).body.clockFloor + 60_000;
      expect(await terminalRun((_clock, terminal) => withSeat(f.executor, () => observed, (seat) => {
        seat.sample();
        return Promise.resolve(unbound);
      }, undefined, undefined, terminal))).toEqual(internalLine);
      expect((await readSeat(f.executor)).body.clockFloor).toBeGreaterThanOrEqual(observed);
    }
  }), 25_000);

  it('publishes only the first conclusion of a terminal handle shared by seat and snapshot commands', () => trial(async (f) => {
    const snapshot = vi.fn<(result: Awaited<ReturnType<typeof effectRuntime.runV7SnapshotCommand>>) => void>();
    const result = await terminalRun(async (_clock, terminal) => {
      await withSeat(f.executor, () => f.start, () => Promise.resolve(err(credentialExpired('first'))), undefined, undefined, terminal);
      snapshot(await effectRuntime.runV7SnapshotCommand(['checkpoint', f.executor], terminal));
      return withSeat(f.executor, () => f.start, async (seat) => {
        const status = await seat.gate(v7EffectDeadline())((permit) => effectRuntime.v7SeatStatus(permit, 'second'));
        return status.ok ? status.value : status;
      }, undefined, undefined, terminal);
    });
    expect(snapshot.mock.calls).toMatchObject([[{ ok: false, error: { code: 'internal' } }]]);
    expect(result).toEqual({ code: EXIT_CODE_BY_ERROR_CODE.credential_expired, lines: ['executor: credential_expired\n'], out: 0 });
  }), 25_000);

  it('withholds a checkpoint whose source cannot be reopened for terminal publication', () => trial(async (f) => {
    const path = seatPath(f.executor);
    const before = await readFile(path);
    const fs = await vi.importActual<{ open: typeof open }>('node:fs/promises');
    let reads = 0;
    const opened = vi.mocked(open).mockImplementation(async (...parameters) => {
      if (parameters[0] === path && ++reads === 3) throw Object.assign(new Error('Final checkpoint read failed'), { code: 'ENOENT' });
      return fs.open(...parameters);
    });
    try {
      const result = await terminalRun((_clock, terminal) => effectRuntime.runV7SnapshotCommand(['checkpoint', f.executor], terminal));
      expect(reads).toBe(3);
      expect(result).toEqual({ code: EXIT_CODE_BY_ERROR_CODE.approval_invalid, lines: ['executor: approval_invalid\nInvalid local v7 approval state; re-enroll with fresh state\n'], out: 0 });
      expect(await readFile(path)).toEqual(before);
    } finally { opened.mockRestore(); }
  }), 25_000);

  it('does not install a restored seat using an already concluded terminal handle', () => trial(async (f) => {
    const source = value(await effectRuntime.loadV7Seat(seatPath(f.executor)));
    const destination = join(f.directory, 'refused-restore');
    await mkdir(destination, { mode: 0o700 });
    const installed = vi.fn(() => Promise.resolve(ok('unexpected restore')));
    const restored = vi.fn<(result: Awaited<ReturnType<typeof effectRuntime.restoreV7SeatSession>>) => void>();
    const result = await terminalRun(async (_clock, terminal) => {
      await effectRuntime.runV7SnapshotCommand(['checkpoint', f.executor], terminal);
      const reply = await effectRuntime.restoreV7SeatSession(destination, source, f.start, () => f.start, installed, terminal);
      restored(reply);
      return reply;
    });
    expect(result).toEqual({ code: 0, lines: [`checkpoint=${source.pin}\n`], out: 1 });
    expect(restored.mock.calls).toMatchObject([[{ ok: false, error: { code: 'internal' } }]]);
    expect(installed).not.toHaveBeenCalled();
    await expect(readFile(seatPath(destination))).rejects.toMatchObject({ code: 'ENOENT' });
  }), 25_000);

  it('concludes internal for a success value that no runtime constructor registered', () => trial(async (f) => {
    const internalLine = { code: EXIT_CODE_BY_ERROR_CODE.internal, lines: ['executor: internal\n'], out: 0 };
    expect(await terminalRun((_clock, terminal) => withSeat(f.executor, () => f.start, () => Promise.resolve(ok('forged')),
      undefined, undefined, terminal))).toEqual(internalLine);
    expect(await terminalRun((_clock, terminal) => withSeat(f.executor, () => f.start, async (seat) => {
      const bound = await seat.gate(v7EffectDeadline())((permit) => effectRuntime.v7SeatStatus(permit, 'bound'));
      return bound.ok ? v7ConsoleStatus('bound') : bound;
    }, undefined, undefined, terminal))).toEqual(internalLine);
    const status = await captureCommand(['receipt-status', f.agent], () => f.start);
    expect(status).toMatchObject({ code: 0, err: '' });
    expect(JSON.parse(status.out)).toMatchObject({ executorConnectivity: 'unknown' });
  }), 25_000);

  it('ignores an exit code written to the terminal handle outside the runtime', async () => {
    expect(await terminalRun((_clock, terminal) => {
      Reflect.set(terminal, 'exit', 0);
      return Promise.resolve(err(conflict('forged')));
    })).toEqual({ code: EXIT_CODE_BY_ERROR_CODE.conflict, lines: ['executor: conflict\n'], out: 0 });
    expect(await terminalRun((_clock, terminal) => {
      Object.assign(terminal, { exit: 0 });
      return Promise.resolve(ok('forged'));
    })).toEqual({ code: EXIT_CODE_BY_ERROR_CODE.internal, lines: ['executor: internal\n'], out: 0 });
  });

  it.each([0, 1])('withholds a read-only line when the command budget ends around its seat check (%i)', (after) => trial(async (f) => {
    let reads = 0;
    const armed = { now: false };
    const clock = vi.spyOn(performance, 'now').mockImplementation(() => armed.now && ++reads > after ? 81_000 : 1_000);
    try {
      const result = await terminalRun((sample, terminal) => withSeat(f.executor, sample, () => {
        armed.now = true;
        return Promise.resolve(ok('status'));
      }, 77_000, undefined, terminal));
      expect(result).toEqual({ code: EXIT_CODE_BY_ERROR_CODE.interrupted, lines: ['executor: interrupted\n'], out: 0 });
    } finally { clock.mockRestore(); }
  }), 25_000);

  it('does not ACK a rejection that outlives its command budget within a live poll pass', () => trial(async (f) => {
    const intent = await laterIntent(f);
    const wire = v7OpaqueApprovalSchema.parse(JSON.parse(Buffer.from(intent.payload, 'base64url').toString('utf8')));
    const invalid = { ...intent, payload: Buffer.from(v7CanonicalBytes({ ...wire, signature: 'A'.repeat(86) })).toString('base64url') };
    value(await f.mailbox('agent').send('intents', invalid));
    let elapsed = 1_000;
    let checked = false;
    const clock = vi.spyOn(performance, 'now').mockImplementation(() => elapsed);
    const verify = approvalSeal.openV7Approval;
    const opening = vi.spyOn(approvalSeal, 'openV7Approval').mockImplementation(async (...parameters) => {
      const result = await verify(...parameters);
      if (parameters[0].id === invalid.id) {
        expect(result.ok).toBe(false);
        checked = true;
        elapsed += 8_001;
      }
      return result;
    });
    const requests: string[] = [];
    try {
      const result = await pollPass(f, () => f.start, {}, [], requests);
      expect(checked).toBe(true);
      expect(requests).toContain('GET /v7/inbox/review-opens');
      expect(requests.filter((request) => request.endsWith('/ack'))).toEqual([]);
      expect(result).toMatchObject({ error: { code: 'interrupted' } });
      expect(value(await f.mailbox('executor').poll('intents')).record).toEqual(invalid);
    } finally { opening.mockRestore(); clock.mockRestore(); }
  }), 25_000);

  it('refuses a pass whose seat load consumes the remaining budget', () => trial(async (f) => {
    await queueIntent(f);
    const before = await readSeat(f.executor);
    const path = join(f.executor, v7SeatFile);
    let elapsed = 1_000;
    const fs = await vi.importActual<{ open: typeof open }>('node:fs/promises');
    const clock = vi.spyOn(performance, 'now').mockImplementation(() => elapsed);
    const opened = vi.mocked(open).mockImplementation(async (...parameters) => {
      const handle = await fs.open(...parameters);
      if (parameters[0] === path) elapsed = 1_000 + 76_000;
      return handle;
    });
    const requests: string[] = [];
    try {
      expect(await pollPass(f, () => before.body.clockFloor, {}, [], requests)).toMatchObject({ ok: false, error: { code: 'interrupted' } });
      expect(elapsed).toBe(77_000);
      expect(requests).toEqual([]);
      expect(await readSeat(f.executor)).toEqual(before);
    } finally { opened.mockRestore(); clock.mockRestore(); }
  }), 25_000);

  it.each([['pass', 76_001], ['device', 8_001]] as const)(
    'drains a blocked reservation fsync at the %s deadline without issuing a reservation or provider request', (budget, jump) => trial(async (f) => {
    const provider = await fixtureProvider(f);
    try {
      const decision = await approvedRead(f);
      if (budget === 'device') value(await rotateAt(f, 2, () => f.start));
      const before = await readSeat(f.executor);
      const journal = (await readHead(f.executor)).approvalJournal;
      const fs = await vi.importActual<{ open: typeof open; rename: typeof rename }>('node:fs/promises');
      const latch = () => {
        let open: () => void = () => { throw new Error('Latch is not initialized'); };
        const promise = new Promise<void>((complete) => { open = () => { complete(); }; });
        return { promise, open };
      };
      const blocked = latch();
      const release = latch();
      let held = false;
      let settled = false;
      let drained = false;
      let polled = false;
      let elapsed = 1_000;
      const clock = vi.spyOn(performance, 'now').mockImplementation(() => elapsed);
      const opened = vi.mocked(open).mockImplementation(async (...parameters) => {
        const handle = await fs.open(...parameters);
        if (polled && typeof parameters[0] === 'string' && parameters[0].startsWith(join(f.executor, '.pending-')) && parameters[1] === 'wx' && !held) {
          const sync = handle.sync.bind(handle);
          vi.spyOn(handle, 'sync').mockImplementationOnce(async () => {
            held = true;
            blocked.open();
            await release.promise;
            await sync();
            drained = true;
          });
        }
        return handle;
      });
      const renamed = vi.mocked(rename).mockImplementation(fs.rename);
      const requests: string[] = [];
      const atDecision = (url: string) => {
        if (url === '/v7/inbox/decisions') {
          polled = true;
          renamed.mockClear();
        }
        return undefined;
      };
      const run = pollPass(f, () => before.body.clockFloor, { respond: atDecision }, [], requests).finally(() => { settled = true; });
      const outcome = run.then((value) => ({ value }), (error: unknown) => ({ error }));
      try {
        const first = await Promise.race([blocked.promise, outcome]);
        expect(held, JSON.stringify({ first, requests })).toBe(true);
        elapsed = 1_000 + jump;
        await new Promise<void>((complete) => setImmediate(complete));
        expect(settled).toBe(false);
        release.open();
        await expect(outcome).resolves.toMatchObject({ value: { ok: false, error: { code: 'interrupted' } } });
        expect(drained).toBe(true);
        expect(renamed).not.toHaveBeenCalled();
        if (budget === 'device') expect(requests).toEqual(['GET /v7/inbox/decisions', 'GET /v7/inbox/intents', 'GET /v7/inbox/review-opens']);
        expect(provider.connections.attempts).toBe(0);
        expect(provider.requests).toHaveLength(0);
        expect((await readHead(f.executor)).approvalJournal).toEqual(journal);
        expect(requests.filter((line) => line.endsWith('/ack'))).toEqual([]);
        expect(value(await f.mailbox('executor').poll('decisions')).record).toEqual(decision.record);
      } finally {
        release.open();
        await outcome;
        renamed.mockRestore();
        opened.mockRestore();
        clock.mockRestore();
      }
    } finally { await provider.close(); }
  }), 25_000);

  it('admits no custody evaluation whose device budget no longer fits the pass', () => trial(async (f) => {
    const provider = await fixtureProvider(f);
    try {
      const decision = await approvedRead(f);
      const before = await readHead(f.executor);
      let elapsed = Math.floor(performance.now());
      const clock = vi.spyOn(performance, 'now').mockImplementation(() => elapsed);
      const late = (url: string) => {
        if (url === '/v7/inbox/decisions') elapsed += 70_000;
        return undefined;
      };
      const requests: string[] = [];
      try {
        expect(await pollPass(f, () => before.clockFloor, { respond: late }, [], requests)).toMatchObject({ ok: false, error: { code: 'interrupted' } });
      } finally { clock.mockRestore(); }
      expect(provider.connections.attempts).toBe(0);
      expect((await readHead(f.executor)).approvalJournal).toEqual(before.approvalJournal);
      expect(requests.filter((line) => line.endsWith('/ack'))).toEqual([]);
      expect(value(await f.mailbox('executor').poll('decisions')).record).toEqual(decision.record);
    } finally { await provider.close(); }
  }), 25_000);

  it('only reads rotation from a verified executor seat before preparing the pass', () => trial(async (f) => {
    const missing = join(f.directory, 'missing-record');
    const alias = join(f.directory, 'record-symlink');
    const invalid = join(f.directory, 'invalid-signature');
    for (const directory of [missing, alias, invalid]) await mkdir(directory, { mode: 0o700 });
    await symlink(seatPath(f.executor), seatPath(alias));
    const current = await readSeat(f.executor);
    const { signature } = current;
    await save(seatPath(invalid), { ...current, signature: `${signature[0] === 'A' ? 'B' : 'A'}${signature.slice(1)}` });
    const clock = () => current.body.clockFloor;
    const relay = await passRelay(f);
    const quiet = vi.spyOn(process.stdout, 'write').mockImplementation(() => true);
    try {
      const outcomes = [];
      for (const directory of [missing, alias, invalid, f.agent]) {
        const refused = await runPollPassAt(directory, relay.link, clock);
        outcomes.push(refused.ok ? 'allowed' : refused.error.code);
      }
      expect(outcomes).toEqual(Array.from({ length: 4 }, () => 'approval_invalid'));
      expect(relay.requests).toEqual([]);
      expect(value(await withSeat(f.executor, clock, (seat) => Promise.resolve(readV7PollRotationInSession(seat))))).toBe(0);
      expect(value(await runPollPassAt(f.executor, relay.link, clock))).toBe(0);
      expect(relay.requests).toEqual(['GET /v7/inbox/intents', 'GET /v7/inbox/review-opens', 'GET /v7/inbox/decisions']);
    } finally {
      quiet.mockRestore();
      await relay.close();
    }
  }), 25_000);

  it('confirms rotation without returning the private seat and propagates an unconfirmed CAS', () => trial(async (f) => {
    expectTypeOf<Awaited<ReturnType<typeof rotateV7PollPassInSession>>>().extract<{ ok: true }>().toEqualTypeOf<{ ok: true; value: undefined }>();
    const before = await readSeat(f.executor);
    const clock = () => before.body.clockFloor;
    const changed = await rotateAt(f, 3, clock);
    const stored = await readSeat(f.executor);
    expect(stored.body.state).toMatchObject({ phase: 'executor', pollRotation: 3 });
    expect(stored.body.generation).toBeGreaterThan(before.body.generation);
    expect(changed.ok).toBe(true);
    if (changed.ok) expect(typeof changed.value).toBe('undefined');
    const error = conflict('Synthetic failed rotation CAS');
    const replace = vi.spyOn(localFiles, 'replaceV7Bytes').mockResolvedValueOnce(err(error));
    try {
      expect(await rotateAt(f, 1, clock)).toEqual(err(error));
      expect(replace).toHaveBeenCalledOnce();
      expect((await readSeat(f.executor)).body.generation).toBe(stored.body.generation);
    } finally { replace.mockRestore(); }
  }), 25_000);

  it.each(['export', 'first send', 'send after transport refusal'] as const)('stops a rotated pass after a seat-wide failure at %s', (failure) => trial(async (f) => {
    const first = await f.submit();
    const prior = await finishDenied(f, first.record, 'rotated-first-receipt');
    if (failure === 'send after transport refusal') {
      await f.receipt(prior.path);
      f.setTime(1_000);
      await f.renew(f.executor, f.agent);
      const second = await f.submit(join(f.directory, 'rotated-second-intent'));
      await finishDenied(f, second.record, 'rotated-second-receipt');
    }
    const at = (await readSeat(f.executor)).body.clockFloor;
    expect((await rotateAt(f, 3, () => at)).ok).toBe(true);
    const before = await readSeat(f.executor);
    const refusal = { armed: failure === 'export', sends: 0 };
    const connection = () => {
      if (failure === 'first send' || (failure === 'send after transport refusal' && refusal.sends === 1)) refusal.armed = true;
    };
    const respond = (url: string) => {
      if (url !== '/v7/inbox/receipts') return undefined;
      refusal.sends += 1;
      return 'refuse' as const;
    };
    const requests: string[] = [];
    const result = await pollPass(f, () => refusal.armed ? NaN : at, { connection, respond }, [], requests);
    expect(result).toMatchObject(failure === 'export' ? { error: { code: 'interrupted' } } : { error: { code: 'conflict', message: 'Local v7 clock would roll back' } });
    expect(requests.filter((line) => line.startsWith('GET'))).toEqual([]);
    expect(requests.filter((line) => line.endsWith('/ack'))).toEqual([]);
    expect(requests.filter((line) => line === 'POST /v7/inbox/receipts')).toHaveLength(failure === 'send after transport refusal' ? 1 : 0);
    const after = await readSeat(f.executor);
    expect(after.body.generation).toBe(before.body.generation);
    expect(after.body.state).toMatchObject({ phase: 'executor', pollRotation: 3 });
  }, true), 25_000);

  it.each(['rollback', 'fsync'] as const)('stops polling other nonempty lanes on the first seat-wide %s refusal', (failure) => trial(async (f) => {
    const { record } = await f.submit();
    const review = join(f.directory, 'queued-review');
    expect((await f.review('review-open', f.owner, record.id, review)).code).toBe(0);
    value(await f.mailbox('owner').send('review-opens', v7MailRecordSchema.parse(await read(review))));
    value(await f.mailbox('agent').send('intents', await laterIntent(f)));
    const at = f.start + 1_000;
    let now = at;
    let armed = false;
    const actual = await vi.importActual<{ open: typeof open }>('node:fs/promises');
    const files = vi.mocked(open).mockImplementation(async (path, flags, mode) => {
      const handle = await actual.open(path, flags, mode);
      if (typeof path === 'string' && path.startsWith(join(f.executor, '.pending-')) && flags === 'wx' && armed) {
        armed = false;
        vi.spyOn(handle, 'sync').mockRejectedValueOnce(Object.assign(new Error('Synthetic seat sync failure'), { code: 'EIO' }));
      }
      return handle;
    });
    const polled = (url: string) => {
      if (url !== '/v7/inbox/intents') return undefined;
      if (failure === 'rollback') now = f.start - 1;
      else armed = true;
      return undefined;
    };
    const requests: string[] = [];
    try {
      expect(await pollPass(f, () => now, { respond: polled }, [], requests)).toMatchObject({ ok: false });
    } finally { files.mockRestore(); }
    expect(armed).toBe(false);
    expect(requests).toEqual(failure === 'rollback' ? ['GET /v7/inbox/intents'] : ['GET /v7/inbox/intents', 'GET /v7/inbox/review-opens']);
    expect((await readHead(f.executor)).approvalJournal?.challenge).toBeNull();
  }, true), 25_000);

  it('continues independent receipt delivery after a future intent is deferred without ACK', () => trial(async (f) => {
    const { record } = await f.submit();
    const existing = await finishDenied(f, record, 'receipt-independent-of-future-intent');
    const future = await laterIntent(f, f.start + 2_000);
    value(await f.mailbox('agent').send('intents', future));
    const requests: string[] = [];
    expect(await pollPass(f, () => f.start + 1_000, {}, [], requests)).toMatchObject({ error: { code: 'interrupted' } });
    expect(requests.filter((line) => line.endsWith('/ack'))).toEqual([]);
    expect(value(await f.mailbox('executor').poll('intents')).record).toEqual(future);
    expect(value(await f.mailbox('agent').poll('receipts')).record).toEqual(await read(existing.path));
  }, true), 25_000);

  it('checks the rejection against the seat that rejected the delivery and keeps a renewal out of the pass', () => trial(async (f) => {
    f.setTime(1_000);
    await f.renew(f.agent);
    const path = join(f.directory, 'next-epoch-intent.json');
    value(await f.participant(['intent', f.agent, join(f.directory, 'input.json'), path]));
    const record = v7MailRecordSchema.parse(await read(path));
    value(await f.mailbox('agent').send('intents', record));
    const before = await readHead(f.executor);
    const accept = () => f.participant(['accept', f.executor, join(f.owner, 'roster.json'), join(f.owner, 'grant.json')]);
    const contender: Promise<Awaited<ReturnType<typeof accept>>>[] = [];
    const renew = (url: string) => {
      if (url === '/v7/inbox/intents') contender.push(accept());
      return undefined;
    };
    const requests: string[] = [];
    expect(await pollPass(f, () => f.start + 1_000, { respond: renew }, [], requests)).toEqual(ok(1));
    expect(await contender[0]).toMatchObject({ error: { code: 'conflict' } });
    expect((await readHead(f.executor)).approvalJournal).toBeUndefined();
    expect(requests.filter((line) => line.endsWith('/ack'))).toEqual(['POST /v7/inbox/intents/ack']);
    expect(value(await f.mailbox('executor').poll('intents')).record).toBeNull();
    value(await accept());
    expect((await readHead(f.executor)).grant.body.header.epoch).toBeGreaterThan(before.grant.body.header.epoch);
  }, true), 25_000);

  it.each(['rollback', 'expiry'] as const)('distinguishes an untrustworthy review sample from ordinary expiry: %s', (boundary) => trial(async (f) => {
    const first = await f.submit();
    const denied = await finishDenied(f, first.record, 'historical-review-receipt');
    await f.receipt(denied.path);
    f.setTime(1_000);
    await f.renew(f.executor, f.agent);
    const second = await f.submit(join(f.directory, 'review-clock-intent'));
    const path = join(f.directory, 'review-clock-input');
    expect((await f.review('review-open', f.owner, second.record.id, path)).code).toBe(0);
    const review = v7MailRecordSchema.parse(await read(path));
    value(await f.mailbox('owner').send('review-opens', review));
    const prior = (await readHead(f.executor)).receiptOutbox?.at(0);
    if (!prior) throw new Error('Missing historical receipt');
    const higher = f.start + 2_000;
    const reviewExpiry = f.start + 1_000 + v7ReviewMs;
    expect(prior.deadline).toBeGreaterThan(reviewExpiry);
    let now = higher;
    const clock = () => now;
    const readBytes = localFiles.readV7Bytes;
    const prepare = vi.spyOn(localFiles, 'readV7Bytes').mockImplementation(async (...args) => {
      const read = await readBytes(...args);
      if (args[0] === join(f.executor, 'fixture-peer.json')) now = boundary === 'rollback' ? higher - 1 : reviewExpiry;
      return read;
    });
    const sent: PassRelay['posted'] = [];
    const requests: string[] = [];
    try {
      const result = await pollPass(f, clock, {}, sent, requests);
      const head = await readHead(f.executor);
      expect(head.clockFloor).toBe(boundary === 'rollback' ? higher : reviewExpiry);
      expect(head.approvalJournal?.challenge).toBeNull();
      if (boundary === 'expiry') {
        expect(sent).toEqual([{ url: '/v7/inbox/receipts', body: receiptDispatch(prior.receipt, prior.deadline) }]);
        return;
      }
      expect(result).toMatchObject({ error: { code: 'conflict', message: 'Local v7 clock would roll back' } });
      expect(requests.filter((line) => line.endsWith('/ack'))).toEqual([]);
      expect(sent).toEqual([]);
      expect(value(await f.mailbox('executor').poll('review-opens')).record).toEqual(review);
    } finally { prepare.mockRestore(); }
    now = higher;
    const resent: PassRelay['posted'] = [];
    const again: string[] = [];
    expect(await pollPass(f, clock, {}, resent, again)).toEqual(ok(1));
    expect(resent.map(({ url }) => url)).toEqual(['/v7/inbox/challenges', '/v7/inbox/receipts']);
    expect(resent[1]).toEqual({ url: '/v7/inbox/receipts', body: receiptDispatch(prior.receipt, prior.deadline) });
    expect(again.filter((line) => line.endsWith('/ack'))).toEqual(['POST /v7/inbox/review-opens/ack']);
  }, true), 25_000);

  it.each(['rollback', 'stable'] as const)('confirms an inner grant expiry after its observation write: %s', (boundary) => trial(async (f) => {
    const first = await f.submit();
    await f.receipt((await finishDenied(f, first.record, 'historical-receipt-for-inner-expiry')).path);
    const path = join(f.directory, 'inner-expiry-intent');
    value(await f.participant(['intent', f.agent, join(f.directory, 'input.json'), path]));
    const record = v7MailRecordSchema.parse(await read(path));
    value(await f.mailbox('agent').send('intents', record));
    const head = await readHead(f.executor);
    const deadline = v7ApprovalAuthority(head.roster, head.grant).deadline;
    const prior = head.receiptOutbox?.at(0);
    if (!prior) throw new Error('Missing historical receipt');
    expect(prior.deadline).toBeGreaterThan(deadline);
    let now = deadline - 1;
    const receiving = { active: false, rolled: false };
    const respond = (url: string) => {
      receiving.active = url === '/v7/inbox/intents';
      if (receiving.active) now = deadline;
      return undefined;
    };
    const original = localFiles.replaceV7Bytes;
    const store = vi.spyOn(localFiles, 'replaceV7Bytes').mockImplementation(async (...args) => {
      const written = await original(...args);
      if (boundary === 'rollback' && receiving.active && !receiving.rolled && args[0] === f.executor) {
        receiving.rolled = true;
        now = deadline - 1;
      }
      return written;
    });
    const sent: PassRelay['posted'] = [];
    const requests: string[] = [];
    try {
      const result = await pollPass(f, () => now, { respond }, sent, requests);
      expect(requests.filter((line) => line.endsWith('/ack'))).toEqual([]);
      expect((await readHead(f.executor)).clockFloor).toBe(deadline);
      expect(value(await f.mailbox('executor').poll('intents')).record).toEqual(record);
      if (boundary === 'rollback') {
        expect(result).toMatchObject({ error: { code: 'conflict', message: 'Local v7 clock would roll back' } });
        expect(receiving.rolled).toBe(true);
        expect(sent).toEqual([]);
        expect(requests).toEqual(['GET /v7/inbox/intents']);
        return;
      }
      expect(result).toMatchObject({ error: { code: 'interrupted', message: 'V7 custody did not confirm intents delivery (credential_expired)' } });
      expect(sent).toEqual([{ url: '/v7/inbox/receipts', body: receiptDispatch(prior.receipt, prior.deadline) }]);
    } finally { store.mockRestore(); }
  }), 25_000);

  it('suppresses the entire receipt retry batch after an invalid first review clock sample', () => trial(async (f) => {
    const first = await f.submit();
    await f.receipt((await finishDenied(f, first.record, 'historical-receipt-for-invalid-clock')).path);
    f.setTime(1_000);
    await f.renew(f.executor, f.agent);
    const next = await f.submit(join(f.directory, 'invalid-clock-intent'));
    const input = join(f.directory, 'invalid-clock-review');
    expect((await f.review('review-open', f.owner, next.record.id, input)).code).toBe(0);
    const review = v7MailRecordSchema.parse(await read(input));
    value(await f.mailbox('owner').send('review-opens', review));
    const prior = (await readHead(f.executor)).receiptOutbox?.at(0);
    if (!prior) throw new Error('Missing historical receipt');
    const now = f.start + 1_001;
    expect(prior.deadline).toBeGreaterThan(now);
    let sample = now;
    const respond = (url: string) => {
      if (url === '/v7/inbox/review-opens') sample = 0;
      return undefined;
    };
    const sent: PassRelay['posted'] = [];
    const requests: string[] = [];
    expect(await pollPass(f, () => sample, { respond }, sent, requests)).toMatchObject({ error: { code: 'conflict', message: 'Local v7 clock would roll back' } });
    expect(requests).toEqual(['GET /v7/inbox/intents', 'GET /v7/inbox/review-opens']);
    expect(sent).toEqual([]);
    expect(value(await f.mailbox('executor').poll('review-opens')).record).toEqual(review);
  }, true), 25_000);

  it('does not send a challenge when the signed review expires after its custody write', () => trial(async (f) => {
    const { record } = await f.submit();
    const input = join(f.directory, 'short-review');
    expect((await f.review('review-open', f.owner, record.id, input)).code).toBe(0);
    const review = v7MailRecordSchema.parse(await read(input));
    value(await f.mailbox('owner').send('review-opens', review));
    let now = f.start + 1_000;
    let armed = false;
    const respond = (url: string) => {
      armed = url === '/v7/inbox/review-opens';
      return undefined;
    };
    const original = localFiles.replaceV7Bytes;
    const store = vi.spyOn(localFiles, 'replaceV7Bytes').mockImplementation(async (...args) => {
      const written = await original(...args);
      if (armed && args[0] === f.executor) {
        const { state } = v7SeatSchema.parse(JSON.parse(Buffer.from(args[2]).toString())).body;
        if (state.phase === 'executor' && state.journal?.challenge) {
          armed = false;
          now = f.start + v7ReviewMs;
        }
      }
      return written;
    });
    const sent: PassRelay['posted'] = [];
    const requests: string[] = [];
    try {
      expect(await pollPass(f, () => now, { respond }, sent, requests)).toMatchObject({ ok: false });
      expect(now).toBe(f.start + v7ReviewMs);
      expect(sent.filter(({ url }) => url === '/v7/inbox/challenges')).toEqual([]);
      expect(requests.filter((line) => line.endsWith('/ack'))).toEqual([]);
      expect(value(await f.mailbox('executor').poll('review-opens')).record).toEqual(review);
    } finally { store.mockRestore(); }
  }, true), 25_000);

  it('preserves the final exhausted intent sample across a new seat session', () => trial(async (f) => {
    const { destination } = await f.submit();
    const before = await readSeat(f.executor);
    if (before.body.state.phase !== 'executor' || !before.body.state.journal) throw new Error('Missing fixture journal');
    const deadline = Math.min(before.body.state.journal.expiresAt, f.trust.deadline);
    let now = deadline - 6 * 256 - 1;
    const floors: number[] = [];
    const original = localFiles.replaceV7Bytes;
    const durable = vi.spyOn(localFiles, 'replaceV7Bytes').mockImplementation(async (...args) => {
      const saved = await original(...args);
      if (saved.ok && args[0] === f.executor) {
        floors.push(v7SeatSchema.parse(JSON.parse(Buffer.from(args[2]).toString())).body.clockFloor);
        if (floors.length < 7) now += 256;
        else if (floors.length === 7) now = deadline;
      }
      return saved;
    });
    const args = ['receive-intent', f.executor, destination];
    const stdout = vi.fn();
    const stderr = vi.fn();
    try {
      expect(await runCommand(args, stdout, stderr, () => now)).not.toBe(0);
      expect(stdout).not.toHaveBeenCalled();
      expect(stderr).not.toHaveBeenCalledWith(expect.stringContaining('delivery='));
      expect(floors[6]).toBe(deadline - 1);
      const after = await readSeat(f.executor);
      expect(after.body.clockFloor).toBeGreaterThanOrEqual(deadline);
      expect(after.body.state).toEqual(before.body.state);
    } finally { durable.mockRestore(); }
    expect(await runCommand(args, stdout, vi.fn(), () => deadline - 1)).toBe(EXIT_CODE_BY_ERROR_CODE.conflict);
    expect(stdout).not.toHaveBeenCalled();
    expect(f.invoke).not.toHaveBeenCalled();
  }), 25_000);

  it('does not retry a real result gate fsync failure while confirming an occupied intent', () => trial(async (f) => {
    await f.submit();
    const input = join(f.directory, 'occupied-intent-input');
    await save(input, await laterIntent(f));
    const bytes = await readFile(seatPath(f.executor));
    const { body: { generation } } = await readSeat(f.executor);
    const original = await vi.importActual<{ open: typeof open }>('node:fs/promises');
    const failure = Object.assign(new Error('Result confirmation fsync failed'), { code: 'EIO' });
    let attempts = 0;
    const files = vi.mocked(open).mockImplementation(async (path, flags, mode) => {
      const handle = await original.open(path, flags, mode);
      if (typeof path === 'string' && path.startsWith(join(f.executor, '.pending-')) && flags === 'wx') {
        if (++attempts === 1) vi.spyOn(handle, 'sync').mockRejectedValueOnce(failure);
      }
      return handle;
    });
    try {
      await expect(runV7Participant(['receive-intent', f.executor, input], () => f.start + 1_000)).rejects.toBe(failure);
      expect(attempts).toBe(1);
      expect(await readFile(seatPath(f.executor))).toEqual(bytes);
      expect((await readSeat(f.executor)).body.generation).toBe(generation);
      expect(f.invoke).not.toHaveBeenCalled();
    } finally { files.mockRestore(); }
  }), 25_000);

  it.each(['rollback', 'stable'] as const)('confirms expired intent refusal before deciding whether to suppress a separate receipt: %s', (mode) => trial(async (f) => {
    const { record } = await f.submit();
    await finishDenied(f, record, 'retained-during-lease-refusal');
    const second = await laterIntent(f);
    value(await f.mailbox('agent').send('intents', second));
    const before = await readHead(f.executor);
    const retained = before.receiptOutbox?.at(0);
    const deadline = f.trust.deadline;
    if (!retained || retained.deadline <= deadline) throw new Error('Missing live independent receipt');
    let now = deadline - 1;
    let handlingIntent = false;
    const respond = (url: string) => {
      handlingIntent = url === '/v7/inbox/intents';
      if (handlingIntent) now = deadline;
      return undefined;
    };
    const original = localFiles.replaceV7Bytes;
    const durable = vi.spyOn(localFiles, 'replaceV7Bytes').mockImplementation(async (...args) => {
      const saved = await original(...args);
      if (saved.ok && handlingIntent && mode === 'rollback' && args[0] === f.executor) now = deadline - 1;
      return saved;
    });
    const sent: PassRelay['posted'] = [];
    const requests: string[] = [];
    try {
      const result = await pollPass(f, () => now, { respond }, sent, requests);
      expect(result).toMatchObject(mode === 'rollback' ? { error: { code: 'conflict', message: 'Local v7 clock would roll back' } }
        : { error: { code: 'interrupted', message: 'V7 custody did not confirm intents delivery (credential_expired)' } });
      expect(requests.filter((line) => line.endsWith('/ack'))).toEqual([]);
      expect(value(await f.mailbox('executor').poll('intents')).record).toEqual(second);
      expect(await readHead(f.executor)).toEqual({ ...before, clockFloor: deadline });
      if (mode === 'rollback') {
        expect(sent).toEqual([]);
        expect(requests).toEqual(['GET /v7/inbox/intents']);
      } else expect(sent).toEqual([{ url: '/v7/inbox/receipts', body: receiptDispatch(retained.receipt, retained.deadline) }]);
    } finally { durable.mockRestore(); }
  }, true), 25_000);

  it.each(['stable', 'rollback', 'bounded'] as const)('reports occupied intent custody only after its result gate: %s', (mode) => trial(async (f) => {
    const { record } = await f.submit();
    const retained = await finishDenied(f, record, 'held-receipt');
    const second = await laterIntent(f);
    value(await f.mailbox('agent').send('intents', second));
    const deadline = f.trust.deadline;
    let now = mode === 'bounded' ? deadline - 6 * 256 : f.start + 1_000;
    let refuseNext = false;
    let writes = 0;
    let confirmingIntent = false;
    const clock = () => {
      if (!refuseNext) return now;
      refuseNext = false;
      return now - 1;
    };
    const respond = (url: string) => {
      confirmingIntent = url === '/v7/inbox/intents';
      if (confirmingIntent) now += 1;
      return undefined;
    };
    const original = localFiles.replaceV7Bytes;
    const durable = vi.spyOn(localFiles, 'replaceV7Bytes').mockImplementation(async (...args) => {
      const saved = await original(...args);
      if (saved.ok && confirmingIntent && args[0] === f.executor) {
        writes++;
        if (mode === 'rollback' || (mode === 'bounded' && now === deadline)) refuseNext = true;
        else if (mode === 'bounded') now = Math.min(now + 256, deadline);
      }
      return saved;
    });
    const sent: PassRelay['posted'] = [];
    const requests: string[] = [];
    try {
      const result = await pollPass(f, clock, { respond }, sent, requests);
      expect(requests.filter((line) => line.endsWith('/ack'))).toEqual([]);
      expect(value(await f.mailbox('executor').poll('intents')).record).toEqual(second);
      if (mode === 'stable') {
        expect(result).toEqual(ok(0));
        expect(sent).toMatchObject([{ url: '/v7/inbox/receipts', body: { receipt: await read(retained.path) } }]);
        expect(value(await f.mailbox('agent').poll('receipts')).record).toEqual(await read(retained.path));
      } else {
        expect(result).toMatchObject({ ok: false });
        expect(requests).toEqual(['GET /v7/inbox/intents']);
        expect(sent).toEqual([]);
      }
      expect(writes).toBe(mode === 'bounded' ? 7 : 1);
      if (mode === 'bounded') expect((await readSeat(f.executor)).body.clockFloor).toBeGreaterThanOrEqual(deadline);
    } finally { durable.mockRestore(); }
  }, true), 25_000);

  it('does not count a positive ACK response first observed after the intent cutoff', () => trial(async (f) => {
    const path = join(f.directory, 'intent-with-late-ack');
    value(await f.participant(['intent', f.agent, join(f.directory, 'input.json'), path]));
    const record = v7MailRecordSchema.parse(await read(path));
    const sender = f.mailbox('agent');
    value(await sender.send('intents', record));
    let now = f.start;
    const issued = signal();
    const releaseResponse = signal();
    const hold = async (url: string) => {
      if (url !== '/v7/inbox/intents/ack') return;
      issued.resolve();
      await releaseResponse.promise;
    };
    const requests: string[] = [];
    const pass = pollPass(f, () => now, { hold }, [], requests);
    let contender: Result<true, AppError> | undefined;
    try {
      await Promise.race([issued.promise, pass.then(() => { throw new Error('Poll returned before ACK'); })]);
      const head = await readHead(f.executor);
      if (!head.approvalJournal) throw new Error('Missing fixture intent cutoff');
      contender = await withSeat(f.executor, () => now, () => Promise.resolve(ok(true)));
      now = head.approvalJournal.expiresAt;
    } finally { releaseResponse.resolve(); await pass; }
    expect(await pass).toMatchObject({ ok: false, error: { code: 'interrupted' } });
    expect(contender).toMatchObject({ error: { code: 'conflict' } });
    expect(requests.filter((line) => line.endsWith('/ack'))).toEqual(['POST /v7/inbox/intents/ack']);
    expect(value(await sender.send('intents', record)).status).toBe('acked');
  }, true), 25_000);

  it('does not ACK or retry after rollback on return from a receipt send', () => trial(async (f) => {
    const { record } = await f.submit();
    const challenge = await f.open(record);
    value(challenge.result);
    const decision = await f.decision(challenge.output, 'deny');
    let now = f.start + 1_000;
    const respond = (url: string) => {
      if (url === '/v7/inbox/receipts') now = f.start;
      return undefined;
    };
    const sent: PassRelay['posted'] = [];
    const requests: string[] = [];
    expect(await pollPass(f, () => now, { respond }, sent, requests)).toMatchObject({ ok: false });
    expect(sent.map(({ url }) => url)).toEqual(['/v7/inbox/receipts']);
    expect(requests.filter((line) => line.endsWith('/ack'))).toEqual([]);
    expect(value(await f.mailbox('executor').poll('decisions')).record).toEqual(decision.record);
  }, true), 25_000);

  it('keeps the first mailbox cutoff observation even when the next sample rolls back', () => trial(async (f) => {
    const { record } = await f.submit();
    await finishDenied(f, record, 'receipt-for-mailbox-cutoff');
    const prior = (await readHead(f.executor)).receiptOutbox?.at(0);
    if (!prior) throw new Error('Missing retained receipt');
    const { deadline } = prior;
    const batch = join(f.directory, 'receipt-before-mailbox-cutoff');
    value(await runV7Participant(['receipt-outbox', f.executor, batch], () => deadline - 1));
    expect((await readSeat(f.executor)).body.clockFloor).toBe(deadline - 1);
    const receipt = receiptDispatch(prior.receipt, deadline);
    const clock = vi.fn(() => deadline - 1).mockReturnValueOnce(deadline);
    const relay = await passRelay(f);
    try {
      expect(await withSeat(f.executor, clock, (seat) => sendV7MailInSession(seat, relay.link, 'receipts', receipt, v7EffectDeadline(deadline))))
        .toMatchObject({ ok: false });
      expect(relay.requests).toEqual([]);
    } finally { await relay.close(); }
    expect(value(await withSeat(f.executor, () => deadline, (seat) => Promise.resolve(ok(seat.current()))))
      .record.body.clockFloor).toBeGreaterThanOrEqual(deadline);
  }, true), 25_000);

  it('does not ACK or retry the batch after the first post-SEND sample drops below the actual observation', () => trial(async (f) => {
    const { record } = await f.submit();
    const challenge = await f.open(record);
    value(challenge.result);
    const decision = await f.decision(challenge.output, 'deny');
    const observed = f.start + 1_000;
    let drop = false;
    const clock = () => {
      if (!drop) return observed;
      drop = false;
      return observed - 1;
    };
    const floors: number[] = [];
    const hold = async (url: string) => {
      if (url !== '/v7/inbox/receipts') return;
      floors.push((await readSeat(f.executor)).body.clockFloor);
      drop = true;
    };
    const sent: PassRelay['posted'] = [];
    const requests: string[] = [];
    expect(await pollPass(f, clock, { hold }, sent, requests)).toMatchObject({ error: { code: 'interrupted', message: 'V7 custody did not authorize decisions send (conflict)' } });
    expect(floors).toEqual([observed]);
    expect(sent.map(({ url }) => url)).toEqual(['/v7/inbox/receipts']);
    expect(requests.filter((line) => line.endsWith('/ack'))).toEqual([]);
    expect(requests.at(-1)).toBe('POST /v7/inbox/receipts');
    expect(value(await f.mailbox('executor').poll('decisions')).record).toEqual(decision.record);
  }, true), 25_000);

  it.each(['current', 'behind'] as const)('requires a current actual-clock sample after waiting for the mailbox forecast horizon: %s', (mode) => trial(async (f) => {
    const { record } = await f.submit();
    await finishDenied(f, record, 'receipt-after-forecast-horizon');
    const entry = (await readHead(f.executor)).receiptOutbox?.at(0);
    if (!entry) throw new Error('Missing fixture receipt');
    value(await withSeat(f.executor, () => f.start, (seat) => seat.commitObservation(f.start, f.start + 128)));
    const issue = vi.fn(() => 'submitted');
    vi.useFakeTimers({ toFake: ['Date', 'setTimeout'] });
    try {
      vi.setSystemTime(mode === 'current' ? f.start : f.start - 1_000);
      const dispatch = withV7PassSeat(f.executor, (seat) => seat.gate(v7EffectDeadline(entry.deadline))(issue));
      await vi.advanceTimersByTimeAsync(128);
      expect(issue).not.toHaveBeenCalled();
      await vi.advanceTimersByTimeAsync(1);
      const result = await dispatch;
      if (mode === 'current') {
        expect(result).toEqual(ok('submitted'));
        expect(issue).toHaveBeenCalledOnce();
      } else {
        expect(result).toMatchObject({ error: { code: 'conflict' } });
        expect(issue).not.toHaveBeenCalled();
      }
    } finally { vi.useRealTimers(); }
  }), 25_000);

  it.each(['at', 'below'] as const)('handles a new poll pass first sampled %s the inherited coverage floor', (position) => trial(async (f) => {
    const { record } = await f.submit();
    const input = join(f.directory, 'covered-review');
    expect((await f.review('review-open', f.owner, record.id, input)).code).toBe(0);
    value(await f.mailbox('owner').send('review-opens', v7MailRecordSchema.parse(await read(input))));
    let now = f.start + 1_000;
    let covering = false;
    const respond = (url: string) => {
      covering = url === '/v7/inbox/review-opens';
      return undefined;
    };
    const replace = localFiles.replaceV7Bytes;
    const store = vi.spyOn(localFiles, 'replaceV7Bytes').mockImplementation(async (directory, name, bytes, compare, admit, gate) => replace(directory, name, bytes, async () => {
      const checked = await compare();
      if (checked.ok && covering && directory === f.executor && admit) now += 12;
      return checked;
    }, admit, gate));
    const sent: PassRelay['posted'] = [];
    const requests: string[] = [];
    try {
      expect(await pollPass(f, () => now, { respond }, sent, requests)).toEqual(ok(1));
    } finally { store.mockRestore(); }
    expect(sent.map(({ url }) => url)).toEqual(['/v7/inbox/challenges']);
    expect(requests.filter((line) => line.endsWith('/ack'))).toEqual(['POST /v7/inbox/review-opens/ack']);
    const saved = await readSeat(f.executor);
    const { clockFloor } = saved.body;
    expect(clockFloor).toBeGreaterThan(now);
    const noClock = () => { throw new Error('Snapshot consulted wall clock'); };
    const checkpoint = value(await runV7Participant(['checkpoint', f.executor], noClock));
    const pin = checkpoint.slice('checkpoint='.length);
    const archive = join(f.directory, 'covered-seat-backup');
    expect(value(await runV7Participant(['backup', f.executor, archive, pin], noClock))).toBe('backup=verified');
    expect(await read(archive)).toEqual(saved);
    expect(await readSeat(f.executor)).toEqual(saved);
    const next: string[] = [];
    const result = await pollPass(f, () => position === 'below' ? clockFloor - 1 : clockFloor, {}, [], next);
    if (position === 'below') {
      expect(result).toMatchObject({ error: { code: 'conflict' } });
      expect(next).toEqual([]);
      expect(await readSeat(f.executor)).toEqual(saved);
      return;
    }
    expect(result).toEqual(ok(0));
    expect(value(await f.mailbox('owner').poll('challenges')).record).not.toBeNull();
  }), 25_000);

  it('reserves time for four independent eligible retries within successive slow poll passes', () => trial(async (f) => {
    for (let index = 0; index < 4; index++) {
      if (index > 0) {
        f.setTime(index * 1_000);
        await f.renew(f.executor, f.agent);
      }
      const { record } = await f.submit(join(f.directory, `budget-order-${index}`));
      const { path } = await finishDenied(f, record, `budget-receipt-${index}`);
      expect(await f.receipt(path)).toBe('receipt=denied');
    }
    const retained = (await readHead(f.executor)).receiptOutbox ?? [];
    expect(retained).toHaveLength(4);
    const now = f.start + 4_000;
    f.setTime(4_000);
    value(await f.mailbox('agent').send('intents', await laterIntent(f, now + 1_000)));
    const elapsed = { ms: 10_000 };
    const monotonic = vi.spyOn(performance, 'now').mockImplementation(() => elapsed.ms);
    const respond = (url: string) => {
      elapsed.ms += url === '/v7/inbox/intents' ? 16_000 : 9_000;
      return undefined;
    };
    try {
      const sent: PassRelay['posted'] = [];
      for (let pass = 0; pass < 3; pass++) {
        const start = elapsed.ms;
        await pollPass(f, () => now, { respond }, sent);
        expect(elapsed.ms - start).toBeLessThan(76_000);
      }
      expect(new Set(sent.map(({ body }) => v7ReceiptDispatchSchema.parse(body).receipt.id))).toEqual(new Set(retained.map(({ receipt }) => receipt.id)));
      expect((await readHead(f.executor)).receiptOutbox).toEqual(retained);
    } finally { monotonic.mockRestore(); }
  }, true), 25_000);

  it('reaches a waiting decision behind busy lanes and puts the starved unit first on the next pass', () => trial(async (f) => {
    for (let index = 0; index < 3; index++) {
      f.setTime(index * 1_000);
      if (index > 0) await f.renew(f.executor, f.agent);
      const { record } = await f.submit(join(f.directory, `rotation-order-${index}`));
      const { path } = await finishDenied(f, record, `rotation-receipt-${index}`);
      expect(await f.receipt(path)).toBe('receipt=denied');
    }
    f.setTime(3_000);
    await f.renew(f.executor, f.agent);
    const { record } = await f.submit(join(f.directory, 'rotation-waiting'));
    const challenge = await f.open(record);
    value(challenge.result);
    const shown = await f.transfer('challenges', 'executor', 'owner', challenge.output);
    expect((await f.review('review', f.owner, shown.destination)).code).toBe(0);
    await shown.ack();
    const decided = join(f.directory, 'rotation-decision.json');
    expect((await f.review('review-decide', f.owner, shown.destination, shown.record.id, 'deny', decided)).code).toBe(0);
    const decision = v7MailRecordSchema.parse(await read(decided));
    value(await f.mailbox('owner').send('decisions', decision));
    const retained = (await readHead(f.executor)).receiptOutbox ?? [];
    expect(retained).toHaveLength(3);
    const now = f.start + 3_500;
    const elapsed = { ms: 10_000 };
    const monotonic = vi.spyOn(performance, 'now').mockImplementation(() => elapsed.ms);
    const respond = (url: string) => {
      elapsed.ms += url === '/v7/inbox/decisions' ? 16_000 : 9_000;
      return undefined;
    };
    const event = (line: string) => line.startsWith('GET ') ? `poll:${line.slice('GET /v7/inbox/'.length)}` : `send:${line.slice('POST /v7/inbox/'.length)}`;
    try {
      const sent: PassRelay['posted'] = [];
      for (let pass = 0; pass < 3; pass++) {
        const requests: string[] = [];
        const start = elapsed.ms;
        await pollPass(f, () => now, { respond }, sent, requests);
        expect(elapsed.ms - start).toBeLessThan(76_000);
        const events = requests.filter((line) => !line.endsWith('/ack')).map(event);
        if (pass === 0) {
          expect(events.slice(0, 4)).toEqual(['poll:intents', 'poll:review-opens', 'poll:decisions', 'send:receipts']);
          expect((await readHead(f.executor)).approvalJournal?.decision).toMatchObject({ id: decision.id, phase: 'denied' });
          expect(value(await f.mailbox('executor').poll('decisions')).record).toBeNull();
          const { state } = (await readSeat(f.executor)).body;
          expect(state.phase === 'executor' && state.pollRotation).toBe(3);
        } else {
          expect(events[0]).toBe('send:receipts');
          expect(events.slice(-3)).toEqual(['poll:intents', 'poll:review-opens', 'poll:decisions']);
        }
      }
      const outbox = (await readHead(f.executor)).receiptOutbox ?? [];
      expect(outbox).toHaveLength(4);
      expect(new Set(sent.map(({ body }) => v7ReceiptDispatchSchema.parse(body).receipt.id))).toEqual(new Set(outbox.map(({ receipt }) => receipt.id)));
    } finally { monotonic.mockRestore(); }
  }, true), 25_000);

  it.each(['newer', 'older'] as const)('gates the second send of an exported batch at the %s cutoff', (cutoff) => trial(async (f) => {
    const first = await f.submit();
    const denied = await finishDenied(f, first.record, 'first-batched-receipt');
    await f.receipt(denied.path);
    f.setTime(1_000);
    await f.renew(f.executor, f.agent);
    const second = await f.submit(join(f.directory, 'second-batched-intent'));
    await finishDenied(f, second.record, 'second-batched-receipt');
    const [older, newer] = (await readHead(f.executor)).receiptOutbox ?? [];
    if (!older || !newer) throw new Error('Expected two retained receipts');
    expect(newer.deadline).toBeGreaterThan(older.deadline);
    let now = older.deadline - v7MailboxRequestTimeoutMs;
    const respond = (url: string) => {
      if (url === '/v7/inbox/receipts') now = cutoff === 'newer' ? newer.deadline : older.deadline;
      return undefined;
    };
    const sent: PassRelay['posted'] = [];
    const requests: string[] = [];
    await pollPass(f, () => now, { respond }, sent, requests);
    const expected = cutoff === 'newer' ? [older] : [older, newer];
    expect(sent).toEqual(expected.map(({ receipt, deadline }) => ({ url: '/v7/inbox/receipts', body: receiptDispatch(receipt, deadline) })));
    expect(requests.filter((line) => line.endsWith('/ack'))).toEqual([]);
    expect((await readHead(f.executor)).receiptOutbox).toEqual([older, newer]);
  }, true), 25_000);

  it.each([
    ['challenge', 'unchanged'], ['challenge', 'removed'], ['challenge', 'replaced'],
    ['receipt', 'unchanged'], ['receipt', 'removed'], ['receipt', 'replaced'],
    ['receipt-outbox', 'unchanged'], ['receipt-outbox', 'removed'], ['receipt-outbox', 'replaced'],
  ] as const)('confirms the %s output name again after the final observation CAS: %s', (kind, change) => trial(async (f) => {
    const { record } = await f.submit();
    const review = join(f.directory, 'output-preflight-review');
    const name = 'output-preflight-final';
    const output = join(f.directory, name);
    expect((await f.review('review-open', f.owner, record.id, review)).code).toBe(0);
    const command = async (): Promise<string[]> => {
      if (kind === 'challenge') return ['receive-review', f.executor, review, output];
      if (kind === 'receipt-outbox') {
        await finishDenied(f, record, 'output-preflight-retained');
        return ['receipt-outbox', f.executor, output];
      }
      const challenge = await f.open(record);
      value(challenge.result);
      const decision = await f.decision(challenge.output, 'deny');
      return ['receive-decision', f.executor, decision.destination, output];
    };
    const args = await command();
    let now = f.start + 1_000;
    let linked = false;
    let finalWrite = false;
    const linkHook = await atOutputSync(name, () => {
      linked = true;
      now += 500;
      return Promise.resolve();
    });
    const original = localFiles.replaceV7Bytes;
    const store = vi.spyOn(localFiles, 'replaceV7Bytes').mockImplementation(async (directory, ...parameters) => {
      const stored = await original(directory, ...parameters);
      if (stored.ok && directory === f.executor && linked && !finalWrite) {
        finalWrite = true;
        if (change !== 'unchanged') {
          const bytes = await readFile(output);
          await rename(output, join(f.directory, 'original-output'));
          if (change === 'replaced') await writeFile(output, bytes, { mode: 0o600 });
        }
      }
      return stored;
    });
    try {
      const out = vi.fn();
      const error = vi.fn();
      const code = await runCommand(args, out, error, () => now);
      expect(finalWrite).toBe(true);
      if (change === 'unchanged') {
        expect(code, JSON.stringify(error.mock.calls)).toBe(0);
        expect(out).toHaveBeenCalledOnce();
        expect(error).not.toHaveBeenCalled();
      } else {
        expect(code).toBe(EXIT_CODE_BY_ERROR_CODE.conflict);
        expect(out).not.toHaveBeenCalled();
        expect(error).toHaveBeenCalledExactlyOnceWith('executor: conflict\n');
      }
    } finally { store.mockRestore(); linkHook(); }
  }), 25_000);

  it.each(['deadline', 'rollback'] as const)('does not confirm receive-review after a %s during the final observation CAS', (boundary) => trial(async (f) => {
    const { record } = await f.submit();
    const input = join(f.directory, 'final-observation-review');
    const output = join(f.directory, 'final-observation-challenge');
    expect((await f.review('review-open', f.owner, record.id, input)).code).toBe(0);
    const deadline = f.start + v7ReviewMs;
    let now = f.start + 1_000;
    let finalObservationAt: number | undefined;
    let linked = false;
    const linkHook = await atOutputSync('final-observation-challenge', () => {
      linked = true;
      now += 500;
      return Promise.resolve();
    });
    const original = localFiles.replaceV7Bytes;
    const store = vi.spyOn(localFiles, 'replaceV7Bytes').mockImplementation(async (directory, name, bytes, compare, admit, gate) => {
      const { clockFloor } = v7SeatSchema.parse(JSON.parse(Buffer.from(bytes).toString())).body;
      const stored = await original(directory, name, bytes, compare, admit, gate);
      if (stored.ok && directory === f.executor && linked && finalObservationAt === undefined) {
        finalObservationAt = clockFloor;
        now = boundary === 'deadline' ? deadline : clockFloor - 1;
      }
      return stored;
    });
    try {
      const out = vi.fn();
      const error = vi.fn();
      const code = await runCommand(['receive-review', f.executor, input, output], out, error, () => now);
      expect(finalObservationAt).toBeDefined();
      expect(v7MailRecordSchema.parse(await read(output)).kind).toBe('challenge');
      const expected = boundary === 'deadline' ? 'credential_expired' : 'conflict';
      expect(code).toBe(EXIT_CODE_BY_ERROR_CODE[expected]);
      expect(out).not.toHaveBeenCalled();
      expect(error).toHaveBeenCalledExactlyOnceWith(`executor: ${expected}\n`);
      expect((await readSeat(f.executor)).body.clockFloor).toBeGreaterThanOrEqual(boundary === 'deadline' ? deadline : (finalObservationAt ?? 0));
    } finally { store.mockRestore(); linkHook(); }
  }), 25_000);

  it.each(['intent', 'resume-intent'] as const)('classifies a pre-deadline %s rollback as a conflict without publication', (command) => trial(async (f) => {
    const input = join(f.directory, 'input.json');
    const output = join(f.directory, 'clock-conflict-intent');
    const args: V7AgentArgs = command === 'intent' ? [command, f.agent, input, output] : [command, f.agent, output];
    if (command === 'resume-intent') {
      value(await f.participant(['intent', f.agent, input, output]));
      unlinkSync(output);
    }
    let now = f.start + 1;
    const seal = approvalSeal.sealV7Approval;
    const publish = localFiles.publishV7Bytes;
    const seam = command === 'intent'
      ? vi.spyOn(approvalSeal, 'sealV7Approval').mockImplementation(async (...parameters) => {
        const sealed = await seal(...parameters);
        now = f.start;
        return sealed;
      })
      : vi.spyOn(localFiles, 'publishV7Bytes').mockImplementation((...parameters) => {
        now = f.start;
        return publish(...parameters);
      });
    try {
      const before = await readSeat(f.agent);
      expect(await runV7Participant(args, () => now)).toMatchObject({ error: { code: 'conflict' } });
      expect(seam).toHaveBeenCalledOnce();
      const after = await readSeat(f.agent);
      expect(after.body.clockFloor).toBe(f.start + 1);
      expect(after.body.state).toEqual(before.body.state);
      await expect(readFile(output)).rejects.toMatchObject({ code: 'ENOENT' });
    } finally { seam.mockRestore(); }
  }), 25_000);

  it.each(['after CAS', 'before link'] as const)('uses the signed review cutoff for a newly issued challenge: %s', (boundary) => trial(async (f) => {
    const { record } = await f.submit();
    const input = join(f.directory, 'staggered-review');
    const output = join(f.directory, 'not-exported-challenge');
    expect((await f.review('review-open', f.owner, record.id, input)).code).toBe(0);
    const previous = (await readHead(f.executor)).approvalJournal;
    const deadline = f.start + v7ReviewMs;
    let now = f.start + 1_000;
    const original = localFiles.replaceV7Bytes;
    const store = vi.spyOn(localFiles, 'replaceV7Bytes').mockImplementation(async (directory, name, bytes, compare, admit, gate) => {
      const { state } = v7SeatSchema.parse(JSON.parse(Buffer.from(bytes).toString())).body;
      const challenge = directory === f.executor && state.phase === 'executor' ? state.journal?.challenge : undefined;
      const written = await original(directory, name, bytes, async () => {
        const checked = await compare();
        if (checked.ok && challenge && boundary === 'after CAS') now = deadline;
        return checked;
      }, admit, gate);
      if (written.ok && challenge && boundary === 'before link') now = deadline;
      return written;
    });
    try {
      const out = vi.fn();
      const code = await runCommand(['receive-review', f.executor, input, output], out, vi.fn(), () => now);
      expect(code).toBe(EXIT_CODE_BY_ERROR_CODE.credential_expired);
      expect(out).not.toHaveBeenCalled();
      const head = await readHead(f.executor);
      if (boundary === 'after CAS') expect(head.approvalJournal).toEqual(previous);
      else expect(head.approvalJournal?.challenge?.binding.expiresAt).toBeGreaterThan(deadline);
      expect(head.clockFloor).toBe(deadline);
      await expect(readFile(output)).rejects.toMatchObject({ code: 'ENOENT' });
    } finally { store.mockRestore(); }
  }), 25_000);

  it('keeps the finished receipt without sending or acknowledging after a rollback at its custody write', () => trial(async (f) => {
    const provider = await fixtureProvider(f);
    const decision = await approvedRead(f);
    let now = f.start + 1;
    let rolled = false;
    const original = localFiles.replaceV7Bytes;
    const store = vi.spyOn(localFiles, 'replaceV7Bytes').mockImplementation(async (...args) => {
      const written = await original(...args);
      const { state } = v7SeatSchema.parse(JSON.parse(Buffer.from(args[2]).toString())).body;
      if (!rolled && args[0] === f.executor && state.phase === 'executor' && state.journal?.decision?.phase === 'finished') {
        rolled = true;
        now = f.start;
      }
      return written;
    });
    try {
      const sent: PassRelay['posted'] = [];
      const requests: string[] = [];
      expect(await pollPass(f, () => now, {}, sent, requests)).toMatchObject({ ok: false });
      expect(rolled).toBe(true);
      expect(sent).toEqual([]);
      expect(requests.filter((line) => line.endsWith('/ack'))).toEqual([]);
      const kept = (await readHead(f.executor)).approvalJournal?.decision;
      expect(kept).toMatchObject({ id: decision.record.id, phase: 'finished' });
      store.mockRestore();
      now = f.start + 1;
      const resent: PassRelay['posted'] = [];
      const again: string[] = [];
      expect(await pollPass(f, () => now, {}, resent, again)).toEqual(ok(1));
      expect(again.filter((line) => line.endsWith('/ack'))).toEqual(['POST /v7/inbox/decisions/ack']);
      expect(resent.map(({ url, body }) => [url, v7ReceiptDispatchSchema.parse(body).receipt.id])).toEqual(resent.map(() => ['/v7/inbox/receipts', kept?.receipt.id]));
      expect(resent.length).toBeGreaterThan(0);
      expect(provider.requests).toHaveLength(1);
    } finally { store.mockRestore(); await provider.close(); }
  }), 25_000);

  it('does not send or acknowledge a remembered receipt whose custody confirmation cannot sync', () => trial(async (f) => {
    const { record } = await f.submit();
    const { decision } = await finishDenied(f, record, 'remembered-identical-receipt', false);
    const initial = await readHead(f.executor);
    const entry = initial.receiptOutbox?.at(0);
    if (!entry) throw new Error('Missing fixture receipt');
    const dispatch = receiptDispatch(entry.receipt, entry.deadline);
    let now = f.start;
    const clock = () => now;
    const fs = await vi.importActual<{ open: typeof open }>('node:fs/promises');
    let armed = false;
    const sync = vi.fn(() => Promise.reject(Object.assign(new Error('Synthetic custody sync failure'), { code: 'EIO' })));
    const opens = vi.mocked(open).mockImplementation(async (...args) => {
      const handle = await fs.open(...args);
      if (armed && typeof args[0] === 'string' && args[0].startsWith(join(f.executor, '.pending-')) && args[1] === 'wx') {
        armed = false;
        vi.spyOn(handle, 'sync').mockImplementationOnce(sync);
      }
      return handle;
    });
    const respond = (url: string) => {
      if (url !== '/v7/inbox/decisions') return undefined;
      armed = true;
      now += 1;
      return undefined;
    };
    const sent: PassRelay['posted'] = [];
    const requests: string[] = [];
    try {
      const result = await pollPass(f, clock, { respond }, sent, requests);
      expect(sync).toHaveBeenCalledOnce();
      expect(result).toMatchObject({ ok: false });
      expect(sent).toEqual([]);
      expect(requests.filter((line) => line.endsWith('/ack'))).toEqual([]);
      expect(await readHead(f.executor)).toEqual(initial);
      expect(value(await f.mailbox('executor').poll('decisions')).record).toEqual(decision.record);
    } finally { opens.mockRestore(); }
    const resent: PassRelay['posted'] = [];
    const again: string[] = [];
    expect(await pollPass(f, clock, {}, resent, again)).toEqual(ok(1));
    expect(resent[0]).toEqual({ url: '/v7/inbox/receipts', body: dispatch });
    expect(again.filter((line) => line.endsWith('/ack'))).toEqual(['POST /v7/inbox/decisions/ack']);
  }, true), 25_000);

  it('does not send an outbox that reached its earliest deadline after export and prepares a fresh batch next pass', () => trial(async (f) => {
    const first = await f.submit();
    await finishDenied(f, first.record, 'held-batch-receipt');
    const head = await readHead(f.executor);
    const entry = head.receiptOutbox?.at(0);
    if (!entry) throw new Error('Missing fixture receipt');
    let now = entry.deadline - 2;
    let exporting = false;
    let reached = false;
    const respond = (url: string) => {
      exporting = url === '/v7/inbox/decisions';
      if (exporting) now = entry.deadline - 1;
      return undefined;
    };
    const original = localFiles.replaceV7Bytes;
    const store = vi.spyOn(localFiles, 'replaceV7Bytes').mockImplementation(async (...args) => {
      const written = await original(...args);
      if (exporting && !reached && args[0] === f.executor) {
        reached = true;
        now = entry.deadline;
      }
      return written;
    });
    const sent: PassRelay['posted'] = [];
    try {
      await pollPass(f, () => now, { respond }, sent);
      expect(reached).toBe(true);
      expect(sent).toEqual([]);
    } finally { store.mockRestore(); }
    expect(await pollPass(f, () => now, {}, sent)).toEqual(ok(0));
    expect(sent).toEqual([]);
  }, true), 25_000);

  it('propagates a refused finished-receipt CAS after exactly one provider request', () => trial(async (f) => {
    const provider = await fixtureProvider(f);
    const refused = conflict('Synthetic finished receipt CAS conflict');
    const replace = localFiles.replaceV7Bytes;
    let attempts = 0;
    const store = vi.spyOn(localFiles, 'replaceV7Bytes').mockImplementation((directory, name, bytes, compare, admit, gate) => {
      const { state } = v7SeatSchema.parse(JSON.parse(Buffer.from(bytes).toString())).body;
      if (directory === f.executor && state.phase === 'executor' && state.journal?.decision?.phase === 'finished') {
        attempts++;
        return replace(directory, name, bytes, () => Promise.resolve(err(refused)), admit, gate);
      }
      return replace(directory, name, bytes, compare, admit, gate);
    });
    try {
      const decision = await approvedRead(f);
      const output = join(f.directory, 'refused-finished-receipt');
      const args = ['receive-decision', f.executor, decision.destination, output, 'dispatch'];
      const out = vi.fn();
      const failure = vi.fn();
      expect(await runCommand(args, out, failure, () => f.start)).toBe(EXIT_CODE_BY_ERROR_CODE.conflict);
      expect(out).not.toHaveBeenCalled();
      expect(failure).toHaveBeenCalledExactlyOnceWith('executor: conflict\n');
      expect(attempts).toBe(1);
      expect(provider.requests).toHaveLength(1);
      await expect(readFile(output)).rejects.toMatchObject({ code: 'ENOENT' });
      const reserved = (await readHead(f.executor)).approvalJournal?.decision;
      expect(reserved?.phase).toBe('reserved');
      if (!reserved || reserved.phase !== 'reserved') throw new Error('Missing reserved fallback');
      expect(value(await f.participant(args))).toBe(`receipt=${reserved.receipt.id}`);
      expect(await read(output)).toMatchObject({ receipt: reserved.receipt });
      expect((await readHead(f.executor)).approvalJournal?.decision).toEqual(reserved);
      expect(attempts).toBe(1);
      expect(provider.requests).toHaveLength(1);
    } finally { store.mockRestore(); await provider.close(); }
  }), 25_000);

  it.each(['deadline', 'rollback'] as const)('keeps the original fallback at the final-receipt rename on %s', (boundary) => trial(async (f) => {
    const provider = await fixtureProvider(f);
    const decision = await approvedRead(f);
    const initial = await readHead(f.executor);
    const deadline = initial.approvalJournal?.challenge?.binding.expiresAt;
    if (deadline === undefined) throw new Error('Missing fixture challenge');
    let now = f.start + 1;
    let originalFallback: V7MailRecord | undefined;
    const original = localFiles.replaceV7Bytes;
    const store = vi.spyOn(localFiles, 'replaceV7Bytes').mockImplementation(async (directory, name, bytes, compare, admit, gate) => {
      const { state } = v7SeatSchema.parse(JSON.parse(Buffer.from(bytes).toString())).body;
      return original(directory, name, bytes, async () => {
        const checked = await compare();
        if (checked.ok && directory === f.executor && state.phase === 'executor') {
          if (state.journal?.decision?.phase === 'reserved') originalFallback ??= state.journal.decision.receipt;
          if (state.journal?.decision?.phase === 'finished') now = boundary === 'deadline' ? deadline : f.start;
        }
        return checked;
      }, admit, gate);
    });
    const output = join(f.directory, 'final-receipt');
    const args = ['receive-decision', f.executor, decision.destination, output, 'dispatch'];
    const out = vi.fn();
    const stderr = vi.fn();
    try {
      const code = await runCommand(args, out, stderr, () => now);
      expect(provider.requests).toHaveLength(1);
      const head = await readHead(f.executor);
      expect(originalFallback).toBeDefined();
      expect(head.approvalJournal?.decision).toMatchObject({ phase: 'reserved', receipt: originalFallback });
      expect(head.receiptOutbox?.map(({ receipt }) => receipt)).toEqual([originalFallback]);
      expect(code).toBe(boundary === 'deadline' ? 0 : EXIT_CODE_BY_ERROR_CODE.conflict);
      if (boundary === 'rollback') {
        await expect(readFile(output)).rejects.toMatchObject({ code: 'ENOENT' });
        expect(out).not.toHaveBeenCalled();
        expect(stderr).not.toHaveBeenCalledWith(expect.stringContaining('delivery='));
      }
      now = deadline;
      expect(await runCommand(args, vi.fn(), vi.fn(), () => now)).toBe(0);
      expect(await read(output)).toMatchObject({ receipt: originalFallback });
      expect(provider.requests).toHaveLength(1);
    } finally { store.mockRestore(); await provider.close(); }
  }), 25_000);

  it.each(['intent', 'challenge'] as const)('does not install a new %s when its deadline arrives after CAS', (kind) => trial(async (f) => {
    let now = f.start;
    let directory = f.agent;
    const output = join(f.directory, 'late-output');
    let args = ['intent', f.agent, join(f.directory, 'input.json'), output];
    if (kind === 'challenge') {
      directory = f.executor;
      const { record } = await f.submit();
      const prior = await f.open(record);
      value(prior.result);
      now = f.start + v7ReviewMs;
      f.setTime(v7ReviewMs);
      const path = join(f.directory, 'second-review');
      expect((await f.review('review-open', f.owner, record.id, path)).code).toBe(0);
      args = ['receive-review', f.executor, path, output];
    }
    const before = (await readSeat(directory)).body.state;
    const original = localFiles.replaceV7Bytes;
    const store = vi.spyOn(localFiles, 'replaceV7Bytes').mockImplementation((target, name, bytes, compare, admit, gate) => {
      const { state } = v7SeatSchema.parse(JSON.parse(Buffer.from(bytes).toString())).body;
      const deadline = state.phase === 'agent-export' ? state.target.export.intent.expiresAt
        : state.phase === 'executor' ? state.journal?.challenge?.binding.expiresAt : undefined;
      return original(target, name, bytes, async () => {
        const checked = await compare();
        if (checked.ok && target === directory && deadline !== undefined && deadline > now) now = deadline;
        return checked;
      }, admit, gate);
    });
    try {
      const out = vi.fn();
      expect(await runCommand(args, out, vi.fn(), () => now)).toBe(EXIT_CODE_BY_ERROR_CODE.credential_expired);
      expect(out).not.toHaveBeenCalled();
      expect((await readSeat(directory)).body).toMatchObject({ state: before, clockFloor: now });
      await expect(readFile(output)).rejects.toMatchObject({ code: 'ENOENT' });
    } finally { store.mockRestore(); }
  }), 25_000);

  it.each(['full', 'slot expired', 'approval expired'] as const)('confirms the fifth reservation refusal against current capacity and authority: %s', (mode) => trial(async (f) => {
    for (let index = 0; index < 4; index++) {
      if (index > 0) {
        f.setTime(index * 1_000);
        await f.renew(f.executor, f.agent);
      }
      const { record } = await f.submit(join(f.directory, `capacity-order-${index}`));
      const { path } = await finishDenied(f, record, `capacity-receipt-${index}`);
      expect(await f.receipt(path)).toBe('receipt=denied');
    }
    const firstDeadline = (await readHead(f.executor)).receiptOutbox?.at(0)?.deadline;
    if (!firstDeadline) throw new Error('Missing first receipt deadline');
    const offset = mode === 'slot expired' ? firstDeadline - f.start - 1_000 : 4_000;
    f.setTime(offset);
    await f.renew(f.executor, f.agent);
    const provider = await fixtureProvider(f);
    try {
      const { record } = await f.submit(join(f.directory, 'capacity-fifth-order'));
      const challenge = await f.open(record);
      value(challenge.result);
      const decision = await f.decision(challenge.output);
      const before = await readHead(f.executor);
      const retained = before.receiptOutbox ?? [];
      expect(retained).toHaveLength(4);
      const mailbox = f.mailbox('executor');
      const send = vi.spyOn(mailbox, 'send');
      const ack = vi.spyOn(mailbox, 'ack');
      let now = f.start + offset + 1;
      const clock = () => now;
      if (mode !== 'full') {
        const binding = before.approvalJournal?.challenge?.binding;
        if (!binding) throw new Error('Missing approval deadline');
        const cutoff = mode === 'slot expired' ? firstDeadline : binding.expiresAt;
        expect(cutoff).toBeGreaterThan(now);
        if (mode === 'slot expired') expect(cutoff).toBeLessThan(binding.expiresAt);
        else expect(cutoff).toBeLessThan(firstDeadline);
        const real = localFiles.replaceV7Bytes;
        const cas = vi.spyOn(localFiles, 'replaceV7Bytes').mockImplementation((directory, name, bytes, compare, admit, gate) =>
          real(directory, name, bytes, async () => {
            const checked = await compare();
            if (checked.ok && directory === f.executor) now = cutoff;
            return checked;
          }, admit, gate));
        const output = join(f.directory, 'unreserved-fifth-receipt');
        const stdout = vi.fn();
        const stderr = vi.fn();
        try {
          const code = await runCommand(['receive-decision', f.executor, decision.destination, output, 'dispatch'], stdout, stderr, clock);
          expect(stderr).not.toHaveBeenCalledWith(expect.stringContaining('delivery='));
          expect(code).toBe(EXIT_CODE_BY_ERROR_CODE[mode === 'slot expired' ? 'conflict' : 'credential_expired']);
          expect(now).toBe(cutoff);
          expect(stdout).not.toHaveBeenCalled();
          await expect(readFile(output)).rejects.toMatchObject({ code: 'ENOENT' });
          expect(await readHead(f.executor)).toEqual({ ...before, clockFloor: cutoff });
          expect(provider.connections.attempts).toBe(0);
          expect(provider.requests).toHaveLength(0);
        } finally { cas.mockRestore(); }
        return;
      }
      const compare = vi.spyOn(localFiles, 'replaceV7Bytes').mockResolvedValueOnce(err(conflict('Observation CAS refused')));
      const refusedSent: PassRelay['posted'] = [];
      const refusedRequests: string[] = [];
      try {
        expect(await pollPass(f, clock, {}, refusedSent, refusedRequests)).toMatchObject({ ok: false });
        expect(refusedSent).toEqual([]);
        expect(refusedRequests.filter((line) => line.endsWith('/ack'))).toEqual([]);
        expect(await readHead(f.executor)).toEqual(before);
      } finally { compare.mockRestore(); }
      const opener = vi.spyOn(hpke, 'openV7DataKey');
      const sent: PassRelay['posted'] = [];
      const requests: string[] = [];
      try {
        expect(await pollPass(f, clock, {}, sent, requests)).toMatchObject({ ok: false });
        const staticHeader = v7HeaderBytes(v7TrialStaticHeader(f.trust.genesis));
        expect(opener.mock.calls.some(([, , aad]) => Buffer.from(aad).equals(staticHeader))).toBe(false);
      } finally { opener.mockRestore(); }
      expect(sent).toEqual(retained.map(({ receipt, deadline }) => ({ url: '/v7/inbox/receipts', body: receiptDispatch(receipt, deadline) })));
      expect(requests.filter((line) => line.endsWith('/ack'))).toEqual([]);
      expect(send).not.toHaveBeenCalled();
      expect(ack).not.toHaveBeenCalled();
      expect(value(await mailbox.poll('decisions')).record).toEqual(decision.record);
      expect(await readHead(f.executor)).toEqual({ ...before, clockFloor: clock() });
      expect(before.approvalJournal?.decision).toBeNull();
      expect(provider.connections.attempts).toBe(0);
      expect(provider.requests).toHaveLength(0);
    } finally { await provider.close(); }
  }, true), 25_000);

  it('resends a retained receipt across renewal while an unrelated decision remains unconfirmed', () => trial(async (f) => {
    const first = await f.submit();
    const { path } = await finishDenied(f, first.record, 'held-prior-receipt');
    expect(await f.receipt(path)).toBe('receipt=denied');
    const prior = (await readHead(f.executor)).receiptOutbox?.at(0);
    if (!prior) throw new Error('Missing receipt A');
    f.setTime(1);
    await f.renew(f.executor, f.agent);
    const second = await f.submit(join(f.directory, 'second-approved-intent'));
    const challenge = await f.open(second.record);
    value(challenge.result);
    const decision = await f.decision(challenge.output);
    await rename(join(f.executor, 'fixture-peer.json'), join(f.directory, 'held-fixture-peer.json'));
    const mailbox = f.mailbox('executor');
    const sent: PassRelay['posted'] = [];
    const requests: string[] = [];
    expect(await pollPass(f, () => f.start + 1, {}, sent, requests)).toMatchObject({ ok: false });
    expect(sent).toEqual([{ url: '/v7/inbox/receipts', body: receiptDispatch(prior.receipt, prior.deadline) }]);
    expect(requests.filter((line) => line.endsWith('/ack'))).toEqual([]);
    expect(value(await mailbox.poll('decisions')).record).toEqual(decision.record);
    expect((await readHead(f.executor)).approvalJournal?.decision).toBeNull();
  }, true), 25_000);

  it.each(['before rename', 'after durable write', 'current'] as const)('gates first intent admission and pending separately: %s', (boundary) => trial(async (f) => {
    const path = join(f.directory, 'pending-effect-intent');
    value(await f.participant(['intent', f.agent, join(f.directory, 'input.json'), path]));
    const intent = v7MailRecordSchema.parse(await read(path));
    const deadline = Math.min(f.start + v7IntentMs, f.trust.deadline);
    value(await f.mailbox('agent').send('intents', intent));
    const at = f.start + 1;
    let now = at;
    const requests: string[] = [];
    const original = localFiles.replaceV7Bytes;
    const store = vi.spyOn(localFiles, 'replaceV7Bytes').mockImplementation(async (directory, name, bytes, compare, admit) => {
      const { state } = v7SeatSchema.parse(JSON.parse(Buffer.from(bytes).toString())).body;
      const admission = directory === f.executor && state.phase === 'executor' && state.journal?.intent.id === intent.id;
      const written = await original(directory, name, bytes, async () => {
        const checked = await compare();
        if (checked.ok && admission && boundary === 'before rename') now = deadline;
        return checked;
      }, admit);
      if (written.ok && admission && boundary === 'after durable write') now = at - 1;
      return written;
    });
    try {
      const result = await pollPass(f, () => now, {}, undefined, requests);
      const head = await readHead(f.executor);
      expect(head.approvalJournal?.intent).toEqual(boundary === 'before rename' ? undefined : intent);
      expect(head.clockFloor).toBe(boundary === 'before rename' ? deadline : at);
      if (boundary === 'current') {
        expect(result).toEqual(ok(1));
        expect(requests.filter((line) => line.endsWith('/ack'))).toEqual(['POST /v7/inbox/intents/ack']);
      } else {
        expect(requests.filter((line) => line.endsWith('/ack'))).toEqual([]);
        expect(result).toMatchObject({ ok: false });
      }
    } finally { store.mockRestore(); }
  }), 25_000);

  it.each(['rollback', 'current'] as const)('gates invalid-signature rejection after the observation write: %s', (boundary) => trial(async (f) => {
    const intent = await laterIntent(f);
    const wire = v7OpaqueApprovalSchema.parse(JSON.parse(Buffer.from(intent.payload, 'base64url').toString('utf8')));
    const invalid = { ...intent, payload: Buffer.from(v7CanonicalBytes({ ...wire, signature: 'A'.repeat(86) })).toString('base64url') };
    value(await f.mailbox('agent').send('intents', invalid));
    let now = f.start + 1;
    const requests: string[] = [];
    const original = localFiles.replaceV7Bytes;
    const store = vi.spyOn(localFiles, 'replaceV7Bytes').mockImplementation(async (...args) => {
      const written = await original(...args);
      if (written.ok && args[0] === f.executor && boundary === 'rollback') now = f.start;
      return written;
    });
    try {
      const result = await pollPass(f, () => now, {}, undefined, requests);
      if (boundary === 'current') {
        expect(result).toEqual(ok(1));
        expect(requests.filter((line) => line.endsWith('/ack'))).toEqual(['POST /v7/inbox/intents/ack']);
      } else {
        expect(requests.filter((line) => line.endsWith('/ack'))).toEqual([]);
        expect(result).toMatchObject({ error: { code: 'conflict', message: 'Local v7 clock would roll back' } });
      }
      expect((await readHead(f.executor)).approvalJournal).toBeUndefined();
    } finally { store.mockRestore(); }
  }), 25_000);

  it.each(['rollback', 'current'] as const)('gates a recovery-expiry rejection separately from its durable observation: %s', (boundary) => trial(async (f) => {
    const { record } = await f.submit();
    const { decision } = await finishDenied(f, record, 'expired-decision-sealed', false);
    const initial = await readHead(f.executor);
    if (!initial.approvalJournal) throw new Error('Missing fixture journal');
    const deadline = v7ReceiptRecoveryDeadline(initial.approvalJournal.expiresAt);
    vi.mocked(link).mockClear();
    let now = deadline;
    const sent: PassRelay['posted'] = [];
    const requests: string[] = [];
    const original = localFiles.replaceV7Bytes;
    const store = vi.spyOn(localFiles, 'replaceV7Bytes').mockImplementation(async (...args) => {
      const written = await original(...args);
      if (written.ok && args[0] === f.executor && boundary === 'rollback') now = deadline - 1;
      return written;
    });
    try {
      const result = await pollPass(f, () => now, {}, sent, requests);
      if (boundary === 'rollback') {
        expect(requests.filter((line) => line.endsWith('/ack'))).toEqual([]);
        expect(result).toMatchObject({ error: { code: 'conflict', message: 'Local v7 clock would roll back' } });
        expect(value(await f.mailbox('executor').poll('decisions')).record).toEqual(decision.record);
      } else {
        expect(result).toEqual(ok(1));
        expect(requests.filter((line) => line.endsWith('/ack'))).toEqual(['POST /v7/inbox/decisions/ack']);
      }
      expect(vi.mocked(link).mock.calls.some(([, output]) => typeof output === 'string' && output.endsWith('/decisions-reply.json'))).toBe(false);
      expect(sent).toEqual([]);
      expect(await readHead(f.executor)).toEqual({ ...initial, clockFloor: deadline });
    } finally { store.mockRestore(); }
  }), 25_000);

  it.each([['approve', 'before'], ['deny', 'before'], ['approve', 'after'], ['deny', 'after']] as const)(
    'checks first %s reservation at rename with the deadline arriving %s durable replacement', (choice, boundary) => trial(async (f) => {
      const provider = await fixtureProvider(f);
      const { record } = await f.submit();
      const challenge = await f.open(record);
      value(challenge.result);
      const decision = await f.decision(challenge.output, choice);
      const journal = (await readHead(f.executor)).approvalJournal;
      if (!journal?.challenge) throw new Error('Missing fixture approval deadline');
      const deadline = journal.challenge.binding.expiresAt;
      let now = f.start;
      const sent: PassRelay['posted'] = [];
      const requests: string[] = [];
      const original = localFiles.replaceV7Bytes;
      const store = vi.spyOn(localFiles, 'replaceV7Bytes').mockImplementation(async (directory, name, bytes, compare, admit) => {
        const { state } = v7SeatSchema.parse(JSON.parse(Buffer.from(bytes).toString())).body;
        const reservation = directory === f.executor && state.phase === 'executor' && !!state.journal?.decision;
        const written = await original(directory, name, bytes, async () => {
          const checked = await compare();
          if (checked.ok && reservation && boundary === 'before') now = deadline;
          return checked;
        }, admit);
        if (written.ok && reservation && boundary === 'after') now = deadline;
        return written;
      });
      try {
        const result = await pollPass(f, () => now, {}, sent, requests);
        const head = await readHead(f.executor);
        expect(head.clockFloor).toBe(deadline);
        if (boundary === 'before') {
          expect(head.approvalJournal?.decision).toBeNull();
          expect(head.receiptOutbox).toEqual([]);
          expect(requests.filter((line) => line.endsWith('/ack'))).toEqual([]);
          expect(sent).toEqual([]);
          expect(result).toMatchObject({ ok: false });
        } else {
          expect(result).toEqual(ok(1));
          const reserved = head.approvalJournal?.decision;
          expect(reserved).toMatchObject({ phase: choice === 'approve' ? 'reserved' : 'denied', id: decision.record.id });
          if (!reserved) throw new Error('Missing fixture fallback');
          const dispatch = receiptDispatch(reserved.receipt, v7ReceiptRecoveryDeadline(journal.expiresAt));
          expect(requests.filter((line) => line.endsWith('/ack'))).toEqual(['POST /v7/inbox/decisions/ack']);
          expect(sent).toContainEqual({ url: '/v7/inbox/receipts', body: dispatch });
          const replay = join(f.directory, 'durable-fallback-replay');
          expect(await runCommand(['receive-decision', f.executor, decision.destination, replay, 'dispatch'], vi.fn(), vi.fn(), () => deadline)).toBe(0);
          expect(await readFile(replay)).toEqual(Buffer.from(v7CanonicalBytes(dispatch)));
        }
        expect(provider.connections.attempts).toBe(0);
        expect(provider.requests).toHaveLength(0);
      } finally { store.mockRestore(); await provider.close(); }
    }), 25_000);

  it.each(['connect', 'send'] as const)('keeps the original fallback without publishing when the %s gate cannot cover time', (stage) => trial(async (f) => {
    const provider = await fixtureProvider(f);
    await approvedRead(f);
    const sent: PassRelay['posted'] = [];
    const requests: string[] = [];
    const original = localFiles.replaceV7Bytes;
    let fallback: V7MailRecord | undefined;
    let now = f.start + 256;
    let writes = 0;
    let preConnectSamples = 0;
    const targetGate = () => stage === 'connect' || provider.connections.serverNames.length > 0;
    const tick = () => fallback && targetGate() && (stage === 'send' || ++preConnectSamples > 3) ? now : f.start;
    const store = vi.spyOn(localFiles, 'replaceV7Bytes').mockImplementation(async (...args) => {
      const { state } = v7SeatSchema.parse(JSON.parse(Buffer.from(args[2]).toString())).body;
      const written = await original(...args);
      if (!written.ok || args[0] !== f.executor || state.phase !== 'executor' || state.journal?.decision?.phase !== 'reserved') return written;
      if (!fallback) fallback = state.journal.decision.receipt;
      else if (targetGate() && ++writes <= 6) now += 256;
      return written;
    });
    try {
      expect(await pollPass(f, tick, {}, sent, requests)).toMatchObject({ ok: false });
      expect(writes).toBe(7);
      expect(fallback).toBeDefined();
      const reserved = (await readHead(f.executor)).approvalJournal?.decision;
      expect(reserved?.phase).toBe('reserved');
      expect(reserved?.receipt).toEqual(fallback);
      expect(requests.filter((line) => line.endsWith('/ack'))).toEqual([]);
      expect(sent).toEqual([]);
      expect(provider.connections.attempts).toBe(stage === 'connect' ? 0 : 1);
      expect(provider.requests).toHaveLength(0);
      store.mockRestore();
      const again: string[] = [];
      expect(await pollPass(f, () => now, {}, undefined, again)).toEqual(ok(1));
      expect(again.filter((line) => line.endsWith('/ack'))).toEqual(['POST /v7/inbox/decisions/ack']);
      expect(value(await f.mailbox('agent').poll('receipts')).record).toEqual(fallback);
      expect(provider.connections.attempts).toBe(stage === 'connect' ? 0 : 1);
      expect(provider.requests).toHaveLength(0);
    } finally { store.mockRestore(); await provider.close(); }
  }), 25_000);
});

const verifyExpiredCustody = async (f: Fixture, decision: Awaited<ReturnType<typeof approvedRead>>, receipt: string) => {
  const replay = join(f.directory, 'scoped-read-after-restart.json');
  const result = await runV7Process(process.execPath,
    ['--import', `data:text/javascript,Date.now=()=>${f.trust.deadline}`, join(repoRoot, 'apps/executor/src/main.ts'),
      'receive-decision', f.executor, decision.destination, replay], { timeout: 8000 });
  for (const text of [result.stdout, result.stderr]) assertV7CredentialAbsent(text, f.sentinel);
  expect(await readFile(replay)).toEqual(await readFile(receipt));
  await assertV7CustodyFiles(f.executor, f.sentinel);
};

const signal = () => {
  let resolve = () => {};
  const promise = new Promise<void>((settle) => { resolve = settle; });
  return { promise, resolve: () => { resolve(); } };
};

describe('v7 scoped HTTPS read', () => {
  it('refuses an unstabilized post-TLS clock after a bounded number of writes', () => trial(async (f) => {
    const provider = await fixtureProvider(f);
    const original = localFiles.replaceV7Bytes;
    const decision = await approvedRead(f);
    const path = join(f.directory, 'unstabilized-clock-receipt');
    let now = f.start + 1;
    let samples = 0;
    const writtenFloors: number[] = [];
    const store = vi.spyOn(localFiles, 'replaceV7Bytes').mockImplementation(async (...args) => {
      const { clockFloor, state } = v7SeatSchema.parse(JSON.parse(Buffer.from(args[2]).toString())).body;
      if (provider.connections.serverNames.length && state.phase === 'executor' && state.journal?.decision?.phase === 'reserved') {
        writtenFloors.push(clockFloor);
        if (++samples <= 6) now += 256;
      }
      return original(...args);
    });
    try {
      expect(await runCommand(['receive-decision', f.executor, decision.destination, path], vi.fn(), vi.fn(),
        () => provider.connections.serverNames.length ? now : f.start)).toBe(EXIT_CODE_BY_ERROR_CODE.conflict);
      await expect(readFile(path)).rejects.toMatchObject({ code: 'ENOENT' });
      expect((await readHead(f.executor)).approvalJournal?.decision?.phase).toBe('reserved');
      expect(writtenFloors).toHaveLength(7);
      expect(writtenFloors.at(-1)).toBe(now);
      expect((await readHead(f.executor)).clockFloor).toBe(now);
      expect(provider.connections.attempts).toBe(1);
      expect(provider.requests).toHaveLength(0);
    } finally { store.mockRestore(); await provider.close(); }
  }), 25_000);

  it.each(['persisted', 'refused'] as const)('does not open a TLS socket until the final pre-connect sample is %s', (scenario) => trial(async (f) => {
    const floorsAtConnect: number[] = [];
    const provider = await fixtureProvider(f, { onConnect: () => {
      floorsAtConnect.push(headView(JSON.parse(readFileSync(seatPath(f.executor), 'utf8'))).clockFloor);
    } });
    const entered = signal();
    const unblock = signal();
    const original = localFiles.replaceV7Bytes;
    const higher = f.start + 1;
    let reserved = false;
    let samplesSinceReserve = 0;
    const store = vi.spyOn(localFiles, 'replaceV7Bytes').mockImplementation(async (...args) => {
      const { clockFloor, state } = v7SeatSchema.parse(JSON.parse(Buffer.from(args[2]).toString())).body;
      if (reserved && clockFloor === higher && state.phase === 'executor' && state.journal?.decision?.phase === 'reserved') {
        entered.resolve();
        await unblock.promise;
        if (scenario === 'refused') return err(conflict('injected pre-connect refusal'));
      }
      const saved = await original(...args);
      if (saved.ok && state.phase === 'executor' && state.journal?.decision?.phase === 'reserved') reserved = true;
      return saved;
    });
    try {
      const decision = await approvedRead(f);
      const output = join(f.directory, 'pre-connect-receipt');
      const running = runCommand(['receive-decision', f.executor, decision.destination, output], vi.fn(), vi.fn(),
        () => reserved && ++samplesSinceReserve >= 3 ? higher : f.start);
      try {
        await Promise.race([entered.promise, running.then(() => { throw new Error('Missing pre-connect observation write'); })]);
        expect(provider.connections.attempts).toBe(0);
      } finally { unblock.resolve(); await running; }
      expect(await running).toBe(scenario === 'persisted' ? 0 : EXIT_CODE_BY_ERROR_CODE.conflict);
      expect(floorsAtConnect).toEqual(scenario === 'persisted' ? [higher] : []);
      expect(provider.requests).toHaveLength(scenario === 'persisted' ? 1 : 0);
      if (scenario === 'refused') await expect(readFile(output)).rejects.toMatchObject({ code: 'ENOENT' });
    } finally { store.mockRestore(); await provider.close(); }
  }), 25_000);

  it.each(['first', 'second'] as const)('drains the %s post-TLS write after transport cancellation before finalization', (which) => trial(async (f) => {
    const provider = await fixtureProvider(f);
    const entered = signal();
    const unblock = signal();
    const original = localFiles.replaceV7Bytes;
    const events: string[] = [];
    let count = 0;
    const stopAt = which === 'first' ? 1 : 2;
    let fallback: V7MailRecord | undefined;
    const store = vi.spyOn(localFiles, 'replaceV7Bytes').mockImplementation(async (...args) => {
      const { clockFloor, state } = v7SeatSchema.parse(JSON.parse(Buffer.from(args[2]).toString())).body;
      if (state.phase !== 'executor' || !state.journal?.decision || !provider.connections.serverNames.length) return original(...args);
      if (state.journal.decision.phase === 'finished') events.push('finish');
      if (state.journal.decision.phase === 'reserved') {
        events.push(`start:${clockFloor - f.start}`);
        if (++count === stopAt) {
          fallback = state.journal.decision.receipt;
          entered.resolve();
          await unblock.promise;
          events.push(`release:${clockFloor - f.start}`);
          if (which === 'second') return err(conflict('injected in-flight authorization refusal'));
        }
      }
      return original(...args);
    });
    try {
      const decision = await approvedRead(f);
      const path = join(f.directory, 'cancelled-read-receipt');
      const out = vi.fn();
      const stderr = vi.fn();
      const command = runCommand(['receive-decision', f.executor, decision.destination, path], out, stderr,
        () => provider.connections.serverNames.length ? f.start + Math.min(count + 1, 2) : f.start);
      try {
        await Promise.race([entered.promise, command.then(() => { throw new Error('Command returned before authorization started'); })]);
        await new Promise<void>((resolve) => { setTimeout(resolve, 5200); });
        expect(provider.connections.active).toBe(0);
        expect(events).toEqual(which === 'first' ? ['start:1'] : ['start:1', 'start:2']);
        expect(out).not.toHaveBeenCalled();
        expect(stderr).not.toHaveBeenCalled();
        await expect(readFile(path)).rejects.toMatchObject({ code: 'ENOENT' });
      } finally { unblock.resolve(); await command; }
      expect(provider.requests).toHaveLength(0);
      if (which === 'first') {
        expect(await command).toBe(EXIT_CODE_BY_ERROR_CODE.conflict);
        expect(events).not.toContain('finish');
        expect(fallback).toBeDefined();
        expect(out).not.toHaveBeenCalled();
        expect(stderr).not.toHaveBeenCalledWith(expect.stringContaining('delivery='));
        await expect(readFile(path)).rejects.toMatchObject({ code: 'ENOENT' });
        expect((await readHead(f.executor)).approvalJournal?.decision).toMatchObject({ phase: 'reserved', receipt: fallback });
      } else {
        expect(await command).toBe(EXIT_CODE_BY_ERROR_CODE.conflict);
        expect(events).toEqual(['start:1', 'start:2', 'release:2']);
        expect(out).not.toHaveBeenCalled();
        expect(stderr).not.toHaveBeenCalledWith(expect.stringContaining('delivery='));
        await expect(readFile(path)).rejects.toMatchObject({ code: 'ENOENT' });
        expect((await readHead(f.executor)).approvalJournal?.decision?.phase).toBe('reserved');
      }
    } finally { store.mockRestore(); await provider.close(); }
  }), 25_000);

  it('only ACKs a rejection authorized by the seat, not an ordinary error with the same details', () => trial(async (f) => {
    const path = join(f.directory, 'pending-fault-intent');
    value(await f.participant(['intent', f.agent, join(f.directory, 'input.json'), path]));
    const intent = v7MailRecordSchema.parse(await read(path));
    const sender = f.mailbox('agent');
    value(await sender.send('intents', intent));
    const refusedRequests: string[] = [];
    const store = vi.spyOn(localFiles, 'replaceV7Bytes').mockResolvedValueOnce(err(conflict('injected ordinary error', 'rejected')));
    try {
      expect(await pollPass(f, () => f.start, {}, undefined, refusedRequests)).toMatchObject({ ok: false });
      expect(refusedRequests.filter((line) => line.endsWith('/ack'))).toEqual([]);
      expect(value(await f.mailbox('executor').poll('intents')).record).toEqual(intent);
      expect((await readHead(f.executor)).approvalJournal).toBeUndefined();
    } finally { store.mockRestore(); }
    expect(value(await pollPass(f, () => f.start))).toBe(1);
    const invalid = { ...intent, id: v7Nonce(), payload: 'AA' };
    value(await sender.send('intents', invalid));
    const requests: string[] = [];
    expect(value(await pollPass(f, () => f.start, {}, undefined, requests))).toBe(1);
    expect(requests.filter((line) => line.endsWith('/ack'))).toEqual(['POST /v7/inbox/intents/ack']);
  }), 25_000);

  it.each(['prepared', 'active', 'duplicate'] as const)('checks the %s agent deadline after the observation write', (scenario) => trial(async (f) => {
    const path = join(f.directory, 'intent.json');
    const input = join(f.directory, 'input.json');
    let args: string[] = ['intent', f.agent, input, path];
    let deadline = Math.min(f.start + v7IntentMs, f.trust.deadline);
    if (scenario === 'active') {
      await f.submit(path);
      await rename(path, join(f.directory, 'sent-intent'));
      args = ['resume-intent', f.agent, path];
    } else if (scenario === 'duplicate') {
      const { record } = await f.submit(path);
      const denied = await finishDenied(f, record, 'duplicate-blocked-commit');
      expect(await f.receipt(denied.path)).toBe('receipt=denied');
      const exact = (await settledAgent(f.agent)).received[0];
      if (!exact) throw new Error('Missing fixture ACK evidence');
      deadline = exact.deadline;
      args = ['receive-receipt', f.agent, denied.path];
    }
    let now = scenario === 'duplicate' ? deadline - 1 : f.start;
    const entered = signal();
    const release = signal();
    const publish = localFiles.publishV7Bytes;
    const original = localFiles.replaceV7Bytes;
    const link = vi.spyOn(localFiles, 'publishV7Bytes').mockImplementation((destination, bytes, gate) => {
      if (destination !== path || !gate) return publish(destination, bytes, gate);
      return publish(destination, bytes, (issue) => { now = deadline - 1; return gate(issue); });
    });
    const store = vi.spyOn(localFiles, 'replaceV7Bytes').mockImplementation(async (...args) => {
      if (args[0] === f.agent && now === deadline - 1) {
        entered.resolve();
        await release.promise;
      }
      return original(...args);
    });
    const out = vi.fn();
    const stderr = vi.fn();
    const running = runCommand(args, out, stderr, () => now);
    try {
      await Promise.race([entered.promise, running.then(() => { throw new Error('Missing in-flight observation'); })]);
      const before = await readAgent(f.agent);
      expect(before.phase).toBe(scenario === 'prepared' ? 'agent-export' : 'agent');
      now = deadline;
      release.resolve();
      expect(await running).toBe(EXIT_CODE_BY_ERROR_CODE.credential_expired);
      expect(out).not.toHaveBeenCalled();
      expect(stderr).toHaveBeenCalledWith('executor: credential_expired\n');
      if (scenario !== 'duplicate') await expect(readFile(path)).rejects.toMatchObject({ code: 'ENOENT' });
      expect((await readSeat(f.agent)).body.clockFloor).toBe(deadline);
      expect(await readAgent(f.agent)).toEqual(before);
    } finally {
      release.resolve();
      await running;
      link.mockRestore();
      store.mockRestore();
    }
  }), 25_000);

  it.each([
    ['file', 'approval'], ['dispatch', 'approval'], ['file', 'recovery'], ['dispatch', 'recovery'],
  ] as const)('applies the %s receipt recovery cutoff after crossing the %s deadline in reserve', (format, boundary) => trial(async (f) => {
    const provider = await fixtureProvider(f);
    const original = localFiles.replaceV7Bytes;
    let now = f.start;
    let storedFallback: V7MailRecord | undefined;
    const store = vi.spyOn(localFiles, 'replaceV7Bytes').mockImplementation(async (...args) => {
      const saved = await original(...args);
      const state = v7SeatSchema.parse(JSON.parse(Buffer.from(args[2]).toString())).body.state;
      if (saved.ok && state.phase === 'executor' && state.journal?.decision?.phase === 'reserved' && !storedFallback) {
        storedFallback = state.journal.decision.receipt;
        now = boundary === 'approval' ? state.journal.challenge?.binding.expiresAt ?? Number.NaN : v7ReceiptRecoveryDeadline(state.journal.expiresAt);
      }
      return saved;
    });
    try {
      const decision = await approvedRead(f);
      const path = join(f.directory, 'fallback-output');
      const retry = join(f.directory, 'fallback-retry');
      const run = (output: string, out = vi.fn(), stderr = vi.fn()) => runCommand(
        ['receive-decision', f.executor, decision.destination, output, ...(format === 'dispatch' ? ['dispatch'] : [])], out, stderr, () => now);
      const out = vi.fn();
      const stderr = vi.fn();
      const code = await run(path, out, stderr);
      expect(storedFallback).toBeDefined();
      const head = await readHead(f.executor);
      expect(head.clockFloor).toBe(now);
      expect(head.approvalJournal?.decision).toMatchObject({ phase: 'reserved', receipt: storedFallback });
      if (boundary === 'approval') {
        expect(code).toBe(0);
        expect(await read(path)).toEqual(format === 'dispatch'
          ? receiptDispatch(v7MailRecordSchema.parse(storedFallback), v7ReceiptRecoveryDeadline(head.approvalJournal?.expiresAt ?? Number.NaN))
          : storedFallback);
        expect(await run(retry)).toBe(0);
        expect(await readFile(retry)).toEqual(await readFile(path));
      } else {
        expect(code).toBe(EXIT_CODE_BY_ERROR_CODE.credential_expired);
        expect(out).not.toHaveBeenCalled();
        expect(await run(retry)).toBe(EXIT_CODE_BY_ERROR_CODE.credential_expired);
        for (const output of [path, retry]) await expect(readFile(output)).rejects.toMatchObject({ code: 'ENOENT' });
      }
      expect(await readHead(f.executor)).toEqual(head);
      expect(provider.connections.attempts).toBe(0);
      expect(provider.requests).toHaveLength(0);
    } finally { store.mockRestore(); await provider.close(); }
  }), 25_000);

  it.each(['deadline', 'rollback', 'still valid', 'expiry write fails'] as const)('checks the clock after the second post-TLS write completes: %s', (scenario) => trial(async (f) => {
    const received = signal();
    const respond = signal();
    const provider = await fixtureProvider(f, { onRequest: () => {
      received.resolve();
      return respond.promise;
    } });
    const entered = signal();
    const unblock = signal();
    const original = localFiles.replaceV7Bytes;
    const beforeFlush = f.start + 2;
    let now = beforeFlush;
    let writes = 0;
    let released = false;
    const store = vi.spyOn(localFiles, 'replaceV7Bytes').mockImplementation(async (...args) => {
      if (provider.connections.serverNames.length && ++writes === 2) {
        entered.resolve();
        await unblock.promise;
      } else if (released && scenario === 'expiry write fails') {
        return err(conflict('injected expiry commit failure'));
      }
      return original(...args);
    });
    try {
      const decision = await approvedRead(f);
      const deadline = (await readHead(f.executor)).approvalJournal?.challenge?.binding.expiresAt;
      if (deadline === undefined) throw new Error('Missing fixture deadline');
      const out = vi.fn();
      const stderr = vi.fn();
      const path = join(f.directory, 'receipt-after-blocked-flush');
      const command = runCommand(['receive-decision', f.executor, decision.destination, path], out, stderr,
        () => provider.connections.serverNames.length ? (writes === 1 ? beforeFlush + 1 : now) : f.start);
      await Promise.race([entered.promise, command.then(() => { throw new Error('Command returned before post-TLS write'); })]);
      expect(provider.requests).toHaveLength(0);
      now = scenario === 'rollback' ? beforeFlush : scenario === 'still valid' ? beforeFlush + 2 : deadline;
      released = true;
      unblock.resolve();
      if (scenario === 'still valid') {
        await Promise.race([received.promise, command.then(() => { throw new Error('Command returned without sending'); })]);
        const atRequest = await readHead(f.executor);
        expect(atRequest.approvalJournal?.decision?.phase).toBe('reserved');
        expect(atRequest.clockFloor).toBe(now);
      }
      respond.resolve();
      const refused = scenario === 'expiry write fails' || scenario === 'rollback';
      expect(await command).toBe(refused ? EXIT_CODE_BY_ERROR_CODE.conflict : 0);
      expect(provider.requests).toHaveLength(scenario === 'still valid' ? 1 : 0);
      const head = await readHead(f.executor);
      const expectedFloor = scenario === 'expiry write fails' ? beforeFlush + 1 : Math.max(now, beforeFlush + 1);
      expect(head.clockFloor).toBe(expectedFloor);
      expect(head.approvalJournal?.decision?.phase).toBe(scenario === 'still valid' ? 'finished' : 'reserved');
      if (refused) {
        expect(out).not.toHaveBeenCalled();
        expect(stderr).not.toHaveBeenCalledWith(expect.stringContaining('delivery='));
        await expect(readFile(path)).rejects.toMatchObject({ code: 'ENOENT' });
      }
      if (scenario === 'rollback') {
        store.mockRestore();
        expect(await runCommand(['receive-decision', f.executor, decision.destination, path], vi.fn(), vi.fn(),
          () => expectedFloor)).toBe(0);
        expect(await read(path)).toEqual(head.approvalJournal?.decision?.receipt);
        expect(provider.requests).toHaveLength(0);
        expect(provider.connections.attempts).toBe(1);
      } else if (scenario === 'deadline') {
        const replay = join(f.directory, 'restart-after-blocked-flush');
        await expect(runV7Process(process.execPath,
          ['--import', `data:text/javascript,Date.now=()=>${expectedFloor - 1}`, join(repoRoot, 'apps/executor/src/main.ts'),
            'receive-decision', f.executor, decision.destination, replay], { timeout: 8000 }))
          .rejects.toMatchObject({ code: EXIT_CODE_BY_ERROR_CODE.conflict, stdout: '' });
        expect(await readHead(f.executor)).toEqual(head);
        expect(await read(path)).toEqual(head.approvalJournal?.decision?.receipt);
        expect(provider.requests).toHaveLength(0);
      }
    } finally {
      unblock.resolve();
      respond.resolve();
      store.mockRestore();
      await provider.close();
    }
  }), 25_000);

  it.each(['durable', 'I/O error', 'conflict', 'deadline'] as const)('awaits clock persistence before submitting a request: %s', (scenario) => trial(async (f) => {
    const headFile = seatPath(f.executor);
    const floorsAtReceipt: number[] = [];
    const provider = await fixtureProvider(f, { onRequest: () => {
      floorsAtReceipt.push(headView(JSON.parse(readFileSync(headFile, 'utf8'))).clockFloor);
    } });
    const afterTls = () => provider.connections.serverNames.length > 0;
    const higher = f.start + (scenario === 'deadline' ? v7ReviewMs : 1);
    const original = localFiles.replaceV7Bytes;
    const store = vi.spyOn(localFiles, 'replaceV7Bytes').mockImplementation((...args) => {
      if (afterTls() && scenario === 'I/O error') throw new Error('injected storage failure');
      if (afterTls() && scenario === 'conflict') return Promise.resolve(err(conflict('injected state conflict')));
      return original(...args);
    });
    try {
      const decision = await approvedRead(f);
      const out = vi.fn();
      const stderr = vi.fn();
      const path = join(f.directory, 'durable-clock-receipt.json');
      const code = await runCommand(['receive-decision', f.executor, decision.destination, path],
        out, stderr, () => afterTls() ? higher : f.start);
      expect(provider.connections.serverNames).toEqual(['fixture.invalid']);
      expect(floorsAtReceipt).toEqual(scenario === 'durable' ? [higher] : []);
      expect(provider.requests).toHaveLength(scenario === 'durable' ? 1 : 0);
      const head = await readHead(f.executor);
      if (scenario === 'I/O error' || scenario === 'conflict') {
        const refusal = scenario === 'I/O error' ? 'internal' : 'conflict';
        expect(code).toBe(EXIT_CODE_BY_ERROR_CODE[refusal]);
        expect(out).not.toHaveBeenCalled();
        expect(stderr).toHaveBeenCalledWith(`executor: ${refusal}\n`);
        await expect(readFile(path)).rejects.toMatchObject({ code: 'ENOENT' });
        expect(head.approvalJournal?.decision?.phase).toBe('reserved');
      } else {
        expect(code).toBe(0);
        expect(stderr).not.toHaveBeenCalled();
        expect(head.clockFloor).toBe(higher);
        if (scenario === 'deadline') {
          expect(head.approvalJournal?.decision?.phase).toBe('reserved');
          expect(await read(path)).toEqual(head.approvalJournal?.decision?.receipt);
        }
      }
    } finally {
      store.mockRestore();
      await provider.close();
    }
  }), 25_000);

  it.each(['write', 'published'])('resumes pinned receipt output after a process stops at %s', (cut) => trial(async (f) => {
    const provider = await fixtureProvider(f);
    try {
      const decision = await approvedRead(f);
      const destination = join(f.directory, 'delivery');
      await mkdir(destination, { mode: 0o700 });
      const output = join(destination, 'receipt.json');
      const command = [join(repoRoot, 'apps/executor/src/main.ts'), 'receive-decision', f.executor, decision.destination, output, 'dispatch'];
      const setup = `
        import fs from 'node:fs/promises';
        import { syncBuiltinESMExports } from 'node:module';
        import { dirname } from 'node:path';
        Date.now = () => ${f.start};
        const directory = ${JSON.stringify(destination)};
        const { open, unlink } = fs;
        if (${JSON.stringify(cut)} === 'write') {
          fs.open = async (path, flags, mode) => {
            const fd = await open(path, flags, mode);
            if (flags === 'wx' && dirname(path) === directory) {
              const write = fd.writeFile.bind(fd);
              fd.writeFile = async (bytes) => { await write(bytes.subarray(0, 8)); process.exit(91); };
            }
            return fd;
          };
        } else {
          fs.unlink = async (path) => {
            if (dirname(path) === directory) process.exit(91);
            return unlink(path);
          };
        }
        syncBuiltinESMExports();`;
      const preload = `data:text/javascript,${encodeURIComponent(setup)}`;
      await expect(runV7Process(process.execPath, ['--import', preload, ...command], { timeout: 8000 }))
        .rejects.toMatchObject({ code: 91, stdout: '' });
      const head = await readHead(f.executor);
      const pinned = head.receiptOutbox?.at(-1);
      if (!pinned) throw new Error('Missing durable tracked receipt');
      const bytes = Buffer.from(v7CanonicalBytes(receiptDispatch(pinned.receipt, pinned.deadline)));
      if (cut === 'write') await expect(readFile(output)).rejects.toMatchObject({ code: 'ENOENT' });
      else expect(await readFile(output)).toEqual(bytes);
      const retry = ['--import', `data:text/javascript,Date.now=()=>${f.start}`, ...command];
      const resumed = await runV7Process(process.execPath, retry, { timeout: 8000 });
      expect(resumed.stdout).toBe(`receipt=${pinned.receipt.id}\n`);
      expect(await readFile(output)).toEqual(bytes);
      expect(provider.requests).toHaveLength(1);
    } finally {
      await provider.close();
    }
  }), 25_000);

  it('records an interrupted authorized request as uncertain and replays its durable result once', () => trial(async (f) => {
    const provider = await fixtureProvider(f, { mode: 'interrupted' });
    try {
      const decision = await approvedRead(f);
      const { sealed } = await receiveScopedDecision(f, decision, 'uncertain_outcome', false);
      const replay = join(f.directory, 'uncertain-replay');
      expect((await v7DeviceTool('receive-decision', f.executor, decision.destination, replay)).stdout).toMatch(/^receipt=/u);
      expect(await readFile(replay)).toEqual(await readFile(sealed));
      expect(provider.requests).toHaveLength(1);
    } finally { await provider.close(); }
  }), 25_000);

  it('consumes a prepared read once and refuses one bound to another reserved delivery before any connection', () => trial(async (f) => {
    const provider = await fixtureProvider(f);
    const original = effectRuntime.issueV7PreparedRead;
    const substituted: Awaited<ReturnType<typeof original>>[] = [];
    const issue = vi.spyOn(effectRuntime, 'issueV7PreparedRead').mockImplementation(async (prepared, seat, delivery, deadline) => {
      substituted.push(await original(prepared, seat, { ...delivery, digest: `${delivery.digest}-other` }, deadline));
      return original(prepared, seat, delivery, deadline);
    });
    try {
      const decision = await approvedRead(f);
      const path = join(f.directory, 'consumed-read-receipt');
      expect(await runV7Participant(['receive-decision', f.executor, decision.destination, path], () => f.start))
        .toMatchObject({ error: { code: 'approval_invalid' } });
      expect(issue).toHaveBeenCalledTimes(1);
      expect(substituted).toHaveLength(1);
      expect(substituted[0]).toMatchObject({ ok: false, error: { code: 'approval_invalid' } });
      await expect(readFile(path)).rejects.toMatchObject({ code: 'ENOENT' });
      expect((await readHead(f.executor)).approvalJournal?.decision?.phase).toBe('reserved');
      expect(provider.connections.attempts).toBe(0);
      expect(provider.requests).toHaveLength(0);
    } finally { issue.mockRestore(); await provider.close(); }
  }), 25_000);

  it('refuses to save an approval journal into a seat outside the executor phase without a write', () => trial(async (f) => {
    await approvedRead(f);
    const journal = (await readHead(f.executor)).approvalJournal;
    if (!journal) throw new Error('Missing executor journal');
    const before = await readFile(seatPath(f.agent));
    const store = vi.spyOn(localFiles, 'replaceV7Bytes');
    try {
      expect(await withSeat(f.agent, () => f.start, (seat) => effectRuntime.saveV7ApprovalJournalInSession(seat, journal, undefined, v7EffectDeadline())))
        .toMatchObject({ ok: false, error: { code: 'approval_invalid', details: 're-enroll' } });
      expect(store).not.toHaveBeenCalled();
    } finally { store.mockRestore(); }
    expect(await readFile(seatPath(f.agent))).toEqual(before);
  }), 25_000);

  it('authenticates exactly the fixed GET and seals only the projected fields to the enrolled agent', () => trial(async (f) => {
    const provider = await fixtureProvider(f);
    try {
      await assertV7CustodyFiles(f.executor, f.sentinel);
      const retired = v7DeviceTool('open-static', f.executor, f.archive, f.id);
      await expect(retired).rejects.toMatchObject({ code: EXIT_CODE_BY_ERROR_CODE.validation, stdout: '' });
      await expect(retired).rejects.toHaveProperty('stderr', expect.stringMatching(/^Usage: executor /u));
      await assertV7CustodyFiles(f.executor, f.sentinel);
      const decision = await approvedRead(f);
      const { status, sealed } = await receiveScopedDecision(f, decision, 'ok');
      expect(JSON.parse(status)).toMatchObject({ executorConnectivity: 'unknown', lastSigned: {
        outcome: { status: 'ok', projection: { status: 'degraded', count: 417 } },
      } });
      expect(JSON.parse(status)).not.toHaveProperty('lastSigned.outcome.projection.private');
      expect(JSON.parse(status)).not.toHaveProperty('lastSigned.outcome.projection.reflected');
      await assertV7CustodyFiles(f.executor, f.sentinel);
      await verifyExpiredCustody(f, decision, sealed);
      expect(provider.requests.map(({ authorization, host, method, target }) => ({
        exactBearer: authorization === `Bearer ${f.sentinel}`, host, method, target,
      }))).toEqual([{ exactBearer: true, host: 'fixture.invalid', method: 'GET', target: '/v7/metric' }]);
      expect(f.wire.join('\n')).not.toMatch(/fixture\.invalid|private-response-marker|numeric-status|"count":417/u);
      expect(f.wire.join('\n').includes(f.sentinel)).toBe(false);
      const statusFile = seatPath(f.agent);
      expect((await readFile(statusFile, 'utf8')).includes(f.sentinel)).toBe(false);
      await expect(readFile(join(f.executor, 'opened-static'))).rejects.toMatchObject({ code: 'ENOENT' });
    } finally {
      await provider.close();
    }
  }), 25_000);

  it('retains no plaintext in executor state or command output after a denied read and restart', () => trial(async (f) => {
    const provider = await fixtureProvider(f);
    try {
      const { record } = await f.submit();
      const challenge = await f.open(record);
      value(challenge.result);
      await assertV7CustodyFiles(f.executor, f.sentinel);
      const decision = await f.decision(challenge.output, 'deny');
      const { sealed } = await receiveScopedDecision(f, decision, 'denied');
      await assertV7CustodyFiles(f.executor, f.sentinel);
      await verifyExpiredCustody(f, decision, sealed);
      expect(provider.requests).toEqual([]);
    } finally { await provider.close(); }
  }), 25_000);

  it('sends no HTTP request to a mismatched fixture', () => trial(async (f) => {
    const provider = await fixtureProvider(f, { mode: 'mismatched' });
    try {
      const { status, sealed } = await receiveScopedDecision(f, await approvedRead(f), 'uncertain_outcome', false);
      expect(JSON.parse(status)).toMatchObject({ lastSigned: { outcome: { status: 'uncertain_outcome' } } });
      expect((await readHead(f.executor)).approvalJournal?.decision).toMatchObject({ phase: 'reserved', receipt: v7MailRecordSchema.parse(await read(sealed)) });
      expect(provider.connections.attempts).toBe(1);
      expect(provider.requests).toEqual([]);
    } finally {
      await provider.close();
    }
  }), 25_000);

  it('refuses to open review for an unapproved private address or an invalid trust anchor', () => trial(async (f) => {
    const provider = await fixtureProvider(f, { mode: 'private-address' });
    try {
      const { record } = await f.submit();
      expect((await f.open(record)).result).toMatchObject({ ok: false });
      await save(join(f.executor, 'fixture-peer.json'), { ...provider.peer, address: '127.0.0.1',
        ca: '-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n' });
      expect((await f.open(record)).result).toMatchObject({ ok: false });
      expect(provider.connections.attempts).toBe(0);
      expect(provider.requests).toEqual([]);
    } finally {
      await provider.close();
    }
  }), 25_000);

  it.each([
    { status: 301, location: '/private' }, { status: 302, location: 'https://other.invalid/private' },
    { status: 307, location: '/private' }, { status: 308 }, { status: 503 },
    { mode: 'reflected-field' }, { mode: 'oversized' },
  ] as const)('returns only a typed failure without forwarding the response or retrying for %j', (options) => trial(async (f) => {
    const provider = await fixtureProvider(f, options);
    try {
      const { status } = await receiveScopedDecision(f, await approvedRead(f), 'failed', false);
      expect(JSON.parse(status)).toMatchObject({ lastSigned: { outcome: { status: 'failed' } } });
      expect(JSON.parse(status)).not.toHaveProperty('lastSigned.outcome.projection');
      expect(provider.requests.map(({ target }) => target)).toEqual(['/v7/metric']);
    } finally {
      await provider.close();
    }
  }), 25_000);

  it('refuses signed origin, path and field substitutions and stale credential ciphertext before network I/O', () => trial(async (f) => {
    const provider = await fixtureProvider(f);
    try {
      const approval = await approvedRead(f);
      const { trust, ownerDevice } = f;
      const { tenant } = trust.coordinates;
      const executor = await deviceView(f.executor);
      const recipient = v7PrivateKey(tenant, 'executor-recipient', executor.keys.recipient, trust.executor.recipient);
      const target = v7PublicKey(tenant, 'executor-recipient', trust.executor.recipient);
      const signer = v7PrivateKey(tenant, 'owner-signing', ownerDevice.keys.signing, trust.genesis.signing);
      const recovery = v7PublicKey(tenant, 'recovery-recipient', trust.genesis.recovery);
      if (!recipient || !target || !signer || !recovery) throw new Error('Missing fixture authority');
      const signed = value(await openV7Approval(approval.record, 'decision', tenant, v7ApprovalDecisionSchema,
        { purpose: 'owner-signing', spki: trust.genesis.signing }, recipient));
      const bad = join(f.directory, 'changed-effect.json');
      const missing = join(f.directory, 'missing-result.json');
      for (const changed of [{ origin: 'https://other.invalid' }, { path: '/private' }, { fields: 'status,count,private' }]) {
        const effectDigest = v7Digest('canonical-fixture-effect', { ...trust.effect, ...changed });
        await save(bad, await sealV7Approval('decision', tenant, { ...signed, binding: { ...signed.binding, effectDigest } }, signer, target));
        await expect(v7DeviceTool('receive-decision', f.executor, bad, missing)).rejects.toMatchObject({ stdout: '', stderr: /approval_invalid/u });
        await expect(readFile(missing)).rejects.toMatchObject({ code: 'ENOENT' });
      }
      const stale = value(await sealV7StoredVersion({ ...v7TrialStaticHeader(trust.genesis), version: 2 }, Buffer.from(f.sentinel), {
        author: { tenantId: tenant, purpose: 'owner-signing', key: signer.key },
        executor: { tenantId: tenant, purpose: 'executor-recipient', key: target.key },
        recovery: { tenantId: tenant, purpose: 'recovery-recipient', key: recovery.key },
      }));
      const update = join(f.directory, 'wrong-version.json');
      await writeFile(update, stale);
      await expect(v7DeviceTool('pin-static', f.executor, update, value(v7WireObjectId(stale))))
        .rejects.toMatchObject({ stdout: '', stderr: /forbidden/u });
      await writeFile(join(f.executor, `static-${f.id}.json`), stale);
      await expect(v7DeviceTool('receive-decision', f.executor, approval.destination, missing))
        .rejects.toMatchObject({ stdout: '', stderr: /approval_invalid/u });
      await expect(readFile(missing)).rejects.toMatchObject({ code: 'ENOENT' });
      const head = await readHead(f.executor);
      expect(head.approvalJournal?.decision).toBeNull();
      expect(provider.connections.attempts).toBe(0);
      expect(provider.requests).toEqual([]);
    } finally {
      await provider.close();
    }
  }), 25_000);

  it('binds the visible TLS destination and requires a fresh approval after rotation', () => trial(async (f) => {
    const initial = await fixtureProvider(f);
    try {
      const { record } = await f.submit();
      const open = await f.open(record);
      value(open.result);
      const replay = join(f.directory, 'challenge-replay.json');
      value(await f.participant(['receive-review', f.executor, open.input, replay]));
      expect(await readFile(replay)).toEqual(await readFile(open.output));
      const { tenant } = f.trust.coordinates;
      const executor = await deviceView(f.executor);
      const reviewer = v7PrivateKey(tenant, 'owner-review', f.ownerDevice.keys.recipient, f.trust.genesis.recipient);
      const audience = v7PublicKey(tenant, 'owner-review', f.trust.genesis.recipient);
      const signer = v7PrivateKey(tenant, 'executor-signing', executor.keys.signing, f.trust.executor.signing);
      if (!reviewer || !audience || !signer) throw new Error('Missing fixture authority');
      const recordOnDisk = v7MailRecordSchema.parse(await read(open.output));
      const original = value(await openV7Approval(recordOnDisk, 'challenge', tenant, v7ApprovalChallengeSchema,
        { purpose: 'executor-signing', spki: f.trust.executor.signing }, reviewer));
      const badPreview = join(f.directory, 'unbound-peer-preview.json');
      const port = original.effect.peer.port === 443 ? 8443 : 443;
      await save(badPreview, await sealV7Approval('challenge', tenant, { ...original,
        effect: { ...original.effect, peer: { ...original.effect.peer, port } } }, signer, audience));
      expect((await f.review('review', f.owner, badPreview)).code).not.toBe(0);
      const prior = await f.decision(open.output);
      const next = await fixtureProvider(f, { label: 'rotated-provider' });
      try {
        const no = join(f.directory, 'no-stale-receipt.json');
        expect(await f.participant(['receive-review', f.executor, open.input, no])).toMatchObject({ ok: false });
        expect(await f.participant(['receive-decision', f.executor, prior.destination, no])).toMatchObject({ ok: false });
        await expect(readFile(no)).rejects.toMatchObject({ code: 'ENOENT' });
        await prior.ack();
        const head = await readHead(f.executor);
        expect(head.approvalJournal?.decision).toBeNull();
        expect(initial.connections.attempts).toBe(0);
        expect(next.connections.attempts).toBe(0);
        const expectedPeer = ({ peer }: typeof initial) => ({ name: 'fixture.invalid', address: peer.address, port: peer.port,
          spki: peer.spki, caSha256: createHash('sha256').update(new X509Certificate(peer.ca).raw).digest('base64url') });
        const previewed = (decision: typeof prior): unknown => JSON.parse(String(decision.preview.mock.calls[0]?.[0]));
        expect(previewed(prior)).toMatchObject({ effect: { peer: expectedPeer(initial) } });
        const rotated = await f.open(record);
        value(rotated.result);
        const fresh = await f.decision(rotated.output);
        expect(previewed(fresh)).toMatchObject({ effect: { peer: expectedPeer(next) } });
        expect(next.requests).toEqual([]);
        await receiveScopedDecision(f, fresh, 'ok');
        expect(next.requests.map(({ authorization }) => authorization === `Bearer ${f.sentinel}`)).toEqual([true]);
        expect(initial.requests).toEqual([]);
      } finally {
        await next.close();
      }
    } finally {
      await initial.close();
    }
  }), 25_000);

  it('leaves the grant unused when the pinned envelope is missing at review or delivery', () => trial(async (f) => {
    const provider = await fixtureProvider(f);
    try {
      const { record } = await f.submit();
      const path = join(f.executor, `static-${f.id}.json`);
      const parked = join(f.directory, 'parked-static.json');
      await rename(path, parked);
      const unavailable = await f.open(record);
      expect(unavailable.result).toMatchObject({ ok: false });
      await expect(readFile(unavailable.output)).rejects.toMatchObject({ code: 'ENOENT' });
      const head = async () => await readHead(f.executor);
      expect((await head()).approvalJournal).toMatchObject({ challenge: null, decision: null });
      await rename(parked, path);
      const available = await f.open(record);
      value(available.result);
      const decision = await f.decision(available.output);
      await rename(path, parked);
      const absent = join(f.directory, 'absent-receipt.json');
      const observed = (await readSeat(f.executor)).body.clockFloor;
      expect(await runV7Participant(['receive-decision', f.executor, decision.destination, absent], () => observed))
        .toMatchObject({ error: { code: 'approval_invalid' } });
      await expect(readFile(absent)).rejects.toMatchObject({ code: 'ENOENT' });
      expect((await head()).approvalJournal?.decision).toBeNull();
      expect(provider.connections.attempts).toBe(0);
      await rename(parked, path);
      const sealed = join(f.directory, 'prepared-receipt.json');
      value(await afterReservation(() => {
        const reserved = headView(JSON.parse(readFileSync(seatPath(f.executor), 'utf8')));
        expect(reserved.approvalJournal?.decision?.phase).toBe('reserved');
        renameSync(path, parked);
        unlinkSync(join(f.executor, 'fixture-peer.json'));
      }, () => runV7Participant(['receive-decision', f.executor, decision.destination, sealed], Date.now)));
      expect(await f.receipt(sealed, true)).toBe('receipt=ok');
      value(await runV7Participant(['receive-decision', f.executor, decision.destination, absent], Date.now));
      expect(await readFile(absent)).toEqual(await readFile(sealed));
      expect(provider.requests).toHaveLength(1);
    } finally {
      await provider.close();
    }
  }), 25_000);

  it('does not open a different signed static object registered after verification', () => trial(async (f) => {
    const provider = await fixtureProvider(f);
    const original = storedVersions.verifyV7StoredVersion;
    try {
      const decision = await approvedRead(f);
      const { genesis, proposal } = await deviceView(f.executor);
      const tenant = genesis.body.tenantId;
      const author = v7PrivateKey(tenant, 'owner-signing', f.ownerDevice.keys.signing, genesis.body.signing);
      const executor = v7PublicKey(tenant, 'executor-recipient', proposal.recipient);
      const recovery = v7PublicKey(tenant, 'recovery-recipient', genesis.body.recovery);
      if (!author || !executor || !recovery) throw new Error('Missing fixture keys');
      const header = v7TrialStaticHeader(genesis.body);
      const substitute = value(await sealV7StoredVersion(header, Buffer.from(`synthetic-v7-${'0'.repeat(48)}`), {
        author: { tenantId: tenant, purpose: 'owner-signing', key: author.key },
        executor: { tenantId: tenant, purpose: 'executor-recipient', key: executor.key },
        recovery: { tenantId: tenant, purpose: 'recovery-recipient', key: recovery.key },
      }));
      expect(value(v7WireObjectId(substitute))).not.toBe(f.id);
      const verified = vi.spyOn(storedVersions, 'verifyV7StoredVersion').mockImplementationOnce((wire, context) => {
        expect(wire.byteLength).toBe(substitute.byteLength);
        expect(value(v7WireObjectId(wire))).toBe(f.id);
        expect(original(substitute, context).ok).toBe(true);
        const checked = original(wire, context);
        wire.set(substitute);
        return checked;
      });
      const expected = v7HeaderBytes(header);
      const openKey = hpke.openV7DataKey;
      const unwraps: boolean[] = [];
      const opening = vi.spyOn(hpke, 'openV7DataKey').mockImplementation((recipient, info, aad, wrap) => {
        if (Buffer.from(aad).equals(expected)) unwraps.push(true);
        return openKey(recipient, info, aad, wrap);
      });
      try {
        const sealed = join(f.directory, 'different-material-receipt.json');
        expect(value(await f.participant(['receive-decision', f.executor, decision.destination, sealed]))).toMatch(/^receipt=/u);
        expect(verified).toHaveBeenCalledOnce();
        expect(unwraps).toHaveLength(0);
        expect(provider.connections.attempts).toBe(0);
        expect(provider.requests).toHaveLength(0);
      } finally { opening.mockRestore(); verified.mockRestore(); }
    } finally { await provider.close(); }
  }), 25_000);

  it('does not open reserved private material after seat confirmation uses the command budget', () => trial(async (f) => {
    const provider = await fixtureProvider(f);
    try {
      const decision = await approvedRead(f);
      const observed = (await readSeat(f.executor)).body.clockFloor;
      const expected = v7HeaderBytes(v7TrialStaticHeader(f.trust.genesis));
      const unwrap = hpke.openV7DataKey;
      let materialOpens = 0;
      let elapsed = 1_000;
      let awaitConfirmation = false;
      const clock = vi.spyOn(performance, 'now').mockImplementation(() => elapsed);
      const opening = vi.spyOn(hpke, 'openV7DataKey').mockImplementation((recipient, info, aad, wrap) => {
        if (Buffer.from(aad).equals(expected)) materialOpens++;
        return unwrap(recipient, info, aad, wrap);
      });
      const fs = await vi.importActual<{ open: typeof open }>('node:fs/promises');
      const files = vi.mocked(open).mockImplementation(async (...parameters) => {
        const handle = await fs.open(...parameters);
        if (awaitConfirmation && parameters[0] === seatPath(f.executor)) {
          awaitConfirmation = false;
          elapsed += 8_001;
        }
        return handle;
      });
      try {
        const output = join(f.directory, 'late-private-read-receipt.json');
        const result = await afterReservation(() => { awaitConfirmation = true; },
          () => runV7Participant(['receive-decision', f.executor, decision.destination, output], () => observed, 77_000));
        expect(elapsed).toBe(9_001);
        expect((await readHead(f.executor)).approvalJournal?.decision?.phase).toBe('reserved');
        expect(materialOpens).toBe(0);
        expect(provider.connections.attempts).toBe(0);
        expect(provider.requests).toEqual([]);
        expect(result).toMatchObject({ error: { code: 'interrupted' } });
        await expect(readFile(output)).rejects.toMatchObject({ code: 'ENOENT' });
      } finally { files.mockRestore(); opening.mockRestore(); clock.mockRestore(); }
    } finally { await provider.close(); }
  }), 25_000);

  it.each(['approved', 'fsync failure', 'private fsync failure', 'uncovered'] as const)('unwraps only after the durable approval gate: %s', (mode) => trial(async (f) => {
    const provider = await fixtureProvider(f);
    const expected = v7HeaderBytes(v7TrialStaticHeader(f.trust.genesis));
    const events: string[] = [];
    const openKey = hpke.openV7DataKey;
    const opening = vi.spyOn(hpke, 'openV7DataKey').mockImplementation((recipient, info, aad, wrap) => {
      if (Buffer.from(aad).equals(expected)) events.push('open-material');
      return openKey(recipient, info, aad, wrap);
    });
    let now = f.start;
    let advance = false;
    let armed = false;
    let reservationSyncs = 0;
    const actual = await vi.importActual<{ open: typeof open }>('node:fs/promises');
    const syncError = Object.assign(new Error('Synthetic reservation directory sync failure'), { code: 'EIO' });
    const files = vi.mocked(open).mockImplementation(async (path, flags, modeBits) => {
      const handle = await actual.open(path, flags, modeBits);
      if (path === f.executor) {
        const sync = handle.sync.bind(handle);
        vi.spyOn(handle, 'sync').mockImplementation(async () => {
          const reserved = (await readHead(f.executor)).approvalJournal?.decision?.phase === 'reserved';
          if (reserved) {
            reservationSyncs++;
            if ((armed && reservationSyncs === 1) || (mode === 'private fsync failure' && reservationSyncs === 2)) throw syncError;
          }
          await sync();
          if (reserved) events.push('sync-reservation');
          if (advance) now += 256;
        });
      }
      return handle;
    });
    try {
      const denied = await f.submit();
      const deniedReceipt = await finishDenied(f, denied.record, 'deny-without-opening-material');
      value(await f.participant(['receive-receipt', f.agent, deniedReceipt.path]));
      expect(events).not.toContain('open-material');
      f.setTime(1_000);
      await f.renew(f.executor, f.agent);
      await rename(join(f.directory, 'intent.json'), join(f.directory, 'held-intent-for-unwrap'));
      const decision = await approvedRead(f);
      expect(events).not.toContain('open-material');
      const output = join(f.directory, 'read-after-durable-reservation');
      now = f.start + 1_000;
      armed = mode === 'fsync failure';
      const run = () => afterReservation(() => { advance = mode === 'uncovered'; },
        () => runV7Participant(['receive-decision', f.executor, decision.destination, output], () => now));
      if (mode === 'fsync failure' || mode === 'private fsync failure') {
        await expect(run()).rejects.toBe(syncError);
        expect(reservationSyncs).toBe(mode === 'fsync failure' ? 1 : 2);
      }
      else if (mode === 'uncovered') expect(await run()).toMatchObject({ error: { code: 'conflict' } });
      else expect(value(await run())).toMatch(/^receipt=/u);
      const opened = events.filter((event) => event === 'open-material');
      if (mode === 'approved') {
        expect(opened).toHaveLength(1);
        expect(events.indexOf('open-material')).toBeGreaterThan(events.indexOf('sync-reservation'));
        expect(events).toContain('sync-reservation');
        expect(provider.requests).toHaveLength(1);
      } else {
        expect(opened).toHaveLength(0);
        expect(provider.requests).toHaveLength(0);
        await expect(readFile(output)).rejects.toMatchObject({ code: 'ENOENT' });
        if (mode === 'uncovered') {
          advance = false;
          expect(value(await run())).toMatch(/^receipt=/u);
          expect(events).not.toContain('open-material');
        }
      }
    } finally { files.mockRestore(); opening.mockRestore(); await provider.close(); }
  }), 25_000);

  it('does not open a canceled scoped transport and drains a request canceled in flight', () => trial(async (f) => {
    const arrival = new EventEmitter();
    const requested = once(arrival, 'request');
    let finish: () => void = () => { throw new Error('Response latch is not initialized'); };
    const response = new Promise<void>((complete) => { finish = () => { complete(); }; });
    const provider = await fixtureProvider(f, { onRequest: () => { arrival.emit('request'); return response; } });
    const permit = sealV7EffectPermit({ pin: v7Nonce(), generation: 1, clockFloor: f.start });
    const token = Buffer.from(f.sentinel);
    const authorize = vi.fn((_signal: AbortSignal, issue: (value: typeof permit) => unknown) => {
      issue(permit);
      return Promise.resolve();
    });
    const send = (signal: AbortSignal) => scopedRead.sendV7ScopedRead(provider.peer, token, f.start + 5_000, () => f.start, authorize, signal);
    try {
      await expect(send(AbortSignal.abort())).resolves.toEqual({ status: 'failed' });
      expect(authorize).not.toHaveBeenCalled();
      expect(provider.connections.attempts).toBe(0);
      const cancel = new AbortController();
      const pending = send(cancel.signal);
      await Promise.race([requested, pending]);
      expect(provider.requests).toHaveLength(1);
      cancel.abort();
      await expect(pending).resolves.toEqual({ status: 'uncertain_outcome' });
      expect(authorize).toHaveBeenCalledTimes(2);
    } finally { finish(); await provider.close(); }
  }), 25_000);

  it('gives a verified TLS connection the remaining request budget', () => trial(async (f) => {
    const arrival = new EventEmitter();
    const requested = once(arrival, 'request');
    const provider = await fixtureProvider(f, { onRequest: () => {
      arrival.emit('request');
      return new Promise<void>((complete) => setTimeout(complete, 3_000));
    } });
    const permit = sealV7EffectPermit({ pin: v7Nonce(), generation: 1, clockFloor: f.start });
    const token = Buffer.from(`synthetic-v7-${'0'.repeat(48)}`);
    const authorize = vi.fn((_signal: AbortSignal, issue: (value: typeof permit) => unknown) => {
      issue(permit);
      return Promise.resolve();
    });
    try {
      vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
      const completion = scopedRead.sendV7ScopedRead(provider.peer, token, f.start + 5_000, () => f.start, authorize);
      await requested;
      await vi.advanceTimersByTimeAsync(3_000);
      expect(await completion).toEqual({ status: 'ok', projection: { status: 'degraded', count: 417 } });
      expect(provider.requests).toHaveLength(1);
      expect(authorize).toHaveBeenCalledTimes(2);
    } finally { vi.useRealTimers(); await provider.close(); }
  }), 25_000);

  it('stops a connection that has not finished its handshake without authorizing a request', () => trial(async (f) => {
    const server = createServer((socket) => { socket.resume(); });
    const connected = once(server, 'connection');
    const provider = await fixtureProvider(f);
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    try {
      const address = server.address();
      if (!address || typeof address === 'string') throw new Error('Missing fixture address');
      const permit = sealV7EffectPermit({ pin: v7Nonce(), generation: 1, clockFloor: f.start });
      const authorize = vi.fn((_signal: AbortSignal, issue: (value: typeof permit) => unknown) => {
      issue(permit);
      return Promise.resolve();
    });
      vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
      const completion = scopedRead.sendV7ScopedRead({ ...provider.peer, port: address.port }, Buffer.from(`synthetic-v7-${'0'.repeat(48)}`),
        f.start + 5_000, () => f.start, authorize);
      await connected;
      await vi.advanceTimersByTimeAsync(2_001);
      expect(await completion).toEqual({ status: 'failed' });
      expect(authorize).toHaveBeenCalledOnce();
    } finally {
      vi.useRealTimers();
      await new Promise<void>((resolve) => { server.close(() => { resolve(); }); });
      await provider.close();
    }
  }), 25_000);

  it('persists the observed floor on an input open error without retrying a failed seat write', () => trial(async (f) => {
    const decision = await approvedRead(f);
    const initial = await readSeat(f.executor);
    const now = initial.body.clockFloor + 500;
    const command = ['receive-decision', f.executor, decision.destination, join(f.directory, 'unwritten-receipt')] as const;
    const failure = Object.assign(new Error('Synthetic input open failure'), { code: 'EIO' });
    const fs = await vi.importActual<{ open: typeof open }>('node:fs/promises');
    const transport = vi.spyOn(scopedRead, 'sendV7ScopedRead');
    const files = vi.mocked(open).mockImplementation((...args) => args[0] === decision.destination
      ? Promise.reject(failure) : fs.open(...args));
    try {
      await expect(runV7Participant([...command], () => now)).rejects.toBe(failure);
      const refused = await readSeat(f.executor);
      expect(refused.body.clockFloor).toBeGreaterThanOrEqual(now);
      expect(refused.body.state).toEqual(initial.body.state);
    } finally { files.mockRestore(); }
    try {
      expect(await runV7Participant([...command], () => now - 1)).toMatchObject({ error: { code: 'conflict' } });
      const syncFailure = Object.assign(new Error('Synthetic seat sync failure'), { code: 'EIO' });
      const store = vi.spyOn(localFiles, 'replaceV7Bytes').mockRejectedValueOnce(syncFailure);
      try {
        await expect(runV7Participant([...command], () => now + 500)).rejects.toBe(syncFailure);
        expect(store).toHaveBeenCalledOnce();
      } finally { store.mockRestore(); }
      expect(transport).not.toHaveBeenCalled();
    } finally { transport.mockRestore(); }
  }), 25_000);

  it('rejects local inputs that cannot authorize taking a scoped-read snapshot', () => trial(async (f) => {
    const authority = await createV7FixtureAuthority(join(f.directory, 'non-ca-leaf'));
    const leaf = await authority.leaf('intended');
    const peerPath = join(f.executor, 'fixture-peer.json');
    const staticPath = join(f.executor, `static-${f.id}.json`);
    const device = await deviceView(f.executor);
    const originalPeer = await read(peerPath);
    const prepare = () => prepareV7ScopedRead(f.executor, device, f.id);
    expect(await prepareV7ScopedRead(f.executor, { genesis: device.genesis, proposal: { ...device.proposal, recipient: device.proposal.signing } }, f.id))
      .toBeUndefined();
    await rm(peerPath);
    expect(await prepare()).toBeUndefined();
    await save(peerPath, { invalid: true });
    expect(await prepare()).toBeUndefined();
    await save(peerPath, { format: 7, address: '127.0.0.1', port: 443, spki: leaf.spki, ca: leaf.cert.toString('utf8') });
    expect(await prepare()).toBeUndefined();
    await save(peerPath, originalPeer);
    await chmod(peerPath, 0o644);
    expect(await prepare()).toBeUndefined();
    await chmod(peerPath, 0o600);
    const originalEnvelope = await readFile(staticPath);
    const otherId = v7Nonce();
    await writeFile(join(f.executor, `static-${otherId}.json`), originalEnvelope, { mode: 0o600 });
    expect(await prepareV7ScopedRead(f.executor, device, otherId)).toBeUndefined();
    await chmod(staticPath, 0o644);
    expect(await prepare()).toBeUndefined();
    await chmod(staticPath, 0o600);
    await writeFile(staticPath, originalEnvelope.toString('utf8').replace(/"signature":"[^"]+"/u,
      `"signature":"${Buffer.alloc(64).toString('base64url')}"`));
    expect(await prepare()).toBeUndefined();
    await writeFile(staticPath, originalEnvelope);
    const snapshot = await prepare();
    expect(snapshot).toBeDefined();
    expect(Object.keys(snapshot ?? {})).toEqual(['identity']);
  }), 25_000);

  it('rejects invalid credential material, an expired clock, and a private address at the transport edge', () => trial(async (f) => {
    const provider = await fixtureProvider(f);
    try {
      const peer = v7FixturePeerSchema.parse(await read(join(f.executor, 'fixture-peer.json')));
      const send = (address: string, deadline: number, clock: () => number | undefined, bytes: Uint8Array) =>
        scopedRead.sendV7ScopedRead({ ...peer, address }, bytes, deadline, clock, vi.fn());
      const failed = { status: 'failed' };
      expect(await send(peer.address, f.start + 1_000, () => f.start, Buffer.from('not a fixture credential'))).toEqual(failed);
      expect(await send(peer.address, f.start, () => f.start, Buffer.from(f.sentinel))).toEqual(failed);
      expect(await send(peer.address, f.start + 1_000, () => undefined, Buffer.from(f.sentinel))).toEqual(failed);
      expect(await send('127.0.0.2', f.start + 1_000, () => f.start, Buffer.from(f.sentinel))).toEqual(failed);
      expect(provider.connections.attempts).toBe(0);
      expect(provider.requests).toEqual([]);
    } finally {
      await provider.close();
    }
  }), 25_000);

  it('does not open a TLS connection at the signed approval deadline', () => trial(async (f) => {
    const provider = await fixtureProvider(f);
    try {
      const decision = await approvedRead(f);
      const out = vi.fn();
      const err = vi.fn();
      expect(await runCommand(['receive-decision', f.executor, decision.destination, join(f.directory, 'expired')],
        out, err, () => f.start + 60_000)).not.toBe(0);
      expect(err).toHaveBeenCalledWith(expect.stringContaining('credential_expired'));
      expect(out).not.toHaveBeenCalled();
      expect(provider.connections.attempts).toBe(0);
      expect(provider.requests).toEqual([]);
    } finally {
      await provider.close();
    }
  }), 25_000);

  it('reads no wall clock outside the seat session while measuring the scoped read', () => trial(async (f) => {
    const provider = await fixtureProvider(f);
    try {
      const decision = await approvedRead(f);
      const wallClock = Date.now.bind(Date);
      const sources = ['adapters', 'apps', 'core'].map((root) => `${join(repoRoot, root)}/`);
      const readers: string[] = [];
      const wall = vi.spyOn(Date, 'now').mockImplementation(() => {
        const stack = new Error().stack ?? '';
        if (sources.some((source) => stack.includes(source))) readers.push(stack);
        return wallClock();
      });
      try {
        expect(await runCommand(['receive-decision', f.executor, decision.destination, join(f.directory, 'monotonic')],
          vi.fn(), vi.fn(), () => f.start + 1)).toBe(0);
      } finally { wall.mockRestore(); }
      expect(readers).toEqual([]);
      expect(provider.requests).toHaveLength(1);
    } finally { await provider.close(); }
  }), 25_000);

  it('refuses the connection when the clock rolls back after a durable seat observation', () => trial(async (f) => {
    const provider = await fixtureProvider(f);
    const original = localFiles.replaceV7Bytes;
    const observed = f.start + 1;
    let rolled = false;
    const store = vi.spyOn(localFiles, 'replaceV7Bytes').mockImplementation(async (...args) => {
      const { clockFloor, state } = v7SeatSchema.parse(JSON.parse(Buffer.from(args[2]).toString())).body;
      const saved = await original(...args);
      if (saved.ok && clockFloor === observed && state.phase === 'executor' && state.journal?.decision?.phase === 'reserved') rolled = true;
      return saved;
    });
    try {
      const decision = await approvedRead(f);
      const output = join(f.directory, 'rolled-back-connect');
      const out = vi.fn();
      expect(await runCommand(['receive-decision', f.executor, decision.destination, output], out, vi.fn(),
        () => rolled ? f.start : observed)).toBe(EXIT_CODE_BY_ERROR_CODE.conflict);
      expect(rolled).toBe(true);
      expect(out).not.toHaveBeenCalled();
      expect(provider.connections.attempts).toBe(0);
      expect(provider.requests).toEqual([]);
      expect((await readHead(f.executor)).clockFloor).toBe(observed);
      await expect(readFile(output)).rejects.toMatchObject({ code: 'ENOENT' });
    } finally { store.mockRestore(); await provider.close(); }
  }), 25_000);
});

describe('v7 executor decision power cuts', () => {
  const tracedDecision = async (f: Fixture, name: string, options: { cut?: (receipt: string) => PowerCut; failSync?: FailedSync } = {}) => {
    const trace = join(f.directory, `${name}.trace`);
    const provider = await fixtureProvider(f, { onRequest: () => { traceRequest(trace); } });
    try {
      const decision = await approvedRead(f);
      const receipt = join(f.directory, `${name}-receipt.json`);
      const now = f.start + 1;
      const args = ['receive-decision', f.executor, decision.destination, receipt];
      const initial = await readSeat(f.executor);
      const first = await runTracedExecutor(trace, args, { now, ...(options.cut ? { cut: options.cut(receipt) } : {}),
        ...(options.failSync ? { failSync: options.failSync } : {}) });
      const afterCut = { requests: provider.requests.length, seat: await readSeat(f.executor), head: await readHead(f.executor) };
      const rollback = await runTracedExecutor(join(f.directory, `${name}-rollback.trace`), args, { now: afterCut.head.clockFloor - 1 });
      const unchanged = (await readFile(seatPath(f.executor))).equals(v7CanonicalBytes(afterCut.seat));
      const restart = await runTracedExecutor(join(f.directory, `${name}-restart.trace`), args, { now });
      return { initial, first, afterCut, rollback, unchanged, restart, requests: provider.requests.length, trace: await readTrace(trace), receipt };
    } finally {
      await provider.close();
    }
  };
  const expectSettled = (result: { code: number; stdout: string }) => {
    expect(result.code).toBe(0);
    expect(result.stdout).toMatch(/^receipt=[A-Za-z0-9_-]+\n$/u);
  };

  it('orders reservation, provider request and receipt durably', () => trial(async (f) => {
    const run = await tracedDecision(f, 'complete');
    expectSettled(run.first);
    expectDurableOrder(run.trace);
    expect(publishedTo(run.trace, seatPath(f.executor))).toBe(3);
    expect(publishedTo(run.trace, run.receipt)).toBe(1);
    expect(run.trace.filter(({ op }) => op === 'request')).toHaveLength(1);
    expect(run.afterCut.head.approvalJournal?.decision?.phase).toBe('finished');
    expect(run.rollback).toEqual({ code: EXIT_CODE_BY_ERROR_CODE.conflict, stdout: '' });
    expect(run.unchanged).toBe(true);
    expect(run.restart).toEqual(run.first);
    expect(run.requests).toBe(1);
  }), 60_000);

  it('never reaches the provider when the reservation fsync fails', () => trial(async (f) => {
    const run = await tracedDecision(f, 'failed-sync', { failSync: { directory: f.executor, nth: 2 } });
    expect(run.first).toEqual({ code: EXIT_CODE_BY_ERROR_CODE.internal, stdout: '' });
    expect(run.trace.some(({ op }) => op === 'fsync-failed')).toBe(true);
    expect(run.afterCut.requests).toBe(0);
    expect(run.afterCut.head.approvalJournal?.decision ?? null).toBe(null);
    expect(run.afterCut.seat.body).toEqual({ ...run.initial.body, generation: run.initial.body.generation + 1, clockFloor: run.initial.body.clockFloor + 1 });
    expect(publishedTo(run.trace, seatPath(f.executor))).toBe(1);
    expectSettled(run.restart);
    expect(run.requests).toBe(1);
  }), 60_000);

  const boundaries = [
    { boundary: 'reservation', target: 'seat', nth: 2, requests: 0, lost: null, kept: 'reserved' },
    { boundary: 'finished receipt', target: 'seat', nth: 3, requests: 1, lost: 'reserved', kept: 'finished' },
    { boundary: 'receipt export', target: 'receipt', nth: 1, requests: 1, lost: 'finished', kept: 'finished' },
  ] as const;
  it.each(boundaries.flatMap((entry) => (['before-directory-sync', 'after-directory-sync'] as const).map((when) => ({ ...entry, when }))))(
    'keeps the $boundary boundary on a power cut $when', ({ boundary, target, nth, requests, lost, kept, when }) => trial(async (f) => {
      const run = await tracedDecision(f, boundary.replace(' ', '-'), { cut: (receipt) => ({ path: target === 'seat' ? seatPath(f.executor) : receipt, nth, when }) });
      expect(run.first).toEqual({ code: powerCutExit, stdout: '' });
      expect(run.afterCut.requests).toBe(requests);
      const phase = run.afterCut.head.approvalJournal?.decision?.phase ?? null;
      expect(phase).toBe(when === 'before-directory-sync' ? lost : kept);
      expect(run.afterCut.seat.body.clockFloor).toBe(run.initial.body.clockFloor + 1);
      expect(run.rollback).toEqual({ code: EXIT_CODE_BY_ERROR_CODE.conflict, stdout: '' });
      expect(run.unchanged).toBe(true);
      expectSettled(run.restart);
      expect(run.requests).toBe(Math.max(requests, phase === null ? 1 : 0));
    }), 60_000);
});

describe('v7 pass session handed in as data', () => {
  it('evaluates a delivery, acknowledges it and rotates the pass inside one held session with one lock acquisition', () => trial(async (f) => {
    const intentPath = join(f.directory, 'pass-intent.json');
    value(await f.participant(['intent', f.agent, join(f.directory, 'input.json'), intentPath]));
    const record = v7MailRecordSchema.parse(await read(intentPath));
    expect(value(await f.mailbox('agent').send('intents', record)).status).toBe('queued');
    const clock = () => f.start;
    const relay = await passRelay(f);
    const acquire = vi.spyOn(processLock, 'acquireV7ProcessLock');
    try {
      const outcome = await withSeat(f.executor, clock, async (seat) => {
        // @ts-expect-error a held seat directory cannot open a nested session
        const nestedSession = () => withSeat(seat.directory, clock, () => Promise.resolve(ok(undefined)));
        // @ts-expect-error a held seat directory cannot take the lock again
        const nestedLock = () => localFiles.withV7Lock(seat.directory, () => Promise.resolve(ok(undefined)));
        // @ts-expect-error a held seat directory cannot open a pass session
        const nestedPassSeat = () => withV7PassSeat(seat.directory, () => Promise.resolve(ok(undefined)));
        // @ts-expect-error a held seat directory cannot open an executor pass
        const nestedPoll = () => runV7PollPass(seat.directory, relay.link);
        // @ts-expect-error a held seat directory cannot open an agent pass
        const nestedAgent = () => runV7AgentReceiptPass(seat.directory, relay.link, { record, delivery: 'unused' });
        expect([nestedSession, nestedLock, nestedPassSeat, nestedPoll, nestedAgent].map((check) => typeof check))
          .toEqual(Array.from({ length: 5 }, () => 'function'));
        const handle = polledHandle(await pollV7DeliveryInSession(seat, relay.link, 'intents'));
        const evaluated = await settleV7PolledDeliveryInSession(seat, handle);
        if (!evaluated.ok) return evaluated;
        if (evaluated.value.kind !== 'settled') throw new Error('Expected a settled delivery');
        const pending = seat.current().record.body.state;
        const acknowledged = await acknowledgeV7DeliveryInSession(seat, relay.link, handle, evaluated.value.outcome);
        if (!acknowledged.ok) return acknowledged;
        const rotated = await rotateV7PollPassInSession(seat, 2);
        if (!rotated.ok) return rotated;
        return ok({ received: handle.record.id, pending, acknowledged: acknowledged.value, rotation: readV7PollRotationInSession(seat) });
      });
      expect(acquire).toHaveBeenCalledOnce();
      const held = value(outcome);
      expect(held.received).toBe(record.id);
      expect(held.pending).toMatchObject({ phase: 'executor', journal: { intent: { id: record.id } } });
      expect(held).toMatchObject({ acknowledged: { ok: true, value: { status: 'acked' } }, rotation: { ok: true, value: 2 } });
      expect(relay.requests).toEqual(['GET /v7/inbox/intents', 'POST /v7/inbox/intents/ack']);
    } finally {
      acquire.mockRestore();
      await relay.close();
    }
    expect(value(await withSeat(f.executor, clock, (seat) => Promise.resolve(readV7PollRotationInSession(seat))))).toBe(2);
    expect((await readHead(f.executor)).approvalJournal?.intent.id).toBe(record.id);
  }));

  it('polls one pinned relay inbox through the held session without a second lock or a raw exchange export', () => trial(async (f) => {
    const identity = selfSignedCertificate('relay.test');
    const arrivals: (string | undefined)[] = [];
    const server = createHttpsServer({ cert: identity.cert, key: identity.key }, (request, response) => {
      arrivals.push(request.url);
      request.resume();
      request.on('end', () => { response.end('{"format":7,"record":null,"delivery":null}'); });
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const address = server.address();
    if (!address || typeof address === 'string') throw new Error('Relay fixture address missing');
    const spki = createHash('sha256').update(new X509Certificate(identity.cert).publicKey.export({ type: 'spki', format: 'der' })).digest('base64url');
    const peer = { format: 7, origin: `https://relay.test:${address.port}`, port: address.port, address: '127.0.0.1', spki, ca: identity.cert };
    const acquire = vi.spyOn(processLock, 'acquireV7ProcessLock');
    try {
      const outcome = await withSeat(f.executor, () => f.start, (seat) =>
        pollV7DeliveryInSession(seat, { relay: peer, token: randomBytes(32).toString('base64url') }, 'intents'));
      expect(value(outcome)).toEqual(ok(null));
      expect(acquire).toHaveBeenCalledOnce();
      expect(arrivals).toEqual(['/v7/inbox/intents']);
      expect(Object.keys(effectRuntime)).not.toContain('exchangeV7RelayInSession');
    } finally {
      acquire.mockRestore();
      server.closeAllConnections();
      await new Promise<void>((resolve) => { server.close(() => { resolve(); }); });
    }
  }));
});

type PassRelayHooks = { connection?: () => void; respond?: (url: string) => 'drop' | 'garbage' | 'refuse' | undefined; hold?: (url: string) => Promise<void>; names?: readonly string[] };
const passRelay = async (f: Fixture, hooks: PassRelayHooks = {}, token = f.executorToken) => {
  const identity = selfSignedCertificate('relay.test', hooks.names);
  const requests: string[] = [];
  const posted: { url: string; body: unknown }[] = [];
  const counted = { connections: 0 };
  const server = createHttpsServer({ cert: identity.cert, key: identity.key }, (incoming, response) => {
    const chunks: Buffer[] = [];
    incoming.on('data', (chunk: Buffer) => { chunks.push(chunk); });
    incoming.on('end', () => {
      const url = incoming.url ?? '';
      const method = incoming.method ?? 'GET';
      requests.push(`${method} ${url}`);
      if (method === 'POST' && !url.endsWith('/ack')) posted.push({ url, body: JSON.parse(Buffer.concat(chunks).toString('utf8')) });
      const type = incoming.headers['content-type'];
      const headers: Record<string, string> = { authorization: incoming.headers.authorization ?? '', ...(type ? { 'content-type': type } : {}) };
      void f.relayFetch(`https://approval-v7.invalid${url}`, { method, headers, ...(chunks.length > 0 ? { body: new Uint8Array(Buffer.concat(chunks)) } : {}) })
        .then(async (answer) => {
          const bytes = Buffer.from(await answer.arrayBuffer());
          await hooks.hold?.(url);
          const tampered = hooks.respond?.(url);
          if (tampered === 'drop') {
            response.destroy();
            return;
          }
          if (tampered === 'refuse') {
            response.writeHead(503, { 'content-type': 'application/json' }).end('{"format":7,"error":"internal"}');
            return;
          }
          if (tampered === 'garbage') {
            response.writeHead(200, { 'content-type': 'application/json' }).end('{"format":');
            return;
          }
          response.writeHead(answer.status, { 'content-type': 'application/json' }).end(bytes);
        });
    });
  });
  server.on('connection', () => {
    counted.connections += 1;
    hooks.connection?.();
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  if (!address || typeof address === 'string') throw new Error('Relay fixture address missing');
  const spki = createHash('sha256').update(new X509Certificate(identity.cert).publicKey.export({ type: 'spki', format: 'der' })).digest('base64url');
  const relay = { format: 7, origin: `https://relay.test:${address.port}`, port: address.port, address: '127.0.0.1', spki, ca: identity.cert };
  return {
    link: { relay, token }, requests, posted, connections: () => counted.connections,
    close: async () => {
      server.closeAllConnections();
      await new Promise<void>((resolve) => { server.close(() => { resolve(); }); });
    },
  };
};
type PassRelay = Awaited<ReturnType<typeof passRelay>>;

const throughPassRelay = async (f: Fixture, hooks: PassRelayHooks, run: (relay: PassRelay, printed: string[]) => Promise<void>) => {
  const relay = await passRelay(f, hooks);
  const printed: string[] = [];
  const stdout = vi.spyOn(process.stdout, 'write').mockImplementation((chunk: string | Uint8Array) => {
    printed.push(String(chunk));
    return true;
  });
  try { await run(relay, printed); } finally {
    stdout.mockRestore();
    await relay.close();
  }
};

const rotateAt = (f: Fixture, slot: number, clock: () => number) => withSeat(f.executor, clock, (seat) => rotateV7PollPassInSession(seat, slot));

const runPollPassAt = async (directory: string, relay: Parameters<typeof runV7PollPass>[1], clock?: () => number) => {
  if (!clock) return runV7PollPass(directory, relay);
  const observer = new AsyncLocalStorage<() => number>();
  const real = Date.now;
  const wall = vi.spyOn(Date, 'now').mockImplementation(() => (observer.getStore() ?? real)());
  try { return await observer.run(clock, () => runV7PollPass(directory, relay)); } finally { wall.mockRestore(); }
};

const pollPass = async (f: Fixture, clock?: () => number, hooks: PassRelayHooks = {}, seen?: PassRelay['posted'], requests?: string[]) => {
  const relay = await passRelay(f, hooks);
  const stdout = vi.spyOn(process.stdout, 'write').mockImplementation(() => true);
  try {
    return await runPollPassAt(f.executor, relay.link, clock);
  } finally {
    stdout.mockRestore();
    seen?.push(...relay.posted);
    requests?.push(...relay.requests);
    await relay.close();
  }
};

const queueIntent = async (f: Fixture) => {
  const record = await laterIntent(f);
  expect(value(await f.mailbox('agent').send('intents', record)).status).toBe('queued');
  return record;
};
const forgedIntent = () => v7MailRecordSchema.parse({ format: 7, id: randomBytes(32).toString('base64url'), kind: 'intent', payload: randomBytes(96).toString('base64url') });
const acks = (relay: PassRelay) => relay.requests.filter((line) => line.endsWith('/ack')).length;
const polledHandle = (polled: Result<Result<V7PolledDelivery | null, AppError>, AppError>) => {
  const handle = value(value(polled));
  if (!handle) throw new Error('Delivery missing');
  return handle;
};

describe('v7 runtime poll pass', () => {
  it('reads a scheduler config over 2 KiB with a valid relay CA', () => trial(async (f) => {
    const names = Array.from({ length: 28 }, (_, index) => `${'a'.repeat(44)}-${index}.relay.test`);
    await throughPassRelay(f, { names }, async (relay, printed) => {
      const config = join(f.directory, 'large-relay-config.json');
      const bytes = encodeV7ExecutorRelayConfig({ format: 7, ...relay.link });
      await writeFile(config, bytes, { mode: 0o600 });
      expect(bytes.byteLength).toBeGreaterThan(2048);
      expect(bytes.byteLength).toBeLessThanOrEqual(v7ExecutorRelayConfigMaxBytes);
      const system = vi.spyOn(Date, 'now').mockImplementation(() => f.start);
      try {
        expect(await runV7ScheduledPass([config, f.executor])).toBe(0);
        expect(relay.requests).toContain('GET /v7/inbox/intents');
        expect(printed).toEqual(['deliveries=0\n']);
      } finally { system.mockRestore(); }
    });
  }), 30_000);

  it('rejects a scheduler config over the contract limit without network I/O', () => trial(async (f) => {
    await throughPassRelay(f, {}, async (relay, printed) => {
      const config = join(f.directory, 'oversize-relay-config.json');
      const bytes = encodeV7ExecutorRelayConfig({ format: 7, ...relay.link });
      await writeFile(config, Buffer.concat([bytes, Buffer.alloc(v7ExecutorRelayConfigMaxBytes + 1 - bytes.length, 32)]), { mode: 0o600 });
      expect(await runV7ScheduledPass([config, f.executor])).toBe(EXIT_CODE_BY_ERROR_CODE.validation);
      expect(relay.connections()).toBe(0);
      expect(printed).toEqual([]);
    });
  }), 30_000);

  it('charges configuration I/O to the scheduled pass budget', () => trial(async (f) => {
    await throughPassRelay(f, {}, async (relay, printed) => {
      const config = join(f.directory, 'slow-relay-config.json');
      await save(config, { format: 7, ...relay.link });
      const fs = await vi.importActual<{ open: typeof open }>('node:fs/promises');
      let elapsed = 1_000;
      const monotonic = vi.spyOn(performance, 'now').mockImplementation(() => elapsed);
      const system = vi.spyOn(Date, 'now').mockImplementation(() => f.start);
      const stderr = vi.spyOn(process.stderr, 'write').mockImplementation(() => true);
      const opened = vi.mocked(open).mockImplementation(async (...args) => {
        const handle = await fs.open(...args);
        if (args[0] === config) {
          const close = handle.close.bind(handle);
          vi.spyOn(handle, 'close').mockImplementationOnce(async () => { await close(); elapsed += 76_001; });
        }
        return handle;
      });
      try {
        expect(await runV7ScheduledPass([config, f.executor])).toBe(EXIT_CODE_BY_ERROR_CODE.interrupted);
        expect(stderr.mock.calls).toContainEqual(['v7-executor-step: interrupted\n']);
        expect(elapsed).toBe(77_001);
        expect(relay.connections()).toBe(0);
        expect(printed).toEqual([]);
      } finally {
        opened.mockRestore();
        stderr.mockRestore();
        system.mockRestore();
        monotonic.mockRestore();
      }
    });
  }), 30_000);

  it('takes the seat lock once and issues every POLL, ACK and the terminal line through the pinned relay inside the pass', () => trial(async (f) => {
    const record = await queueIntent(f);
    await throughPassRelay(f, {}, async (relay, printed) => {
      const acquire = vi.spyOn(processLock, 'acquireV7ProcessLock');
      try {
        expect(value(await runPollPassAt(f.executor, relay.link, () => f.start))).toBe(1);
        expect(acquire).toHaveBeenCalledOnce();
      } finally { acquire.mockRestore(); }
      expect(printed).toEqual(['deliveries=1\n']);
      expect(relay.requests).toEqual(['GET /v7/inbox/intents', 'POST /v7/inbox/intents/ack', 'GET /v7/inbox/review-opens', 'GET /v7/inbox/decisions']);
      expect(relay.connections()).toBe(4);
    });
    expect((await readHead(f.executor)).approvalJournal?.intent.id).toBe(record.id);
    expect(value(await f.mailbox('executor').poll('intents')).record).toBe(null);
  }), 30_000);

  it('opens no connection when validity is lost before the first POLL', () => trial(async (f) => {
    await queueIntent(f);
    await throughPassRelay(f, {}, async (relay, printed) => {
      const result = await runPollPassAt(f.executor, relay.link, () => f.start - 1);
      expect(result.ok).toBe(false);
      expect(relay.connections()).toBe(0);
      expect(relay.requests).toEqual([]);
      expect(printed).toEqual([]);
    });
  }), 30_000);

  it('issues no HTTP request when validity is lost during the TLS handshake', () => trial(async (f) => {
    await queueIntent(f);
    const clock = { now: f.start };
    await throughPassRelay(f, { connection: () => { clock.now = f.start - 1; } }, async (relay, printed) => {
      const result = await runPollPassAt(f.executor, relay.link, () => clock.now);
      expect(result.ok).toBe(false);
      expect(relay.connections()).toBe(1);
      expect(relay.requests).toEqual([]);
      expect(printed).toEqual([]);
    });
  }), 30_000);

  it.each(['connect', 'HTTP'] as const)('stops the relay pass on a transient durability error during %s authorization', (point) => trial(async (f) => {
    const { record } = await f.submit();
    await finishDenied(f, record, 'receipt-before-relay-failure.json');
    let armed = point === 'connect';
    await throughPassRelay(f, { connection: () => { armed = true; } }, async (relay, printed) => {
      const fs = await vi.importActual<{ open: typeof open }>('node:fs/promises');
      let failures = 0;
      let confirmationsAfterFailure = 0;
      const opened = vi.mocked(open).mockImplementation(async (...args) => {
        const handle = await fs.open(...args);
        if (args[0] === seatPath(f.executor) && armed) {
          const sync = handle.sync.bind(handle);
          vi.spyOn(handle, 'sync').mockImplementationOnce(async () => {
            if (failures === 0) {
              failures++;
              throw Object.assign(new Error('transient fsync error'), { code: 'EIO' });
            }
            confirmationsAfterFailure++;
            await sync();
          });
        }
        return handle;
      });
      try {
        expect(await runPollPassAt(f.executor, relay.link, () => f.start)).toMatchObject({ ok: false, error: { code: 'internal' } });
        expect(failures).toBe(1);
        expect(confirmationsAfterFailure).toBe(0);
        expect(relay.connections()).toBe(point === 'connect' ? 0 : 1);
        expect(relay.requests).toEqual([]);
        expect(printed).toEqual([]);
      } finally { opened.mockRestore(); }
    });
  }), 30_000);

  it.each(['read-confirm', 'floor-write'] as const)('requires the seat name to remain current after final %s cleanup', (branch) => trial(async (f) => {
    const parked = join(f.directory, 'earlier-seat.json');
    await writeFile(parked, await readFile(seatPath(f.executor)), { mode: 0o600 });
    value(await rotateAt(f, 1, () => f.start));
    const fs = await vi.importActual<{ open: typeof open; rename: typeof rename }>('node:fs/promises');
    let now = f.start;
    let armed = false;
    let published = false;
    let replaced = false;
    const connection = () => {
      armed = true;
      if (branch === 'floor-write') now++;
    };
    await throughPassRelay(f, { connection }, async (relay, printed) => {
      const renamed = vi.mocked(rename).mockImplementation(async (source, target) => {
        await fs.rename(source, target);
        if (target === seatPath(f.executor)) published = true;
      });
      const opened = vi.mocked(open).mockImplementation(async (...args) => {
        const handle = await fs.open(...args);
        const eligible = branch === 'read-confirm' ? args[0] === seatPath(f.executor) : args[0] === f.executor && published;
        if (armed && eligible && !replaced) {
          const close = handle.close.bind(handle);
          vi.spyOn(handle, 'close').mockImplementationOnce(async () => {
            await close();
            await fs.rename(parked, seatPath(f.executor));
            replaced = true;
          });
        }
        return handle;
      });
      try {
        expect(await runPollPassAt(f.executor, relay.link, () => now)).toMatchObject({ ok: false });
        expect(replaced).toBe(true);
        expect(relay.connections()).toBe(1);
        expect(relay.requests).toEqual([]);
        expect(printed).toEqual([]);
      } finally { opened.mockRestore(); renamed.mockRestore(); }
    });
  }), 30_000);

  it('does not count a late ACK response', () => trial(async (f) => {
    await queueIntent(f);
    const clock = { now: f.start };
    const late = (url: string) => {
      if (url.endsWith('/ack')) clock.now = f.start - 1;
      return undefined;
    };
    await throughPassRelay(f, { respond: late }, async (relay, printed) => {
      const result = await runPollPassAt(f.executor, relay.link, () => clock.now);
      expect(result.ok).toBe(false);
      expect(relay.requests).toEqual(['GET /v7/inbox/intents', 'POST /v7/inbox/intents/ack']);
      expect(printed).toEqual([]);
    });
  }), 30_000);

  it.each(['seat identity change', 'clock rollback'] as const)('withholds the terminal line on a %s at emission', (attack) => trial(async (f) => {
    const stale = await readFile(seatPath(f.executor));
    value(await rotateAt(f, 1, () => f.start));
    await throughPassRelay(f, {}, async (relay, printed) => {
      const dry = { calls: 0, atEmission: 0 };
      const dryClock = () => {
        dry.calls += 1;
        return f.start;
      };
      const probe = vi.spyOn(process.stdout, 'write').mockImplementation(() => {
        dry.atEmission = dry.calls;
        return true;
      });
      try { expect(value(await runPollPassAt(f.executor, relay.link, dryClock))).toBe(0); } finally { probe.mockRestore(); }
      expect(dry.atEmission).toBeGreaterThan(1);
      const live = { calls: 0 };
      const liveClock = () => {
        live.calls += 1;
        if (attack === 'seat identity change' && live.calls === dry.atEmission - 1) {
          const swap = join(f.directory, 'stale-seat.json');
          writeFileSync(swap, stale, { mode: 0o600 });
          renameSync(swap, seatPath(f.executor));
        }
        return attack === 'clock rollback' && live.calls >= dry.atEmission ? f.start - 1 : f.start;
      };
      const result = await runPollPassAt(f.executor, relay.link, liveClock);
      expect(result.ok).toBe(false);
      expect(live.calls).toBeGreaterThanOrEqual(dry.atEmission - 1);
      expect(printed).toEqual([]);
    });
  }), 30_000);

  it('binds an accepted ACK outcome to one evaluated handle, one lease and the confirmed seat state, and consumes it at issue', () => trial(async (f) => {
    const first = await queueIntent(f);
    const dropped = { armed: false };
    let second: V7MailRecord | undefined;
    await throughPassRelay(f, { respond: (url) => dropped.armed && url.endsWith('/ack') ? 'drop' : undefined }, async (relay) => {
      const clock = () => f.start;
      const outcome = await withSeat(f.executor, clock, async (seat) => {
        const refused: unknown[] = [];
        const evaluated = async () => {
          const handle = polledHandle(await pollV7DeliveryInSession(seat, relay.link, 'intents'));
          const settled = value(await settleV7PolledDeliveryInSession(seat, handle));
          if (settled.kind !== 'settled') throw new Error('Expected a settled delivery');
          return { handle, outcome: settled.outcome };
        };
        const { handle, outcome: settledOutcome } = await evaluated();
        const repolled = polledHandle(await pollV7DeliveryInSession(seat, relay.link, 'intents'));
        expect(repolled.record).toEqual(handle.record);
        refused.push(await acknowledgeV7DeliveryInSession(seat, relay.link, repolled, settledOutcome));
        refused.push(await acknowledgeV7DeliveryInSession(seat, relay.link, handle, settledOutcome));
        const copied = await evaluated();
        refused.push(await acknowledgeV7DeliveryInSession(seat, relay.link, copied.handle, { ...copied.outcome }));
        const elsewhere = await evaluated();
        refused.push(await acknowledgeV7DeliveryInSession(seat, relay.link, { ...elsewhere.handle, inbox: 'decisions' }, elsewhere.outcome));
        refused.push(await acknowledgeV7DeliveryInSession(seat, relay.link, elsewhere.handle, elsewhere.outcome));
        const beforeChange = await evaluated();
        value(await rotateV7PollPassInSession(seat, 2));
        refused.push(await acknowledgeV7DeliveryInSession(seat, relay.link, beforeChange.handle, beforeChange.outcome));
        expect(acks(relay)).toBe(0);
        const spare = await evaluated();
        const lost = await evaluated();
        const reconcluded = await concludeV7PolledDeliveryInSession(seat, lost.handle, { kind: 'accepted' });
        dropped.armed = true;
        const lostAnswer = await acknowledgeV7DeliveryInSession(seat, relay.link, lost.handle, lost.outcome);
        dropped.armed = false;
        expect(lostAnswer.ok && !lostAnswer.value.ok).toBe(true);
        expect(acks(relay)).toBe(1);
        refused.push(await acknowledgeV7DeliveryInSession(seat, relay.link, lost.handle, lost.outcome));
        expect(acks(relay)).toBe(1);
        second = await queueIntent(f);
        const next = polledHandle(await pollV7DeliveryInSession(seat, relay.link, 'intents'));
        expect(next.record.id).toBe(second.id);
        refused.push(await acknowledgeV7DeliveryInSession(seat, relay.link, next, spare.outcome));
        const occupied = value(await settleV7PolledDeliveryInSession(seat, next));
        const queued = polledHandle(await pollV7DeliveryInSession(seat, relay.link, 'intents'));
        const unevaluated = await concludeV7PolledDeliveryInSession(seat, queued, { kind: 'accepted' });
        return ok({ refused, reconcluded, occupied, unevaluated });
      });
      const { refused, reconcluded, occupied, unevaluated } = value(outcome);
      expect(refused).toHaveLength(8);
      for (const refusal of refused) expect(refusal).toMatchObject({ ok: false, error: { code: 'conflict' } });
      expect(reconcluded).toMatchObject({ ok: false, error: { code: 'approval_invalid' } });
      expect(occupied).toEqual({ kind: 'occupied' });
      expect(unevaluated).toMatchObject({ ok: false, error: { code: 'approval_invalid' } });
      expect(acks(relay)).toBe(1);
    });
    expect((await readHead(f.executor)).approvalJournal?.intent.id).toBe(first.id);
    expect(value(await f.mailbox('executor').poll('intents')).record).toEqual(second);
  }), 30_000);

  it('binds a rejected ACK outcome to the runtime refusal of that exact polled handle and consumes it once', () => trial(async (f) => {
    const forged = forgedIntent();
    expect(value(await f.mailbox('agent').send('intents', forged)).status).toBe('queued');
    const file = join(f.directory, 'forged-intent.json');
    await save(file, forged);
    await throughPassRelay(f, {}, async (relay) => {
      const outcome = await withSeat(f.executor, () => f.start, async (seat) => {
        const refused: unknown[] = [];
        const fromFile = async () => {
          const evaluated = await runV7ApprovalInSession(['receive-intent', f.executor, file], seat);
          if (evaluated.ok || !v7DeliveryRejection(evaluated.error)) throw new Error('Expected a runtime rejection');
          return evaluated.error;
        };
        const handle = polledHandle(await pollV7DeliveryInSession(seat, relay.link, 'intents'));
        refused.push(await concludeV7PolledDeliveryInSession(seat, handle, { kind: 'rejected', refusal: await fromFile() }));
        const stale = polledHandle(await pollV7DeliveryInSession(seat, relay.link, 'intents'));
        const evaluated = value(await settleV7PolledDeliveryInSession(seat, stale));
        if (evaluated.kind !== 'settled') throw new Error('Expected a settled delivery');
        const repolled = polledHandle(await pollV7DeliveryInSession(seat, relay.link, 'intents'));
        refused.push(await acknowledgeV7DeliveryInSession(seat, relay.link, repolled, evaluated.outcome));
        refused.push(await acknowledgeV7DeliveryInSession(seat, relay.link, stale, evaluated.outcome));
        expect(acks(relay)).toBe(0);
        const fresh = polledHandle(await pollV7DeliveryInSession(seat, relay.link, 'intents'));
        const settled = value(await settleV7PolledDeliveryInSession(seat, fresh));
        if (settled.kind !== 'settled') throw new Error('Expected a settled delivery');
        return ok({ refused, acked: value(await acknowledgeV7DeliveryInSession(seat, relay.link, fresh, settled.outcome)) });
      });
      const { refused, acked } = value(outcome);
      expect(refused).toHaveLength(3);
      for (const refusal of refused) expect(refusal).toMatchObject({ ok: false });
      expect(value(acked)).toMatchObject({ status: 'acked', id: forged.id });
      expect(acks(relay)).toBe(1);
    });
    expect((await readHead(f.executor)).approvalJournal ?? null).toBe(null);
  }), 30_000);

  it('serves the review and decision lanes through the pass while a second intent waits behind the journal', () => trial(async (f) => {
    const first = await f.submit();
    const second = await queueIntent(f);
    const request = join(f.directory, 'pass-review');
    expect((await f.review('review-open', f.owner, first.record.id, request)).code).toBe(0);
    value(await f.mailbox('owner').send('review-opens', v7MailRecordSchema.parse(await read(request))));
    await throughPassRelay(f, {}, async (relay, printed) => {
      expect(value(await runPollPassAt(f.executor, relay.link, () => f.start))).toBe(1);
      expect(relay.requests).toEqual(['GET /v7/inbox/intents', 'GET /v7/inbox/review-opens', 'POST /v7/inbox/challenges',
        'POST /v7/inbox/review-opens/ack', 'GET /v7/inbox/decisions']);
      const challenge = join(f.directory, 'pass-challenge');
      const challengeRecord = value(await f.mailbox('owner').poll('challenges')).record;
      expect(challengeRecord).not.toBeNull();
      await save(challenge, challengeRecord);
      f.setTime(10_000);
      await f.decision(challenge);
      expect(value(await runPollPassAt(f.executor, relay.link, () => f.start + 10_000))).toBe(1);
      expect(relay.requests.slice(5)).toEqual(['GET /v7/inbox/intents', 'GET /v7/inbox/review-opens', 'GET /v7/inbox/decisions',
        'POST /v7/inbox/receipts', 'POST /v7/inbox/decisions/ack', 'POST /v7/inbox/receipts']);
      expect(printed).toEqual(['deliveries=1\n', 'deliveries=1\n']);
    });
    expect(value(await f.mailbox('executor').poll('intents')).record).toEqual(second);
    expect(value(await f.mailbox('agent').poll('receipts')).record).toMatchObject({ kind: 'receipt' });
  }), 30_000);

  it('acknowledges a runtime rejection inside the pass and keeps the journal empty', () => trial(async (f) => {
    const forged = forgedIntent();
    expect(value(await f.mailbox('agent').send('intents', forged)).status).toBe('queued');
    await throughPassRelay(f, {}, async (relay, printed) => {
      expect(value(await runPollPassAt(f.executor, relay.link, () => f.start))).toBe(1);
      expect(relay.requests.slice(0, 2)).toEqual(['GET /v7/inbox/intents', 'POST /v7/inbox/intents/ack']);
      expect(printed).toEqual(['deliveries=1\n']);
    });
    expect((await readHead(f.executor)).approvalJournal ?? null).toBe(null);
    expect(value(await f.mailbox('executor').poll('intents')).record).toBe(null);
  }), 30_000);

  it.each(['drop', 'garbage'] as const)('defers the pass without a terminal line when the relay answers a POLL with %s', (tampered) => trial(async (f) => {
    await queueIntent(f);
    await throughPassRelay(f, { respond: (url) => url === '/v7/inbox/intents' ? tampered : undefined }, async (relay, printed) => {
      const result = await runPollPassAt(f.executor, relay.link, () => f.start);
      expect(result).toMatchObject({ ok: false, error: { code: 'internal' } });
      expect(relay.requests).toEqual(['GET /v7/inbox/intents', 'GET /v7/inbox/review-opens', 'GET /v7/inbox/decisions']);
      expect(printed).toEqual([]);
    });
    expect((await readHead(f.executor)).approvalJournal ?? null).toBe(null);
  }), 30_000);

  it('revokes a seat session with its lock so a retained session issues no ACK and no floor write after the pass returns', () => trial(async (f) => {
    await queueIntent(f);
    await throughPassRelay(f, {}, async (relay) => {
      const clock = () => f.start + 5_000;
      const seatBytes = () => readFileSync(seatPath(f.executor), 'utf8');
      const retained = value(await withSeat(f.executor, clock, async (seat) => {
        const evaluated = async () => {
          const handle = polledHandle(await pollV7DeliveryInSession(seat, relay.link, 'intents'));
          const settled = value(await settleV7PolledDeliveryInSession(seat, handle));
          if (settled.kind !== 'settled') throw new Error('Expected a settled delivery');
          return { handle, outcome: settled.outcome };
        };
        const kept = await evaluated();
        const pending = await evaluated();
        const inFlight = acknowledgeV7DeliveryInSession(seat, relay.link, pending.handle, pending.outcome);
        return ok({ seat, kept, inFlight });
      }, performance.now() + 76_000, 76_000));
      const released = seatBytes();
      expect(retained.seat.admits(1_000)).toBe(false);
      expect(await retained.inFlight).toMatchObject({ ok: false });
      expect(await acknowledgeV7DeliveryInSession(retained.seat, relay.link, retained.kept.handle, retained.kept.outcome)).toMatchObject({ ok: false });
      expect(await retained.seat.commitObservation(f.start + 9_000)).toMatchObject({ ok: false });
      expect(await retained.seat.save(retained.seat.current().record.body.state)).toMatchObject({ ok: false });
      const device = retained.seat.startDeviceCommand();
      try { expect(await device.finish(ok(1))).toMatchObject({ ok: false }); } finally { device.close(); }
      expect(acks(relay)).toBe(0);
      expect(seatBytes()).toBe(released);
    });
  }), 30_000);

  it('keeps the same ACK and floor write positive while the session holds its lock', () => trial(async (f) => {
    await queueIntent(f);
    await throughPassRelay(f, {}, async (relay) => {
      const clock = () => f.start + 5_000;
      const acked = value(await withSeat(f.executor, clock, async (seat) => {
        const handle = polledHandle(await pollV7DeliveryInSession(seat, relay.link, 'intents'));
        const settled = value(await settleV7PolledDeliveryInSession(seat, handle));
        if (settled.kind !== 'settled') throw new Error('Expected a settled delivery');
        const answer = value(await acknowledgeV7DeliveryInSession(seat, relay.link, handle, settled.outcome));
        value(await seat.commitObservation(f.start + 6_000));
        return ok(answer);
      }, performance.now() + 76_000, 76_000));
      expect(value(acked)).toMatchObject({ status: 'acked' });
      expect(acks(relay)).toBe(1);
      expect(headView(JSON.parse(readFileSync(seatPath(f.executor), 'utf8'))).clockFloor).toBeGreaterThanOrEqual(f.start + 6_000);
    });
  }), 30_000);

  it('refuses a mailbox the executor does not own, a malformed send and an outcome from another session', () => trial(async (f) => {
    await queueIntent(f);
    await throughPassRelay(f, {}, async (relay) => {
      const clock = () => f.start;
      const handle = value(await withSeat(f.executor, clock, async (seat) => {
        const foreign = value(await pollV7DeliveryInSession(seat, relay.link, 'receipts'));
        expect(foreign.ok).toBe(false);
        expect(await sendV7MailInSession(seat, relay.link, 'challenges', { ...forgedIntent(), kind: 'challenge', id: 'short' }, v7EffectDeadline())).toMatchObject({ ok: false, error: { code: 'approval_invalid' } });
        expect(await sendV7MailInSession(seat, relay.link, 'challenges', forgedIntent(), v7EffectDeadline())).toMatchObject({ ok: false, error: { code: 'approval_invalid' } });
        const polled = polledHandle(await pollV7DeliveryInSession(seat, relay.link, 'intents'));
        expect(await settleV7PolledDeliveryInSession(seat, { ...polled, inbox: 'challenges' })).toMatchObject({ ok: false, scope: 'seat' });
        return ok(polled);
      }));
      const minted = await withSeat(f.executor, clock, async (seat) => ok(await concludeV7PolledDeliveryInSession(seat, handle, { kind: 'accepted' })));
      expect(value(minted)).toMatchObject({ ok: false, error: { code: 'approval_invalid' } });
      expect(acks(relay)).toBe(0);
      expect(relay.requests.filter((line) => line.startsWith('POST'))).toEqual([]);
    });
  }), 30_000);

  it('defers a future intent inside the pass and still serves the outbox receipt', () => trial(async (f) => {
    const { record } = await f.submit();
    const existing = await finishDenied(f, record, 'pass-receipt-beside-future-intent');
    const future = await laterIntent(f, f.start + 2_000);
    value(await f.mailbox('agent').send('intents', future));
    await throughPassRelay(f, {}, async (relay, printed) => {
      expect(await runPollPassAt(f.executor, relay.link, () => f.start + 1_000)).toMatchObject({ ok: false, error: { code: 'interrupted' } });
      expect(acks(relay)).toBe(0);
      expect(relay.requests).toContain('POST /v7/inbox/receipts');
      expect(printed).toEqual([]);
    });
    expect(value(await f.mailbox('executor').poll('intents')).record).toEqual(future);
    expect(value(await f.mailbox('agent').poll('receipts')).record).toEqual(await read(existing.path));
  }), 30_000);

  it('keeps the outbox receipt and withholds the line when its retry response is lost', () => trial(async (f) => {
    const record = v7MailRecordSchema.parse(await read((await f.submit()).destination));
    await finishDenied(f, record, 'pass-lost-retry.json');
    await throughPassRelay(f, { respond: (url) => url === '/v7/inbox/receipts' ? 'drop' : undefined }, async (relay, printed) => {
      expect(await runPollPassAt(f.executor, relay.link, () => f.start)).toMatchObject({ ok: false, error: { code: 'internal' } });
      expect(relay.requests).toContain('POST /v7/inbox/receipts');
      expect(printed).toEqual([]);
    });
    expect((await readHead(f.executor)).receiptOutbox).toHaveLength(1);
  }), 30_000);

  it.each([
    ['an ACK', '/v7/inbox/intents/ack'],
    ['a challenge send', '/v7/inbox/challenges'],
  ] as const)('does not count a delivery when the relay answers %s with an invalid body', (_label, path) => trial(async (f) => {
    if (path === '/v7/inbox/intents/ack') await queueIntent(f);
    else {
      const first = await f.submit();
      const request = join(f.directory, 'pass-invalid-review');
      expect((await f.review('review-open', f.owner, first.record.id, request)).code).toBe(0);
      value(await f.mailbox('owner').send('review-opens', v7MailRecordSchema.parse(await read(request))));
    }
    await throughPassRelay(f, { respond: (url) => url === path ? 'garbage' : undefined }, async (relay, printed) => {
      const result = await runPollPassAt(f.executor, relay.link, () => f.start);
      expect(result).toMatchObject({ ok: false, error: { code: 'internal' } });
      expect(relay.requests).toContain(`POST ${path}`);
      expect(printed).toEqual([]);
    });
  }), 30_000);

  it('rotates the first lane to the starved one when the pass budget runs out', () => trial(async (f) => {
    const real = performance.now.bind(performance);
    const offset = { at: 0 };
    const monotonic = vi.spyOn(performance, 'now').mockImplementation(() => real() + offset.at);
    try {
      await throughPassRelay(f, { respond: (url) => {
        if (url === '/v7/inbox/intents') offset.at = 70_000;
        return undefined;
      } }, async (relay, printed) => {
        expect(await runPollPassAt(f.executor, relay.link, () => f.start)).toMatchObject({ ok: false, error: { code: 'interrupted' } });
        expect(relay.requests).toEqual(['GET /v7/inbox/intents']);
        expect(printed).toEqual([]);
      });
    } finally { monotonic.mockRestore(); }
    expect(value(await withSeat(f.executor, () => f.start, (seat) => Promise.resolve(readV7PollRotationInSession(seat))))).toBe(1);
  }), 30_000);

  it.each([
    ['an intent before its evaluation', 'intents', 70_000],
    ['an intent before its ACK', 'intents', 67_000],
    ['a review before its challenge send', 'review-opens', 67_000],
    ['an outbox receipt before its retry', 'decisions', 67_000],
  ] as const)('defers %s when the pass budget cannot cover the next effect', (_label, inbox, jump) => trial(async (f) => {
    if (inbox === 'intents') await queueIntent(f);
    if (inbox === 'review-opens') {
      const first = await f.submit();
      const request = join(f.directory, 'pass-budget-review');
      expect((await f.review('review-open', f.owner, first.record.id, request)).code).toBe(0);
      value(await f.mailbox('owner').send('review-opens', v7MailRecordSchema.parse(await read(request))));
    }
    if (inbox === 'decisions') await finishDenied(f, v7MailRecordSchema.parse(await read((await f.submit()).destination)), 'pass-budget-retry.json');
    const real = performance.now.bind(performance);
    const offset = { at: 0 };
    const monotonic = vi.spyOn(performance, 'now').mockImplementation(() => real() + offset.at);
    try {
      await throughPassRelay(f, { respond: (url) => {
        if (url === `/v7/inbox/${inbox}`) offset.at = jump;
        return undefined;
      } }, async (relay, printed) => {
        expect(await runPollPassAt(f.executor, relay.link, () => f.start)).toMatchObject({ ok: false, error: { code: 'interrupted' } });
        expect(relay.requests.filter((line) => line.startsWith('POST'))).toEqual([]);
        expect(printed).toEqual([]);
      });
    } finally { monotonic.mockRestore(); }
  }), 30_000);

  it('withholds the decision ACK when its receipt send is lost and keeps the receipt in the outbox', () => trial(async (f) => {
    const first = await f.submit();
    const request = join(f.directory, 'pass-lost-decision-review');
    expect((await f.review('review-open', f.owner, first.record.id, request)).code).toBe(0);
    value(await f.mailbox('owner').send('review-opens', v7MailRecordSchema.parse(await read(request))));
    const lost = { armed: false };
    await throughPassRelay(f, { respond: (url) => lost.armed && url === '/v7/inbox/receipts' ? 'drop' : undefined }, async (relay, printed) => {
      expect(value(await runPollPassAt(f.executor, relay.link, () => f.start))).toBe(1);
      const challenge = join(f.directory, 'pass-lost-decision-challenge');
      await save(challenge, value(await f.mailbox('owner').poll('challenges')).record);
      f.setTime(10_000);
      await f.decision(challenge);
      lost.armed = true;
      expect(await runPollPassAt(f.executor, relay.link, () => f.start + 10_000)).toMatchObject({ ok: false, error: { code: 'internal' } });
      const second = relay.requests.slice(5);
      expect(second.filter((line) => line === 'POST /v7/inbox/receipts')).toHaveLength(2);
      expect(second).not.toContain('POST /v7/inbox/decisions/ack');
      expect(printed).toEqual(['deliveries=1\n']);
    });
    expect((await readHead(f.executor)).receiptOutbox).toHaveLength(1);
  }), 30_000);

  it.each([
    ['the pass budget runs out', 1],
    ['the clock is unreadable', 1],
    ['the seat changes', 1],
    ['the intent expires', 2],
  ] as const)('issues no HTTP request when %s during the TLS handshake', (attack, at) => trial(async (f) => {
    await queueIntent(f);
    const stale = await readFile(seatPath(f.executor));
    value(await rotateAt(f, 1, () => f.start));
    value(await rotateAt(f, 0, () => f.start));
    const real = performance.now.bind(performance);
    const state = { offset: 0, now: f.start, connections: 0 };
    const monotonic = vi.spyOn(performance, 'now').mockImplementation(() => real() + state.offset);
    const connection = () => {
      state.connections += 1;
      if (state.connections !== at) return;
      if (attack === 'the pass budget runs out') state.offset = 80_000;
      if (attack === 'the clock is unreadable') state.now = Number.NaN;
      if (attack === 'the intent expires') state.now = f.start + v7IntentMs + 1;
      if (attack === 'the seat changes') {
        const swap = join(f.directory, 'handshake-stale-seat.json');
        writeFileSync(swap, stale, { mode: 0o600 });
        renameSync(swap, seatPath(f.executor));
      }
    };
    try {
      await throughPassRelay(f, { connection }, async (relay, printed) => {
        expect((await runPollPassAt(f.executor, relay.link, () => state.now)).ok).toBe(false);
        expect(relay.requests).toEqual(at === 1 ? [] : ['GET /v7/inbox/intents', 'GET /v7/inbox/review-opens', 'GET /v7/inbox/decisions']);
        expect(printed).toEqual([]);
      });
    } finally { monotonic.mockRestore(); }
  }), 30_000);

  it.each(['resends the retained receipts', 'stops the retries when a lost send leaves no budget'] as const)(
    'defers a decision that would overflow the receipt outbox and %s', (mode) => trial(async (f) => {
      for (let index = 0; index < 4; index++) {
        if (index > 0) {
          f.setTime(index * 1_000);
          await f.renew(f.executor, f.agent);
        }
        const { record } = await f.submit(join(f.directory, `pass-capacity-order-${index}`));
        const { path } = await finishDenied(f, record, `pass-capacity-receipt-${index}`);
        expect(await f.receipt(path)).toBe('receipt=denied');
      }
      f.setTime(4_000);
      await f.renew(f.executor, f.agent);
      const { record } = await f.submit(join(f.directory, 'pass-capacity-fifth-order'));
      const challenge = await f.open(record);
      value(challenge.result);
      const decision = await f.decision(challenge.output);
      const before = await readHead(f.executor);
      expect(before.receiptOutbox).toHaveLength(4);
      const real = performance.now.bind(performance);
      const offset = { at: 0 };
      const monotonic = vi.spyOn(performance, 'now').mockImplementation(() => real() + offset.at);
      const lost = (url: string) => {
        if (mode === 'resends the retained receipts' || url !== '/v7/inbox/receipts') return undefined;
        offset.at = 67_000;
        return 'drop';
      };
      try {
        await throughPassRelay(f, { respond: lost }, async (relay, printed) => {
          expect(await runPollPassAt(f.executor, relay.link, () => f.start + 4_001)).toMatchObject({ ok: false, error: { code: 'interrupted' } });
          expect(relay.requests.slice(0, 3)).toEqual(['GET /v7/inbox/intents', 'GET /v7/inbox/review-opens', 'GET /v7/inbox/decisions']);
          expect(relay.requests.slice(3)).toEqual(Array.from({ length: mode === 'resends the retained receipts' ? 4 : 1 }, () => 'POST /v7/inbox/receipts'));
          expect(printed).toEqual([]);
        });
      } finally { monotonic.mockRestore(); }
      expect(value(await f.mailbox('executor').poll('decisions')).record).toEqual(decision.record);
      expect((await readHead(f.executor)).receiptOutbox).toEqual(before.receiptOutbox);
    }), 60_000);

  it.each(['a clock rollback', 'the receipt deadline passing'] as const)('refuses a retry send when its handshake sees %s', (attack) => trial(async (f) => {
    const record = v7MailRecordSchema.parse(await read((await f.submit()).destination));
    await finishDenied(f, record, 'pass-retry-handshake.json');
    const deadline = (await readHead(f.executor)).receiptOutbox?.at(0)?.deadline;
    if (deadline === undefined) throw new Error('Missing receipt deadline');
    const clock = { now: f.start, connections: 0 };
    const connection = () => {
      clock.connections += 1;
      if (clock.connections === 4) clock.now = attack === 'a clock rollback' ? f.start - 1 : deadline + 1;
    };
    await throughPassRelay(f, { connection }, async (relay, printed) => {
      const result = await runPollPassAt(f.executor, relay.link, () => clock.now);
      expect(relay.requests).toEqual(['GET /v7/inbox/intents', 'GET /v7/inbox/review-opens', 'GET /v7/inbox/decisions']);
      if (attack === 'a clock rollback') {
        expect(result.ok).toBe(false);
        expect(printed).toEqual([]);
      } else expect(printed.every((line) => line === 'deliveries=0\n')).toBe(true);
    });
    expect((await readHead(f.executor)).receiptOutbox).toHaveLength(1);
  }), 30_000);

  it('refuses a challenge send whose handshake sees a clock rollback and keeps the review unacknowledged', () => trial(async (f) => {
    const first = await f.submit();
    const request = join(f.directory, 'pass-send-rollback-review');
    expect((await f.review('review-open', f.owner, first.record.id, request)).code).toBe(0);
    const review = v7MailRecordSchema.parse(await read(request));
    value(await f.mailbox('owner').send('review-opens', review));
    const clock = { now: f.start, connections: 0 };
    const connection = () => {
      clock.connections += 1;
      if (clock.connections === 3) clock.now = f.start - 1;
    };
    await throughPassRelay(f, { connection }, async (relay, printed) => {
      expect((await runPollPassAt(f.executor, relay.link, () => clock.now)).ok).toBe(false);
      expect(relay.requests).toEqual(['GET /v7/inbox/intents', 'GET /v7/inbox/review-opens']);
      expect(printed).toEqual([]);
    });
    expect(value(await f.mailbox('executor').poll('review-opens')).record).toEqual(review);
  }), 30_000);

  it('issues no HTTP request when the clock keeps racing past each observation during the TLS handshake', () => trial(async (f) => {
    await queueIntent(f);
    const clock = { now: f.start, racing: false };
    await throughPassRelay(f, { connection: () => { clock.racing = true; } }, async (relay, printed) => {
      const racing = () => {
        if (clock.racing) clock.now += 10_000;
        return clock.now;
      };
      expect(await runPollPassAt(f.executor, relay.link, racing)).toMatchObject({ ok: false, error: { code: 'conflict' } });
      expect(relay.requests).toEqual([]);
      expect(printed).toEqual([]);
    });
  }), 30_000);

  it('waits out the forecast horizon and samples the system clock when no clock is given', () => trial(async (f) => {
    await queueIntent(f);
    const horizon = vi.spyOn(globalThis, 'setTimeout');
    const system = vi.spyOn(Date, 'now').mockImplementation(() => f.start);
    try {
      await throughPassRelay(f, {}, async (relay, printed) => {
        expect(value(await runV7PollPass(f.executor, relay.link))).toBe(1);
        expect(printed).toEqual(['deliveries=1\n']);
      });
      expect(horizon.mock.calls.some(([, delay]) => delay === maxObservationCoverageMs + 1)).toBe(true);
      expect(system).toHaveBeenCalled();
    } finally {
      system.mockRestore();
      horizon.mockRestore();
    }
  }), 30_000);

  it('refuses a pass over a seat that is not in the executor phase before any request', () => trial(async (f) => {
    await queueIntent(f);
    await throughPassRelay(f, {}, async (relay, printed) => {
      expect((await runPollPassAt(f.agent, relay.link, () => f.start)).ok).toBe(false);
      expect(relay.connections()).toBe(0);
      expect(printed).toEqual([]);
    });
    expect(value(await f.mailbox('executor').poll('intents')).record).not.toBeNull();
  }), 30_000);

  it('serves an outbox receipt in the same pass session before the forecast ends and refuses a reopen at the same sample', () => trial(async (f) => {
    const record = v7MailRecordSchema.parse(await read((await f.submit()).destination));
    const { path } = await finishDenied(f, record, 'pass-receipt.json');
    const receipt = v7MailRecordSchema.parse(await read(path));
    const clock = { now: f.start };
    await throughPassRelay(f, {}, async (relay, printed) => {
      expect(value(await runPollPassAt(f.executor, relay.link, () => ++clock.now))).toBe(0);
      expect(printed).toEqual(['deliveries=0\n']);
      expect(relay.requests).toContain('POST /v7/inbox/receipts');
    });
    expect(value(await f.mailbox('agent').poll('receipts')).record).toEqual(receipt);
    const last = clock.now;
    expect((await readSeat(f.executor)).body.clockFloor).toBeGreaterThan(last);
    const reopened = await withSeat(f.executor, () => last, (seat) => seat.gate(v7EffectDeadline())(() => 'reopened'));
    expect(reopened).toMatchObject({ ok: false, error: { code: 'conflict' } });
  }), 30_000);
});
