import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { expect } from 'vitest';

import { v7ApprovalAuthority } from '#adapters/crypto/v7-approval.ts';
import { openV7Approval, sealV7Approval } from '#adapters/crypto/v7-approval-seal.ts';
import { v7PrivateKey, v7PublicKey } from '#adapters/crypto/v7-credentials.ts';
import { v7ApprovalChallengeSchema, v7ApprovalDecisionSchema, v7ApprovalReceiptSchema, type V7ApprovalReceipt } from '#core/contract/v7-approval.ts';
import { v7OwnerFixtureSchema, type V7OwnerArgs } from '#core/contract/v7-enrollment.ts';
import { v7MailRecordSchema, type V7MailRecord } from '#core/contract/v7-mailbox.ts';
import { v7FixturePeerName, v7HaFixturePeerName } from '#core/contract/v7-scoped-read.ts';
import { v7SeatFile, v7SeatSchema } from '#core/contract/v7-seat.ts';
import { v7CanonicalBytes } from '#core/contract/v7-wire.ts';

import { runV7Owner } from '../apps/owner/src/command.ts';
import { makeV7Fixture } from '../scripts/v7-fixture.ts';
import { createV7FixtureAuthority, provisionV7FixturePeer, startV7FixtureProvider } from '../scripts/v7-fixture-provider.ts';
import { captureCommand } from './v7-command.ts';

export const liveProfile = 'fixture.status.v1';
export const liveOutcome = { status: 'ok', projection: { upstreamStatus: 200, available: true } } as const;
export const read = async (path: string): Promise<unknown> => JSON.parse(await readFile(path, 'utf8'));
export const save = (path: string, value: unknown) => writeFile(path, v7CanonicalBytes(value), { mode: 0o600 });
export const mail = async (path: string) => v7MailRecordSchema.parse(await read(path));
export const seatRecord = async (directory: string) => v7SeatSchema.parse(await read(join(directory, v7SeatFile)));
export const required = <T>(value: T | undefined | null) => {
  if (value === undefined || value === null) throw new Error('Missing fixture state');
  return value;
};
export const unwrap = <T>(value: { ok: true; value: T } | { ok: false; error: { code: string } }) => {
  if (!value.ok) throw new Error(value.error.code);
  return value.value;
};

type Command = { code: number; stdout: string; stderr: string };
export const successful = async (pending: Promise<Command>) => {
  const result = await pending;
  if (result.code !== 0) throw new Error(`Fixture command returned ${result.code}: ${result.stderr}`);
  return result;
};

type LiveProfile = NonNullable<Extract<V7OwnerArgs, ['issue', ...unknown[]]>[3]>;
const makeTrial = async (directory: string, profile?: LiveProfile) => {
  const start = Date.now();
  let now = start;
  const clock = () => now;
  const ownerCommand = async (...args: string[]) => {
    let stdout = '';
    let stderr = '';
    const code = await runV7Owner(args, (line) => { stdout += line; }, (line) => { stderr += line; }, clock);
    return { code, stdout, stderr };
  };
  const device = async (...args: string[]) => {
    const { code, out, err } = await captureCommand(args, clock);
    return { code, stdout: out, stderr: err };
  };
  const f = await makeV7Fixture(directory, { ownerTool: (...args) => successful(ownerCommand(...args)),
    v7DeviceTool: (...args) => successful(device(...args)) }, profile);
  await successful(device('pin-static', f.executor, f.archive, f.id));
  const ownerState = v7OwnerFixtureSchema.parse(await read(join(f.owner, 'owner.json')));
  const { roster, grant } = required(ownerState.issuer);
  const trust = v7ApprovalAuthority(roster, grant);
  const tenant = trust.coordinates.tenant;
  const executorIdentity = (await seatRecord(f.executor)).body.identity;
  const agentIdentity = (await seatRecord(f.agent)).body.identity;
  const agentSign = required(v7PrivateKey(tenant, 'agent-signing', agentIdentity.keys.signing, trust.agent.signing));
  const agentOpen = required(v7PrivateKey(tenant, 'agent-reply', agentIdentity.keys.recipient, trust.agent.recipient));
  const executorSign = required(v7PrivateKey(tenant, 'executor-signing', executorIdentity.keys.signing, trust.executor.signing));
  const executorOpen = required(v7PrivateKey(tenant, 'executor-recipient', executorIdentity.keys.recipient, trust.executor.recipient));
  const ownerSign = required(v7PrivateKey(tenant, 'owner-signing', ownerState.keys.signing, trust.genesis.signing));
  const ownerOpen = required(v7PrivateKey(tenant, 'owner-review', ownerState.keys.recipient, trust.genesis.recipient));
  const executorTarget = required(v7PublicKey(tenant, 'executor-recipient', trust.executor.recipient));
  const ownerTarget = required(v7PublicKey(tenant, 'owner-review', trust.genesis.recipient));
  const replyTarget = required(v7PublicKey(tenant, 'agent-reply', trust.agent.recipient));
  const agentSigner = { purpose: 'agent-signing', spki: trust.agent.signing } as const;
  const executorSigner = { purpose: 'executor-signing', spki: trust.executor.signing } as const;
  const ownerSigner = { purpose: 'owner-signing', spki: trust.genesis.signing } as const;
  const intentInput = join(directory, 'intent-input.json');
  const intent = join(directory, 'intent.json');
  const review = join(directory, 'review.json');
  const challenge = join(directory, 'challenge.json');
  const decision = join(directory, 'decision.json');
  const receipt = join(directory, 'receipt.json');
  await save(intentInput, { format: 7, purpose: 'Read one synthetic fixture' });
  const submit = async () => {
    await successful(device('intent', f.agent, intentInput, intent));
    return mail(intent);
  };
  const prepareReview = async () => {
    const record = await submit();
    await successful(device('receive-intent', f.executor, intent));
    await successful(ownerCommand('review-open', f.owner, record.id, review));
    await successful(device('receive-review', f.executor, review, challenge));
    return mail(challenge);
  };
  const openChallenge = async () => unwrap(await openV7Approval(await mail(challenge), 'challenge', tenant, v7ApprovalChallengeSchema, executorSigner, ownerOpen));
  const openDecision = async () => unwrap(await openV7Approval(await mail(decision), 'decision', tenant, v7ApprovalDecisionSchema, ownerSigner, executorOpen));
  const openReceipt = (record: V7MailRecord, recipient = agentOpen) =>
    openV7Approval(record, 'receipt', tenant, v7ApprovalReceiptSchema, executorSigner, recipient);
  const approve = async (choice: 'approve' | 'deny' = 'approve') => {
    const record = await prepareReview();
    await successful(ownerCommand('review', f.owner, challenge));
    await successful(ownerCommand('review-decide', f.owner, challenge, record.id, choice, decision));
    return openChallenge();
  };
  const acceptReceipt = async (expected: V7ApprovalReceipt['outcome'], output = receipt) => {
    const opened = unwrap(await openReceipt(await mail(output)));
    expect(opened.outcome).toEqual(expected);
    const accepted = await successful(device('receive-receipt', f.agent, output));
    expect(accepted.stdout.trim()).toBe(`receipt=${expected.status}`);
    const status = (await successful(device('receipt-status', f.agent))).stdout;
    expect(JSON.parse(status)).toMatchObject({ lastSigned: { outcome: expected } });
    return { opened, status };
  };
  return { ...f, directory, start, setTime: (time: number) => { now = time; }, clock, device, ownerCommand, ownerState, trust, tenant, grant,
    executorIdentity, agentIdentity, agentSign, agentSigner, agentOpen, executorSign, executorSigner, executorOpen, ownerSign,
    executorTarget, ownerTarget, replyTarget, intent, challenge, decision, receipt, submit, prepareReview, openChallenge, openDecision,
    openReceipt, approve, acceptReceipt, dispatch: (input = decision, output = receipt) => device('receive-decision', f.executor, input, output) };
};

type Trial = Awaited<ReturnType<typeof makeTrial>>;
export const trial = async (run: (fixture: Trial) => Promise<void>, profile: LiveProfile | 'legacy' = liveProfile) => {
  const directory = await mkdtemp(join(tmpdir(), 'ztab-v7-effects-'));
  try { await run(await makeTrial(directory, profile === 'legacy' ? undefined : profile)); }
  finally { await rm(directory, { recursive: true, force: true }); }
};

export type Handler = (request: IncomingMessage, response: ServerResponse) => void;
const peerName = (f: Trial) => f.trust.profileId === 'ha.rest.status.v1' ? v7HaFixturePeerName : v7FixturePeerName;
export const authorityAt = (f: Trial, label = 'ca') => createV7FixtureAuthority(join(f.directory, label), peerName(f));
export const noRequest = (provider: Awaited<ReturnType<typeof startV7FixtureProvider>>, attempts = 0) => {
  expect(provider.connections.attempts).toBe(attempts);
  expect(provider.requests.length).toBe(0);
};
export const withProvider = async (f: Trial, respond: Handler, run: (peer: Awaited<ReturnType<typeof startV7FixtureProvider>>) => Promise<void>, onConnect?: () => void) => {
  const leaf = await (await authorityAt(f)).leaf('intended');
  const provider = await startV7FixtureProvider(leaf, respond, undefined, onConnect);
  try {
    await provisionV7FixturePeer(f.executor, provider.peer, peerName(f));
    await run(provider);
  } finally { await provider.close(); }
};
export const noReceipt = async (f: Trial) => {
  await expect(readFile(f.receipt)).rejects.toMatchObject({ code: 'ENOENT' });
  const { state } = (await seatRecord(f.executor)).body;
  expect(state.phase === 'executor' ? state.journal?.decision ?? null : undefined).toBeNull();
};
export const absent = (contents: string, ...markers: string[]) => {
  for (const marker of markers) expect(contents.includes(marker)).toBe(false);
};
export const encodeOutcome = (f: Trial, receipt: V7ApprovalReceipt, outcome: V7ApprovalReceipt['outcome']) =>
  sealV7Approval('receipt', f.tenant, { ...receipt, outcome }, f.executorSign, f.replyTarget);
