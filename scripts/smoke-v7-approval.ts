import assert from 'node:assert/strict';
import { randomBytes, X509Certificate } from 'node:crypto';
import { mkdtemp, readFile, writeFile } from 'node:fs/promises';
import { createServer } from 'node:https';
import { dirname, join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';

import { z } from 'zod';

import { createV7MailboxClient } from '#core/client/v7-mailbox.ts';
import { v7MailRecordSchema, type V7Inbox, type V7MailRecord } from '#core/contract/v7-mailbox.ts';
import { v7FixturePeerName } from '#core/contract/v7-scoped-read.ts';
import { parseV7Wire, v7CanonicalBytes } from '#core/contract/v7-wire.ts';
import type { AppError } from '#core/domain/errors.ts';
import type { Result } from '#core/domain/result.ts';

import { runV7AgentReceiptPass, runV7PollPass } from '../apps/executor/src/mailbox-effect.ts';
import { createV7FixtureAuthority, provisionV7FixturePeer, startV7FixtureProvider } from './v7-fixture-provider.ts';
import { assertV7CustodyFiles, assertV7CredentialAbsent } from './v7-smoke-custody.ts';
import { ownerTool, requestV7Loopback, v7DeviceTool, v7FixtureDigest, type makeV7Fixture } from './v7-fixture.ts';

export const smokeV7MailboxCredentials = () => {
  const [agent, owner, executor] = [randomBytes(32), randomBytes(32), randomBytes(32)];
  return {
    settings: { ZTAB_V7_MAIL_AGENT_SHA256: v7FixtureDigest(agent), ZTAB_V7_MAIL_OWNER_SHA256: v7FixtureDigest(owner),
      ZTAB_V7_MAIL_EXECUTOR_SHA256: v7FixtureDigest(executor) },
    agent: agent.toString('base64url'), owner: owner.toString('base64url'), executor: executor.toString('base64url'),
  };
};
const value = <T>(result: Result<T, AppError>) => {
  if (!result.ok) throw new Error(`${result.error.code}: ${result.error.message}`);
  return result.value;
};
const load = async (path: string) => value(parseV7Wire(v7MailRecordSchema, await readFile(path)));
const save = (path: string, input: unknown) => writeFile(path, v7CanonicalBytes(input), { mode: 0o600, flag: 'wx' });
const commandOutput = z.object({ stdout: z.string(), stderr: z.string() });

const scannedDevice = (device: typeof v7DeviceTool, sentinel: string) => async (...args: string[]) => {
  const scan = ({ stdout, stderr }: z.infer<typeof commandOutput>) => {
    for (const text of [stdout, stderr]) assertV7CredentialAbsent(text, sentinel);
  };
  const result = await device(...args).catch((error: unknown) => {
    const output = commandOutput.safeParse(error);
    if (output.success) scan(output.data);
    throw output.success ? Object.assign(new Error('V7 smoke device command failed'), output.data) : new Error('V7 smoke device command failed');
  });
  scan(result);
  return result;
};

const publishSmokeIntent = async (agentTool: ReturnType<typeof scannedDevice>, directory: string, input: string, output: string) => {
  for (let attempt = 0; ; attempt++) {
    try {
      return await agentTool('intent', directory, input, output);
    } catch (error) {
      const result = commandOutput.safeParse(error);
      if (attempt >= 2 || !result.success || result.data.stdout !== '' || result.data.stderr !== 'executor: conflict\n') throw error;
      await delay(150);
    }
  }
};

export const checkV7TrialApproval = async (fixture: Awaited<ReturnType<typeof makeV7Fixture>>,
  credentials: ReturnType<typeof smokeV7MailboxCredentials>, outcome: 'ok' | 'failed' | 'denied' | 'uncertain_outcome', context: {
    origin: string; request: typeof fetch; stage: string; ownerTool: typeof ownerTool; v7DeviceTool: typeof v7DeviceTool;
    relay: unknown; step: () => Promise<number>;
  }) => {
  const { origin, request, stage, ownerTool, v7DeviceTool, relay, step } = context;
  const agentTool = scannedDevice(v7DeviceTool, fixture.sentinel);
  const scanCustody = () => Promise.all([fixture.agent, fixture.executor].map((directory) => assertV7CustodyFiles(directory, fixture.sentinel)));
  for (const text of fixture.agentConsole) assertV7CredentialAbsent(text, fixture.sentinel);
  const client = (token: string) => createV7MailboxClient({ origin, token }, request);
  const agent = client(credentials.agent);
  const owner = client(credentials.owner);
  const poll = async (inbox: V7Inbox, receiver: ReturnType<typeof client>, path: string): Promise<{ record: V7MailRecord; delivery: string }> => {
    const { record, delivery } = value(await receiver.poll(inbox));
    assert.ok(record !== null);
    await save(path, record);
    return { record, delivery };
  };
  const input = join(fixture.agent, `${stage}-approval-input.json`);
  const intent = join(fixture.agent, `${stage}-intent.json`);
  const purpose = `v7-metric-purpose-${randomBytes(16).toString('hex')}`;
  await save(input, { format: 7, purpose });
  await scanCustody();
  await publishSmokeIntent(agentTool, fixture.agent, input, intent);
  const queued = await load(intent);
  assert.equal(value(await agent.send('intents', queued)).status, 'queued');
  assert.equal(await step(), 1);
  assert.equal(value(await owner.poll('challenges')).record, null);
  const review = join(fixture.owner, `${stage}-review-open.json`);
  await ownerTool('review-open', fixture.owner, queued.id, review);
  assert.equal(value(await owner.send('review-opens', await load(review))).status, 'queued');
  assert.equal(await step(), 1);
  const challenge = join(fixture.owner, `${stage}-challenge.json`);
  const shown = await poll('challenges', owner, challenge);
  const preview = await ownerTool('review', fixture.owner, challenge);
  assertV7CredentialAbsent(preview.stdout, fixture.sentinel);
  assert.ok(preview.stdout.includes(purpose));
  assert.ok(preview.stdout.includes('"executorConnectivity":"unknown"'));
  assert.equal(value(await owner.ack('challenges', shown.record.id, shown.delivery)).status, 'acked');
  const decision = join(fixture.owner, `${stage}-decision.json`);
  await scanCustody();
  await ownerTool('review-decide', fixture.owner, challenge, shown.record.id, outcome === 'denied' ? 'deny' : 'approve', decision);
  const approval = await load(decision);
  assert.equal(value(await owner.send('decisions', approval)).status, 'queued');
  assert.equal(await step(), 1);
  assert.equal(value(await owner.send('decisions', approval)).status, 'acked');
  assert.equal(await step(), 0);
  const receipt = join(fixture.agent, `${stage}-receipt.json`);
  const delivered = await poll('receipts', agent, receipt);
  const settled = await runV7AgentReceiptPass(fixture.agent, { relay, token: credentials.agent }, delivered);
  if (!settled.ok) throw new Error(`V7 smoke receipt custody failed: ${settled.error.code}`);
  assert.equal(settled.value, `receipt=${outcome}`);
  const status = (await agentTool('receipt-status', fixture.agent)).stdout;
  const expected = outcome === 'ok' ? '"outcome":{"status":"ok","projection":{"status":"healthy","count":37}}' : `"outcome":{"status":"${outcome}"}`;
  assert.ok(status.includes(expected));
  await scanCustody();
  assert.equal(status.includes('private fixture detail'), false);
};

const startRelayFront = async (fixture: Fixture, port: number, authority: string, observed: string[]) => {
  const authorityDirectory = join(await mkdtemp(join(dirname(fixture.owner), 'relay-front-')), 'ca');
  const identity = await (await createV7FixtureAuthority(authorityDirectory)).leaf('intended');
  const server = createServer({ cert: identity.cert, key: identity.key, minVersion: 'TLSv1.3' }, (incoming, outgoing) => {
    const chunks: Buffer[] = [];
    incoming.on('data', (chunk: Buffer) => { chunks.push(chunk); });
    incoming.once('end', () => {
      const body = chunks.length > 0 ? new Uint8Array(Buffer.concat(chunks)) : undefined;
      if (body) observed.push(Buffer.from(body).toString('utf8'));
      const headers = Object.fromEntries(Object.entries(incoming.headers)
        .filter((entry): entry is [string, string] => typeof entry[1] === 'string' && entry[0] !== 'host' && entry[0] !== 'content-length'));
      requestV7Loopback(port, incoming.url ?? '/', { host: authority, method: incoming.method ?? 'GET', headers, ...(body ? { body } : {}) })
        .then(async (response) => {
          const bytes = Buffer.from(await response.arrayBuffer());
          observed.push(bytes.toString('utf8'));
          outgoing.writeHead(response.status, { 'content-type': 'application/json' }).end(bytes);
        }, () => { outgoing.writeHead(502).end(); });
    });
  });
  const front = await new Promise<number>((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const address = server.address();
      if (address && typeof address !== 'string') resolve(address.port);
      else reject(new Error('V7 relay front has no address'));
    });
  });
  const relay = { format: 7, origin: `https://${v7FixturePeerName}:${String(front)}`, port: front, address: '127.0.0.1', spki: identity.spki, ca: identity.ca };
  const close = () => new Promise<void>((resolve) => { server.close(() => { resolve(); }); server.closeAllConnections(); });
  return { relay, close };
};

type SmokeTools = Readonly<{ ownerTool: typeof ownerTool; v7DeviceTool: typeof v7DeviceTool }>;
const defaultTools: SmokeTools = { ownerTool, v7DeviceTool };

const approvalRoundTrip = async (port: number, authority: string, fixture: Fixture,
  credentials: ReturnType<typeof smokeV7MailboxCredentials>, outcome: 'ok' | 'uncertain_outcome', tools: SmokeTools) => {
  const origin = `https://${authority}`;
  const observed: string[] = [];
  const request: typeof fetch = async (input, init) => {
    const outgoing = new Request(input, init);
    const url = new URL(outgoing.url);
    assert.equal(url.origin, origin);
    const body = outgoing.body ? new Uint8Array(await outgoing.arrayBuffer()) : undefined;
    if (body) observed.push(Buffer.from(body).toString('utf8'));
    const response = await requestV7Loopback(port, url.pathname, {
      host: authority, method: outgoing.method, headers: Object.fromEntries(outgoing.headers), ...(body ? { body } : {}),
    });
    observed.push(await response.clone().text());
    return response;
  };
  assert.equal((await requestV7Loopback(port, '/v7/inbox/intents?hint=approved', { host: authority })).status, 404);
  const front = await startRelayFront(fixture, port, authority, observed);
  try {
    await checkV7TrialApproval(fixture, credentials, outcome, { origin, request, stage: outcome, ...tools, relay: front.relay,
      step: async () => value(await runV7PollPass(fixture.executor, { relay: front.relay, token: credentials.executor })),
    });
  } finally {
    await front.close();
  }
  for (const text of observed) assertV7CredentialAbsent(text, fixture.sentinel);
  assert.equal(observed.join('\n').includes('fixture.invalid'), false);
};

type Fixture = Awaited<ReturnType<typeof makeV7Fixture>>;

export const smokeV7Approval = async (port: number, authority: string, intended: Fixture, mismatched: Fixture,
  credentials: ReturnType<typeof smokeV7MailboxCredentials>, tools: SmokeTools = defaultTools) => {
  const tls = await createV7FixtureAuthority(join(dirname(intended.owner), 'independent-provider'));
  const approvedLeaf = await tls.leaf('intended');
  const otherLeaf = await tls.leaf('other');
  assert.notEqual(approvedLeaf.spki, otherLeaf.spki);
  const otherCert = new X509Certificate(otherLeaf.cert);
  assert.equal(otherCert.checkHost(v7FixturePeerName), v7FixturePeerName);
  assert.ok(otherCert.verify(new X509Certificate(approvedLeaf.ca).publicKey));
  const provider = await startV7FixtureProvider(approvedLeaf, (request, response) => {
    const expected = request.headers.authorization === `Bearer ${intended.sentinel}`;
    response.writeHead(expected ? 200 : 403, { 'Content-Type': 'application/json' });
    response.end(JSON.stringify({ status: 'healthy', count: 37, reflected: request.headers.authorization, private: 'private fixture detail' }));
  });
  try {
    await provisionV7FixturePeer(intended.executor, provider.peer);
    await approvalRoundTrip(port, authority, intended, credentials, 'ok', tools);
    assert.deepEqual(provider.requests.map(({ authorization, host, method, target }) => ({
      matched: authorization === `Bearer ${intended.sentinel}`, host, method, target,
    })), [{ matched: true, host: v7FixturePeerName, method: 'GET', target: '/v7/metric' }]);
  } finally {
    await provider.close();
  }
  const wrongPeer = await startV7FixtureProvider(otherLeaf, (_request, response) => { response.writeHead(500).end(); });
  try {
    await tools.v7DeviceTool('pin-static', mismatched.executor, mismatched.archive, mismatched.id);
    await provisionV7FixturePeer(mismatched.executor, { ...wrongPeer.peer, ca: approvedLeaf.ca, spki: approvedLeaf.spki });
    await approvalRoundTrip(port, authority, mismatched, credentials, 'uncertain_outcome', tools);
    assert.deepEqual(wrongPeer.connections.serverNames, [v7FixturePeerName]);
    assert.equal(wrongPeer.requests.length, 0);
  } finally {
    await wrongPeer.close();
  }
  return { intendedRequests: provider.requests.length, mismatchedTlsAttempts: wrongPeer.connections.serverNames.length,
    mismatchedHttpRequests: wrongPeer.requests.length };
};
