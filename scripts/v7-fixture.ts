import { createHash, randomBytes } from 'node:crypto';
import { readFile, writeFile } from 'node:fs/promises';
import { request } from 'node:http';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { v7GenesisSchema, type V7OwnerArgs } from '#core/contract/v7-enrollment.ts';
import { v7ObjectIdSchema } from '#core/contract/v7-relay.ts';

import { runV7Process, v7DeviceTimeoutMs, v7DeviceTool } from './v7-device-process.ts';

export { runV7Process, v7DeviceTool } from './v7-device-process.ts';

export const repoRoot = fileURLToPath(new URL('../', import.meta.url));
export const v7FixtureDigest = (bytes: Uint8Array) => createHash('sha256').update(bytes).digest('base64url');

export const ownerTool = (...args: string[]) => runV7Process(process.execPath, [join(repoRoot, 'apps/owner/src/main.ts'), ...args], { timeout: v7DeviceTimeoutMs });
const suffix = (value: string, prefix: string) => v7ObjectIdSchema.parse(value.trim().split(prefix).at(-1));

type FixtureTool = (...args: string[]) => Promise<{ stdout: string; stderr: string }>;

export const makeV7Fixture = async (directory: string, tools: { ownerTool: FixtureTool; v7DeviceTool: FixtureTool } = { ownerTool, v7DeviceTool },
  profile?: Extract<V7OwnerArgs, ['issue', ...unknown[]]>[3]) => {
  const { ownerTool, v7DeviceTool } = tools;
  const owner = join(directory, 'owner');
  const offline = join(directory, 'offline');
  const genesisFile = join(owner, 'genesis.json');
  const genesis = suffix((await ownerTool('init', owner, offline)).stdout, 'genesis=');
  const executor = join(directory, 'executor');
  const agent = join(directory, 'agent');
  const agentConsole: string[] = [];
  const capture = async (role: 'executor' | 'agent', ...args: string[]) => {
    const result = await v7DeviceTool(...args);
    if (role === 'agent') agentConsole.push(result.stdout, result.stderr);
    return result;
  };
  for (const [role, local] of [['executor', executor], ['agent', agent]] as const) {
    const proposal = suffix((await capture(role, 'propose', role, local, genesisFile, genesis)).stdout, 'proposal=');
    await ownerTool('challenge', owner, join(local, 'proposal.json'), proposal);
    await capture(role, 'prove', local, join(owner, `${role}-challenge.json`));
    const proof = join(local, 'proof.json');
    if (role === 'executor') {
      await ownerTool('certify-executor', owner, proof, join(offline, 'kit.json'), join(owner, 'backup.json'));
    } else {
      await ownerTool('certify-agent', owner, proof);
    }
  }
  const grant = suffix((await ownerTool('issue', owner, 'software-fixture', ...(profile ? [profile] : []))).stdout, 'grant=');
  const enrollment = [join(owner, 'roster.json'), join(owner, 'grant.json'), grant];
  await v7DeviceTool('accept', executor, ...enrollment);
  await capture('agent', 'accept', agent, ...enrollment);
  const sentinel = `synthetic-v7-${randomBytes(24).toString('hex')}`;
  const input = join(owner, 'input');
  const archive = join(owner, 'ciphertext.json');
  await writeFile(input, sentinel, { mode: 0o600, flag: 'wx' });
  const id = suffix((await ownerTool('seal-static', owner, input, archive)).stdout, 'object=');
  const { body: { tenantId, signing } } = v7GenesisSchema.parse(JSON.parse(await readFile(genesisFile, 'utf8')));
  const reader = randomBytes(32);
  const writer = randomBytes(32);
  const configuration = {
    ZTAB_V7_TENANT: tenantId, ZTAB_V7_SIGNER_SPKI: signing,
    ZTAB_V7_READER_SHA256: v7FixtureDigest(reader), ZTAB_V7_WRITER_SHA256: v7FixtureDigest(writer),
  };
  return { owner, executor, agent, agentConsole, sentinel, id, archive, configuration, tokens: {
    reader: reader.toString('base64url'), writer: writer.toString('base64url'),
  } };
};

export const requestV7Loopback = (port: number, path: string, input: {
  host: string; method?: string; headers?: Record<string, string>; body?: Uint8Array;
}) => new Promise<Response>((resolve, reject) => {
  const headers = { host: input.host, ...input.headers, ...(input.body ? { 'Content-Length': input.body.byteLength } : {}) };
  const outgoing = request({ hostname: '127.0.0.1', port, path, method: input.method, headers, timeout: 5000 }, (incoming) => {
    const chunks: Buffer[] = [];
    incoming.on('data', (chunk: Buffer) => chunks.push(chunk));
    incoming.once('error', reject);
    incoming.once('end', () => { resolve(new Response(Buffer.concat(chunks), { status: incoming.statusCode ?? 500 })); });
  });
  outgoing.once('timeout', () => outgoing.destroy(new Error('V7 loopback timeout')));
  outgoing.once('error', reject);
  outgoing.end(input.body);
});
