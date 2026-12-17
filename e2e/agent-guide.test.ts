import { spawn } from 'node:child_process';
import { mkdtemp, readFile, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { delimiter, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { EXIT_CODE_BY_ERROR_CODE } from '#core/contract/index.js';
import type { Constraint, Grant } from '#core/domain/index.js';

import { cliSurface } from '../apps/cli/src/cli.js';
import { capturedValue, extractExamples, type GuideCredential, type GuideExample } from './agent-guide-examples.js';
import { Bridge, unwrap, type CliOutput } from './harness.js';

const guideFiles = ['docs/agents/README.md', 'docs/agents/skill/SKILL.md'] as const;
const repoRoot = fileURLToPath(new URL('..', import.meta.url));
const ztabBin = fileURLToPath(new URL('../apps/cli/bin/ztab', import.meta.url));
const surface = cliSurface();

const within: Constraint = { kind: 'within', roots: ['agents'], allowShared: false, required: true };
const anyText: Constraint = { kind: 'pattern', regex: '.+' };

const agentGrants: Grant[] = [
  { operationId: 'gmail.labels.list', constraints: {} },
  {
    operationId: 'gmail.messages.list',
    constraints: {
      labelIds: { kind: 'exact', value: 'INBOX', required: true },
      q: anyText,
      maxResults: { kind: 'range', min: 1, max: 50 },
    },
  },
  {
    operationId: 'gmail.messages.get',
    constraints: { id: anyText, format: { kind: 'one_of', values: ['metadata', 'minimal'] } },
  },
  {
    operationId: 'gmail.messages.modify',
    constraints: {
      id: anyText,
      addLabelIds: { kind: 'exact', value: 'X' },
      removeLabelIds: { kind: 'one_of', values: ['INBOX', 'UNREAD'] },
    },
  },
  {
    operationId: 'drive.files.list',
    constraints: {
      parentId: within,
      includeTrashed: { kind: 'exact', value: false, required: true },
      nameContains: anyText,
      mimeType: anyText,
      modifiedAfter: anyText,
      pageSize: { kind: 'range', min: 1, max: 100 },
    },
  },
  { operationId: 'drive.files.get', constraints: { fileId: within } },
  {
    operationId: 'drive.files.readContent',
    constraints: { fileId: within, exportMimeType: { kind: 'one_of', values: ['text/markdown', 'text/plain'] } },
  },
  {
    operationId: 'drive.files.create',
    constraints: {
      parentId: within,
      name: anyText,
      mimeType: { kind: 'one_of', values: ['text/markdown', 'text/plain'] },
      convertTo: { kind: 'exact', value: 'document' },
    },
  },
  { operationId: 'drive.files.updateContent', constraints: { fileId: within } },
  { operationId: 'drive.files.rename', constraints: { fileId: within, name: anyText } },
  { operationId: 'drive.files.move', constraints: { fileId: within, newParentId: within } },
];

const secretCallGrant: Grant = {
  operationId: 'http.request',
  constraints: {
    pool: { kind: 'exact', value: 'personal-apis', required: true },
    secret: { kind: 'exact', value: 'example-api', required: true },
    method: { kind: 'exact', value: 'GET' },
    host: { kind: 'exact', value: 'api.example.com' },
    path: { kind: 'pattern', regex: '/v1/.*' },
  },
};

const fakeHttpState = { hosts: { 'api.example.com': { addresses: ['192.0.43.20'], behaviour: { kind: 'echo' } } } };

const releasedValue = 'agent-guide-released-VALUE-0123456789';

const releaseClaim = { freeArgs: [], hostname: 'agent-guide', cwd: '/', cliVersion: 'agent-guide', subcommand: 'run' as const };

const grantReleaseProfiles = async (bridge: Bridge, executable: string): Promise<string> => {
  const pool = unwrap(await bridge.owner.secretPoolCreate({ name: 'fleet-test' }));
  const releasable = async (name: string, releaseMode: 'approval' | 'lease'): Promise<string> => {
    const created = unwrap(
      await bridge.owner.secretCreate({
        poolId: pool.id,
        name,
        value: releasedValue,
        placement: { kind: 'header', name: 'Authorization', scheme: 'bearer' },
        hosts: [{ host: 'api.github.com', scheme: 'https' }],
      }),
    );
    unwrap(await bridge.owner.secretUpdate(created.secret.id, { releaseMode }));
    return created.secret.id;
  };
  const command = { executable, sha256: null, fixedArgs: [], freeArgs: 'any', maxRunSeconds: null } as const;
  const gh = unwrap(await bridge.owner.releaseProfileCreate({ name: 'gh-fleet', secretId: await releasable('github-agent', 'lease'), target: { kind: 'env', name: 'GH_TOKEN' }, command }));
  const registry = unwrap(
    await bridge.owner.releaseProfileCreate({
      name: 'registry-login',
      secretId: await releasable('registry-password', 'approval'),
      target: { kind: 'stdin', trailingNewline: true },
      command: { ...command, fixedArgs: ['login', 'registry.example.com', '--username', 'agent', '--password-stdin'], freeArgs: 'none' },
    }),
  );
  const device = unwrap(await bridge.owner.credentialIssue({ name: 'node-exec', executionMode: 'approval', grants: [] }));
  unwrap(await bridge.owner.releaseGrantPut(gh.profile.id, device.credential.id, { mode: 'lease', leaseSeconds: 3600 }));
  unwrap(await bridge.owner.releaseGrantPut(registry.profile.id, device.credential.id, { mode: 'approval' }));
  const opener = unwrap(await bridge.agent(device.token).releaseRequest({ profile: 'gh-fleet', claim: releaseClaim }));
  const shown = unwrap(await bridge.owner.releaseGet(opener.id));
  unwrap(await bridge.owner.releaseApprove(opener.id, { expectedReleaseHash: shown.release.bindingHash }));
  return device.token;
};

const runShell = (script: string, env: NodeJS.ProcessEnv, cwd: string): Promise<CliOutput> =>
  new Promise((resolve, reject) => {
    const child = spawn('sh', ['-c', script], { cwd, env });
    let stdout = '';
    let stderr = '';
    child.stdout.setEncoding('utf8');
    child.stderr.setEncoding('utf8');
    child.stdout.on('data', (chunk: string) => {
      stdout += chunk;
    });
    child.stderr.on('data', (chunk: string) => {
      stderr += chunk;
    });
    child.once('error', reject);
    child.once('close', (code) => {
      resolve({ code: code ?? -1, stdout, stderr });
    });
  });

const parsedStdout = (example: GuideExample, run: CliOutput): unknown => {
  try {
    return JSON.parse(run.stdout);
  } catch {
    throw new Error(`${example.location}: a capturing example must print one JSON envelope, got ${run.stdout}${run.stderr}`);
  }
};

const block = (lines: readonly string[], info = 'sh ztab-example'): string => ['```' + info, ...lines, '```', ''].join('\n');

const extract = (markdown: string): readonly GuideExample[] => extractExamples(markdown, 'fixture.md', surface);

describe('e2e/agent guide example extraction', () => {
  it('accepts an annotated, registered ztab command with captures and a heredoc', () => {
    const [example] = extract(
      block([
        'ztab --json --server http://127.0.0.1:1 project create --name "a b"',
        '# capture: PROJECT=data.project.id',
        '# expect-exit: 0',
      ]) +
        block([
          'ztab --json op propose gmail.messages.modify --project "$PROJECT" \\',
          '  --batch - <<EOF',
          '{"input":{"id":"msg-1"},"clientRef":"a"}',
          '# not an annotation inside a heredoc',
          'EOF',
          '# expect-exit: 20',
        ]),
    );

    expect(example).toMatchObject({ command: 'project create', expectExit: 0, captures: [{ name: 'PROJECT', path: ['data', 'project', 'id'] }] });
  });

  it('runs the examples below the secret-calls heading with the secrets credential and the rest with the Google one', () => {
    const health = block(['ztab --json health', '# expect-exit: 0']);
    const examples = extract(`## Agent loop\n\n${health}## Secret calls\n\n${health}## Exit codes\n\n${health}`);

    expect(examples.map((example) => example.credential)).toEqual(['google', 'secrets', 'google']);
  });

  it('runs the examples below the secret-release heading with the device credential', () => {
    const health = block(['ztab --json health', '# expect-exit: 0']);
    const examples = extract(`## Secret calls\n\n${health}## Secret release\n\n${health}### Release rules\n\n${health}## Exit codes\n\n${health}`);

    expect(examples.map((example) => example.credential)).toEqual(['secrets', 'device', 'device', 'google']);
  });

  it.each([
    ['an unannotated block', block(['ztab --json health']), /expect-exit/u],
    ['a block with two expect-exit lines', block(['ztab --json health', '# expect-exit: 0', '# expect-exit: 1']), /expect-exit/u],
    ['an unknown annotation', block(['# note: hello', 'ztab --json health', '# expect-exit: 0']), /not a "# capture/u],
    ['another info string', block(['ztab --json health', '# expect-exit: 0'], 'sh'), /info string/u],
    ['an unclosed fence', '```sh ztab-example\nztab --json health\n', /unclosed/u],
    ['an unregistered command', block(['ztab --json frobnicate', '# expect-exit: 0']), /not a registered ztab command/u],
    ['an unregistered subcommand', block(['ztab --json drive frobnicate x', '# expect-exit: 0']), /not a registered ztab command/u],
    ['a command group without a leaf', block(['ztab --json project', '# expect-exit: 0']), /not a registered ztab command/u],
    ['an unknown global option', block(['ztab --verbose health', '# expect-exit: 0']), /not a global ztab option/u],
    ['a non-ztab command', block(['curl http://127.0.0.1:47310/api/health', '# expect-exit: 0']), /is not a ztab command/u],
    ['a pipe', block(['ztab --json health | jq .', '# expect-exit: 0']), /pipes/u],
    ['two commands', block(['ztab --json health', 'ztab --json health', '# expect-exit: 0']), /exactly one ztab command/u],
    ['--as-owner', block(['ztab --json --as-owner project list', '# expect-exit: 0']), /--as-owner/u],
    ['an uncaptured variable', block(['ztab --json project show "$PROJECT"', '# expect-exit: 0']), /not captured/u],
    ['an unterminated quote', block(['ztab --json project create --name "a', '# expect-exit: 0']), /unterminated quote/u],
    ['a dangling continuation', block(['ztab --json health \\']), /continuation/u],
    ['an unclosed heredoc', block(['ztab --json op propose x --project p --batch - <<EOF', '{}']), /heredoc/u],
  ])('rejects %s', (_label, markdown, message) => {
    expect(() => extract(markdown)).toThrow(message);
  });

  it('resolves capture paths through objects and arrays and refuses anything else', () => {
    const envelope = { ok: true, data: { items: [{ id: 'a' }, { count: 3 }] } };

    expect(capturedValue(envelope, ['data', 'items', '0', 'id'], 'x')).toBe('a');
    expect(capturedValue(envelope, ['data', 'items', '1', 'count'], 'x')).toBe('3');
    expect(() => capturedValue(envelope, ['data', 'items', '2', 'id'], 'x')).toThrow(/did not resolve/u);
    expect(() => capturedValue(envelope, ['data', 'items'], 'x')).toThrow(/did not resolve/u);
  });

  it('admits --as-owner only below the owner-side heading', () => {
    const asOwner = block(['ztab --json --as-owner ops catalog', '# expect-exit: 0']);

    expect(extract(`## Owner side: setup\n\n${asOwner}`)).toMatchObject([{ command: 'ops catalog' }]);
    expect(() => extract(`## Owner side: setup\n\n## Agent loop\n\n${asOwner}`)).toThrow(/--as-owner/u);
  });

  it('documents an action for every exit code an agent can receive', async () => {
    const guide = await readFile(join(repoRoot, 'docs/agents/README.md'), 'utf8');
    const documented = [...guide.matchAll(/^\| (\d+) \| `([a-z_]+)` \|/gmu)].map((match) => [Number(match[1]), match[2]]);

    expect(documented).toEqual(
      Object.entries(EXIT_CODE_BY_ERROR_CODE)
        .map(([code, exit]) => [exit, code])
        .sort((left, right) => Number(left[0]) - Number(right[0])),
    );
  });

  it.each(guideFiles)('%s contains only runnable ztab examples', async (file) => {
    const examples = extractExamples(await readFile(join(repoRoot, file), 'utf8'), file, surface);

    expect(examples.length).toBeGreaterThan(5);
    expect(examples.every((example) => surface.commands.includes(example.command))).toBe(true);
  });
});

describe.each(guideFiles)('e2e/agent guide examples run against the fakes: %s', (file) => {
  let bridge: Bridge;
  let tokens: Record<GuideCredential, string>;
  let shimDir: string;
  let workDir: string;

  beforeAll(async () => {
    shimDir = await mkdtemp(join(tmpdir(), 'ztab-agent-guide-bin-'));
    workDir = await mkdtemp(join(tmpdir(), 'ztab-agent-guide-work-'));
    const fakeHttpStateFile = join(workDir, 'fake-http-state.json');
    await writeFile(fakeHttpStateFile, JSON.stringify(fakeHttpState), { mode: 0o600 });
    bridge = await Bridge.start({ fakeHttpStateFile, releaseEnabled: true });
    const releaseTool = join(workDir, 'release-tool');
    await writeFile(releaseTool, '#!/bin/sh\nexit 0\n', { mode: 0o755 });
    const pool = unwrap(await bridge.owner.secretPoolCreate({ name: 'personal-apis' }));
    unwrap(
      await bridge.owner.secretCreate({
        poolId: pool.id,
        name: 'example-api',
        value: 'agent-guide-example-api-key-0123456789',
        placement: { kind: 'header', name: 'X-Api-Key', scheme: 'raw' },
        hosts: [{ host: 'api.example.com', scheme: 'https' }],
        approvalPolicy: 'auto',
      }),
    );
    tokens = {
      google: unwrap(
        await bridge.owner.credentialIssue({
          name: 'agent guide',
          connectionId: bridge.connection,
          executionMode: 'auto',
          grants: agentGrants,
        }),
      ).token,
      secrets: unwrap(
        await bridge.owner.credentialIssue({ name: 'lookup-agent', executionMode: 'auto', allowHighRiskAuto: true, grants: [secretCallGrant] }),
      ).token,
      device: await grantReleaseProfiles(bridge, releaseTool),
    };
    await symlink(ztabBin, join(shimDir, 'ztab'));
  });

  afterAll(async () => {
    await bridge.close();
    await rm(shimDir, { recursive: true, force: true });
    await rm(workDir, { recursive: true, force: true });
  });

  it('runs every example in order with captures substituted and the annotated exit codes', async () => {
    const examples = extractExamples(await readFile(join(repoRoot, file), 'utf8'), file, surface);
    const captured: Record<string, string> = {};
    for (const example of examples) {
      const env = { ...bridge.cliEnv(tokens[example.credential]), ...captured, PATH: `${shimDir}${delimiter}${process.env.PATH ?? ''}` };
      const run = await runShell(example.script, env, workDir);

      expect({ example: example.location, exit: run.code }, `${run.stdout}${run.stderr}`).toEqual({
        example: example.location,
        exit: example.expectExit,
      });
      expect(`${run.stdout}${run.stderr}`, example.location).not.toContain(releasedValue);
      if (example.captures.length === 0) continue;
      const envelope = parsedStdout(example, run);
      for (const capture of example.captures) captured[capture.name] = capturedValue(envelope, capture.path, example.location);
    }

    const projects = unwrap(await bridge.owner.projectsList());
    expect(projects.length).toBeGreaterThan(0);
    expect(projects.map((project) => project.status)).toEqual(projects.map(() => 'executed'));
    const releases = unwrap(await bridge.owner.releasesList({}));
    expect(releases.filter((release) => release.status === 'collected').map((release) => [release.profile.name, release.decidedBy])).toEqual(
      examples.filter((example) => example.command === 'release run' && example.expectExit === 0).map(() => ['gh-fleet', 'lease']),
    );
  }, 300_000);
});
