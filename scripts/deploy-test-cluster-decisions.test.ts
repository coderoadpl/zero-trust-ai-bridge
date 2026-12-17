import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { z } from 'zod';

import {
  agentCredentialsToRevoke,
  agentPoolMissing,
  anonymousReadBack,
  apiReadBack,
  assertCleanWorktree,
  assertFreshDatabase,
  assertImagePresent,
  assertNewOwnerToken,
  buildFailureMessage,
  buildJobState,
  commandResult,
  createRedactor,
  databaseFound,
  databaseSetupInput,
  commandOutput,
  commandSucceeded,
  decodeSecretValue,
  deployableRevision,
  deploymentDeadline,
  deploymentTimeRemaining,
  errorMessage,
  failureLine,
  generatedServerSecret,
  healthReadBack,
  httpReadBack,
  isMissingFileError,
  issuedAgentToken,
  keptDatabasePassword,
  keptSecretValue,
  keptToken,
  nodePodCidrs,
  ownerBootstrapAction,
  ownerIdentityAccepts,
  ownerReadBack,
  ownerTokenFromPod,
  ownerTokenSyncPlan,
  parseKubectlOutput,
  parseTokenFile,
  podReadBack,
  reportLine,
  resolveKubeconfig,
  psqlCommand,
  readBackLine,
  readyServerPod,
  receivingBuildPod,
  scramSha256Verifier,
  secretWriteOperation,
  serverSecretState,
  siblingReadBack,
  tokenCandidates,
  tokenClientOptions,
  unwrap,
  webPageReadBack,
} from './deploy-test-cluster.js';

const refusal = { ok: false, error: { code: 'unauthorized', message: 'refused' } } as const;
const page = '<title>zero-trust-ai-bridge</title><script src="/ztab/assets/index-a.js"></script>';
const pod = { metadata: { name: 'server-1' } };

beforeEach(() => {
  vi.stubEnv('ZTAB_TEST_CLUSTER_ORIGIN', 'https://test-1.example.invalid');
  vi.stubEnv('ZTAB_TEST_CLUSTER_TOKEN_DIR', '/home/user/.config/ztab');
});
afterEach(() => { vi.unstubAllEnvs(); });

describe('deployment call-site decisions', () => {
  it('normalises spawn failures and configuration and read-back boundary values', () => {
    const output = { status: 0, stdout: Buffer.from('output'), stderr: Buffer.from('fixture') };
    expect(commandResult(output, ['fixture'])).toEqual({ status: 0, stdout: output.stdout, stderr: '[redacted]' });
    expect(commandResult({ ...output, status: null }, []).status).toBe(1);
    expect(() => commandResult({ ...output, error: new Error('spawn failed') }, [])).toThrow('spawn failed');
    expect(() => resolveKubeconfig(undefined)).toThrow();
    expect(resolveKubeconfig('/override')).toBe('/override');
    expect(() => resolveKubeconfig('')).toThrow();
    expect(() => resolveKubeconfig('relative.yaml')).toThrow();
    expect(databaseFound(' 1\n')).toBe(true);
    expect(databaseFound('')).toBe(false);
    expect(databaseFound('2')).toBe(false);
    expect(podReadBack('ready')).toEqual({ ok: true, line: 'pod of ztab-server is Ready' });
    expect(podReadBack('').ok).toBe(false);
    expect(unwrap({ ok: true, value: 'value' }, 'reading')).toBe('value');
    expect(() => unwrap(refusal, 'reading')).toThrow('reading failed: unauthorized refused');
  });

  it('fails closed without an operator origin and uses only the supplied origin', () => {
    for (const origin of [undefined, '', 'http://test-1.example.invalid', 'https://test-1.example.invalid/ztab', 'https://user:password@test-1.example.invalid']) {
      vi.stubEnv('ZTAB_TEST_CLUSTER_ORIGIN', origin);
      expect(() => tokenClientOptions(null)).toThrow();
    }
    vi.stubEnv('ZTAB_TEST_CLUSTER_ORIGIN', 'https://other-cluster.example.invalid');
    expect(tokenClientOptions(null).baseUrl).toBe('https://other-cluster.example.invalid/ztab');
  });

  it('requires a clean worktree and a revision present on a remote branch', () => {
    expect(() => {
      assertCleanWorktree(' M file\n');
    }).toThrow('uncommitted changes');
    expect(() => {
      assertCleanWorktree(' \n');
    }).not.toThrow();
    expect(() => deployableRevision('sha\n', 'short\n', ' ')).toThrow('short is on no remote branch');
    expect(deployableRevision('sha\n', 'short\n', ' origin/test-cluster\n')).toEqual({ sha: 'sha', short: 'short' });
  });

  it('normalises command failures without disclosing registered values', () => {
    expect(commandSucceeded(0)).toBe(true);
    expect(commandSucceeded(1)).toBe(false);
    expect(commandSucceeded(null)).toBe(false);
    expect(commandOutput('tool', [], { status: 0, stdout: Buffer.from('ok'), stderr: '' }, [])).toEqual(Buffer.from('ok'));
    for (const stderr of [' [redacted] detail ', '']) {
      expect(() => commandOutput('tool', ['private'], { status: 1, stdout: Buffer.from('private stdout'), stderr }, ['private'])).toThrow(
        stderr === '' ? 'tool [redacted] exited 1: [redacted] stdout' : 'tool [redacted] exited 1: [redacted] detail',
      );
    }
    expect(errorMessage(new Error('detail'), 'fallback')).toBe('detail');
    expect(errorMessage(null, 'fallback')).toBe('fallback');
  });

  it('parses absent kubectl resources and rejects malformed boundary data', () => {
    const schema = z.object({ name: z.string() });
    expect(parseKubectlOutput(schema, ' \n')).toBeNull();
    expect(parseKubectlOutput(schema, '{"name":"pod"}')).toEqual({ name: 'pod' });
    expect(() => parseKubectlOutput(schema, '{"name":2}')).toThrow();
    expect(() => parseKubectlOutput(schema, '{')).toThrow();
    expect(decodeSecretValue(null, 'key')).toBeNull();
    expect(decodeSecretValue({ data: {} }, 'key')).toBeNull();
    expect(decodeSecretValue({ data: { key: Buffer.from('fixture').toString('base64') } }, 'key')).toBe('fixture');
    expect(secretWriteOperation(false)).toBe('create');
    expect(secretWriteOperation(true)).toBe('replace');
  });

  it('never regenerates a partial server secret or a key for an existing database', () => {
    expect(serverSecretState('database', 'key')).toBe('keep');
    expect(serverSecretState(null, null)).toBe('generate');
    expect(() => serverSecretState('database', null)).toThrow('incomplete');
    expect(() => serverSecretState(null, 'key')).toThrow('incomplete');
    expect(() => {
      assertFreshDatabase(true);
    }).toThrow('exists without Secret');
    expect(() => {
      assertFreshDatabase(false);
    }).not.toThrow();
    expect(psqlCommand(false)).not.toContain('-t -A');
    expect(psqlCommand(true)).toContain('-t -A -v ON_ERROR_STOP=1');
    expect(() => {
      assertImagePresent(false, 'job', 'image');
    }).toThrow('Build job finished but image is not in the registry');
    expect(() => {
      assertImagePresent(true, 'job', 'image');
    }).not.toThrow();
  });

  it('waits only until its deadline and distinguishes completed, failed and pending builds', () => {
    expect(deploymentDeadline(3, 1000)).toBe(181_000);
    expect(deploymentTimeRemaining(999, 1000)).toBe(true);
    expect(deploymentTimeRemaining(1000, 1000)).toBe(false);
    expect(deploymentTimeRemaining(1001, 1000)).toBe(false);
    expect(buildJobState(null)).toBe('pending');
    expect(buildJobState({})).toBe('pending');
    expect(buildJobState({ status: {} })).toBe('pending');
    expect(buildJobState({ status: { failed: 0, succeeded: 0 } })).toBe('pending');
    expect(buildJobState({ status: { failed: 1 } })).toBe('failed');
    expect(buildJobState({ status: { succeeded: 1, failed: 1 } })).toBe('succeeded');
    expect(receivingBuildPod(null)).toBeNull();
    expect(receivingBuildPod({ items: [pod, { ...pod, status: {} }] })).toBeNull();
    expect(receivingBuildPod({ items: [{ ...pod, status: { initContainerStatuses: [{ state: {} }] } }] })).toBeNull();
    expect(receivingBuildPod({ items: [{ ...pod, status: { initContainerStatuses: [{ state: { running: {} } }] } }] })).toBe('server-1');
  });

  it('selects only Ready pods and preserves all unique node pod CIDRs', () => {
    expect(() => readyServerPod(null)).toThrow('No Ready pod');
    expect(() => readyServerPod({ items: [pod, { ...pod, status: {} }] })).toThrow('No Ready pod');
    expect(() => readyServerPod({ items: [{ ...pod, status: { conditions: [{ type: 'Ready', status: 'False' }, { type: 'Other', status: 'True' }] } }] })).toThrow('No Ready pod');
    expect(readyServerPod({ items: [{ ...pod, status: { conditions: [{ type: 'Ready', status: 'True' }] } }] })).toBe('server-1');
    expect(nodePodCidrs({ items: [
      { spec: { podCIDR: 'ignored', podCIDRs: ['10.42.0.0/24', 'fd00::/64'] } },
      { spec: { podCIDR: '10.42.0.0/24' } },
      { spec: { podCIDR: '10.42.1.0/24' } },
      { spec: {} },
    ] })).toEqual(['10.42.0.0/24', 'fd00::/64', '10.42.1.0/24']);
    expect(() => nodePodCidrs({ items: [{ spec: {} }] })).toThrow('No node reports a pod CIDR');
  });

  it('distinguishes missing token files from other read failures and preserves candidate order', () => {
    expect(parseTokenFile(' \n')).toBeNull();
    expect(parseTokenFile(' fixture\n')).toBe('fixture');
    expect(isMissingFileError(Object.assign(new Error('absent'), { code: 'ENOENT' }))).toBe(true);
    expect(isMissingFileError(Object.assign(new Error('denied'), { code: 'EACCES' }))).toBe(false);
    expect(isMissingFileError(new Error('other'))).toBe(false);
    expect(isMissingFileError({ code: 'ENOENT' })).toBe(false);
    expect(tokenCandidates([null, 'file', 'secret', null])).toEqual(['file', 'secret']);
    expect(tokenCandidates(['same', 'same'])).toEqual(['same', 'same']);
    expect(tokenClientOptions(null)).toEqual({ baseUrl: 'https://test-1.example.invalid/ztab' });
    expect(tokenClientOptions('fixture').headers?.()).toEqual({ authorization: 'Bearer fixture' });
  });

  it('keeps only owner identities, synchronises changed copies and refuses a lost initialised owner', () => {
    expect(ownerIdentityAccepts(refusal)).toBe(false);
    expect(ownerIdentityAccepts({ ok: true, value: { actor: 'anonymous' } })).toBe(false);
    expect(ownerIdentityAccepts({ ok: true, value: { actor: 'owner' } })).toBe(true);
    expect(ownerTokenSyncPlan('same', 'same', 'same')).toEqual({ writeFile: false, writeSecret: false, replaceSecret: true });
    expect(ownerTokenSyncPlan('secret', null, 'secret')).toEqual({ writeFile: true, writeSecret: false, replaceSecret: true });
    expect(ownerTokenSyncPlan('file', 'file', null)).toEqual({ writeFile: false, writeSecret: true, replaceSecret: false });
    expect(ownerTokenSyncPlan('new', 'old', 'stale')).toEqual({ writeFile: true, writeSecret: true, replaceSecret: true });
    expect(() => ownerBootstrapAction(refusal)).toThrow('Owner status unavailable: refused');
    expect(() => ownerBootstrapAction({ ok: true, value: { ownerAuth: 'initialised' } })).toThrow('neither');
    expect(ownerBootstrapAction({ ok: true, value: { ownerAuth: 'uninitialised' } })).toBe('initialise');
    expect(() => {
      assertNewOwnerToken(false);
    }).toThrow('The new owner token is refused through the ingress');
    expect(() => {
      assertNewOwnerToken(true);
    }).not.toThrow();
  });

  it('creates only a missing fleet pool and revokes only live credentials of this device', () => {
    expect(agentPoolMissing([])).toBe(true);
    expect(agentPoolMissing([{ name: 'other' }])).toBe(true);
    expect(agentPoolMissing([{ name: 'fleet-test' }])).toBe(false);
    expect(agentCredentialsToRevoke([
      { id: 'live', name: 'node-exec', revokedAt: null },
      { id: 'revoked', name: 'node-exec', revokedAt: '2026-01-01' },
      { id: 'other', name: 'other', revokedAt: null },
    ])).toEqual(['live']);
  });

  it('accepts public health only on HTTP 200 with a parsed envelope naming this commit', () => {
    const body = { ok: true, data: { sha: 'abc', status: 'ok' } };
    expect(healthReadBack(200, body, 'abc')).toEqual({ ok: true, line: 'HTTP 200 sha abc' });
    expect(healthReadBack(503, body, 'abc').ok).toBe(false);
    expect(healthReadBack(200, body, 'other').ok).toBe(false);
    expect(healthReadBack(200, {}, 'abc')).toEqual({ ok: false, line: 'HTTP 200 sha unparsed' });
  });

  it('checks both web URLs, the built asset, the neighbour and the sibling path', () => {
    expect(webPageReadBack(200, page, true).ok).toBe(true);
    expect(webPageReadBack(503, page, true).ok).toBe(false);
    expect(webPageReadBack(200, page.replace('<title>zero-trust-ai-bridge</title>', ''), true).ok).toBe(false);
    expect(webPageReadBack(200, '<title>zero-trust-ai-bridge</title>', true).ok).toBe(false);
    expect(webPageReadBack(200, '<title>zero-trust-ai-bridge</title>', false).ok).toBe(true);
    expect(webPageReadBack(403, page, false).ok).toBe(false);
    expect(webPageReadBack(200, 'other page', false).ok).toBe(false);
    expect(webPageReadBack(200, page, true).line).toContain('first asset /ztab/assets/index-a.js');
    expect(webPageReadBack(200, '', true).line).toContain('first asset missing');
    expect(webPageReadBack(200, page, false).line).toContain('without a trailing slash: HTTP 200');
    expect(httpReadBack(200, 'asset')).toEqual({ ok: true, line: 'asset: HTTP 200' });
    expect(httpReadBack(404, 'neighbour').ok).toBe(false);
    expect(siblingReadBack(200, page).ok).toBe(false);
    expect(siblingReadBack(404, 'not found').ok).toBe(true);
    expect(siblingReadBack(404, 'not found').line).toContain('/ztabx/ is not routed to the bridge: HTTP 404');
  });

  it('registers every secret value it reads or generates and hides it in every printed line', () => {
    const hiddenBy = (register: (redactor: ReturnType<typeof createRedactor>) => string | null): readonly string[] => {
      const redactor = createRedactor();
      const value = register(redactor) ?? '';
      expect(value).not.toBe('');
      return [value, redactor.line(value)];
    };
    const encoded = (value: string): string => Buffer.from(value).toString('base64');
    const databaseUrl = 'postgres://ztab:url%2Fpassword-fixture@postgres.postgres.svc:5432/ztab';
    const registered = [
      hiddenBy((redactor) => keptSecretValue(redactor, { data: { key: encoded('secret-fixture') } }, 'key')),
      hiddenBy((redactor) => keptToken(redactor, ' token-file-fixture\n')),
      hiddenBy((redactor) => keptDatabasePassword(redactor, databaseUrl)),
      hiddenBy((redactor) => ownerTokenFromPod(redactor, Buffer.from('owner-token-fixture\n'))),
      hiddenBy((redactor) => issuedAgentToken(redactor, { token: 'ztab_agent-token-fixture' })),
    ];

    expect(registered.map(([value]) => value)).toEqual(['secret-fixture', 'token-file-fixture', 'url/password-fixture', 'owner-token-fixture', 'ztab_agent-token-fixture']);
    expect(registered.map(([, line]) => line)).toEqual(Array.from({ length: registered.length }, () => '[redacted]'));
    expect(keptSecretValue(createRedactor(), null, 'key')).toBeNull();
    expect(keptToken(createRedactor(), ' \n')).toBeNull();

    const generator = createRedactor();
    const generated = generatedServerSecret(generator, Buffer.alloc(32, 1), Buffer.alloc(32, 2));
    expect(generated.databasePassword).toBe(Buffer.alloc(32, 1).toString('hex'));
    expect(generated.stringData.ZTAB_MASTER_KEY).toBe(Buffer.alloc(32, 2).toString('base64'));
    expect(generated.stringData.DATABASE_URL).toBe(`postgres://ztab:${generated.databasePassword}@postgres.postgres.svc:5432/ztab`);
    for (const value of [generated.databasePassword, generated.stringData.ZTAB_MASTER_KEY, generated.stringData.DATABASE_URL]) {
      expect(generator.line(value)).toBe('[redacted]');
    }

    const setup = createRedactor();
    const sql = databaseSetupInput(setup, 'database-password-fixture', Buffer.alloc(16, 3));
    const verifier = /PASSWORD '([^']+)'/u.exec(sql)?.[1] ?? '';
    expect(verifier).toBe(scramSha256Verifier('database-password-fixture', Buffer.alloc(16, 3)));
    expect(setup.line(verifier)).toBe('[redacted]');
    expect(setup.line(sql)).not.toContain(verifier);

    const printer = createRedactor();
    printer.keep('printed-secret-fixture');
    expect([...printer.values()]).toEqual(['printed-secret-fixture']);
    expect(failureLine(printer, new Error('kubectl exited 1: printed-secret-fixture'))).toBe('kubectl exited 1: [redacted]');
    expect(failureLine(printer, 'not an error')).toBe('Deployment failed');
    expect(buildFailureMessage(printer, 'ztab-build-abc', 'log printed-secret-fixture\n')).toBe('Image build ztab-build-abc failed:\nlog [redacted]\n');
    expect(reportLine(printer, 'owner token printed-secret-fixture')).toBe('owner token [redacted]');
  });

  it('requires authenticated agent and owner success but anonymous unauthorized failure', () => {
    expect(apiReadBack({ ok: true, value: [] }).ok).toBe(true);
    expect(apiReadBack(refusal)).toEqual({ ok: false, line: 'agent node-exec GET /api/registry/secrets: unauthorized' });
    expect(anonymousReadBack(refusal).ok).toBe(true);
    expect(anonymousReadBack({ ok: true, value: [] }).ok).toBe(false);
    expect(anonymousReadBack({ ok: false, error: { code: 'forbidden' } }).ok).toBe(false);
    expect(anonymousReadBack({ ok: true, value: [] }).line).toContain('without a token: ok');
    expect(ownerReadBack({ ok: true, value: [{ id: 'one' }] })).toEqual({ ok: true, line: 'owner GET /api/credentials through the ingress: 1 credentials' });
    expect(ownerReadBack(refusal).ok).toBe(false);
    expect(ownerReadBack(refusal).line).toContain('unauthorized');
    expect(readBackLine(true, 'check')).toBe('ok  check');
    expect(() => readBackLine(false, 'check')).toThrow('read-back failed: check');
  });
});
