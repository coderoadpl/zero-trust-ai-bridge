import { execFileSync, spawnSync } from 'node:child_process';
import { chmod, cp, mkdir, mkdtemp, readdir, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { overlayPath, zeroDigest } from './prod-1/manifest-policy.js';
import { planPromotion, provenanceFormat, provenanceNamespace, renderedImages } from './ztab-promote.js';

const repoRoot = fileURLToPath(new URL('..', import.meta.url));
const digest = `sha256:${'d'.repeat(64)}`;
const kubectlBinary = process.env.KUBECTL ?? 'kubectl';
const sshKeygenBinary = process.env.SSH_KEYGEN ?? 'ssh-keygen';
const kubectlAvailable = spawnSync(kubectlBinary, ['version', '--client', '--output=json'], { encoding: 'utf8' }).status === 0;

let root = '';
let source = '';
let ownerKey = '';
let allowedSigners = '';
const signer = 'owner@example.com';

interface ProvenanceOverrides {
  readonly sourceCommit?: string;
  readonly imageDigest?: string;
  readonly sourceTree?: string;
  readonly builder?: string;
  readonly key?: string;
}

const git = (...args: string[]): string =>
  execFileSync('git', ['-c', 'user.name=Promote Test', '-c', 'user.email=promote@example.com', '-c', 'commit.gpgsign=false', ...args], {
    cwd: source,
    encoding: 'utf8',
    env: { PATH: process.env.PATH ?? '', HOME: root, GIT_CONFIG_NOSYSTEM: '1' },
  }).trim();

const sshKeygen = (...args: string[]): void => {
  execFileSync(sshKeygenBinary, args, { stdio: 'ignore' });
};

const newKey = async (name: string): Promise<string> => {
  const path = join(root, 'keys', name);
  await mkdir(join(root, 'keys'), { recursive: true, mode: 0o700 });
  sshKeygen('-q', '-t', 'ed25519', '-N', '', '-C', name, '-f', path);
  return path;
};

let signed = 0;

const provenanceFor = async (sha: string, imageDigest: string, overrides: ProvenanceOverrides = {}): Promise<string[]> => {
  signed += 1;
  const record = join(root, 'keys', `provenance-${String(signed)}.json`);
  const body = {
    format: provenanceFormat,
    component: 'server',
    sourceCommit: overrides.sourceCommit ?? sha,
    sourceTree: overrides.sourceTree ?? git('rev-parse', `${sha}^{tree}`),
    imageDigest: overrides.imageDigest ?? imageDigest,
    builder: overrides.builder ?? 'owner',
  };
  await writeFile(record, `${JSON.stringify(body)}\n`, { mode: 0o600 });
  sshKeygen('-Y', 'sign', '-f', overrides.key ?? ownerKey, '-n', provenanceNamespace, record);
  await chmod(`${record}.sig`, 0o600);
  return ['--provenance', record, '--provenance-sig', `${record}.sig`, '--allowed-signers', allowedSigners, '--signer', signer];
};

const promote = async (sha: string, imageDigest: string, ...rest: string[]): Promise<Awaited<ReturnType<typeof planPromotion>>> =>
  planPromotion(['--source', source, '--sha', sha, '--digest', imageDigest, ...(await provenanceFor(sha, imageDigest)), ...rest]);

beforeEach(async () => {
  root = await mkdtemp(join(tmpdir(), 'ztab-promote-test-'));
  ownerKey = await newKey('owner');
  allowedSigners = join(root, 'keys', 'allowed_signers');
  await writeFile(allowedSigners, `${signer} ${(await readFile(`${ownerKey}.pub`, 'utf8')).trim()}\n`, { mode: 0o600 });
  source = join(root, 'source');
  await mkdir(join(source, overlayPath), { recursive: true });
  await cp(join(repoRoot, overlayPath), join(source, overlayPath), { recursive: true });
  git('init', '--quiet', '--initial-branch=main');
  git('add', '.');
  git('commit', '--quiet', '-m', 'overlay');
});

afterEach(async () => {
  await rm(root, { recursive: true, force: true });
});

describe('ztab-promote', () => {
  it('plans a dry-run promotion from a fresh clone without mutating anything', async () => {
    const sha = git('rev-parse', 'HEAD');
    const before = await readFile(join(source, overlayPath, 'kustomization.yaml'), 'utf8');
    const plan = await promote(sha, digest, '--dry-run');
    expect(plan).toMatchObject({
      mode: 'dry-run',
      mutatesCluster: false,
      ref: 'main',
      sha,
      imageReference: `registry.example.com/ztab/server@${digest}`,
      out: null,
      kubectlRenderSha256: null,
    });
    expect(plan.checks).toEqual([
      'fresh-clone',
      'reachable-from-origin/main',
      'head-matches-sha',
      'clean-tree',
      'owner-provenance-signature',
      'provenance-binds-commit-tree-digest',
      'committed-overlay-policy',
      'promoted-overlay-policy',
    ]);
    expect(plan.changes).toEqual([
      {
        file: `${overlayPath}/kustomization.yaml`,
        line: 5,
        before: "  zero-trust-ai-bridge/source-commit: '0000000000000000000000000000000000000000'",
        after: `  zero-trust-ai-bridge/source-commit: '${sha}'`,
      },
      { file: `${overlayPath}/kustomization.yaml`, line: 19, before: `    digest: ${zeroDigest}`, after: `    digest: ${digest}` },
    ]);
    expect(await readFile(join(source, overlayPath, 'kustomization.yaml'), 'utf8')).toBe(before);
    expect(git('status', '--porcelain')).toBe('');
    const again = await promote(sha, digest);
    expect(again.renderedSha256).toBe(plan.renderedSha256);
  });

  it('ignores uncommitted edits in the source working tree', async () => {
    const sha = git('rev-parse', 'HEAD');
    await writeFile(join(source, overlayPath, 'config.yaml'), 'kind: ConfigMap\n');
    const plan = await promote(sha, digest);
    expect(plan.checks).toContain('promoted-overlay-policy');
  });

  it('writes the promoted overlay only into a new directory when asked', async () => {
    const sha = git('rev-parse', 'HEAD');
    const out = join(root, 'promoted');
    const plan = await promote(sha, digest, '--out', out);
    expect(plan.mode).toBe('write');
    expect((await readdir(out)).sort()).toEqual((await readdir(join(repoRoot, overlayPath))).sort());
    expect(await readFile(join(out, 'kustomization.yaml'), 'utf8')).toContain(digest);
    await expect(promote(sha, digest, '--out', out)).rejects.toThrow();
  });

  it('refuses unknown commits, commits off the release ref, placeholders and bad flags', async () => {
    const sha = git('rev-parse', 'HEAD');
    await expect(planPromotion(['--source', source, '--sha', 'f'.repeat(40), '--digest', digest, ...(await provenanceFor(sha, digest))])).rejects.toThrow(/not reachable/u);
    git('checkout', '--quiet', '-b', 'feature');
    await writeFile(join(source, 'note.txt'), 'side branch\n');
    git('add', 'note.txt');
    git('commit', '--quiet', '-m', 'side');
    const side = git('rev-parse', 'HEAD');
    await expect(promote(side, digest)).rejects.toThrow(/not reachable from origin\/main/u);
    await expect(promote(sha, zeroDigest)).rejects.toThrow(/placeholder/u);
    await expect(planPromotion(['--source', source, '--sha', sha.slice(0, 12), '--digest', digest])).rejects.toThrow(/40-hex/u);
    await expect(planPromotion(['--source', source, '--sha', sha, '--digest', 'latest'])).rejects.toThrow(/sha256/u);
    await expect(promote(sha, digest, '--dry-run', '--out', join(root, 'x'))).rejects.toThrow(/exclusive/u);
    await expect(promote(sha, digest, '--apply')).rejects.toThrow(/Unknown option/u);
  });

  it('refuses a digest that lacks an owner-signed provenance record bound to the reviewed commit', async () => {
    const sha = git('rev-parse', 'HEAD');
    const withRecord = async (overrides: ProvenanceOverrides, ...extra: string[]): Promise<unknown> =>
      planPromotion(['--source', source, '--sha', sha, '--digest', digest, ...(await provenanceFor(sha, digest, overrides)), ...extra]);
    await expect(planPromotion(['--source', source, '--sha', sha, '--digest', digest])).rejects.toThrow(/owner-signed image provenance/u);
    await expect(withRecord({ imageDigest: `sha256:${'e'.repeat(64)}` })).rejects.toThrow(/different image digest/u);
    await expect(withRecord({ sourceCommit: 'f'.repeat(40) })).rejects.toThrow(/different source commit/u);
    await expect(withRecord({ sourceTree: 'f'.repeat(40) })).rejects.toThrow(/different source tree/u);
    await expect(withRecord({ builder: 'ci' })).rejects.toThrow(/built by the owner/u);
    await expect(withRecord({ key: await newKey('ci') })).rejects.toThrow(/does not verify/u);

    const args = await provenanceFor(sha, digest);
    const record = args[1] ?? '';
    await writeFile(record, (await readFile(record, 'utf8')).replace(digest, `sha256:${'e'.repeat(64)}`));
    await expect(planPromotion(['--source', source, '--sha', sha, '--digest', `sha256:${'e'.repeat(64)}`, ...args])).rejects.toThrow(/does not verify/u);

    const other = await provenanceFor(sha, digest);
    await expect(planPromotion(['--source', source, '--sha', sha, '--digest', digest, ...other.slice(0, -1), 'ci@example.com'])).rejects.toThrow(/does not verify/u);
    await expect(planPromotion(['--source', source, '--sha', sha, '--digest', digest, ...other.slice(0, -1), '-n'])).rejects.toThrow(/plain allowed-signers identity/u);
    await chmod(allowedSigners, 0o666);
    await expect(planPromotion(['--source', source, '--sha', sha, '--digest', digest, ...other])).rejects.toThrow(/world-writable/u);
  });

  it('refuses a commit whose overlay breaks the policy', async () => {
    const path = join(source, overlayPath, 'deployment.yaml');
    await writeFile(path, (await readFile(path, 'utf8')).replace('runAsNonRoot: true', 'runAsNonRoot: false'));
    git('commit', '--quiet', '-am', 'root');
    await expect(promote(git('rev-parse', 'HEAD'), digest)).rejects.toThrow(/non-root/u);
  });

  it('reads every rendered image line, including YAML list items', () => {
    const output = ['containers:', '- image: registry.example.com/a@sha256:1', '  name: list-item', '  - image: registry.example.com/b@sha256:2', '    image: registry.example.com/c@sha256:3', 'image: top'].join('\n');
    expect(renderedImages(output)).toEqual(['registry.example.com/a@sha256:1', 'registry.example.com/b@sha256:2', 'registry.example.com/c@sha256:3', 'top']);
    expect(renderedImages('imagePullPolicy: IfNotPresent\n# image: commented\n')).toEqual([]);
  });

  it.skipIf(!kubectlAvailable)('cross-checks the promoted render with kubectl kustomize', async () => {
    const plan = await promote(git('rev-parse', 'HEAD'), digest, '--kubectl', kubectlBinary);
    expect(plan.kubectlRenderSha256).toMatch(/^[0-9a-f]{64}$/u);
    expect(plan.checks).toContain('kubectl-kustomize-render');
  });
});
