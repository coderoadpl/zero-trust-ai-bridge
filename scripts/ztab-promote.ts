import { spawnSync } from 'node:child_process';
import { lstat, mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { z } from 'zod';

import { Prod1Failure, sha256Hex } from './prod-1/envelope.js';
import {
  loadOverlay,
  overlayPath,
  promoteKustomization,
  renderOverlay,
  validateOverlay,
  type OverlayFile,
  type PolicyViolation,
} from './prod-1/manifest-policy.js';

const repoRoot = resolve(fileURLToPath(new URL('..', import.meta.url)));
const hygienePolicyFile = join('.github', 'oss-hygiene', 'policy.json');
const shaPattern = /^[0-9a-f]{40}$/u;
const digestPattern = /^sha256:[0-9a-f]{64}$/u;
const refPattern = /^[A-Za-z0-9][A-Za-z0-9._/-]*$/u;
const signerPattern = /^[A-Za-z0-9][A-Za-z0-9._@+-]{0,127}$/u;
export const provenanceNamespace = 'ztab-image-provenance';
export const provenanceFormat = 'ztab-image-provenance/1';
const groupOrWorldWritable = 0o022;

const provenanceSchema = z.strictObject({
  format: z.literal(provenanceFormat),
  component: z.literal('server'),
  sourceCommit: z.string().regex(shaPattern),
  sourceTree: z.string().regex(shaPattern),
  imageDigest: z.string().regex(digestPattern),
  builder: z.literal('owner'),
});

interface PromoteArgs {
  source: string;
  sha: string;
  digest: string;
  provenance: string;
  provenanceSignature: string;
  allowedSigners: string;
  signer: string;
  ref: string;
  out: string | null;
  kubectl: string | null;
}

interface LineChange {
  file: string;
  line: number;
  before: string;
  after: string;
}

export interface PromotionPlan {
  mode: 'dry-run' | 'write';
  mutatesCluster: false;
  ref: string;
  sha: string;
  digest: string;
  imageReference: string;
  overlay: string;
  checks: string[];
  changes: LineChange[];
  renderedSha256: string;
  kubectlRenderSha256: string | null;
  out: string | null;
}

const usage =
  'usage: ztab-promote --source <git url|path> --sha <40-hex> --digest sha256:<64-hex> --provenance <file> --provenance-sig <file> --allowed-signers <file> --signer <identity> [--ref main] [--dry-run | --out <new dir>] [--kubectl <path>] [--json]';
const valueFlags = ['--source', '--sha', '--digest', '--ref', '--out', '--kubectl', '--provenance', '--provenance-sig', '--allowed-signers', '--signer'];

const parseArgs = (argv: readonly string[]): PromoteArgs => {
  const values = new Map<string, string>();
  let dryRun = false;
  for (let index = 0; index < argv.length; index += 1) {
    const flag = argv[index] ?? '';
    if (flag === '--') continue;
    if (flag === '--dry-run') {
      dryRun = true;
      continue;
    }
    if (flag === '--json') continue;
    if (!valueFlags.includes(flag)) throw new Prod1Failure(`Unknown option ${flag}\n${usage}`);
    const value = argv[index + 1];
    if (value === undefined || value.startsWith('--')) throw new Prod1Failure(`${flag} requires a value\n${usage}`);
    values.set(flag, value);
    index += 1;
  }
  const source = values.get('--source');
  const sha = values.get('--sha');
  const digest = values.get('--digest');
  if (source === undefined || sha === undefined || digest === undefined) throw new Prod1Failure(usage);
  if (!shaPattern.test(sha)) throw new Prod1Failure('--sha must be a full 40-hex commit');
  if (!digestPattern.test(digest)) throw new Prod1Failure('--digest must be sha256:<64-hex>');
  const provenance = values.get('--provenance');
  const provenanceSignature = values.get('--provenance-sig');
  const allowedSigners = values.get('--allowed-signers');
  const signer = values.get('--signer');
  if (provenance === undefined || provenanceSignature === undefined || allowedSigners === undefined || signer === undefined) {
    throw new Prod1Failure(`An owner-signed image provenance record is required; a CI-reported digest is never accepted\n${usage}`);
  }
  if (!signerPattern.test(signer)) throw new Prod1Failure('--signer must be a plain allowed-signers identity');
  const ref = values.get('--ref') ?? 'main';
  if (!refPattern.test(ref) || ref.includes('..')) throw new Prod1Failure('--ref must be a plain branch name');
  const out = values.get('--out') ?? null;
  if (dryRun && out !== null) throw new Prod1Failure('--dry-run and --out are mutually exclusive');
  return {
    source,
    sha,
    digest,
    provenance: resolve(provenance),
    provenanceSignature: resolve(provenanceSignature),
    allowedSigners: resolve(allowedSigners),
    signer,
    ref,
    out,
    kubectl: values.get('--kubectl') ?? null,
  };
};

const run = (command: string, args: readonly string[], cwd: string, input?: Buffer): string => {
  const result = spawnSync(command, args, {
    cwd,
    encoding: 'utf8',
    input,
    env: { PATH: process.env.PATH ?? '', HOME: process.env.HOME ?? tmpdir(), GIT_TERMINAL_PROMPT: '0', LC_ALL: 'C' },
    maxBuffer: 64 * 1024 * 1024,
  });
  if (result.error !== undefined || result.status !== 0) {
    throw new Prod1Failure(`${command} ${args[0] ?? ''} failed`);
  }
  return result.stdout;
};

const git = (cwd: string, ...args: string[]): string => run('git', args, cwd);

const freshCheckout = (work: string, args: PromoteArgs): { checkout: string; checks: string[] } => {
  const checkout = join(work, 'checkout');
  git(work, 'clone', '--quiet', '--no-checkout', '--no-hardlinks', '--', args.source, checkout);
  const remoteRef = `refs/remotes/origin/${args.ref}`;
  git(checkout, 'rev-parse', '--verify', '--quiet', remoteRef);
  try {
    git(checkout, 'merge-base', '--is-ancestor', args.sha, remoteRef);
  } catch {
    throw new Prod1Failure(`Commit is not reachable from origin/${args.ref}`);
  }
  git(checkout, 'checkout', '--quiet', '--detach', args.sha);
  if (git(checkout, 'rev-parse', 'HEAD').trim() !== args.sha) throw new Prod1Failure('Fresh checkout HEAD does not match --sha');
  if (git(checkout, 'status', '--porcelain', '--untracked-files=all').trim() !== '') throw new Prod1Failure('Fresh checkout is not clean');
  return { checkout, checks: ['fresh-clone', `reachable-from-origin/${args.ref}`, 'head-matches-sha', 'clean-tree'] };
};

const ownerFile = async (path: string, label: string): Promise<void> => {
  const info = await lstat(path).catch(() => null);
  if (info?.isFile() !== true) throw new Prod1Failure(`${label} must be a regular file`);
  if ((info.mode & groupOrWorldWritable) !== 0) throw new Prod1Failure(`${label} must not be group- or world-writable`);
};

const verifyOwnerProvenance = async (args: PromoteArgs, checkout: string, work: string): Promise<string[]> => {
  await ownerFile(args.allowedSigners, '--allowed-signers');
  await ownerFile(args.provenance, '--provenance');
  await ownerFile(args.provenanceSignature, '--provenance-sig');
  const record = await readFile(args.provenance);
  try {
    run('ssh-keygen', ['-Y', 'verify', '-f', args.allowedSigners, '-I', args.signer, '-n', provenanceNamespace, '-s', args.provenanceSignature], work, record);
  } catch {
    throw new Prod1Failure('Image provenance signature does not verify against the owner allowed-signers file');
  }
  let parsed: z.output<typeof provenanceSchema>;
  try {
    parsed = provenanceSchema.parse(JSON.parse(record.toString('utf8')));
  } catch {
    throw new Prod1Failure(`Image provenance must be a ${provenanceFormat} record built by the owner`);
  }
  if (parsed.sourceCommit !== args.sha) throw new Prod1Failure('Image provenance names a different source commit');
  if (parsed.imageDigest !== args.digest) throw new Prod1Failure('Image provenance names a different image digest');
  if (parsed.sourceTree !== git(checkout, 'rev-parse', `${args.sha}^{tree}`).trim()) {
    throw new Prod1Failure('Image provenance names a different source tree');
  }
  return ['owner-provenance-signature', 'provenance-binds-commit-tree-digest'];
};

const lineChanges = (file: string, before: string, after: string): LineChange[] => {
  const left = before.split('\n');
  const right = after.split('\n');
  if (left.length !== right.length) throw new Prod1Failure('Promotion must rewrite lines in place');
  return left.flatMap((line, index) =>
    line === right[index] ? [] : [{ file: `${overlayPath}/${file}`, line: index + 1, before: line, after: right[index] ?? '' }],
  );
};

const failOnViolations = (stage: string, violations: readonly PolicyViolation[]): void => {
  if (violations.length > 0) {
    throw new Prod1Failure(`${stage} overlay fails policy:\n${violations.map((violation) => `  ${violation.rule}: ${violation.detail}`).join('\n')}`);
  }
};

const writeOverlay = async (directory: string, files: readonly OverlayFile[]): Promise<void> => {
  await mkdir(directory, { recursive: false, mode: 0o700 });
  for (const file of files) await writeFile(join(directory, file.name), file.text, { mode: 0o600, flag: 'wx' });
};

export const renderedImages = (output: string): string[] =>
  [...output.matchAll(/^\s*(?:-\s+)?image:\s*(\S+)\s*$/gmu)].flatMap((match) => (match[1] === undefined ? [] : [match[1]]));

const kubectlRender = (kubectl: string, directory: string, imageReference: string): string => {
  const output = run(kubectl, ['kustomize', directory], directory);
  const images = renderedImages(output);
  if (images.length === 0 || !images.every((image) => image === imageReference)) {
    throw new Prod1Failure('kubectl kustomize rendered an image other than the pinned digest');
  }
  return sha256Hex(output);
};

export const planPromotion = async (argv: readonly string[]): Promise<PromotionPlan> => {
  const args = parseArgs(argv);
  const hygienePolicy: unknown = JSON.parse(await readFile(join(repoRoot, hygienePolicyFile), 'utf8'));
  const privateTerms = process.env.OSS_HYGIENE_PRIVATE_TERMS ?? '';
  const work = await mkdtemp(join(tmpdir(), 'ztab-promote-'));
  try {
    const { checkout, checks } = freshCheckout(work, args);
    checks.push(...(await verifyOwnerProvenance(args, checkout, work)));
    const current = await loadOverlay(join(checkout, overlayPath));
    failOnViolations('Committed', validateOverlay(current, { requirePromoted: false, hygienePolicy, privateTerms }));
    checks.push('committed-overlay-policy');
    const promoted = current.map((file) =>
      file.name === 'kustomization.yaml' ? { ...file, text: promoteKustomization(file.text, args.digest, args.sha) } : file,
    );
    failOnViolations('Promoted', validateOverlay(promoted, { requirePromoted: true, hygienePolicy, privateTerms }));
    checks.push('promoted-overlay-policy');
    const rendered = renderOverlay(promoted);
    const changes = current.flatMap((file) => lineChanges(file.name, file.text, promoted.find((candidate) => candidate.name === file.name)?.text ?? ''));
    let kubectlRenderSha256: string | null = null;
    if (args.kubectl !== null) {
      const staged = join(work, 'promoted');
      await writeOverlay(staged, promoted);
      kubectlRenderSha256 = kubectlRender(args.kubectl, staged, rendered.imageReference);
      checks.push('kubectl-kustomize-render');
    }
    if (args.out !== null) {
      await writeOverlay(resolve(args.out), promoted);
      checks.push('written-to-out');
    }
    return {
      mode: args.out === null ? 'dry-run' : 'write',
      mutatesCluster: false,
      ref: args.ref,
      sha: args.sha,
      digest: args.digest,
      imageReference: rendered.imageReference,
      overlay: overlayPath,
      checks,
      changes,
      renderedSha256: sha256Hex(rendered.text),
      kubectlRenderSha256,
      out: args.out === null ? null : resolve(args.out),
    };
  } finally {
    await rm(work, { recursive: true, force: true });
  }
};

const humanPlan = (plan: PromotionPlan): string =>
  [
    `ztab-promote ${plan.mode} (never mutates a cluster)`,
    `commit   ${plan.sha} (origin/${plan.ref})`,
    `image    ${plan.imageReference}`,
    `checks   ${plan.checks.join(', ')}`,
    `render   sha256:${plan.renderedSha256}${plan.kubectlRenderSha256 === null ? '' : ` kubectl sha256:${plan.kubectlRenderSha256}`}`,
    '',
    ...plan.changes.flatMap((change) => [`--- ${change.file}:${String(change.line)}`, `-${change.before}`, `+${change.after}`]),
    '',
    plan.out === null ? 'Dry run: nothing was written.' : `Promoted overlay written to ${plan.out}`,
    'Next: review this diff, commit it to the private promotion repository, and apply only from there.',
  ].join('\n');

if (process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    const argv = process.argv.slice(2);
    const plan = await planPromotion(argv);
    process.stdout.write(argv.includes('--json') ? `${JSON.stringify(plan, null, 2)}\n` : `${humanPlan(plan)}\n`);
  } catch (cause) {
    process.stderr.write(`ztab-promote: ${cause instanceof Prod1Failure ? cause.message : 'unexpected failure'}\n`);
    process.exitCode = 1;
  }
}
