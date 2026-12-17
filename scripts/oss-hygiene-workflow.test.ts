import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';

import { afterEach, describe, expect, it, vi } from 'vitest';
import { parse } from 'yaml';
import { z } from 'zod';

import { renderOssHygieneWorkflow } from './generate-oss-hygiene-workflow.ts';
import {
  INPUT_BYTE_CAP, MAX_PARTS, aiDisposition, allPartsPassed, classifyVerdict,
  executionVerdict, main, metadataFindings, partitionChange, safeVerdictReport, verdictSchema,
} from './oss-hygiene-review.ts';
import type { Change } from './oss-hygiene.ts';

const root = join(import.meta.dirname, '..');
const tempDirectories: string[] = [];
afterEach(() => {
  tempDirectories.splice(0).map((directory) => { rmSync(directory, { recursive: true, force: true }); });
});
const stepSchema = z.object({
  id: z.string().optional(), name: z.string().optional(), if: z.string().optional(),
  uses: z.string().optional(), run: z.string().optional(),
  env: z.record(z.string(), z.string()).optional(),
  with: z.record(z.string(), z.unknown()).optional(),
});
const workflowSchema = z.object({
  on: z.record(z.string(), z.unknown()), permissions: z.object({ contents: z.literal('read') }),
  jobs: z.record(z.string(), z.object({
    needs: z.union([z.string(), z.array(z.string())]).optional(),
    if: z.string().optional(), steps: z.array(stepSchema),
    permissions: z.record(z.string(), z.string()),
  })),
});
const workflow = workflowSchema.parse(parse(renderOssHygieneWorkflow()));
const deterministic = workflow.jobs['oss-hygiene-deterministic'];
if (deterministic === undefined) throw new Error('Missing deterministic job');
const scan = deterministic.steps.find((step) => step.id === 'scan');
const publicScan = deterministic.steps.find((step) => step.id === 'public-scan');
if (scan === undefined || publicScan === undefined) throw new Error('Missing scanner steps');
const change = (overrides: Partial<Change> = {}): Change => ({
  lines: [], patches: [], transient: [], messages: 'Update tests', pullRequest: '', skipped: [], paths: [],
  ...overrides,
});
const finding = { path: 'src/example.ts', line: 1, kind: 'deployment', reason: 'Private destination' };
const pass = JSON.stringify({ verdict: 'pass', findings: [] });
const block = JSON.stringify({ verdict: 'block', findings: [finding] });

 describe('OSS hygiene generated workflow', () => {
  it('matches the checked-in workflow byte for byte', () => {
    expect(readFileSync(join(root, '.github/workflows/oss-hygiene.yml'), 'utf8')).toBe(renderOssHygieneWorkflow());
  });

  it('uses trusted-base PR targeting and pinned read-only actions without dependency installation', () => {
    expect(Object.keys(workflow.on).sort()).toEqual(['pull_request_target', 'push']);
    for (const job of Object.values(workflow.jobs)) {
      expect(Object.values(job.permissions).every((permission) => permission === 'read')).toBe(true);
      for (const step of job.steps) {
        if (step.uses !== undefined) expect(step.uses).toMatch(/@[a-f0-9]{40}$/);
        expect(step.run ?? '').not.toMatch(/(?:pnpm|npm|bun) (?:install|add)\b/);
        if (step.uses?.startsWith('actions/checkout@')) {
          expect(step.with?.['persist-credentials']).toBe(false);
          expect(step.with?.ref).toContain('base');
        }
      }
    }
  });

  it('restricts PR targets and pins trusted main separately across successive feature pushes', () => {
    expect(workflow.on.pull_request_target).toMatchObject({ branches: ['main'] });
    const directory = mkdtempSync(join(tmpdir(), 'hygiene-pins-'));
    tempDirectories.push(directory);
    const gh = join(directory, 'gh');
    writeFileSync(gh, '#!/usr/bin/env bash\nprintf "%s\\n" "$TRUSTED_SHA"\n');
    chmodSync(gh, 0o755);
    const trusted = 'a'.repeat(40);
    const first = 'b'.repeat(40);
    const second = 'c'.repeat(40);
    const runPin = (event: unknown, eventName = 'push', pinned = false, pins: NodeJS.ProcessEnv = {}) => {
      const eventFile = join(directory, 'event.json');
      const output = join(directory, 'output');
      writeFileSync(eventFile, JSON.stringify(event));
      writeFileSync(output, '');
      const job = pinned ? workflow.jobs['oss-hygiene-plan'] : deterministic;
      const result = spawnSync('bash', ['-e', '-c', job?.steps.find((step) => step.id === 'target')?.run ?? 'exit 9'], {
        env: { ...process.env, PATH: `${directory}:${process.env.PATH ?? ''}`, TRUSTED_SHA: trusted,
          GITHUB_EVENT_NAME: eventName, GITHUB_EVENT_PATH: eventFile, GITHUB_OUTPUT: output,
          GITHUB_REPOSITORY: 'example/repo', PIN_REQUIRED: String(pinned), PIN_BASE: '', PIN_SCAN: '', PIN_HEAD: '', ...pins },
        encoding: 'utf8',
      });
      return { ...result, output: readFileSync(output, 'utf8') };
    };
    for (const [before, after] of [['0'.repeat(40), first], [first, second]]) {
      const result = runPin({ repository: { default_branch: 'main' }, ref: 'refs/heads/feature', before, after });
      expect(result.status, result.stderr).toBe(0);
      expect(result.output).toContain(`trusted-base=${trusted}`);
      expect(result.output).toContain(`scan-base=${before === '0'.repeat(40) ? trusted : before}`);
      expect(result.output).toContain(`head=${after}`);
    }
    expect(runPin({ repository: { default_branch: 'main' }, pull_request: { base: { ref: 'feature', sha: first }, head: { sha: second } } }, 'pull_request_target').status).not.toBe(0);
    expect(runPin({}, 'push', true).status).not.toBe(0);
    const carried = runPin({}, 'push', true, { PIN_BASE: trusted, PIN_SCAN: first, PIN_HEAD: second });
    expect(carried.status).toBe(0);
    expect(carried.output).toContain(`trusted-base=${trusted}\nscan-base=${first}\nhead=${second}`);
    for (const name of ['oss-hygiene-plan', 'oss-hygiene-parts']) {
      const target = workflow.jobs[name]?.steps.find((step) => step.id === 'target');
      expect(target?.env?.PIN_BASE).toContain('needs.oss-hygiene-deterministic.outputs.trusted-base');
      expect(target?.env?.PIN_SCAN).toContain('needs.oss-hygiene-deterministic.outputs.scan-base');
      expect(target?.env?.PIN_HEAD).toContain('needs.oss-hygiene-deterministic.outputs.head');
    }
  });

  it('uses ephemeral fetch-only credentials and scopes PR read to planning', () => {
    for (const [name, job] of Object.entries(workflow.jobs)) {
      expect(job.permissions['pull-requests']).toBe(name === 'oss-hygiene-plan' ? 'read' : undefined);
      const range = job.steps.find((step) => step.id === 'range');
      if (range) {
        expect(range.env?.FETCH_TOKEN).toBe('${{ github.token }}');
        expect(range.run).toContain('-c "http.https://github.com/.extraheader=AUTHORIZATION: basic $AUTH_HEADER" fetch');
        expect(range.run?.indexOf('echo "::add-mask::$AUTH_HEADER"')).toBeLessThan(range.run?.indexOf(' fetch') ?? 0);
        expect(range.run).not.toContain('git config');
      }
    }
    expect(scan.run).toContain('scan-metadata');
    expect(publicScan.run).toContain('scan-metadata');
  });

  it('makes all model-related jobs depend on successful deterministic scanning', () => {
    for (const name of ['oss-hygiene-plan', 'oss-hygiene-parts', 'oss-hygiene-ai']) {
      const job = workflow.jobs[name];
      expect(job).toBeDefined();
      expect([job?.needs].flat()).toContain('oss-hygiene-deterministic');
      expect(job?.if).toContain("needs.oss-hygiene-deterministic.result == 'success'");
    }
    expect(workflow.jobs['oss-hygiene-parts']?.if).toContain("mode == 'evaluate'");
    expect(workflow.jobs['oss-hygiene-ai']?.steps[0]?.run).toContain('fork)');
    expect(workflow.jobs['oss-hygiene-ai']?.steps[0]?.run).toContain('exit 1');
  });

  it('separates public fork scanning from the mandatory private dictionary', () => {
    expect(publicScan.env).not.toHaveProperty('OSS_HYGIENE_PRIVATE_TERMS');
    expect(JSON.stringify(publicScan)).not.toContain('secrets.');
    expect(publicScan.if).toContain('!(');
    expect(scan.if).toContain('github.event.pull_request.head.repo.full_name == github.event.pull_request.base.repo.full_name');
    expect(scan.env?.OSS_HYGIENE_PRIVATE_TERMS).toContain('secrets.OSS_HYGIENE_PRIVATE_TERMS');
    expect(scan.run?.indexOf('Private hygiene dictionary')).toBeLessThan(scan.run?.indexOf('bun scripts') ?? 0);
  });

  it.each([undefined, '', ' ', '\t\n'])('rejects missing or blank private dictionary before the scanner: %j', (value) => {
    const guard = scan.run?.split('          jq ')[0]?.split('\njq ')[0] ?? '';
    const result = spawnSync('bash', ['-c', guard], {
      env: { ...process.env, OSS_HYGIENE_PRIVATE_TERMS: value }, encoding: 'utf8',
    });
    expect(result.status).not.toBe(0);
    expect(result.stderr).toContain('Private hygiene dictionary is required');
  });

  it('isolates model tools and pins the high-effort Sonnet model', () => {
    const parts = workflow.jobs['oss-hygiene-parts'];
    const modelSteps = parts?.steps.filter((step) => step.uses?.startsWith('anthropics/')) ?? [];
    expect(modelSteps).toHaveLength(7);
    for (const step of modelSteps) {
      expect(step.with?.['claude_args']).toContain('--model claude-sonnet-5-5');
      expect(step.with?.['claude_args']).toContain('--effort high');
      expect(step.with?.['claude_args']).toContain('--tools "Read,Grep,Glob"');
      expect(step.with?.['claude_args']).toContain('--strict-mcp-config');
      expect(step.with?.['claude_args']).toContain('--setting-sources user');
    }
  });
});

describe('OSS hygiene model input binding', () => {
  const fixture = (oldText = 'Old public text\n', newText = 'New public text\n', path = 'example.txt') => {
    const directory = mkdtempSync(join(tmpdir(), 'hygiene-model-input-'));
    tempDirectories.push(directory);
    const git = (...args: string[]) => {
      const result = spawnSync('git', args, { cwd: directory, encoding: 'utf8' });
      if (result.status !== 0) throw new Error('Fixture Git failed');
      return result.stdout.trim();
    };
    git('init', '-b', 'main');
    git('config', 'user.name', 'Fixture');
    git('config', 'user.email', 'fixture@example.test');
    mkdirSync(join(directory, path, '..'), { recursive: true });
    writeFileSync(join(directory, path), oldText);
    git('add', '-A');
    git('commit', '-m', 'Base');
    const base = git('rev-parse', 'HEAD');
    writeFileSync(join(directory, path), newText);
    git('add', '-A');
    git('commit', '-m', 'Update');
    const head = git('rev-parse', 'HEAD');
    mkdirSync(join(directory, '.github/oss-hygiene'), { recursive: true });
    writeFileSync(join(directory, '.github/oss-hygiene/policy.json'), readFileSync(join(root, '.github/oss-hygiene/policy.json')));
    writeFileSync(join(directory, '.github/oss-hygiene/PROMPT.txt'), readFileSync(join(root, '.github/oss-hygiene/PROMPT.txt')));
    const event = join(directory, 'event.json');
    const output = join(directory, 'output');
    writeFileSync(event, '{}');
    const run = (command: string, env: NodeJS.ProcessEnv = {}, scanner = false) => {
      writeFileSync(output, '');
      const result = spawnSync(process.execPath, ['--import', join(root, 'node_modules/tsx/dist/loader.mjs'),
        join(root, 'scripts', scanner ? 'oss-hygiene.ts' : 'oss-hygiene-review.ts'),
        ...scanner ? ['--diff', base, head] : [command]], {
        cwd: directory, encoding: 'utf8', env: { ...process.env,
          GITHUB_EVENT_PATH: event, GITHUB_EVENT_NAME: 'push', GITHUB_REPOSITORY: 'coderoadpl/zero-trust-ai-bridge',
          GITHUB_OUTPUT: output, SCAN_BASE: base, HEAD_SHA: head, RUNNER_TEMP: directory,
          PART: '1', PART_COUNT: '1', MODEL_INPUT_SHA256: '', ...env },
      });
      return { ...result, output: readFileSync(output, 'utf8') };
    };
    return { directory, run };
  };

  it('rejects removed-only private content without echoing it or emitting a digest', () => {
    const term = ['synthetic', 'removed', 'private'].join('-');
    const { run } = fixture(`${term}\n`);
    const env = { OSS_HYGIENE_PRIVATE_TERMS: term };
    expect(run('', env, true).status).toBe(0);
    const result = run('scan-model-input', env);
    expect(result.status).toBe(1);
    expect(result.stdout).toMatch(/^Model input findings: [1-9][0-9]*\n$/);
    expect(result.stdout + result.stderr + result.output).not.toContain(term);
    expect(result.output).not.toContain('model_input_sha256');
  });

  it('binds plan and prepared files to the scanned exact bytes before unlocking any part', () => {
    const { run, directory } = fixture();
    const scanned = run('scan-model-input');
    expect(scanned.status, scanned.stderr).toBe(0);
    const digest = /model_input_sha256<<[^\n]+\n([a-f0-9]{64})\n/.exec(scanned.output)?.[1];
    expect(digest).toMatch(/^[a-f0-9]{64}$/);
    for (const value of [undefined, '', 'not-a-digest', 'a'.repeat(63), 'F'.repeat(64), '0'.repeat(64)]) {
      const result = run('plan', { MODEL_INPUT_SHA256: value });
      expect(result.status).toBe(1);
      expect(result.output).not.toContain('matrix<<');
      expect(result.output).not.toContain('planned<<');
      expect(run('prepare', { MODEL_INPUT_SHA256: value }).status).toBe(1);
      expect(existsSync(join(directory, 'oss-hygiene-input'))).toBe(false);
    }
    expect(run('plan', { MODEL_INPUT_SHA256: digest }).status).toBe(0);
    expect(run('prepare', { MODEL_INPUT_SHA256: digest }).status).toBe(0);
    writeFileSync(join(directory, 'event.json'), JSON.stringify({ pull_request: {
      title: 'Mutated metadata', body: '', head: { repo: { full_name: 'same' } }, base: { repo: { full_name: 'same' } },
    } }));
    expect(run('plan', { MODEL_INPUT_SHA256: digest }).status).toBe(1);
    expect(run('prepare', { MODEL_INPUT_SHA256: digest }).status).toBe(1);
  }, 20_000);

  it('preserves repo-path public allowlists for full patch context but never for credentials', () => {
    const path = 'adapters/http/address-policy.test.ts';
    const address = ['1', '1', '1', '1'].join('.');
    const { run } = fixture(`${address}\nOld public text\n`, `${address}\nNew public text\n`, path);
    expect(run('scan-model-input').status).toBe(0);
    const credential = ['ghp', 'a'.repeat(36)].join('_');
    const rejected = fixture(`${credential}\n`).run('scan-model-input');
    expect(rejected.status).toBe(1);
    expect(rejected.stdout + rejected.stderr).not.toContain(credential);
  });

  it('carries only digests, never the dictionary, into planning and model jobs', () => {
    expect(scan.run?.indexOf('scan-model-input')).toBeGreaterThan(scan.run?.indexOf('--diff') ?? 0);
    expect(publicScan.run).not.toContain('scan-model-input');
    for (const name of ['oss-hygiene-plan', 'oss-hygiene-parts']) {
      const job = workflow.jobs[name];
      expect(JSON.stringify(job)).not.toContain('OSS_HYGIENE_PRIVATE_TERMS');
      const step = job?.steps.find((entry) => entry.id === (name === 'oss-hygiene-plan' ? 'plan' : 'prepare'));
      expect(step?.env?.MODEL_INPUT_SHA256).toBe('${{ needs.oss-hygiene-deterministic.outputs.model_input_sha256 }}');
    }
  });
});

describe('OSS hygiene verdict and partition contracts', () => {
  it('rejects filename-only and branch-only private dictionary evidence with generic diagnostics', () => {
    const term = ['synthetic', 'private', 'label'].join('-');
    expect(metadataFindings([`docs/${term}.txt`], ['feature/normal'], term)).toBeGreaterThan(0);
    expect(metadataFindings(['docs/normal.txt'], [`feature/${term}`], term)).toBeGreaterThan(0);
    expect(metadataFindings(['docs/normal.txt'], ['feature/normal'], term)).toBe(0);
  });

  it('accepts only consistent exact structured verdicts', () => {
    expect(verdictSchema.required).toEqual(['verdict', 'findings']);
    expect(classifyVerdict(pass, 'success')).toBe('pass');
    expect(classifyVerdict(pass, 'failure')).toBe('infra');
    expect(classifyVerdict(block, 'failure')).toBe('block');
    for (const raw of ['', 'null', '[]', '{}', JSON.stringify({ verdict: 'block', findings: [] }),
      JSON.stringify({ verdict: 'pass', findings: [finding] }),
      JSON.stringify({ verdict: 'pass', findings: [], extra: true }),
      JSON.stringify({ verdict: 'block', findings: [{ ...finding, line: 0 }] })]) {
      expect(classifyVerdict(raw, 'success'), raw).toBe('infra');
    }
  });

  it('extracts only the final successful structured execution result', () => {
    const result = { type: 'result', subtype: 'success', structured_output: { verdict: 'pass', findings: [] } };
    expect(executionVerdict(JSON.stringify(result))).toBe(pass);
    expect(executionVerdict(JSON.stringify([{}, result]))).toBe(pass);
    expect(executionVerdict(`{}\n${JSON.stringify(result)}\n`)).toBe(pass);
    for (const log of ['', 'broken', JSON.stringify({ ...result, is_error: true }),
      JSON.stringify([result, {}]), JSON.stringify({ ...result, subtype: 'error' })]) {
      expect(executionVerdict(log)).toBe('');
    }
  });

  it('bounds complete Unicode patches and retains transient content and metadata', () => {
    const content = `@@ -0,0 +1 @@\n+${'界'.repeat(65_000)}\n`;
    const parts = partitionChange(change({
      patches: [{ path: 'src/large.ts', content }],
      transient: [{ path: 'src/removed.ts', content: '+transient-evidence\n' }],
      paths: ['src/large.ts', 'src/removed.ts'], messages: 'Commit evidence', pullRequest: 'PR evidence',
    }));
    expect(parts.length).toBeGreaterThan(1);
    expect(MAX_PARTS).toBe(8);
    for (const part of parts) {
      expect(part.files.reduce((sum, file) => sum + Buffer.byteLength(file.content), 0)).toBeLessThanOrEqual(INPUT_BYTE_CAP);
      expect(part.files[0]?.name).toBe('index.txt');
    }
    const patchText = parts.flatMap((part) => part.files.filter((file) => file.name.startsWith('patches/')))
      .map((file) => file.content.replace(/^Path: .*\n/, '')).join('');
    expect(patchText).toBe(content);
    expect(parts.flatMap((part) => part.files).map((file) => file.content).join('\n')).toContain('transient-evidence');
    expect(parts[0]?.files.find((file) => file.name === 'commit-messages.txt')?.content).toContain('Commit evidence');
    expect(parts[0]?.files.find((file) => file.name === 'pull-request.txt')?.content).toContain('PR evidence');
  });

  it('fails closed on oversized metadata or too many parts', () => {
    expect(() => partitionChange(change({ messages: 'x'.repeat(INPUT_BYTE_CAP) }))).toThrow();
    expect(() => partitionChange(change({ patches: [{ path: 'huge', content: 'x'.repeat(INPUT_BYTE_CAP * MAX_PARTS) }] }))).toThrow();
    expect(allPartsPassed(['pass', 'pass'], 2)).toBe(true);
    for (const [outcomes, count] of [[[], 0], [['pass'], 2], [['pass', 'infra'], 2], [['block'], 1], [['pass'], 9]] as const) {
      expect(allPartsPassed(outcomes, count)).toBe(false);
    }
  });

  it('keeps forks and covered pushes outside model evaluation', () => {
    const pr = (head: string) => ({ pull_request: { head: { repo: { full_name: head } }, base: { repo: { full_name: 'base' } } } });
    expect(aiDisposition(pr('fork'), 'pull_request_target', 'base')).toBe('fork');
    expect(aiDisposition(pr('base'), 'pull_request_target', 'base')).toBe('evaluate');
    expect(aiDisposition({}, 'push', 'coderoadpl/zero-trust-ai-bridge', true)).toBe('open-pr');
    expect(aiDisposition({}, 'push', 'coderoadpl/zero-trust-ai-bridge')).toBe('evaluate');
    expect(aiDisposition({}, 'push', 'other')).toBe('outside-repository');
    expect(() => aiDisposition(null, 'push', 'other')).toThrow();
    expect(() => aiDisposition({}, 'pull_request_target', 'base')).toThrow();
  });

  it('never echoes private reasons or unverified paths in reports', () => {
    const raw = JSON.stringify({ findings: [{ ...finding, path: 'untrusted-sensitive-path', kind: 'untrusted-kind', reason: 'sensitive-reason' }, finding] });
    expect(safeVerdictReport(raw, ['src/example.ts'])).toBe('deployment: &lt;unverified-path&gt;\ndeployment: src/example.ts');
    expect(() => safeVerdictReport('{}', [])).toThrow();
  });

  it('fails closed for missing gate verdicts and unknown commands', () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => undefined);
    const error = vi.spyOn(console, 'error').mockImplementation(() => undefined);
    try {
      for (let index = 1; index <= 7; index += 1) vi.stubEnv(`OUTCOME_${String(index)}`, 'infra');
      expect(main('gate')).toBe(1);
      vi.stubEnv('OUTCOME_1', 'block');
      vi.stubEnv('OUTCOME_2', 'pass');
      expect(main('gate')).toBe(1);
      expect(main('unknown')).toBe(1);
    } finally {
      vi.unstubAllEnvs();
      log.mockRestore();
      error.mockRestore();
    }
  });
});
