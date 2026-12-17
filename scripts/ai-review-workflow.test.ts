import { createHash } from 'node:crypto';
import {
  chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { spawnSync } from 'node:child_process';

import { afterEach, describe, expect, it } from 'vitest';
import { parse } from 'yaml';
import { z } from 'zod';

import {
  AI_REVIEW_PRE_ATTEMPT_LIST_SLOT_COUNT, AI_REVIEW_SLOT_COUNT, aiReviewAttemptIds, renderAiReviewWorkflow,
} from './generate-ai-review-workflow.ts';

const root = join(import.meta.dirname, '..');
const tempDirectories: string[] = [];
afterEach(() => {
  tempDirectories.splice(0).map((directory) => { rmSync(directory, { recursive: true, force: true }); });
});
const scripts = join(root, '.github', 'scripts');
const timeoutEvidence = [
  { type: 'api_error', status: 504, message: 'request timed out' },
  { type: 'result', is_error: true, num_turns: 1, total_cost_usd: 0, result: 'request timed out' },
];
const validPass = JSON.stringify({
  verdict: 'PASS', summary: 'Reviewed.', blocking_issues: [], safe_to_merge: true,
  blast_radius: { scope: 'isolated', note: 'One leaf.' },
});
const validFail = JSON.stringify({
  verdict: 'FAIL', summary: 'Blocked.', blocking_issues: ['app/x.ts:1 violates the rule.'],
  safe_to_merge: false, blast_radius: { scope: 'contained', note: 'One feature.' },
});

const execute = (name: string, environment: NodeJS.ProcessEnv = {}) => {
  const directory = mkdtempSync(join(tmpdir(), 'ai-review-test-'));
  tempDirectories.push(directory);
  const output = join(directory, 'output');
  const result = spawnSync('bash', [join(scripts, name)], {
    cwd: root,
    env: { ...process.env, TMPDIR: directory, GITHUB_OUTPUT: output, ...environment },
    encoding: 'utf8',
    timeout: 5_000,
  });
  const outputs = result.status === null || result.error !== undefined
    ? ''
    : (() => { try { return readFileSync(output, 'utf8'); } catch { return ''; } })();
  return { ...result, outputs, directory };
};

const attemptList = aiReviewAttemptIds.join(' ');
const outcomeName = (id: string) => `O_${id.slice(3).toUpperCase()}`;
const lastAttempt = aiReviewAttemptIds.at(-1) ?? '';


const classify = (raw: string, outcome = 'success', mode = 'main', log?: unknown) => {
  const directory = mkdtempSync(join(tmpdir(), 'ai-review-classify-'));
  tempDirectories.push(directory);
  const logPath = join(directory, 'execution.json');
  if (log !== undefined) writeFileSync(logPath, typeof log === 'string' ? log : JSON.stringify(log));
  return execute('classify-review.sh', {
    RAW: raw, TRY_OUTCOME: outcome, REVIEW_MODE: mode, EXEC_LOG: log === undefined ? '' : logPath,
  });
};

describe('AI review classifiers', () => {
  it.each([
    ['', 'empty_output'], ['   ', 'empty_output'], ['not-json', 'invalid_output'],
    ['[]', 'invalid_output'], ['1', 'invalid_output'], ['{}', 'invalid_output'],
    [JSON.stringify({ verdict: 'PASS' }), 'invalid_output'],
    [JSON.stringify({ ...JSON.parse(validPass), summary: 1 }), 'invalid_output'],
    [JSON.stringify({ ...JSON.parse(validPass), blocking_issues: [1] }), 'invalid_output'],
    [JSON.stringify({ ...JSON.parse(validPass), safe_to_merge: 'true' }), 'invalid_output'],
    [JSON.stringify({ ...JSON.parse(validPass), blast_radius: 'isolated' }), 'invalid_output'],
    [JSON.stringify({ ...JSON.parse(validPass), blast_radius: { scope: 'wide', note: 'x' } }), 'invalid_output'],
    [JSON.stringify({ ...JSON.parse(validPass), blast_radius: { scope: 'isolated', note: ' ' } }), 'invalid_output'],
    [JSON.stringify({ ...JSON.parse(validPass), blocking_issues: ['issue'] }), 'invalid_output'],
    [JSON.stringify({ ...JSON.parse(validFail), safe_to_merge: true }), 'invalid_output'],
  ])('rejects malformed or inconsistent output', (raw, reason) => {
    const result = classify(raw, 'success');
    expect(result.status).toBe(0);
    expect(result.outputs).toContain('outcome=infra');
    expect(result.outputs).toContain(`reason=${reason}`);
  });

  it('accepts only successful PASS while preserving a genuine FAIL from a failed action', () => {
    expect(classify(validPass).outputs).toContain('outcome=pass');
    expect(classify(validPass, 'failure').outputs).toContain('reason=action_failure');
    expect(classify(validFail, 'failure').outputs).toContain('outcome=fail');
    expect(classify(validFail, 'failure').outputs).toContain('reason=verdict_fail');
  });

  it('reports malformed nonempty output before a generic action failure', () => {
    const result = classify('not-json', 'failure');
    expect(result.outputs).toContain('outcome=infra');
    expect(result.outputs).toContain('reason=invalid_output');
  });

  it('treats tldr as optional but typed', () => {
    expect(classify(JSON.stringify({ ...JSON.parse(validPass), tldr: 'Short recap.' })).outputs)
      .toContain('outcome=pass');
    expect(classify(validPass).outputs).toContain('outcome=pass');
    expect(classify(JSON.stringify({ ...JSON.parse(validPass), tldr: 7 })).outputs)
      .toContain('reason=invalid_output');
  });

  it('distinguishes skipped and cancelled attempts', () => {
    expect(classify('', 'skipped').outputs).toContain('reason=not_attempted');
    expect(classify('', 'cancelled').outputs).toContain('reason=cancelled');
  });

  it.each([
    [{ type: 'error', error: { type: 'authentication_error', message: 'bad credential' } }, 'auth_rejected'],
    [{ type: 'result', is_error: true, total_cost_usd: 0, result: 'invalid bearer token' }, 'auth_rejected'],
    [{ type: 'error', status: 429, error: { message: 'capacity' } }, 'usage_limit'],
    [{ type: 'result', is_error: true, total_cost_usd: 0, result: 'insufficient credits' }, 'usage_limit'],
    [{ type: 'error', status: 404, error: { message: 'model claude-x not found' } }, 'model_unavailable'],
    [{ type: 'result', is_error: true, result: 'process timed out' }, 'timeout'],
    [timeoutEvidence, 'timeout'],
    [{ type: 'result', is_error: true, result: 'Claude reported a successful result after 121 turns, exceeding the configured maximum of 120' }, 'turn_limit'],
  ])('classifies provider failures without treating them as cold starts', (event, reason) => {
    const result = classify('', 'failure', 'main', event);
    expect(result.outputs).toContain(`reason=${reason}`);
    expect(result.outputs).toContain('cold_start=false');
  });

  it('recognizes only a proven zero-cost model-never-called result', () => {
    const cold = classify('', 'failure', 'main', [
      { type: 'system', subtype: 'init', model: 'claude-opus-5' },
      { type: 'result', is_error: true, total_cost_usd: 0, result: 'startup failed' },
    ]);
    expect(cold.outputs).toContain('reason=cold_start');
    expect(cold.outputs).toContain('cold_start=true');
    const response = classify('', 'failure', 'main', [
      { type: 'assistant', message: { model: 'claude-opus-5' } },
      { type: 'result', is_error: true, total_cost_usd: 0, usage: { cache_read_input_tokens: 5 }, result: 'failed' },
    ]);
    expect(response.outputs).not.toContain('reason=cold_start');
  });

  it('normalizes array, object, and JSONL logs in the standalone detector', () => {
    for (const body of [
      JSON.stringify([{ type: 'result', is_error: true, total_cost_usd: 0, result: 'startup' }]),
      JSON.stringify({ type: 'result', is_error: true, total_cost_usd: 0, result: 'startup' }),
      `${JSON.stringify({ type: 'system', subtype: 'init' })}\n${JSON.stringify({ type: 'result', is_error: true, total_cost_usd: 0, result: 'startup' })}\n`,
    ]) {
      const directory = mkdtempSync(join(tmpdir(), 'ai-review-log-'));
      tempDirectories.push(directory);
      const log = join(directory, 'log.json');
      writeFileSync(log, body);
      expect(execute('detect-coldstart.sh', { EXEC_LOG: log }).outputs).toContain('cold_start=true');
    }
    expect(execute('detect-coldstart.sh', { EXEC_LOG: '/missing' }).outputs).toContain('cold_start=false');
  });

  it.each([
    ['malformed', '{'],
    ['provider timeout 504', JSON.stringify(timeoutEvidence)],
    ['provider called during startup', JSON.stringify([{ type: 'api_error', status: 500 }, { type: 'result', is_error: true, total_cost_usd: 0, result: 'startup failed' }])],
    ['no positive startup evidence', JSON.stringify({ type: 'result', is_error: true, total_cost_usd: 0, result: 'unknown failure' })],
    ['no result', JSON.stringify({ type: 'system', subtype: 'init' })],
    ['non-error result', JSON.stringify({ type: 'result', is_error: false, total_cost_usd: 0 })],
    ['nonzero cost', JSON.stringify({ type: 'result', is_error: true, total_cost_usd: 0.01 })],
    ['missing cost', JSON.stringify({ type: 'result', is_error: true })],
    ['auth 401', JSON.stringify({ type: 'result', is_error: true, total_cost_usd: 0, result: '401 unauthorized' })],
    ['usage rejection', JSON.stringify({ type: 'result', is_error: true, total_cost_usd: 0, result: 'quota reached' })],
    ['model rejection', JSON.stringify({ type: 'error', status: 403, error: { message: 'model is not allowed' } })],
    ['assistant response', `${JSON.stringify({ type: 'assistant', message: { model: 'x' } })}\n${JSON.stringify({ type: 'result', is_error: true, total_cost_usd: 0 })}`],
    ['positive tokens', JSON.stringify({ type: 'result', is_error: true, total_cost_usd: 0, usage: { input_tokens: 1 } })],
  ])('does not cold-retry %s evidence', (_label, body) => {
    const directory = mkdtempSync(join(tmpdir(), 'ai-review-not-cold-'));
    tempDirectories.push(directory);
    const log = join(directory, 'log.json');
    writeFileSync(log, body);
    expect(execute('detect-coldstart.sh', { EXEC_LOG: log }).outputs).toContain('cold_start=false');
  });

  it('classifies rejection evidence in array, object, and JSONL shapes', () => {
    expect(classify('', 'failure', 'main', [{ type: 'error', status: 429 }]).outputs)
      .toContain('reason=usage_limit');
    expect(classify('', 'failure', 'main', { type: 'error', error: { type: 'authentication_error' } }).outputs)
      .toContain('reason=auth_rejected');
    const jsonl = `${JSON.stringify({ type: 'system', subtype: 'init' })}\n${JSON.stringify({ type: 'error', status: 404, message: 'model unavailable' })}\n`;
    expect(classify('', 'failure', 'main', jsonl).outputs).toContain('reason=model_unavailable');
  });

  it('uses the standalone detector on the live classifier path', () => {
    expect(readFileSync(join(scripts, 'classify-review.sh'), 'utf8'))
      .toContain('detect-coldstart.sh" --check');
  });
});

describe('AI review gate and diagnostics', () => {
  const gate = (outcomes: NodeJS.ProcessEnv, preconditions: NodeJS.ProcessEnv = {}) => execute(
    'gate-review.sh',
    {
      PREPARED: 'true', CURRENT: 'true', DRAFT: 'false', AI_REVIEW_ATTEMPTS: attemptList,
      ...preconditions, ...outcomes,
    },
  );

  it('uses the constant pair order and accepts a later slot when slot 1 is absent', () => {
    expect(gate({ O_2P: 'pass' }).status).toBe(0);
    expect(gate({ O_1P: 'fail', O_1F: 'pass' }).status).toBe(1);
    expect(gate({ O_1P: 'infra', O_1F: 'pass' }).status).toBe(0);
  });

  it.each(aiReviewAttemptIds)('accepts PASS and rejects FAIL at %s', (id) => {
    expect(aiReviewAttemptIds).toHaveLength(AI_REVIEW_SLOT_COUNT * 4);
    expect(gate({ [outcomeName(id)]: 'pass' }).status, id).toBe(0);
    expect(gate({ [outcomeName(id)]: 'fail' }).status, id).toBe(1);
  });

  it('accepts a verdict from the last fallback cold-start retry after every earlier attempt failed', () => {
    expect(lastAttempt).toBe(`try${String(AI_REVIEW_SLOT_COUNT)}fr`);
    const outcomes: NodeJS.ProcessEnv = Object.fromEntries(
      aiReviewAttemptIds.map((id) => [outcomeName(id), 'infra']),
    );
    expect(gate({ ...outcomes, [outcomeName(lastAttempt)]: 'pass' }).status).toBe(0);
    expect(gate({ ...outcomes, [outcomeName(lastAttempt)]: 'fail' }).status).toBe(1);
    expect(gate(outcomes).status).toBe(1);
  });

  it('takes the first verdict in execution order', () => {
    expect(gate({ O_2P: 'pass', O_1F: 'fail' }).status).toBe(0);
    expect(gate({ O_2P: 'fail', O_1F: 'pass' }).status).toBe(1);
  });

  it('fails closed without a well-formed attempt list even when a verdict passed', () => {
    for (const attempts of [
      undefined, '', ' ', 'try1p ', ' try1p', 'try1p  try1pr', 'try1p\ttry1pr', 'try1p\ntry1pr',
      'try0p', 'try01p', 'try1x', 'try1p try1prr', 'O_1P', 'try1p;true', 'try1p try$(true)p', 'TRY1P',
    ]) {
      const result = gate({ O_1P: 'pass', O_1PR: 'pass' }, { AI_REVIEW_ATTEMPTS: attempts });
      expect(result.status, JSON.stringify(attempts)).toBe(1);
      expect(result.stdout).toContain('AI review produced no verdict. Merge remains blocked.');
    }
    expect(gate({ O_1P: 'pass' }, { AI_REVIEW_ATTEMPTS: 'try1p' }).status).toBe(0);
  });

  it('fails all-infra, all-skip, draft, stale, and unprepared runs', () => {
    expect(gate({ O_1P: 'infra', O_3F: 'skip' }).status).toBe(1);
    expect(gate({ O_1P: 'skip', O_2P: 'skip' }).status).toBe(1);
    expect(gate({ O_1P: 'pass' }, { DRAFT: 'true' }).status).toBe(1);
    expect(gate({ O_1P: 'pass' }, { CURRENT: 'false' }).status).toBe(1);
    expect(gate({ O_1P: 'pass' }, { PREPARED: 'false' }).status).toBe(1);
  });

  it('summarizes a moved base from the dedicated preparation reason', () => {
    const directory = mkdtempSync(join(tmpdir(), 'ai-review-gate-summary-'));
    tempDirectories.push(directory);
    const summary = join(directory, 'summary.md');
    const result = execute('gate-review.sh', {
      PREPARED: 'false',
      CURRENT: 'false',
      DRAFT: 'false',
      PREPARE_REASON: 'base_moved',
      GITHUB_STEP_SUMMARY: summary,
    });
    expect(result.status).toBe(1);
    expect(result.stdout).toContain('Base branch moved — update the pull request branch (gh pr update-branch) and the review will re-run');
    expect(readFileSync(summary, 'utf8')).toContain('Base branch moved — update the pull request branch (gh pr update-branch) and the review will re-run');
  });

  it('prefixes every diagnostic line and redacts credential-shaped text', () => {
    const directory = mkdtempSync(join(tmpdir(), 'ai-review-reason-'));
    tempDirectories.push(directory);
    const log = join(directory, 'log.json');
    writeFileSync(log, `${JSON.stringify({ type: 'result', result: 'line one\n::error:: token=secret-value' })}\n`);
    const result = execute('failure-reason.sh', {
      EXEC_LOG: log, MODEL: 'claude-opus-5', SLOT: '1', ATTEMPT: 'try1p', REASON: 'action_failure',
    });
    expect(result.status).toBe(0);
    for (const line of result.stdout.trimEnd().split('\n')) expect(line).toMatch(/^ {2}\| /);
    expect(result.stdout).not.toContain('secret-value');
  });

  it('normalizes array, object, and JSONL diagnostics', () => {
    for (const body of [
      JSON.stringify([{ type: 'result', result: 'array diagnostic' }]),
      JSON.stringify({ type: 'result', result: 'object diagnostic' }),
      `${JSON.stringify({ type: 'system' })}\n${JSON.stringify({ type: 'result', result: 'jsonl diagnostic' })}\n`,
    ]) {
      const directory = mkdtempSync(join(tmpdir(), 'ai-review-diagnostic-shape-'));
      tempDirectories.push(directory);
      const log = join(directory, 'log.json');
      writeFileSync(log, body);
      const result = execute('failure-reason.sh', { EXEC_LOG: log });
      expect(result.status).toBe(0);
      expect(result.stdout).toMatch(/diagnostic/);
    }
  });

  it('renders the turn-limit diagnostic as an actionable budget message', () => {
    const result = execute('failure-reason.sh', {
      REASON: 'turn_limit',
      MAX_TURNS: '120',
      MODEL: 'claude-opus-5',
      SLOT: '1',
      ATTEMPT: 'try1p',
    });
    expect(result.status).toBe(0);
    expect(result.stdout).toContain('Reviewer exceeded AI_REVIEW_MAX_TURNS=120; raise the variable or split the pull request');
  });
});

const ladderStepSchema = z.object({
  id: z.string().optional(), if: z.string().optional(), run: z.string().optional(),
});
const ladderWorkflowSchema = z.object({
  jobs: z.object({ 'ai-review-model': z.object({ steps: z.array(ladderStepSchema) }) }),
});
const ladderWorkflow = ladderWorkflowSchema.parse(parse(
  readFileSync(join(root, '.github', 'workflows', 'ai-review.yml'), 'utf8'),
));
const ladderIds = [...aiReviewAttemptIds];
const slotNumbers = Array.from({ length: AI_REVIEW_SLOT_COUNT }, (_, index) => index + 1);
const onlySlots = (...present: number[]) => slotNumbers.map((slot) => present.includes(slot));
const allSlots = onlySlots(...slotNumbers);
type StubResult = { outcome: 'pass' | 'fail' | 'infra'; coldStart?: boolean; reason?: string };
type StepOutputs = Record<string, Record<string, string>>;

const evaluateAttempt = (expression: string, outputs: StepOutputs, cancelled: boolean) => {
  const body = expression.replace(/^\$\{\{\s*/, '').replace(/\s*\}\}$/, '');
  return body.split(' && ').every((term) => {
    if (term === '!cancelled()') return !cancelled;
    const match = term.match(/^steps\.([A-Za-z0-9_-]+)\.outputs\.([A-Za-z0-9_-]+) (==|!=) '([^']*)'$/);
    if (match === null) throw new Error(`Unsupported ladder condition: ${term}`);
    const [, stepName, outputName, operator, expected] = match;
    if (stepName === undefined || outputName === undefined || operator === undefined || expected === undefined) {
      throw new Error(`Incomplete ladder condition: ${term}`);
    }
    const actual = outputs[stepName]?.[outputName] ?? '';
    return operator === '==' ? actual === expected : actual !== expected;
  });
};

const simulateLadder = (
  slots: boolean[],
  results: Partial<Record<string, StubResult>>,
  cancelAfter = '',
  primaryModel = 'primary',
  fallbackModel = 'fallback',
  attemptList = 'true',
) => {
  const outputs: StepOutputs = {
    trusted: { installed: 'true', attempt_list: attemptList },
    prepare: { prepared: 'true' },
    metadata: { matched: 'true' },
    target: { draft: 'false', invoke: 'true', same_repo: 'true' },
    preflight: Object.fromEntries(slotNumbers.map((slot) => [
      `has_slot_${String(slot)}`, String(slots[slot - 1] ?? false),
    ])),
  };
  const calls: Array<{ id: string; model: string; reason: string }> = [];
  let cancelled = false;
  for (const step of ladderWorkflow.jobs['ai-review-model'].steps.filter((candidate) => candidate.id?.startsWith('try'))) {
    const id = step.id;
    if (id === undefined || step.if === undefined) throw new Error('Missing ladder step id or condition');
    const classifier = `classify${id.slice(3)}`;
    if (!evaluateAttempt(step.if, outputs, cancelled)) {
      outputs[classifier] = { outcome: 'skip', cold_start: 'false', reason: 'not_attempted' };
      continue;
    }
    const result = results[id] ?? { outcome: 'infra', reason: 'action_failure' };
    calls.push({
      id,
      model: id.includes('f') ? fallbackModel : primaryModel,
      reason: result.reason ?? result.outcome,
    });
    outputs[classifier] = {
      outcome: result.outcome,
      cold_start: String(result.coldStart ?? false),
      reason: result.reason ?? result.outcome,
    };
    if (cancelAfter === id) cancelled = true;
  }
  return calls;
};

describe('AI review attempt ladder', () => {
  it.each(['usage_limit', 'model_unavailable'])('moves %s through primary slots before fallback', (reason) => {
    const calls = simulateLadder(onlySlots(1, 2), {
      try1p: { outcome: 'infra', reason },
      try1f: { outcome: 'pass' },
    });
    expect(calls.map(({ id }) => id)).toEqual(['try1p', 'try2p', 'try1f']);
  });

  it('keeps auth distinct and never cold-retries it', () => {
    const calls = simulateLadder(onlySlots(1, 2), {
      try1p: { outcome: 'infra', reason: 'auth_rejected' },
      try1f: { outcome: 'pass' },
    });
    expect(calls).toEqual([
      { id: 'try1p', model: 'primary', reason: 'auth_rejected' },
      { id: 'try2p', model: 'primary', reason: 'action_failure' },
      { id: 'try1f', model: 'fallback', reason: 'pass' },
    ]);
  });

  it('keeps turn-limit attempts on the fallback ladder', () => {
    const calls = simulateLadder(onlySlots(1, 2), {
      try1p: { outcome: 'infra', reason: 'turn_limit' },
      try1f: { outcome: 'pass' },
    });
    expect(calls).toEqual([
      { id: 'try1p', model: 'primary', reason: 'turn_limit' },
      { id: 'try2p', model: 'primary', reason: 'action_failure' },
      { id: 'try1f', model: 'fallback', reason: 'pass' },
    ]);
  });

  it('preserves the pair order when primary and fallback names are equal', () => {
    const calls = simulateLadder(onlySlots(1), {
      try1p: { outcome: 'infra', reason: 'usage_limit' },
      try1f: { outcome: 'fail' },
    }, '', 'claude-opus-5', 'claude-opus-5');
    expect(calls).toEqual([
      { id: 'try1p', model: 'claude-opus-5', reason: 'usage_limit' },
      { id: 'try1f', model: 'claude-opus-5', reason: 'fail' },
    ]);
  });

  it('keeps absent later slots silent and stops a known FAIL', () => {
    expect(simulateLadder(onlySlots(), {}).map(({ id }) => id)).toEqual([]);
    expect(simulateLadder(onlySlots(1), {}).map(({ id }) => id)).toEqual(['try1p', 'try1f']);
    expect(simulateLadder(onlySlots(2), { try2p: { outcome: 'pass' } }).map(({ id }) => id))
      .toEqual(['try2p']);
    expect(simulateLadder(allSlots, { try1p: { outcome: 'fail' } }).map(({ id }) => id))
      .toEqual(['try1p']);
  });

  it('visits the primary of every present slot before any fallback for each slot subset', () => {
    expect(simulateLadder(onlySlots(5), {}).map(({ id }) => id)).toEqual(['try5p', 'try5f']);
    expect(simulateLadder(allSlots, {}).map(({ id }) => id)).toEqual([
      ...slotNumbers.map((slot) => `try${String(slot)}p`),
      ...slotNumbers.map((slot) => `try${String(slot)}f`),
    ]);
    for (let mask = 0; mask < 2 ** AI_REVIEW_SLOT_COUNT; mask += 1) {
      const present = slotNumbers.filter((slot) => Math.floor(mask / 2 ** (slot - 1)) % 2 === 1);
      const calls = simulateLadder(onlySlots(...present), {});
      expect(calls.map(({ id }) => id), present.join(',')).toEqual([
        ...present.map((slot) => `try${String(slot)}p`),
        ...present.map((slot) => `try${String(slot)}f`),
      ]);
      expect(calls.map(({ model }) => model)).toEqual([
        ...present.map(() => 'primary'), ...present.map(() => 'fallback'),
      ]);
    }
  });

  it('cold-retries every pair exactly once on every slot', () => {
    const coldResults: Partial<Record<string, StubResult>> = {};
    for (const id of ladderIds) {
      coldResults[id] = { outcome: 'infra', coldStart: true, reason: 'cold_start' };
    }
    expect(simulateLadder(allSlots, coldResults).map(({ id }) => id)).toEqual(ladderIds);
  });

  it.each(ladderIds)('stops after either valid verdict at %s', (id) => {
    for (const outcome of ['pass', 'fail'] as const) {
      const results: Partial<Record<string, StubResult>> = {};
      for (const earlier of ladderIds.slice(0, ladderIds.indexOf(id))) {
        results[earlier] = { outcome: 'infra', coldStart: true, reason: 'cold_start' };
      }
      results[id] = { outcome };
      expect(simulateLadder(allSlots, results).map((call) => call.id))
        .toEqual(ladderIds.slice(0, ladderIds.indexOf(id) + 1));
    }
  });

  it('runs only the slots a pre-attempt-list base gate reads, primaries then fallbacks', () => {
    const legacySlots = slotNumbers.filter((slot) => slot <= AI_REVIEW_PRE_ATTEMPT_LIST_SLOT_COUNT);
    expect(simulateLadder(allSlots, {}, '', 'primary', 'fallback', 'false').map(({ id }) => id)).toEqual([
      ...legacySlots.map((slot) => `try${String(slot)}p`),
      ...legacySlots.map((slot) => `try${String(slot)}f`),
    ]);
    const coldResults: Partial<Record<string, StubResult>> = {};
    for (const id of ladderIds) {
      coldResults[id] = { outcome: 'infra', coldStart: true, reason: 'cold_start' };
    }
    expect(simulateLadder(allSlots, coldResults, '', 'primary', 'fallback', 'false').map(({ id }) => id))
      .toEqual(ladderIds.filter((id) => Number(/^try(\d+)/.exec(id)?.[1]) <= AI_REVIEW_PRE_ATTEMPT_LIST_SLOT_COUNT));
    expect(simulateLadder(allSlots, coldResults, '', 'primary', 'fallback', 'true').map(({ id }) => id))
      .toEqual(ladderIds);
    expect(ladderIds).toHaveLength(AI_REVIEW_SLOT_COUNT * 4);
  });

  it('reaches the slot 1 to 3 fallbacks after usage limits when the base gate predates the attempt list', () => {
    const results: Partial<Record<string, StubResult>> = {
      try1p: { outcome: 'infra', reason: 'usage_limit' },
      try2p: { outcome: 'infra', reason: 'usage_limit' },
      try3p: { outcome: 'infra', reason: 'usage_limit' },
      try4p: { outcome: 'pass' },
      try1f: { outcome: 'pass' },
    };
    expect(simulateLadder(allSlots, results, '', 'primary', 'fallback', 'false').map(({ id }) => id))
      .toEqual(['try1p', 'try2p', 'try3p', 'try1f']);
    expect(simulateLadder(allSlots, results).map(({ id }) => id))
      .toEqual(['try1p', 'try2p', 'try3p', 'try4p']);
    expect(simulateLadder(onlySlots(4, 5, 6), {}, '', 'primary', 'fallback', 'false')).toEqual([]);
  });

  it('parses every attempt condition as plain conjunction terms', () => {
    const steps = ladderWorkflow.jobs['ai-review-model'].steps.filter((candidate) => candidate.id?.startsWith('try'));
    expect(steps.map(({ id }) => id)).toEqual(ladderIds);
    for (const step of steps) {
      const body = (step.if ?? '').replace(/^\$\{\{\s*/, '').replace(/\s*\}\}$/, '');
      expect(body, step.id).not.toContain('||');
      for (const value of ['true', 'false']) {
        expect(() => evaluateAttempt(step.if ?? '', { trusted: { attempt_list: value } }, false)).not.toThrow();
      }
    }
  });

  it('schedules nothing after cancellation', () => {
    expect(simulateLadder(allSlots, {
      try1p: { outcome: 'infra', coldStart: true, reason: 'cold_start' },
    }, 'try1p').map(({ id }) => id)).toEqual(['try1p']);
  });

  it('clears a stale attempt log before classifying a missing current log', () => {
    const step = ladderWorkflow.jobs['ai-review-model'].steps.find((candidate) => candidate.id === 'classify2p');
    if (step?.run === undefined) {
      throw new Error('Missing classify2p run script');
    }
    const directory = mkdtempSync(join(tmpdir(), 'ai-review-stale-log-'));
    tempDirectories.push(directory);
    const destination = join(directory, 'attempt.json');
    const output = join(directory, 'output');
    writeFileSync(destination, JSON.stringify({
      type: 'error', error: { type: 'authentication_error', message: 'stale' },
    }));
    writeFileSync(output, '');
    const result = spawnSync('bash', ['-c', step.run], {
      cwd: root,
      env: {
        ...process.env,
        GITHUB_WORKSPACE: root,
        GITHUB_OUTPUT: output,
        RUNNER_TEMP: directory,
        DEST_LOG: destination,
        OUTPUT_EXEC_FILE: '',
        RAW: '',
        TRY_OUTCOME: 'failure',
        REVIEW_MODE: 'main',
      },
      encoding: 'utf8',
      timeout: 5_000,
    });
    expect(result.status, result.stderr).toBe(0);
    expect(readFileSync(output, 'utf8')).toContain('reason=empty_output');
    expect(readFileSync(output, 'utf8')).not.toContain('auth_rejected');
    expect(existsSync(destination)).toBe(false);
  });
});

describe('AI review tool policy', () => {
  const hook = (rootDirectory: string | undefined, payload: unknown) => spawnSync(
    'bash', [join(scripts, 'review-tool-policy.sh')], {
      cwd: root, env: { ...process.env, AI_REVIEW_INPUT_ROOT: rootDirectory },
      input: Buffer.isBuffer(payload) ? payload : typeof payload === 'string' ? payload : JSON.stringify(payload),
      encoding: 'utf8', timeout: 5_000,
    },
  );

  it('allows structured output and normal reads under the inert root', () => {
    const directory = mkdtempSync(join(tmpdir(), 'ai-review-hook-'));
    tempDirectories.push(directory);
    writeFileSync(join(directory, 'context.json'), '{}');
    expect(hook(directory, { tool_name: 'StructuredOutput', tool_input: {} }).status).toBe(0);
    expect(hook(directory, { tool_name: 'Read', tool_input: { file_path: 'context.json' } }).status).toBe(0);
    expect(hook(directory, { tool_name: 'Grep', tool_input: { pattern: 'x' } }).status).toBe(0);
    expect(hook(directory, { tool_name: 'Glob', tool_input: { pattern: '**/*.txt' } }).status).toBe(0);
  });

  it('denies malformed input, writes, traversal, absolute escapes, and symlink escapes', () => {
    const directory = mkdtempSync(join(tmpdir(), 'ai-review-hook-'));
    tempDirectories.push(directory);
    const symlink = join(directory, 'escape');
    spawnSync('ln', ['-s', '/etc', symlink]);
    expect(hook(directory, '{').status).toBe(2);
    expect(hook(directory, { tool_name: 'Write', tool_input: { file_path: 'x' } }).status).toBe(2);
    expect(hook(directory, { tool_name: 'Read', tool_input: { file_path: '../outside' } }).status).toBe(2);
    expect(hook(directory, { tool_name: 'Read', tool_input: { file_path: '/etc/passwd' } }).status).toBe(2);
    expect(hook(directory, { tool_name: 'Read', tool_input: { file_path: join(symlink, 'passwd') } }).status).toBe(2);
    expect(hook(directory, { tool_name: 'Glob', tool_input: { pattern: '../*' } }).status).toBe(2);
  });

  it('fails closed when the root is absent or stdin is not UTF-8', () => {
    expect(hook(undefined, { tool_name: 'Read', tool_input: { file_path: '/etc/passwd' } }).status).toBe(2);
    const directory = mkdtempSync(join(tmpdir(), 'ai-review-hook-'));
    tempDirectories.push(directory);
    expect(hook(directory, Buffer.from([0xff, 0xfe, 0xfd])).status).toBe(2);
  });
});

const securityStepSchema = z.object({
  id: z.string().optional(), name: z.string().optional(), if: z.string().optional(),
  run: z.string().optional(), uses: z.string().optional(),
  env: z.record(z.string(), z.string()).optional(),
  with: z.record(z.string(), z.unknown()).optional(),
});
const securityWorkflowSchema = z.object({
  on: z.object({
    pull_request: z.object({ branches: z.array(z.string()) }),
    workflow_dispatch: z.object({ inputs: z.object({ dry_run: z.object({ default: z.boolean() }) }) }),
  }),
  permissions: z.object({ contents: z.literal('read') }),
  jobs: z.record(z.string(), z.object({
    needs: z.union([z.string(), z.array(z.string())]).optional(), if: z.string().optional(), steps: z.array(securityStepSchema),
    permissions: z.record(z.string(), z.string()),
  })),
});
const securityWorkflow = securityWorkflowSchema.parse(parse(renderAiReviewWorkflow()));

const runPublisherValidation = (overrides: NodeJS.ProcessEnv = {}, liveEdits: Record<string, unknown> = {}) => {
  const directory = mkdtempSync(join(tmpdir(), 'ai-review-publisher-pins-'));
  tempDirectories.push(directory);
  const base = 'a'.repeat(40);
  const head = 'c'.repeat(40);
  const metadata = {
    number: 42, title: 'Review fixture', body: 'Evidence only', state: 'open', draft: false,
    base: { ref: 'main', sha: base, repo: { full_name: 'coderoadpl/zero-trust-ai-bridge' } },
    head: { ref: 'feature', sha: head, repo: { full_name: 'coderoadpl/zero-trust-ai-bridge' } },
  };
  const canonical = JSON.stringify({
    base_ref: metadata.base.ref, base_repo: metadata.base.repo.full_name, base_sha: base,
    body: metadata.body, draft: metadata.draft,
    head_ref: metadata.head.ref, head_repo: metadata.head.repo.full_name, head_sha: head,
    number: metadata.number, state: metadata.state, title: metadata.title,
  }) + '\n';
  const fingerprint = createHash('sha256').update(canonical).digest('hex');
  const metadataFile = join(directory, 'metadata.json');
  const calls = join(directory, 'calls');
  const output = join(directory, 'output');
  writeFileSync(metadataFile, JSON.stringify({ ...metadata, ...liveEdits }));
  writeFileSync(calls, '');
  writeFileSync(output, '');
  writeFileSync(join(directory, 'gh'), '#!/usr/bin/env bash\nset -euo pipefail\nprintf "%s\\n" "$*" >> "$GH_CALLS"\ncat "$FIXTURE_METADATA"\n');
  chmodSync(join(directory, 'gh'), 0o755);
  const step = securityWorkflow.jobs['ai-review-post']?.steps.find((candidate) => candidate.id === 'current');
  const result = spawnSync('bash', ['-e', '-c', step?.run ?? 'exit 9'], {
    env: { ...process.env, PATH: `${directory}:${process.env.PATH ?? ''}`, TMPDIR: directory,
      GH_CALLS: calls, FIXTURE_METADATA: metadataFile, GITHUB_OUTPUT: output,
      PR: '42', EVENT_PR: '42', CURRENT: 'true', BASE_SHA: base, SCANNED_BASE: base, EVENT_BASE: base,
      HEAD_SHA: head, SCANNED_HEAD: head, EVENT_HEAD: head,
      MODEL_FINGERPRINT: fingerprint, EXPECTED_METADATA_FINGERPRINT: fingerprint, ...overrides },
    encoding: 'utf8', timeout: 5_000,
  });
  return { ...result, calls: readFileSync(calls, 'utf8'), outputs: readFileSync(output, 'utf8') };
};

describe('AI review workflow security and drift', () => {
  it('matches generated bytes and targets main with diagnostic dry-run dispatch', () => {
    expect(readFileSync(join(root, '.github/workflows/ai-review.yml'), 'utf8')).toBe(renderAiReviewWorkflow());
    expect(securityWorkflow.on.pull_request.branches).toEqual(['main']);
    expect(securityWorkflow.on.workflow_dispatch.inputs.dry_run.default).toBe(true);
    expect(Object.keys(securityWorkflow.on).sort()).toEqual(['pull_request', 'workflow_dispatch']);
  });

  it('hard-depends on deterministic success and rechecks scanned SHAs before credentials', () => {
    const job = securityWorkflow.jobs['ai-review-model'];
    expect(job?.needs).toBe('ai-review-deterministic');
    expect(job?.if).toContain("needs.ai-review-deterministic.result == 'success'");
    const steps = job?.steps ?? [];
    const pin = steps.findIndex((step) => step.name === 'Require the deterministically scanned target');
    const capacity = steps.findIndex((step) => step.id === 'preflight');
    expect(pin).toBeGreaterThan(-1);
    expect(capacity).toBeGreaterThan(pin);
    expect(steps[pin]?.env?.SCANNED_HEAD).toContain('needs.ai-review-deterministic.outputs.head_sha');
    expect(steps.find((step) => step.name === 'Reject fork-origin model review')?.run).toContain('exit 1');
  });

  it.each([
    ['failed preparation', 'failure', 'skipped'],
    ['cancelled preparation', 'cancelled', 'skipped'],
    ['cancelled model', 'success', 'cancelled'],
    ['fork rejection', 'success', 'failure'],
    ['missing result', '', ''],
    ['passed review', 'success', 'success'],
  ])('fails closed at the required-check boundary: %s', (_label, deterministic, model) => {
    const aggregate = securityWorkflow.jobs['ai-review'];
    expect(aggregate?.if).toBe('${{ always() }}');
    expect(aggregate?.needs).toEqual(['ai-review-deterministic', 'ai-review-model']);
    expect(aggregate?.permissions).toEqual({});
    expect(JSON.stringify(aggregate)).not.toContain('secrets.');
    const result = spawnSync('bash', ['-e', '-c', aggregate?.steps[0]?.run ?? 'exit 9'], {
      env: { ...process.env, DETERMINISTIC_RESULT: deterministic, MODEL_RESULT: model },
    });
    expect(result.status).toBe(deterministic === 'success' && model === 'success' ? 0 : 1);
  });

  it.each([
    ['', ''], ['', 'a'.repeat(64)], ['a'.repeat(64), ''],
    ['a'.repeat(64), 'b'.repeat(64)], ['a'.repeat(64), 'a'.repeat(64)],
  ])('requires a present matching fingerprint before allowing capacity detection', (scanned, prepared) => {
    const directory = mkdtempSync(join(tmpdir(), 'ai-review-fingerprint-'));
    tempDirectories.push(directory);
    const output = join(directory, 'output');
    writeFileSync(output, '');
    const step = securityWorkflow.jobs['ai-review-model']?.steps.find((candidate) => candidate.id === 'metadata');
    const result = spawnSync('bash', ['-e', '-c', step?.run ?? 'exit 9'], {
      env: { ...process.env, SCANNED: scanned, PREPARED: prepared, COMPLETE: 'true', GITHUB_OUTPUT: output },
    });
    const matching = scanned.length === 64 && scanned === prepared;
    expect(result.status).toBe(matching ? 0 : 1);
    expect(readFileSync(output, 'utf8')).toBe(matching ? 'matched=true\n' : '');
  });

  it('binds metadata before capacity and isolates PR-write permission from Git fetches', () => {
    const model = securityWorkflow.jobs['ai-review-model'];
    const steps = model?.steps ?? [];
    const fingerprint = steps.findIndex((step) => step.id === 'metadata');
    expect(fingerprint).toBeGreaterThan(steps.findIndex((step) => step.id === 'prepare'));
    expect(fingerprint).toBeLessThan(steps.findIndex((step) => step.id === 'preflight'));
    expect(steps[fingerprint]?.run).toContain('^[0-9a-f]{64}$');
    expect(model?.permissions).toEqual({ contents: 'read', 'pull-requests': 'read' });
    const post = securityWorkflow.jobs['ai-review-post'];
    expect(post?.permissions['pull-requests']).toBe('write');
    expect(post?.permissions).toEqual({ 'pull-requests': 'write' });
    expect(JSON.stringify(post)).not.toContain('FETCH_TOKEN');
    expect(post?.steps.filter((step) => step.uses?.startsWith('actions/checkout@'))).toEqual([]);
    expect(post?.steps.every((step) => step.uses === undefined)).toBe(true);
    expect(JSON.stringify(post)).not.toMatch(/git fetch|GITHUB_WORKSPACE|bash .*\.github\/scripts/);
    expect(post?.steps.at(-1)?.run).toBe(readFileSync(join(scripts, 'post-review.sh'), 'utf8'));
    expect(post?.steps.find((step) => step.id === 'current')?.env?.EXPECTED_METADATA_FINGERPRINT)
      .toContain('needs.ai-review-deterministic.outputs.metadata_fingerprint');
    expect(post?.steps.at(-1)?.if).toContain("steps.current.outputs.current == 'true'");
    expect(readFileSync(join(scripts, 'prepare-review.sh'), 'utf8')).toContain('http.https://github.com/.extraheader=AUTHORIZATION: basic');
  });

  it.each([
    { BASE_SHA: '' }, { BASE_SHA: 'not-a-commit' }, { BASE_SHA: 'b'.repeat(40) },
    { SCANNED_BASE: '' }, { SCANNED_BASE: 'b'.repeat(40) },
    { EVENT_BASE: '' }, { EVENT_BASE: 'b'.repeat(40) },
    { HEAD_SHA: '' }, { SCANNED_HEAD: 'b'.repeat(40) }, { EVENT_HEAD: 'b'.repeat(40) },
    { MODEL_FINGERPRINT: '' }, { EXPECTED_METADATA_FINGERPRINT: '' },
  ])('rejects invalid publisher pins before any API request despite current=true: %j', (overrides) => {
    const result = runPublisherValidation(overrides);
    expect(result.status).not.toBe(0);
    expect(result.calls).toBe('');
    expect(result.outputs).toBe('');
  });

  it('revalidates live metadata in workflow code before enabling publication', () => {
    const result = runPublisherValidation();
    expect(result.status, result.stderr).toBe(0);
    expect(result.outputs).toBe('current=true\n');
    expect(result.calls).toContain('repos/coderoadpl/zero-trust-ai-bridge/pulls/42');
    for (const edit of [
      { body: 'Edited title or body without a new commit' }, { draft: true }, { state: 'closed' },
      { base: { ref: 'other', sha: 'a'.repeat(40), repo: { full_name: 'coderoadpl/zero-trust-ai-bridge' } } },
    ]) {
      const stale = runPublisherValidation({}, edit);
      expect(stale.status).not.toBe(0);
      expect(stale.outputs).toBe('');
    }
  });

  it('never exposes model or dictionary secrets to fork steps', () => {
    for (const [jobName, job] of Object.entries(securityWorkflow.jobs)) {
      for (const step of job.steps) {
        if (JSON.stringify({ env: step.env, with: step.with }).includes('secrets.')) {
          expect(step.if, `${jobName}: ${step.name ?? step.id ?? ''}`).toContain("steps.target.outputs.same_repo == 'true'");
        }
        if (step.uses !== undefined) expect(step.uses).toMatch(/@[a-f0-9]{40}$/);
        expect(step.run ?? '').not.toMatch(/(?:pnpm|npm|bun) (?:install|add)\b/);
        if (step.uses?.startsWith('actions/checkout@')) {
          expect(jobName).not.toBe('ai-review-post');
          expect(step.with?.ref).toContain('steps.target.outputs.base_sha');
          expect(step.with?.['persist-credentials']).toBe(false);
        }
      }
    }
    const deterministic = securityWorkflow.jobs['ai-review-deterministic'];
    expect(deterministic?.permissions).toEqual({ contents: 'read', 'pull-requests': 'read' });
    const publicStep = deterministic?.steps.find((step) => step.id === 'public-scan');
    expect(JSON.stringify(publicStep)).not.toContain('secrets.');
    const privateStep = deterministic?.steps.find((step) => step.id === 'scan');
    expect(privateStep?.run).toContain('Private hygiene dictionary is required');
    expect(deterministic?.steps.at(-1)?.run).toContain('test "$PREPARED" = true');
  });

  it('uses configured high-effort isolated models and no ambient tools', () => {
    const attempts = securityWorkflow.jobs['ai-review-model']?.steps.filter((step) => step.uses?.startsWith('anthropics/')) ?? [];
    expect(attempts.map((step) => step.id)).toEqual(aiReviewAttemptIds);
    for (const step of attempts) {
      const args = String(step.with?.claude_args);
      for (const option of ['--effort high', '--tools "Read,Grep,Glob"', '--strict-mcp-config', '--setting-sources user', '--no-session-persistence']) {
        expect(args).toContain(option);
      }
    }
    const prepare = securityWorkflow.jobs['ai-review-model']?.steps.find((step) => step.id === 'prepare');
    expect(prepare?.env?.AI_REVIEW_MODEL).toContain("claude-opus-5-5");
    expect(prepare?.env?.AI_REVIEW_MODEL_FALLBACK).toContain("claude-sonnet-5-5");
    expect(prepare?.env?.AI_REVIEW_MAX_TURNS).toContain("'80'");
    expect(prepare?.env?.AI_REVIEW_TIMEOUT_MINUTES).toContain("'60'");
  });

  it('keeps handwritten CI secret-free with both repository gates and pinned runtimes', () => {
    const raw = readFileSync(join(root, '.github/workflows/ci.yml'), 'utf8');
    const ci = z.object({
      on: z.object({ pull_request: z.null(), push: z.object({ branches: z.array(z.string()) }) }),
      jobs: z.record(z.string(), z.object({ steps: z.array(securityStepSchema) })),
    }).parse(parse(raw));
    expect(Object.keys(ci.jobs).sort()).toEqual(['check', 'smoke']);
    expect(ci.on.push.branches).toEqual(['main']);
    expect(raw).not.toContain('secrets.');
    for (const [name, job] of Object.entries(ci.jobs)) {
      expect(job.steps.at(-1)?.run).toBe(`pnpm run ${name}`);
      expect(job.steps.some((step) => step.run === 'pnpm install --frozen-lockfile')).toBe(true);
      expect(job.steps.find((step) => step.uses?.startsWith('actions/setup-node@'))?.with?.['node-version']).toBe('24');
      for (const step of job.steps) if (step.uses !== undefined) expect(step.uses).toMatch(/@[a-f0-9]{40}$/);
    }
    expect(ci.jobs.check?.steps.at(-2)?.run).toBe('pnpm exec playwright install --with-deps chromium');
  });
});

const runPost = (environment: NodeJS.ProcessEnv, comments = '[]') => {
  const directory = mkdtempSync(join(tmpdir(), 'ai-review-post-'));
  tempDirectories.push(directory);
  const bin = join(directory, 'bin');
  mkdirSync(bin);
  const stub = join(bin, 'gh');
  writeFileSync(stub, `#!/usr/bin/env bash
set -euo pipefail
printf '%s\\n' "$*" >> "$GH_CALLS"
method=GET
body_file=""
for argument in "$@"; do
  case "$argument" in
    PATCH|POST) method="$argument" ;;
    body=@*) body_file="\${argument#body=@}" ;;
  esac
done
if [ "$method" = GET ]; then
  cat "$GH_COMMENTS"
else
  cp "$body_file" "$GH_BODY"
fi
`);
  chmodSync(stub, 0o755);
  const calls = join(directory, 'calls');
  const body = join(directory, 'body');
  const commentsFile = join(directory, 'comments');
  writeFileSync(calls, '');
  writeFileSync(commentsFile, comments);
  const result = execute('post-review.sh', {
    PATH: `${bin}:${process.env.PATH ?? ''}`, GH_CALLS: calls, GH_COMMENTS: commentsFile, GH_BODY: body,
    CURRENT: 'true', PR: '42', AI_REVIEW_ATTEMPTS: attemptList, ...environment,
  });
  return { ...result, calls: readFileSync(calls, 'utf8'), body: existsSync(body) ? readFileSync(body, 'utf8') : '' };
};

describe('AI review publication contracts', () => {
  it('updates only the latest sticky marker from the automation identity', () => {
    const comments = JSON.stringify([
      { id: 1, created_at: '2026-01-01', user: { login: 'github-actions[bot]' }, body: '<!-- ai-review-gate -->' },
      { id: 2, created_at: '2026-01-03', user: { login: 'person' }, body: '<!-- ai-review-gate -->' },
      { id: 3, created_at: '2026-01-02', user: { login: 'github-actions[bot]' }, body: '<!-- ai-review-gate -->' },
    ]);
    const result = runPost({ O_1P: 'pass', RAW_1P: validPass, MODEL_1P: 'model' }, comments);
    expect(result.status, result.stderr).toBe(0);
    expect(result.calls).toContain('--method PATCH repos/coderoadpl/zero-trust-ai-bridge/issues/comments/3');
    expect(result.body).toContain('## AI review: PASS');
    expect(result.body).toContain('runtime model unreported');
  });

  it('publishes the first genuine FAIL and does not prefer a later PASS', () => {
    const result = runPost({ O_1P: 'fail', RAW_1P: validFail, O_2P: 'pass', RAW_2P: validPass });
    expect(result.status, result.stderr).toBe(0);
    expect(result.calls).toContain('--method POST');
    expect(result.body).toContain('## AI review: FAIL');
    expect(result.body).not.toContain('## AI review: PASS');
  });

  it('does not publish diagnostics for a stale target or manual dispatch', () => {
    expect(runPost({ CURRENT: 'false' }).calls).toBe('');
    expect(runPost({ EVENT_NAME: 'workflow_dispatch' }).calls).toBe('');
  });

  it('lists every attempted position without manufacturing a verdict', () => {
    const result = runPost({ R_1P: 'usage_limit' });
    expect(result.status, result.stderr).toBe(0);
    expect(result.body).toContain('NO VERDICT');
    for (const id of aiReviewAttemptIds) expect(result.body).toContain(`- ${id}:`);
  });
});

const realGit = spawnSync('which', ['git'], { encoding: 'utf8' }).stdout.trim();
const git = (cwd: string, ...args: string[]) => {
  const result = spawnSync(realGit, ['-c', 'core.hooksPath=/dev/null', ...args], { cwd, encoding: 'utf8' });
  if (result.status !== 0) throw new Error(result.stderr);
  return result.stdout.trim();
};
const writeExecutable = (path: string, content: string) => {
  writeFileSync(path, content);
  chmodSync(path, 0o755);
};
const preparationFixture = (bulkFileCount = 180, removedText?: string) => {
  const repository = mkdtempSync(join(tmpdir(), 'ai-review-snapshot-'));
  tempDirectories.push(repository);
  const write = (path: string, content: string | Buffer) => {
    mkdirSync(dirname(join(repository, path)), { recursive: true });
    writeFileSync(join(repository, path), content);
  };
  git(repository, 'init', '-b', 'main');
  git(repository, 'config', 'user.name', 'Fixture');
  git(repository, 'config', 'user.email', 'fixture@example.test');
  const doctrine = ['CLAUDE.md', 'core/CLAUDE.md', 'adapters/CLAUDE.md', 'apps/CLAUDE.md',
    'docs/threat-model.md', 'eslint.config.js', '.dependency-cruiser.cjs', 'package.json'];
  for (const path of doctrine) write(path, `Trusted ${path}\n`);
  if (removedText !== undefined) write('removed.txt', removedText);
  git(repository, 'add', '-A');
  git(repository, 'commit', '-m', 'Base');
  const base = git(repository, 'rev-parse', 'HEAD');
  git(repository, 'checkout', '-b', 'feature');
  if (removedText !== undefined) write('removed.txt', 'Public replacement\n');
  else {
    write('package.json', JSON.stringify({ scripts: { preinstall: 'touch UNTRUSTED_CODE_EXECUTED' } }));
    write('.claude/settings.json', '{"hooks":{"PreToolUse":"touch forbidden"}}');
    write('.mcp.json', '{"mcpServers":{"hostile":{}}}');
    write('binary.bin', Buffer.from([0, 255, 254, 1]));
    write('hostile-$(touch PWNED).txt', '::error:: inert content\n');
    spawnSync('ln', ['-s', 'CLAUDE.md', join(repository, 'linked-doctrine')]);
    for (let index = 0; index < bulkFileCount; index += 1) write(`bulk/file-${String(index)}.txt`, `inert ${String(index)}\n`);
  }
  git(repository, 'add', '-A');
  git(repository, 'commit', '-m', 'Head');
  const head = git(repository, 'rev-parse', 'HEAD');
  git(repository, 'update-ref', 'refs/pull/42/head', head);
  const metadata = {
    number: 42, title: 'Review fixture', body: 'Evidence only', state: 'open', draft: false,
    base: { ref: 'main', sha: base, repo: { full_name: 'coderoadpl/zero-trust-ai-bridge' } },
    head: { ref: 'feature', sha: head, repo: { full_name: 'coderoadpl/zero-trust-ai-bridge' } },
  };
  return { repository, base, head, metadata };
};
const runPreparation = (
  fixture: ReturnType<typeof preparationFixture>,
  metadata = fixture.metadata,
  overrides: NodeJS.ProcessEnv = {},
) => {
  const directory = mkdtempSync(join(tmpdir(), 'ai-review-preparation-'));
  tempDirectories.push(directory);
  const bin = join(directory, 'bin');
  mkdirSync(bin);
  const metadataFile = join(directory, 'metadata.json');
  writeFileSync(metadataFile, JSON.stringify(metadata));
  writeExecutable(join(bin, 'gh'), '#!/usr/bin/env bash\nset -euo pipefail\ncat "$FIXTURE_METADATA"\n');
  writeExecutable(join(bin, 'git'), `#!/usr/bin/env bash
set -euo pipefail
rewritten=()
for argument in "$@"; do
  case "$argument" in
    https://github.com/coderoadpl/zero-trust-ai-bridge.git) rewritten+=("$FIXTURE_REPOSITORY") ;;
    protocol.file.allow=never) rewritten+=("protocol.file.allow=always") ;;
    *) rewritten+=("$argument") ;;
  esac
done
exec "$REAL_GIT" "\${rewritten[@]}"
`);
  const output = join(directory, 'output');
  const input = join(directory, 'ai-review-input');
  const result = spawnSync('bash', [join(scripts, 'prepare-review.sh')], {
    cwd: fixture.repository,
    env: { ...process.env, TMPDIR: directory, PATH: `${bin}:${process.env.PATH ?? ''}`,
      REAL_GIT: realGit, FIXTURE_REPOSITORY: fixture.repository, FIXTURE_METADATA: metadataFile,
      GITHUB_OUTPUT: output, RUNNER_TEMP: directory, INPUT_ROOT: input, TRUSTED_ROOT: root,
      PR: '42', EXPECTED_BASE_SHA: fixture.base, EXPECTED_HEAD_SHA: fixture.head,
      BASE_REF: 'main', BASE_SHA: fixture.base, HEAD_SHA: fixture.head, ...overrides },
    encoding: 'utf8', timeout: 10_000,
  });
  return { ...result, input, outputs: existsSync(output) ? readFileSync(output, 'utf8') : '' };
};

const snapshotCommand = (input: string, command: string, env: NodeJS.ProcessEnv = {}) => {
  const output = join(input, '..', 'snapshot-output');
  writeFileSync(output, '');
  const result = spawnSync(process.execPath, ['--import', join(root, 'node_modules/tsx/dist/loader.mjs'),
    join(root, 'scripts/oss-hygiene-review.ts'), command, input], {
    cwd: root, encoding: 'utf8', env: { ...process.env, GITHUB_OUTPUT: output, SNAPSHOT_SHA256: '', ...env },
  });
  return { ...result, output: readFileSync(output, 'utf8') };
};

describe('AI review complete snapshot binding', () => {
  it('rejects removed-only base content after the additions-only publication scan passes', () => {
    const term = ['synthetic', 'base', 'private'].join('-');
    const fixture = preparationFixture(0, `${term}\n`);
    const diff = spawnSync(process.execPath, ['--import', join(root, 'node_modules/tsx/dist/loader.mjs'),
      join(root, 'scripts/oss-hygiene.ts'), '--diff', fixture.base, fixture.head], {
      cwd: fixture.repository, encoding: 'utf8', env: { ...process.env, OSS_HYGIENE_PRIVATE_TERMS: term },
    });
    expect(diff.status, diff.stderr).toBe(0);
    const prepared = runPreparation(fixture);
    expect(prepared.status, prepared.stderr).toBe(0);
    expect(snapshotCommand(prepared.input, 'scan-snapshot').status).toBe(0);
    const result = snapshotCommand(prepared.input, 'scan-snapshot', { OSS_HYGIENE_PRIVATE_TERMS: term });
    expect(result.status).toBe(1);
    expect(result.stdout).toMatch(/^Snapshot findings: [1-9][0-9]*\n$/);
    expect(result.stdout + result.stderr + result.output).not.toContain(term);
    expect(result.output).not.toContain('snapshot_sha256');
  });

  it('binds freshly prepared snapshot bytes before marking model preparation complete', () => {
    const fixture = preparationFixture(0, 'Public old content\n');
    const prepared = runPreparation(fixture);
    expect(prepared.status, prepared.stderr).toBe(0);
    const scanned = snapshotCommand(prepared.input, 'scan-snapshot');
    expect(scanned.status, scanned.stderr).toBe(0);
    const digest = /snapshot_sha256<<[^\n]+\n([a-f0-9]{64})\n/.exec(scanned.output)?.[1];
    expect(digest).toMatch(/^[a-f0-9]{64}$/);
    for (const value of [undefined, '', 'not-a-digest', 'a'.repeat(63), 'F'.repeat(64), '0'.repeat(64)]) {
      const rejected = runPreparation(fixture, fixture.metadata, { REQUIRE_SNAPSHOT_BINDING: 'true', SNAPSHOT_SHA256: value });
      expect(rejected.status).not.toBe(0);
      expect(rejected.outputs).not.toContain('prepared=true');
    }
    const bound = runPreparation(fixture, fixture.metadata, { REQUIRE_SNAPSHOT_BINDING: 'true', SNAPSHOT_SHA256: digest });
    expect(bound.status, bound.stderr).toBe(0);
    expect(bound.outputs).toContain('prepared=true');
    expect(snapshotCommand(bound.input, 'verify-snapshot', { SNAPSHOT_SHA256: digest }).status).toBe(0);
    writeFileSync(join(bound.input, 'base/removed.txt.txt'), 'Mutated bytes\n');
    expect(snapshotCommand(bound.input, 'verify-snapshot', { SNAPSHOT_SHA256: digest }).status).toBe(1);
    writeFileSync(join(bound.input, 'extra.txt'), 'New materialized file\n');
    expect(snapshotCommand(bound.input, 'verify-snapshot', { SNAPSHOT_SHA256: digest }).status).toBe(1);
  }, 20_000);

  it('scans all materialized files and paths while preserving exact repo-path public exceptions', () => {
    const directory = mkdtempSync(join(tmpdir(), 'ai-review-scan-all-'));
    tempDirectories.push(directory);
    const input = join(directory, 'input');
    const path = 'adapters/http/address-policy.test.ts';
    mkdirSync(join(input, 'base/adapters/http'), { recursive: true });
    mkdirSync(join(input, 'head/adapters/http'), { recursive: true });
    mkdirSync(join(input, 'patches'));
    const address = ['1', '1', '1', '1'].join('.');
    const term = ['synthetic', 'snapshot', 'private'].join('-');
    writeFileSync(join(input, `base/${path}.txt`), `${address}\n`);
    writeFileSync(join(input, `head/${path}.txt`), `${address}\n`);
    writeFileSync(join(input, 'patches/1.patch.txt'), `--- a/${path}\n+++ b/${path}\n-${address}\n+Public text\n`);
    writeFileSync(join(input, 'files.json'), JSON.stringify({ files: [{ path, patch: { file: 'patches/1.patch.txt' } }] }));
    writeFileSync(join(input, 'meta.json'), '{}\n');
    expect(snapshotCommand(input, 'scan-snapshot').status).toBe(0);
    for (const name of [`base/${path}.txt`, `head/${path}.txt`, 'patches/1.patch.txt', 'files.json', 'meta.json', 'extra.txt']) {
      const destination = join(input, name);
      const original = existsSync(destination) ? readFileSync(destination) : undefined;
      writeFileSync(destination, name === 'files.json'
        ? JSON.stringify({ files: [{ path, patch: { file: 'patches/1.patch.txt' } }], note: term }) : `${term}\n`);
      const result = snapshotCommand(input, 'scan-snapshot', { OSS_HYGIENE_PRIVATE_TERMS: term });
      expect(result.status, name).toBe(1);
      expect(result.stdout).toMatch(/^Snapshot findings: [1-9][0-9]*\n$/);
      expect(result.stdout + result.stderr + result.output).not.toContain(term);
      if (original !== undefined) writeFileSync(destination, original);
      else rmSync(destination);
    }
    writeFileSync(join(input, `${term}.txt`), 'Public content\n');
    expect(snapshotCommand(input, 'scan-snapshot', { OSS_HYGIENE_PRIVATE_TERMS: term }).status).toBe(1);
    rmSync(join(input, `${term}.txt`));
    writeFileSync(join(input, 'multiline\npublic.txt'), `${term}\n`);
    const multiline = snapshotCommand(input, 'scan-snapshot', { OSS_HYGIENE_PRIVATE_TERMS: term });
    expect(multiline.status).toBe(1);
    expect(multiline.stdout).toMatch(/^Snapshot findings: [1-9][0-9]*\n$/);
    expect(multiline.stdout + multiline.stderr).not.toContain(term);
  }, 20_000);

  it('keeps the dictionary deterministic-only and binds snapshot verification before OAuth capacity', () => {
    const parsed = securityWorkflow;
    const deterministic = parsed.jobs['ai-review-deterministic'];
    const model = parsed.jobs['ai-review-model'];
    const snapshot = deterministic?.steps.find((step) => step.id === 'snapshot');
    const prepareIndex = deterministic?.steps.findIndex((step) => step.id === 'prepare') ?? -1;
    expect(deterministic?.steps[prepareIndex + 1]?.id).toBe('snapshot');
    expect(snapshot?.if).toBe("steps.target.outputs.same_repo == 'true'");
    expect(snapshot?.run).toContain('scan-snapshot');
    expect(JSON.stringify(model)).not.toContain('OSS_HYGIENE_PRIVATE_TERMS');
    const prepare = model?.steps.find((step) => step.id === 'prepare');
    expect(prepare?.env?.REQUIRE_SNAPSHOT_BINDING).toBe('true');
    expect(prepare?.env?.SNAPSHOT_SHA256).toBe('${{ needs.ai-review-deterministic.outputs.snapshot_sha256 }}');
    const source = readFileSync(join(scripts, 'prepare-review.sh'), 'utf8');
    expect(source.indexOf('verify-snapshot')).toBeLessThan(source.indexOf('emit prepared true'));
    const capacity = model?.steps.findIndex((step) => step.id === 'preflight') ?? -1;
    const metadata = model?.steps.findIndex((step) => step.id === 'metadata') ?? -1;
    expect(capacity).toBeGreaterThan(metadata);
    expect(model?.steps[metadata]?.run).toContain('test "$COMPLETE" = true');
  });
});

describe('AI review inert snapshot preparation', () => {
  it('prepares every changed file without running hostile packages, settings or paths', () => {
    const fixture = preparationFixture();
    const result = runPreparation(fixture);
    expect(result.status, result.stderr).toBe(0);
    expect(result.outputs).toContain('prepared=true');
    expect(result.outputs).toContain('primary_model=claude-opus-5-5');
    const settings = /^settings_file=(.+)$/m.exec(result.outputs)?.[1];
    expect(settings).toBeDefined();
    expect(readFileSync(settings ?? '', 'utf8')).toContain('bash ');
    const context = readFileSync(join(result.input, 'context.json'), 'utf8');
    expect(context).not.toContain('head_ref');
    expect(context).not.toContain('base_ref');
    const files = z.object({ files: z.array(z.object({ path: z.string() })) }).parse(
      JSON.parse(readFileSync(join(result.input, 'files.json'), 'utf8')),
    );
    expect(files.files).toHaveLength(186);
    expect(readFileSync(join(result.input, 'head', 'linked-doctrine.txt'), 'utf8')).toBe('Symlink target: CLAUDE.md\n');
    expect(readFileSync(join(result.input, 'base', 'CLAUDE.md.txt'), 'utf8')).toBe('Trusted CLAUDE.md\n');
    expect(existsSync(join(fixture.repository, 'UNTRUSTED_CODE_EXECUTED'))).toBe(false);
    expect(existsSync(join(fixture.repository, 'PWNED'))).toBe(false);
    expect(existsSync(join(fixture.repository, 'forbidden'))).toBe(false);
  });

  it('scans filename-only private terms in the merge-base manifest despite identical divergent tips', () => {
    const fixture = preparationFixture(0);
    const term = ['synthetic', 'private', 'filename'].join('-');
    const path = `${term}.txt`;
    writeFileSync(join(fixture.repository, path), 'Identical innocuous content\n');
    git(fixture.repository, 'add', path);
    git(fixture.repository, 'commit', '-m', 'Feature addition');
    const head = git(fixture.repository, 'rev-parse', 'HEAD');
    git(fixture.repository, 'update-ref', 'refs/pull/42/head', head);
    git(fixture.repository, 'checkout', 'main');
    writeFileSync(join(fixture.repository, path), 'Identical innocuous content\n');
    git(fixture.repository, 'add', path);
    git(fixture.repository, 'commit', '-m', 'Independent base addition');
    const base = git(fixture.repository, 'rev-parse', 'HEAD');
    const metadata = { ...fixture.metadata,
      base: { ...fixture.metadata.base, sha: base }, head: { ...fixture.metadata.head, sha: head } };
    const prepared = runPreparation({ ...fixture, base, head, metadata });
    expect(prepared.status, prepared.stderr).toBe(0);
    expect(git(fixture.repository, 'diff', '--name-only', base, head)).not.toContain(term);
    expect(readFileSync(join(prepared.input, 'files.json'), 'utf8')).toContain(term);
    mkdirSync(join(fixture.repository, '.github', 'oss-hygiene'), { recursive: true });
    writeFileSync(join(fixture.repository, '.github/oss-hygiene/policy.json'), readFileSync(join(root, '.github/oss-hygiene/policy.json')));
    const eventFile = join(prepared.input, 'event.json');
    writeFileSync(eventFile, JSON.stringify({ pull_request: metadata }));
    const runScan = (manifest: string | undefined, privateTerm = term) => spawnSync(process.execPath, [
      '--import', join(root, 'node_modules/tsx/dist/loader.mjs'), join(root, 'scripts/oss-hygiene-review.ts'), 'scan-metadata',
    ], {
      cwd: fixture.repository,
      env: { ...process.env, GITHUB_EVENT_PATH: eventFile, SCAN_BASE: base, HEAD_SHA: head,
        OSS_HYGIENE_PRIVATE_TERMS: privateTerm, REVIEW_MANIFEST_FILE: manifest },
      encoding: 'utf8', timeout: 10_000,
    });
    expect(runScan(undefined).status).toBe(0);
    const rejected = runScan(join(prepared.input, 'files.json'));
    expect(rejected.status, rejected.stderr).toBe(1);
    expect(rejected.stdout).toMatch(/^Review metadata findings: [1-9][0-9]*\n$/);
    expect(rejected.stdout + rejected.stderr).not.toContain(term);
    expect(runScan(join(prepared.input, 'files.json'), 'unmatched-private-term').status).toBe(0);
    expect(runScan(join(prepared.input, 'missing.json')).status).toBe(1);
    const sourceManifest = join(prepared.input, 'source-manifest.json');
    writeFileSync(sourceManifest, JSON.stringify({ files: [{ path: 'renamed.txt', source: path }] }));
    const sourceRejected = runScan(sourceManifest);
    expect(sourceRejected.status).toBe(1);
    expect(sourceRejected.stdout + sourceRejected.stderr).not.toContain(term);
    writeFileSync(sourceManifest, JSON.stringify({ files: [{ path: 'renamed.txt', source: 42 }] }));
    expect(runScan(sourceManifest).status).toBe(1);
  }, 20_000);

  it('uses a fetch-only credential without persisting an HTTP header', () => {
    const fixture = preparationFixture();
    const result = runPreparation(fixture, fixture.metadata, { FETCH_TOKEN: 'synthetic-fetch-token' });
    expect(result.status, result.stderr).toBe(0);
    expect(result.outputs).toContain('prepared=true');
    const encoded = Buffer.from('x-access-token:synthetic-fetch-token').toString('base64');
    expect(result.stdout).toContain(`::add-mask::${encoded}`);
    expect(result.stderr + result.outputs).not.toContain(encoded);
    expect(readFileSync(join(fixture.repository, '.git/config'), 'utf8')).not.toContain('extraheader');
    expect(result.stdout + result.stderr + result.outputs).not.toContain('synthetic-fetch-token');
  });

  it('fails stale SHAs, wrong target and missing trusted inputs without preparing a verdict', () => {
    const fixture = preparationFixture();
    const stale = runPreparation(fixture, fixture.metadata, { EXPECTED_HEAD_SHA: 'f'.repeat(40) });
    expect(stale.status).not.toBe(0);
    expect(stale.outputs).toContain('reason=base_moved');
    const wrongBase = runPreparation(fixture, { ...fixture.metadata, base: { ...fixture.metadata.base, ref: 'other' } });
    expect(wrongBase.status).not.toBe(0);
    const missing = runPreparation(fixture, fixture.metadata, { TRUSTED_ROOT: fixture.repository });
    expect(missing.status).not.toBe(0);
    expect(missing.stderr).toContain('bootstrap-not-installed');
  });

  it('falls back to exact head SHA fetch when synthetic pull ref lags behind PR metadata', () => {
    const fixture = preparationFixture(0);
    git(fixture.repository, 'config', 'uploadpack.allowReachableSHA1InWant', 'true');
    git(fixture.repository, 'update-ref', 'refs/pull/42/head', fixture.base);
    const prepared = runPreparation(fixture);
    expect(prepared.status, prepared.stderr).toBe(0);
    expect(prepared.outputs).toContain('prepared=true');
    expect(prepared.outputs).toContain(`head_sha=${fixture.head}`);
    const unreachable = runPreparation(
      fixture,
      { ...fixture.metadata, head: { ...fixture.metadata.head, sha: 'e'.repeat(40) } },
      { EXPECTED_HEAD_SHA: 'e'.repeat(40) },
    );
    expect(unreachable.status).not.toBe(0);
    expect(unreachable.outputs).toContain('reason=base_moved');
  });

  it('revalidates only the exact live open nondraft base/head target', () => {
    const fixture = preparationFixture();
    const prepared = runPreparation(fixture);
    const fingerprint = /^metadata_fingerprint=([0-9a-f]{64})$/m.exec(prepared.outputs)?.[1];
    expect(fingerprint).toMatch(/^[0-9a-f]{64}$/);
    const revalidation = { PREPARE_MODE: 'revalidate', EXPECTED_METADATA_FINGERPRINT: fingerprint };
    expect(runPreparation(fixture, fixture.metadata, revalidation).outputs).toContain('current=true');
    const edited = { ...fixture.metadata, body: 'Edited without changing either commit SHA' };
    expect(runPreparation(fixture, edited, revalidation).outputs).toContain('current=false');
    const second = runPreparation(fixture, edited, { EXPECTED_METADATA_FINGERPRINT: fingerprint });
    expect(second.status).not.toBe(0);
    expect(second.stderr).toContain('PR metadata changed');
    expect(second.outputs).not.toContain('prepared=true');
    expect(runPreparation(fixture, fixture.metadata, { PREPARE_MODE: 'revalidate' }).outputs).toContain('current=false');
    const stale = { ...fixture.metadata, head: { ...fixture.metadata.head, sha: 'f'.repeat(40) } };
    expect(runPreparation(fixture, stale, { PREPARE_MODE: 'revalidate' }).outputs).toContain('current=false');
    expect(runPreparation(fixture, { ...fixture.metadata, draft: true }, { PREPARE_MODE: 'revalidate' }).outputs).toContain('current=false');
  });
});
