import { appendFileSync, lstatSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { createHash, randomBytes } from 'node:crypto';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { collectDiff, detectors, parsePolicy, scanLines } from './oss-hygiene.ts';
import type { Change, Patch } from './oss-hygiene.ts';

export const INPUT_BYTE_CAP = 150_000;
export const MAX_PARTS = 8;
export const verdictSchema = {
  type: 'object', additionalProperties: false,
  properties: {
    verdict: { type: 'string', enum: ['pass', 'block'] },
    findings: {
      type: 'array', items: {
        type: 'object', additionalProperties: false,
        properties: { path: { type: 'string' }, line: { type: 'integer', minimum: 1 }, kind: { type: 'string' }, reason: { type: 'string' } },
        required: ['path', 'line', 'kind', 'reason'],
      },
    },
  },
  required: ['verdict', 'findings'],
};

const record = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);
const nonempty = (value: unknown): value is string => typeof value === 'string' && value.trim() !== '';

export function classifyVerdict(raw: string, outcome: string): 'pass' | 'block' | 'infra' {
  try {
    const value: unknown = JSON.parse(raw);
    if (!record(value) || Object.keys(value).sort().join(',') !== 'findings,verdict'
      || !Array.isArray(value.findings) || !['pass', 'block'].includes(String(value.verdict))) return 'infra';
    for (const finding of value.findings) {
      if (!record(finding) || Object.keys(finding).sort().join(',') !== 'kind,line,path,reason'
        || !nonempty(finding.path) || !nonempty(finding.kind) || !nonempty(finding.reason)
        || typeof finding.line !== 'number' || !Number.isSafeInteger(finding.line) || finding.line < 1) return 'infra';
    }
    if (value.verdict === 'block' && value.findings.length > 0) return 'block';
    return value.verdict === 'pass' && value.findings.length === 0 && outcome === 'success' ? 'pass' : 'infra';
  } catch { return 'infra'; }
}

export type ReviewPart = { files: { name: string; content: string }[]; paths: string[] };
const bytes = (value: string) => Buffer.byteLength(value, 'utf8');

function splitPatch(patch: Patch, limit: number): Patch[] {
  const hunks = patch.content.split(/(?=^@@ )/m);
  const pieces: Patch[] = [];
  let content = '';
  let length = 0;
  const flush = () => { if (content) pieces.push({ path: patch.path, content }); content = ''; length = 0; };
  for (const hunk of hunks) {
    const hunkSize = bytes(hunk);
    if (hunkSize <= limit) {
      if (length + hunkSize > limit) flush();
      content += hunk;
      length += hunkSize;
      continue;
    }
    flush();
    for (const line of hunk.split(/(?<=\n)/)) {
      const lineSize = bytes(line);
      if (length + lineSize <= limit) { content += line; length += lineSize; continue; }
      flush();
      if (lineSize <= limit) { content = line; length = lineSize; continue; }
      for (const character of line) {
        const width = bytes(character);
        if (length + width > limit) flush();
        content += character;
        length += width;
      }
    }
  }
  flush();
  return pieces;
}

function indexedPart(part: ReviewPart, index: number, total: number): ReviewPart {
  const listing = part.files.map((file) => `${file.name}\t${String(bytes(file.content))} bytes`).join('\n');
  const content = `Part ${String(index + 1)} of ${String(total)}\nRead every file listed below completely.\n${listing}\n\nPart paths (JSON strings):\n${part.paths.map((path) => JSON.stringify(path)).join('\n')}\n`;
  return { ...part, files: [{ name: 'index.txt', content }, ...part.files] };
}

export function partitionChange(change: Change): ReviewPart[] {
  const emptyPart = (): ReviewPart => ({ files: [{ name: 'transient-additions.patch', content: '\n' }], paths: [] });
  const parts: ReviewPart[] = [{ files: [
    { name: 'commit-messages.txt', content: change.messages + '\n' },
    { name: 'pull-request.txt', content: change.pullRequest + '\n' },
    { name: 'skipped.txt', content: change.skipped.join('\n') + '\n' },
    { name: 'change-paths.txt', content: change.paths.map((path) => JSON.stringify(path)).join('\n') + '\n' },
    ...emptyPart().files,
  ], paths: [] }];
  const size = (part: ReviewPart) => indexedPart(part, parts.length - 1, MAX_PARTS).files.reduce((sum, file) => sum + bytes(file.content), 0);
  if (parts.some((part) => size(part) > INPUT_BYTE_CAP)) throw new Error('Review metadata exceeds the bounded input size.');
  const chunks = [
    ...change.patches.flatMap((patch) => splitPatch(patch, INPUT_BYTE_CAP).map((piece) => ({ ...piece, transient: false }))),
    ...change.transient.flatMap((patch) => splitPatch(patch, INPUT_BYTE_CAP).map((piece) => ({ ...piece, transient: true }))),
  ];
  let sequence = 0;
  while (chunks.length) {
    const chunk = chunks.shift();
    if (chunk === undefined) throw new Error('Missing chunk');
    const part = parts.at(-1);
    if (part === undefined) throw new Error('Missing part');
    const candidate: ReviewPart = { files: part.files.map((file) => ({ ...file })), paths: [...new Set([...part.paths, chunk.path])] };
    const content = `Path: ${JSON.stringify(chunk.path)}\n${chunk.content}`;
    if (chunk.transient) {
      const existing = candidate.files.find((file) => file.name === 'transient-additions.patch');
      if (existing === undefined) throw new Error('Missing transient file');
      existing.content += content;
    } else candidate.files.push({ name: `patches/${String(sequence + 1).padStart(4, '0')}.patch`, content });
    const overflow = size(candidate) - INPUT_BYTE_CAP;
    if (overflow > 0) {
      const room = bytes(chunk.content) - overflow;
      if (room >= 2000) {
        chunks.unshift(...splitPatch(chunk, room).map((piece) => ({ ...piece, transient: chunk.transient })));
        continue;
      }
      if (!part.paths.length && parts.length > 1) throw new Error('Review manifest exceeds the bounded input size.');
      parts.push(emptyPart());
      if (parts.length > MAX_PARTS) throw new Error('OSS hygiene AI input exceeds eight parts; maintainer review is required.');
      chunks.unshift(chunk);
      continue;
    }
    parts[parts.length - 1] = candidate;
    sequence += 1;
  }
  return parts.map((part, index) => indexedPart(part, index, parts.length));
}

export function allPartsPassed(outcomes: readonly string[], expected: number): boolean {
  return Number.isSafeInteger(expected) && expected > 0 && expected <= MAX_PARTS
    && outcomes.length === expected && outcomes.every((outcome) => outcome === 'pass');
}

export function aiDisposition(event: unknown, eventName: string, repository: string, openPr = false): 'evaluate' | 'fork' | 'open-pr' | 'outside-repository' {
  if (!record(event)) throw new Error('Invalid event');
  if (eventName === 'pull_request_target') {
    const pr = event.pull_request;
    if (!record(pr) || !record(pr.head) || !record(pr.head.repo) || !record(pr.base) || !record(pr.base.repo)) throw new Error('Invalid pull request');
    if (pr.head.repo.full_name !== pr.base.repo.full_name) return 'fork';
    return 'evaluate';
  }
  if (repository !== 'coderoadpl/zero-trust-ai-bridge') return 'outside-repository';
  return openPr ? 'open-pr' : 'evaluate';
}

function output(name: string, value: string): void {
  const destination = process.env.GITHUB_OUTPUT;
  if (!destination) throw new Error('GITHUB_OUTPUT is required');
  const delimiter = `HYGIENE_${randomBytes(16).toString('hex')}`;
  appendFileSync(destination, `${name}<<${delimiter}\n${value}\n${delimiter}\n`);
}

function eventInput(): unknown {
  return JSON.parse(readFileSync(process.env.GITHUB_EVENT_PATH ?? '', 'utf8'));
}

type PayloadFile = { name: string; content: Buffer; path: string };

function reviewPolicy() {
  const policy = parsePolicy(JSON.parse(readFileSync(join(process.cwd(), '.github/oss-hygiene/policy.json'), 'utf8')));
  return { ...policy, allowlist: policy.allowlist.filter((entry) => entry.detector !== 'private-term' && entry.detector !== 'credential') };
}

function payloadDigest(files: readonly PayloadFile[]): string {
  const hash = createHash('sha256');
  for (const file of [...files].sort((a, b) => a.name < b.name ? -1 : a.name > b.name ? 1 : 0)) {
    hash.update(file.name).update('\0').update(String(file.content.length)).update('\0').update(file.content);
  }
  return hash.digest('hex');
}

function requireDigest(actual: string, expected: string | undefined): void {
  if (expected === undefined || !/^[0-9a-f]{64}$/.test(expected) || actual !== expected) throw new Error('Invalid payload binding');
}

function partPayloads(parts: readonly ReviewPart[]): PayloadFile[] {
  return parts.flatMap((part, index) => part.files.map((file) => ({
    name: `${String(index + 1).padStart(4, '0')}/${file.name}`,
    content: Buffer.from(file.content), path: file.name,
  })));
}

function scanPayloads(files: readonly PayloadFile[], privateTerms: string): number {
  const policy = reviewPolicy();
  return files.reduce((count, file) => count + scanLines(
    `${file.name}\n${new TextDecoder('utf-8', { fatal: true }).decode(file.content)}`.split('\n').map((text, index) => ({
      path: file.path, line: index + 1, text,
    })), policy, privateTerms,
  ).length, 0);
}

function scanModelInput(): void {
  const parts = partitionChange(changeInput());
  const files = partPayloads(parts);
  const policy = reviewPolicy();
  let count = 0;
  for (const [index, part] of parts.entries()) {
    for (const file of part.files) {
      let path = file.name;
      const lines = file.content.split('\n').map((text, line) => {
        if ((file.name.startsWith('patches/') || file.name === 'transient-additions.patch') && text.startsWith('Path: ')) {
          const parsed: unknown = JSON.parse(text.slice(6));
          if (typeof parsed !== 'string') throw new Error('Invalid patch path');
          path = parsed;
        }
        return { path, line: line + 1, text };
      });
      count += scanLines([
        { path: file.name, line: 0, text: `${String(index + 1)}/${file.name}` }, ...lines,
      ], policy, process.env.OSS_HYGIENE_PRIVATE_TERMS ?? '').length;
    }
  }
  console.log(`Model input findings: ${String(count)}`);
  if (count !== 0) throw new Error('Model input rejected');
  output('model_input_sha256', payloadDigest(files));
}

function snapshotPayloads(directory: string): PayloadFile[] {
  const root = lstatSync(directory);
  if (!root.isDirectory() || root.isSymbolicLink()) throw new Error('Invalid snapshot root');
  const files: PayloadFile[] = [];
  const walk = (prefix: string) => {
    for (const entry of readdirSync(join(directory, prefix), { withFileTypes: true })) {
      const name = prefix ? `${prefix}/${entry.name}` : entry.name;
      if (entry.isDirectory()) walk(name);
      else if (entry.isFile()) files.push({ name, path: name, content: readFileSync(join(directory, name)) });
      else throw new Error('Nonregular snapshot entry');
    }
  };
  walk('');
  if (files.length === 0) throw new Error('Empty snapshot');
  return files;
}

function scanSnapshot(directory: string): void {
  const files = snapshotPayloads(directory);
  const manifest = files.find((file) => file.name === 'files.json');
  if (manifest === undefined) throw new Error('Missing snapshot manifest');
  const parsed: unknown = JSON.parse(manifest.content.toString('utf8'));
  if (!record(parsed) || !Array.isArray(parsed.files)) throw new Error('Invalid snapshot manifest');
  const patchPaths = new Map<string, string>();
  for (const entry of parsed.files) {
    if (!record(entry) || !nonempty(entry.path)) throw new Error('Invalid snapshot path');
    if (record(entry.patch) && typeof entry.patch.file === 'string') patchPaths.set(entry.patch.file, entry.path);
  }
  for (const file of files) {
    file.path = /^(?:base|head)\//.test(file.name)
      ? file.name.replace(/^(?:base|head)\//, '').replace(/\.txt$/, '')
      : patchPaths.get(file.name) ?? file.name;
  }
  const count = scanPayloads(files, process.env.OSS_HYGIENE_PRIVATE_TERMS ?? '');
  console.log(`Snapshot findings: ${String(count)}`);
  if (count !== 0) throw new Error('Snapshot rejected');
  output('snapshot_sha256', payloadDigest(files));
}

function plan(): void {
  const disposition = aiDisposition(eventInput(), process.env.GITHUB_EVENT_NAME ?? '', process.env.GITHUB_REPOSITORY ?? '', process.env.OPEN_PR === 'true');
  output('mode', disposition);
  if (disposition !== 'evaluate') { output('planned', 'true'); return; }
  const parts = partitionChange(changeInput());
  requireDigest(payloadDigest(partPayloads(parts)), process.env.MODEL_INPUT_SHA256);
  output('matrix', JSON.stringify({ part: parts.map((_, index) => index + 1) }));
  output('count', String(parts.length));
  output('planned', 'true');
}

function changeInput(): Change {
  const event = eventInput();
  if (!record(event)) throw new Error('Invalid event');
  const pr = record(event.pull_request) ? event.pull_request : undefined;
  const metadata = pr === undefined ? '' : JSON.stringify({ title: pr.title, body: pr.body ?? '' });
  const policy = parsePolicy(JSON.parse(readFileSync(join(process.cwd(), '.github/oss-hygiene/policy.json'), 'utf8')));
  return collectDiff(process.cwd(), process.env.SCAN_BASE ?? '', process.env.HEAD_SHA ?? '', metadata, policy);
}

export function metadataFindings(paths: readonly string[], refs: readonly string[], privateTerms: string): number {
  const policy = parsePolicy(JSON.parse(readFileSync(join(process.cwd(), '.github/oss-hygiene/policy.json'), 'utf8')));
  return scanLines([...paths, ...refs].flatMap((value) => value.split('\n')).map((text, index) => ({
    path: '<review-metadata>', line: index + 1, text,
  })), policy, privateTerms).length;
}

function scanMetadata(): void {
  const event = eventInput();
  if (!record(event)) throw new Error('Invalid event');
  const pr = record(event.pull_request) ? event.pull_request : undefined;
  const metadata: unknown = process.env.METADATA_FILE
    ? JSON.parse(readFileSync(process.env.METADATA_FILE, 'utf8')) : undefined;
  const refs = [event.ref];
  for (const side of ['base', 'head']) {
    const revision = pr?.[side];
    if (record(revision)) {
      refs.push(revision.ref);
      if (record(revision.repo)) refs.push(revision.repo.full_name);
    }
  }
  if (record(metadata)) for (const key of ['base_ref', 'head_ref', 'base_repo', 'head_repo']) refs.push(metadata[key]);
  const paths = new Set(changeInput().paths);
  if (process.env.REVIEW_MANIFEST_FILE !== undefined) {
    const manifest: unknown = JSON.parse(readFileSync(process.env.REVIEW_MANIFEST_FILE, 'utf8'));
    if (!record(manifest) || !Array.isArray(manifest.files)) throw new Error('Invalid review manifest');
    for (const entry of manifest.files) {
      if (!record(entry) || !nonempty(entry.path) || (entry.source !== null && !nonempty(entry.source))) throw new Error('Invalid review manifest path');
      paths.add(entry.path);
      if (typeof entry.source === 'string') paths.add(entry.source);
    }
  }
  const count = metadataFindings([...paths], refs.filter((value): value is string => typeof value === 'string'), process.env.OSS_HYGIENE_PRIVATE_TERMS ?? '');
  console.log(`Review metadata findings: ${String(count)}`);
  if (count !== 0) throw new Error('Review metadata rejected');
}

function prepare(): void {
  const root = process.cwd();
  if (!process.env.RUNNER_TEMP) throw new Error('RUNNER_TEMP is required');
  const directory = join(process.env.RUNNER_TEMP, 'oss-hygiene-input');
  const change = changeInput();
  const parts = partitionChange(change);
  requireDigest(payloadDigest(partPayloads(parts)), process.env.MODEL_INPUT_SHA256);
  const index = Number(process.env.PART) - 1;
  const part = parts[index];
  if (part === undefined || !Number.isSafeInteger(index) || parts.length !== Number(process.env.PART_COUNT)) throw new Error('Invalid part');
  mkdirSync(join(directory, 'patches'), { recursive: true });
  for (const file of part.files) writeFileSync(join(directory, file.name), file.content);
  writeFileSync(join(process.env.RUNNER_TEMP, 'oss-hygiene-manifest.json'), JSON.stringify(change.paths));
  const hook = join(root, '.github', 'scripts', 'review-tool-policy.sh');
  const settings = join(process.env.RUNNER_TEMP, 'oss-hygiene-settings.json');
  writeFileSync(settings, JSON.stringify({ hooks: { PreToolUse: [{ matcher: '*', hooks: [{ type: 'command', command: `bash ${JSON.stringify(hook)}` }] }] } }));
  output('settings', settings);
  output('prompt', readFileSync(join(root, '.github', 'oss-hygiene', 'PROMPT.txt'), 'utf8'));
  output('prepared', 'true');
  console.log(`Prepared complete input part ${String(index + 1)} of ${String(parts.length)}.`);
}

export function safeVerdictReport(raw: string, manifest: readonly string[]): string {
  const value: unknown = JSON.parse(raw);
  if (!record(value) || !Array.isArray(value.findings)) throw new Error('Invalid verdict report');
  const categories: readonly string[] = [...detectors, 'deployment', 'personal-data', 'private-repository', 'incomplete-input'];
  const escape = (text: string) => text.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;');
  return value.findings.map((finding: unknown) => {
    if (!record(finding)) throw new Error('Invalid finding report');
    const path = typeof finding.path === 'string' && [...manifest, '<commit-messages>', '<pull-request>'].includes(finding.path) ? finding.path : '<unverified-path>';
    const kind = typeof finding.kind === 'string' && categories.includes(finding.kind) ? finding.kind : 'deployment';
    return `${escape(kind)}: ${escape(path)}`;
  }).join('\n');
}

export function executionVerdict(log: string): string {
  try {
    let events: unknown;
    try { events = JSON.parse(log); } catch { events = log.split('\n').filter(Boolean).map((line): unknown => JSON.parse(line)); }
    const terminal: unknown = Array.isArray(events) ? events.at(-1) : events;
    if (record(terminal) && terminal.type === 'result' && terminal.is_error !== true
      && (terminal.subtype === undefined || terminal.subtype === 'success')) return terminal.structured_output === undefined ? '' : JSON.stringify(terminal.structured_output);
  } catch { return ''; }
  return '';
}

function classify(): void {
  let raw = '';
  if (process.env.EXECUTION_FILE) {
    try { raw = executionVerdict(readFileSync(process.env.EXECUTION_FILE, 'utf8')); } catch { raw = ''; }
  }
  const outcome = classifyVerdict(raw, process.env.TRY_OUTCOME ?? '');
  output('outcome', outcome);
  console.log(`OSS hygiene AI outcome: ${outcome}`);
  if (outcome === 'block' && process.env.GITHUB_STEP_SUMMARY) {
    const manifest: unknown = JSON.parse(readFileSync(join(process.env.RUNNER_TEMP ?? '', 'oss-hygiene-manifest.json'), 'utf8'));
    if (!Array.isArray(manifest) || !manifest.every((path: unknown): path is string => typeof path === 'string')) throw new Error('Invalid manifest');
    appendFileSync(process.env.GITHUB_STEP_SUMMARY, `OSS hygiene AI blocked operator-specific content.\n<pre>${safeVerdictReport(raw, manifest)}</pre>\n`);
  }
}

export function main(mode: string | undefined): number {
  try {
    if (mode === 'scan-metadata') scanMetadata();
    else if (mode === 'scan-model-input') scanModelInput();
    else if (mode === 'scan-snapshot') scanSnapshot(process.argv[3] ?? '');
    else if (mode === 'verify-snapshot') requireDigest(payloadDigest(snapshotPayloads(process.argv[3] ?? '')), process.env.SNAPSHOT_SHA256);
    else if (mode === 'plan') plan();
    else if (mode === 'prepare') prepare();
    else if (mode === 'classify') classify();
    else if (mode === 'gate') {
      const outcomes = Array.from({ length: 7 }, (_, index) => process.env[`OUTCOME_${String(index + 1)}`] ?? 'infra');
      const verdict = outcomes.find((outcome) => outcome === 'pass' || outcome === 'block');
      const message = `OSS hygiene AI: ${verdict ?? 'no verdict; missing capacity or invalid result'}`;
      console.log(message);
      if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, `${message}\n`);
      if (verdict !== 'pass') return 1;
      output('verdict', 'pass');
    } else throw new Error('Invalid review command');
    return 0;
  } catch (error) {
    console.error(error instanceof Error && error.message === 'OSS hygiene AI input exceeds eight parts; maintainer review is required.' ? error.message : 'OSS hygiene review preparation or classification failed.');
    return 1;
  }
}

if (process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = main(process.argv[2]);
}
