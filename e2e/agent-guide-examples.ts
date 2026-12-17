import type { CliSurface } from '../apps/cli/src/cli.js';

const EXAMPLE_INFO_STRING = 'sh ztab-example';

interface GuideCapture {
  name: string;
  path: readonly string[];
}

export interface GuideExample {
  location: string;
  script: string;
  command: string;
  captures: readonly GuideCapture[];
  expectExit: number;
  credential: GuideCredential;
}

export type GuideCredential = 'google' | 'secrets' | 'device';

interface FencedBlock {
  line: number;
  info: string;
  body: readonly string[];
  ownerSection: boolean;
  credential: GuideCredential;
}

const ownerSectionHeading = /^## Owner side\b/u;
const secretSectionHeading = /^## Secret calls\b/u;
const releaseSectionHeading = /^## Secret release\b/u;
const sectionHeading = /^## /u;

const fenceOpening = /^\s*(`{3,}|~{3,})(.*)$/u;
const captureAnnotation = /^# capture: ([A-Z][A-Z0-9_]*)=([A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)*)$/u;
const expectExitAnnotation = /^# expect-exit: (\d+)$/u;
const heredocMarker = /<<-?\s*(['"]?)([A-Za-z_][A-Za-z0-9_]*)\1/u;
const variableReference = /\$(?:\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*))/gu;
const forbiddenShellSyntax = /[|;&>`]|\$\(/u;

const closesFence = (trimmed: string, fence: string): boolean =>
  trimmed.length >= fence.length && trimmed === fence.charAt(0).repeat(trimmed.length);

const fail = (location: string, message: string): never => {
  throw new Error(`${location}: ${message}`);
};

const sectionCredential = (heading: string): GuideCredential => {
  if (secretSectionHeading.test(heading)) return 'secrets';
  return releaseSectionHeading.test(heading) ? 'device' : 'google';
};

const fencedBlocks = (markdown: string, file: string): readonly FencedBlock[] => {
  const blocks: FencedBlock[] = [];
  let open: { line: number; fence: string; info: string; body: string[] } | null = null;
  let ownerSection = false;
  let credential: GuideCredential = 'google';
  for (const [index, line] of markdown.split(/\r?\n/u).entries()) {
    if (open === null) {
      if (sectionHeading.test(line)) {
        ownerSection = ownerSectionHeading.test(line);
        credential = sectionCredential(line);
      }
      const match = fenceOpening.exec(line);
      if (match !== null) open = { line: index + 1, fence: match[1] ?? '', info: (match[2] ?? '').trim(), body: [] };
      continue;
    }
    const trimmed = line.trim();
    if (closesFence(trimmed, open.fence)) {
      blocks.push({ line: open.line, info: open.info, body: open.body, ownerSection, credential });
      open = null;
      continue;
    }
    open.body.push(line);
  }
  if (open !== null) fail(`${file}:${String(open.line)}`, 'unclosed fenced block');
  return blocks;
};

const shellWords = (command: string, location: string): readonly string[] => {
  const words: string[] = [];
  let current = '';
  let started = false;
  let quote: '"' | "'" | null = null;
  for (let index = 0; index < command.length; index += 1) {
    const char = command.charAt(index);
    if (quote !== null) {
      if (char === quote) quote = null;
      else if (char === '\\' && quote === '"' && index + 1 < command.length) {
        index += 1;
        current += command.charAt(index);
      } else current += char;
      continue;
    }
    if (char === "'" || char === '"') {
      quote = char;
      started = true;
    } else if (char === '\\' && index + 1 < command.length) {
      index += 1;
      current += command.charAt(index);
      started = true;
    } else if (/\s/u.test(char)) {
      if (started) words.push(current);
      current = '';
      started = false;
    } else {
      current += char;
      started = true;
    }
  }
  if (quote !== null) fail(location, 'unterminated quote');
  if (started) words.push(current);
  return words;
};

const unquotedText = (command: string): string => command.replace(/'[^']*'|"(?:\\.|[^"\\])*"/gu, '');

const registeredCommandOf = (words: readonly string[], surface: CliSurface, location: string, ownerSection: boolean): string => {
  if (words[0] !== 'ztab') fail(location, `"${words.join(' ')}" is not a ztab command`);
  if (words.includes('--as-owner') && !ownerSection) fail(location, 'only an owner-side example passes --as-owner');
  let index = 1;
  for (;;) {
    const word = words[index];
    if (word === undefined || !word.startsWith('-')) break;
    const [flag, inlineValue] = word.split('=', 2);
    const option = surface.globalOptions.find((candidate) => candidate.flag === flag);
    if (option === undefined) fail(location, `"${word}" is not a global ztab option`);
    index += option?.takesValue === true && inlineValue === undefined ? 2 : 1;
  }
  const rest = words.slice(index);
  for (let length = rest.length; length > 0; length -= 1) {
    const candidate = rest.slice(0, length).join(' ');
    if (surface.commands.includes(candidate)) return candidate;
  }
  return fail(location, `"ztab ${rest.join(' ')}" is not a registered ztab command`);
};

const exampleFrom = (
  block: FencedBlock,
  file: string,
  surface: CliSurface,
  captured: Set<string>,
): GuideExample => {
  const location = `${file}:${String(block.line)}`;
  if (block.info !== EXAMPLE_INFO_STRING) fail(location, `fenced block info string must be "${EXAMPLE_INFO_STRING}", got "${block.info}"`);
  const captures: GuideCapture[] = [];
  const expectExits: number[] = [];
  const commands: string[] = [];
  const scriptLines: string[] = [];
  let pending: string[] = [];
  let heredocEnd: string | null = null;
  for (const line of block.body) {
    if (heredocEnd !== null) {
      scriptLines.push(line);
      if (line === heredocEnd) heredocEnd = null;
      continue;
    }
    const trimmed = line.trim();
    if (pending.length === 0 && trimmed === '') continue;
    if (pending.length === 0 && trimmed.startsWith('#')) {
      const capture = captureAnnotation.exec(trimmed);
      const expectExit = expectExitAnnotation.exec(trimmed);
      if (capture !== null) captures.push({ name: capture[1] ?? '', path: (capture[2] ?? '').split('.') });
      else if (expectExit !== null) expectExits.push(Number(expectExit[1]));
      else fail(location, `"${trimmed}" is not a "# capture: NAME=<json path>" or "# expect-exit: <n>" annotation`);
      continue;
    }
    scriptLines.push(line);
    if (trimmed.endsWith('\\')) {
      pending.push(trimmed.slice(0, -1));
      continue;
    }
    const command = [...pending, trimmed].join(' ');
    pending = [];
    commands.push(command);
    const heredoc = heredocMarker.exec(command);
    if (heredoc !== null) heredocEnd = heredoc[2] ?? null;
  }
  if (pending.length > 0) fail(location, 'line continuation without a following line');
  if (heredocEnd !== null) fail(location, `heredoc never closed with ${heredocEnd}`);
  if (expectExits.length !== 1) fail(location, 'every example needs exactly one "# expect-exit: <n>" annotation');
  if (commands.length !== 1) fail(location, `every example runs exactly one ztab command, found ${String(commands.length)}`);
  const command = commands[0] ?? '';
  const [beforeHeredoc = ''] = command.split('<<');
  if (forbiddenShellSyntax.test(unquotedText(beforeHeredoc))) fail(location, 'pipes, chains, redirections and substitutions are not allowed');
  const registered = registeredCommandOf(shellWords(beforeHeredoc, location), surface, location, block.ownerSection);
  for (const match of scriptLines.join('\n').matchAll(variableReference)) {
    const name = match[1] ?? match[2] ?? '';
    if (!captured.has(name)) fail(location, `$${name} is not captured by an earlier example`);
  }
  for (const capture of captures) captured.add(capture.name);
  return {
    location,
    script: scriptLines.join('\n'),
    command: registered,
    captures,
    expectExit: expectExits[0] ?? 0,
    credential: block.credential,
  };
};

export const extractExamples = (markdown: string, file: string, surface: CliSurface): readonly GuideExample[] => {
  const captured = new Set<string>();
  return fencedBlocks(markdown, file).map((block) => exampleFrom(block, file, surface, captured));
};

export const capturedValue = (envelope: unknown, path: readonly string[], location: string): string => {
  let current: unknown = envelope;
  for (const segment of path) {
    if (Array.isArray(current)) current = current[Number(segment)];
    else if (typeof current === 'object' && current !== null) current = Object.entries(current).find(([key]) => key === segment)?.[1];
    else current = undefined;
  }
  if (typeof current === 'string' && current.length > 0) return current;
  if (typeof current === 'number') return String(current);
  return fail(location, `capture path ${path.join('.')} did not resolve to a string or number`);
};
