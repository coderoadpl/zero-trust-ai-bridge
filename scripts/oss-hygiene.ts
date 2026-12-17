import { spawnSync } from 'node:child_process';
import { appendFileSync, readFileSync } from 'node:fs';
import { isIP } from 'node:net';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

export const detectors = [
  'ipv4', 'shared-ipv4', 'ipv6', 'address-host', 'tailnet-host', 'provider-host',
  'secret-reference', 'home-path', 'credential', 'private-term', 'forbidden-path',
  'unscanned-content', 'registry-host',
] as const;
export type Detector = typeof detectors[number];
type Finding = { path: string; line: number; detector: Detector; evidence: string };
export type Policy = {
  binaryExtensions?: string[];
  registryHosts?: string[];
  detectors: Partial<Record<Detector, boolean>>;
  pathRules: { glob: string; message: string }[];
  allowlist: { path: string; detector: Detector; value?: string; pattern?: string; reason: string }[];
};
type TextLine = { path: string; line: number; text: string; lockfile?: boolean; unscanned?: boolean };
export type Patch = { path: string; content: string };
export type Change = {
  lines: TextLine[]; patches: Patch[]; transient: Patch[]; messages: string; pullRequest: string; skipped: string[]; paths: string[];
};

const record = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);
const nonempty = (value: unknown): value is string => typeof value === 'string' && value.trim() !== '';
const detectorName = (value: unknown): value is Detector => detectors.some((name) => name === value);

export function parsePolicy(input: unknown): Policy {
  if (!record(input) || !record(input.detectors) || !Array.isArray(input.pathRules)
    || !Array.isArray(input.allowlist)) throw new Error('Invalid policy');
  const switches: Policy['detectors'] = {};
  for (const [key, value] of Object.entries(input.detectors)) {
    if (!detectorName(key) || typeof value !== 'boolean') throw new Error('Invalid detector switch');
    switches[key] = value;
  }
  const pathRules = input.pathRules.map((item: unknown) => {
    if (!record(item) || !nonempty(item.glob) || !nonempty(item.message)) throw new Error('Invalid path rule');
    return { glob: item.glob, message: item.message };
  });
  const allowlist = input.allowlist.map((item: unknown) => {
    if (!record(item) || !nonempty(item.path) || !detectorName(item.detector) || !nonempty(item.reason)
      || (nonempty(item.value) === nonempty(item.pattern))) throw new Error('Invalid allowlist entry');
    if (item.detector === 'private-term') throw new Error('Private terms cannot be allowlisted');
    const entry: Policy['allowlist'][number] = { path: item.path, detector: item.detector, reason: item.reason };
    if (nonempty(item.value)) entry.value = item.value;
    if (nonempty(item.pattern)) {
      new RegExp(`^(?:${item.pattern})$`, 'u');
      entry.pattern = item.pattern;
    }
    return entry;
  });
  const strings = (value: unknown): string[] => {
    if (value === undefined) return [];
    if (!Array.isArray(value) || !value.every(nonempty)) throw new Error('Invalid policy list');
    return value;
  };
  return { detectors: switches, pathRules, allowlist, binaryExtensions: strings(input.binaryExtensions), registryHosts: strings(input.registryHosts) };
}

export function globMatches(path: string, glob: string): boolean {
  let pattern = '^';
  for (let index = 0; index < glob.length; index += 1) {
    const character = glob[index] ?? '';
    if (character === '*' && glob[index + 1] === '*') {
      index += 1;
      if (glob[index + 1] === '/') { pattern += '(?:.*/)?'; index += 1; }
      else pattern += '.*';
    } else if (character === '*') pattern += '[^/]*';
    else if (character === '?') pattern += '[^/]';
    else pattern += character.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  }
  return new RegExp(`${pattern}$`, 'u').test(path);
}

function ipv4Kind(value: string): 'ipv4' | 'shared-ipv4' | undefined {
  if (isIP(value) !== 4) return undefined;
  const [a = 0, b = 0, c = 0] = value.split('.').map(Number);
  if (a === 100 && b >= 64 && b <= 127) return 'shared-ipv4';
  if (a === 0 || a === 10 || a === 127 || a >= 224
    || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31)
    || (a === 192 && b === 168) || (a === 192 && b === 0 && c === 2)
    || (a === 198 && (b === 18 || b === 19))
    || (a === 198 && b === 51 && c === 100) || (a === 203 && b === 0 && c === 113)) return undefined;
  return 'ipv4';
}

const shapes: readonly [Detector, RegExp][] = [
  ['address-host', /\b(?:[a-z0-9-]+\.)*[a-z0-9-]*(?:\d{1,3}[.-]){3}\d{1,3}(?:\.[a-z0-9-]+)*\.(?:sslip\.io|nip\.io|xip\.io|traefik\.me)\b/gi],
  ['address-host', /\b(?:[a-z0-9-]+\.)*[a-f0-9]{1,4}(?:-[a-f0-9]{0,4}){2,}(?:\.[a-z0-9-]+)*\.(?:sslip\.io|nip\.io|xip\.io|traefik\.me)\b/gi],
  ['tailnet-host', /\b(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+ts\.net\b/gi],
  ['provider-host', /\b(?:vps-[a-f0-9]+\.vps\.ovh\.net|ep-[a-z0-9-]+(?:\.[a-z0-9-]+)+\.neon\.tech|[a-z0-9-]+-[a-z0-9]{6,}-[a-z0-9-]+\.vercel\.app)\b/gi],
  ['secret-reference', /\bop:\/\/(?!<[^>]+>\/)[^\s/"'`<>]+\/[^\s"'`]+/g],
  ['home-path', /(?<![\w/.-])\/(?:Users|home)\/(?!(?:runner|node|app|user|example|vscode|linuxbrew|pwuser|ubuntu|codespace|root|\$\{[^}]+\})(?:\/|$))[^\s/<>"'`]+\//g],
  ['credential', /-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----/g],
  ['credential', /\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,}|sk-ant-[A-Za-z0-9_-]{20,}|sk_(?:live|test)_[A-Za-z0-9]{20,}|(?:AKIA|ASIA)[A-Z0-9]{16}|glpat-[A-Za-z0-9_-]{20,}|AIza[A-Za-z0-9_-]{35}|npm_[A-Za-z0-9]{36,}|sk-proj-[A-Za-z0-9_-]{30,}|xox[baprs]-[A-Za-z0-9-]{20,}|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})\b/g],
];

const indicators: Partial<Record<Detector, readonly string[]>> = {
  'address-host': ['.sslip.io', '.nip.io', '.xip.io', '.traefik.me'],
  'tailnet-host': ['.ts.net'],
  'provider-host': ['.vps.ovh.net', '.neon.tech', '.vercel.app'],
  'secret-reference': ['op://'],
  'home-path': ['/Users/', '/home/'],
  credential: ['PRIVATE KEY', 'ghp_', 'gho_', 'ghu_', 'ghs_', 'ghr_', 'github_pat_', 'sk-ant-', 'sk_live_', 'sk_test_', 'AKIA', 'ASIA', 'glpat-', 'AIza', 'npm_', 'sk-proj-', 'xox', 'eyJ'],
};

const manifests: Record<string, string> = {
  'pnpm-lock.yaml': 'package.json', 'package-lock.json': 'package.json', 'yarn.lock': 'package.json',
  'bun.lock': 'package.json', 'bun.lockb': 'package.json', 'Cargo.lock': 'Cargo.toml', 'poetry.lock': 'pyproject.toml',
};
const lockManifest = (path: string) => {
  const parts = path.split('/');
  const manifest = manifests[parts.pop() ?? ''];
  return manifest === undefined ? undefined : [...parts, manifest].join('/');
};
const locatorProtocols = new Set(['npm', 'workspace', 'file', 'link', 'patch', 'portal', 'catalog', 'http', 'https', 'ssh', 'git']);
const masked = (value: string) => `${value.slice(0, 4)}…`;
const credentialType = (value: string) => {
  if (value.includes('PRIVATE KEY')) return 'private-key';
  if (/^(?:gh[pousr]_|github_pat_)/.test(value)) return 'github-token';
  if (value.startsWith('sk-ant-')) return 'anthropic-token';
  if (/^sk_(?:live|test)_/.test(value)) return 'stripe-token';
  if (/^(?:AKIA|ASIA)/.test(value)) return 'aws-access-key';
  if (value.startsWith('xox')) return 'slack-token';
  if (value.startsWith('eyJ')) return 'jwt';
  if (value.startsWith('glpat-')) return 'gitlab-token';
  if (value.startsWith('AIza')) return 'google-api-key';
  if (value.startsWith('npm_')) return 'npm-token';
  return 'api-token';
};

function privateLineNumbers(text: string, terms: string): Set<number> {
  const patterns = terms.split('\n').filter((line) => line.trim() !== '').join('\n');
  if (!patterns) return new Set();
  const result = spawnSync('grep', ['-a', '-i', '-En', '-e', patterns, '--'], {
    input: text, encoding: 'utf8', env: { ...process.env, LC_ALL: 'C' }, maxBuffer: 64 * 1024 * 1024,
  });
  if (result.error !== undefined || (result.status !== 0 && result.status !== 1)) throw new Error('Invalid private-term expression or unavailable grep');
  return new Set(result.stdout.split('\n').filter(Boolean).map((line) => Number(line.split(':', 1)[0])));
}

export function scanLines(lines: readonly TextLine[], policy: Policy, privateTerms = ''): Finding[] {
  const findings: Finding[] = [];
  const privateMatches = privateTerms ? privateLineNumbers(lines.map((line) => line.text).join('\n'), privateTerms) : new Set<number>();
  const add = (source: TextLine, detector: Detector, value: string) => {
    if (policy.detectors[detector] === false) return;
    if (policy.allowlist.some((entry) => entry.detector === detector && globMatches(source.path, entry.path)
      && (entry.value === value || (entry.pattern !== undefined && new RegExp(`^(?:${entry.pattern})$`, 'u').test(value))))) return;
    const evidence = detector === 'private-term' ? '' : detector === 'credential' ? `${credentialType(value)}:${masked(value)}` : masked(value);
    const finding = { path: source.path, line: source.line, detector, evidence };
    if (!findings.some((item) => item.path === finding.path && item.line === finding.line
      && item.detector === detector && item.evidence === finding.evidence)) findings.push(finding);
  };
  const paths = new Set<string>();
  lines.forEach((source, index) => {
    if (!paths.has(source.path)) {
      paths.add(source.path);
      for (const rule of policy.pathRules) {
        if (globMatches(source.path, rule.glob)) add(source, 'forbidden-path', rule.message);
      }
    }
    if (source.unscanned) add(source, 'unscanned-content', 'undecodable');
    const lowerText = source.text.toLowerCase();
    for (const [detector, shape] of shapes) {
      const hints = indicators[detector];
      if (hints !== undefined && !hints.some((hint) => lowerText.includes(hint.toLowerCase()))) continue;
      for (const match of source.text.matchAll(shape)) {
        const prefix = source.text.slice(0, match.index);
        if (detector === 'home-path' && match[0].startsWith('/home/')
          && (/\b(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+$/i.test(prefix)
            || /\b(?:route|href|to)\s*[:=]\s*["'`]$/i.test(prefix)
            || (!/\.ya?ml$/i.test(source.path) && /\bpath\s*:\s*["'`]$/.test(prefix))
            || /\brouter\.(?:get|post|put|patch|delete|head|options|all|use)\(\s*["'`]$/i.test(prefix))) continue;
        add(source, detector, match[0]);
      }
    }
    if (privateMatches.has(index + 1)) add(source, 'private-term', '');
    const hosts = [...source.text.matchAll(/\b(?:https?|ssh|git(?:\+(?:https?|ssh))?):\/\/[^\s/"'<>`]+/gi)].map((url) => {
      try { return new URL(url[0]).hostname.toLowerCase().replace(/^\[|\]$/g, ''); } catch { return '<invalid-host>'; }
    });
    hosts.push(...[...source.text.matchAll(/\b[\w.-]+@(\[[a-f0-9:]+\]|[a-z0-9.-]+):[^\s"'<>`]+/gi)]
      .map((match) => (match[1] ?? '').toLowerCase().replace(/^\[|\]$/g, ''))
      .filter((host) => !locatorProtocols.has(host)));
    if (source.lockfile) {
      for (const host of hosts) {
        if (!(policy.registryHosts ?? []).includes(host)) add(source, 'registry-host', host);
      }
    }
    const addressText = source.text
      .replace(/(<(?:path|glyph)\b[^>]*\bd\s*=\s*)["'][^"']*["']/g, '$1""')
      .replace(/(["'`])([^"'`]*)\1/g, (quoted: string, _quote: string, value: string) =>
        /^[Mm][MmLlHhVvCcSsQqTtAaZz\d\s.,+\-eE]*$/.test(value)
          && (value.match(/[MmLlHhVvCcSsQqTtAaZz]/g)?.length ?? 0) >= 2 ? '""' : quoted);
    const ipv4Text = source.lockfile ? (hosts.join(' ') + ' ' + (/\b(?:host|hostname)["']?\s*[:=]/i.test(addressText) ? addressText : '')) : addressText;
    for (const match of ipv4Text.matchAll(/(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?!\w|\.\d)/g)) {
      const prefix = ipv4Text.slice(Math.max(0, match.index - 60), match.index);
      if (/(?:\brelease\s+["']?|\bv|\b(?:Chrome|Chromium|Firefox|Safari|Edg|OPR)\/)$/i.test(prefix)) continue;
      if (match[0] === [1, 2, 3, 4].join('.') && /\bversion["'\s:=]*$/i.test(prefix)) continue;
      const kind = ipv4Kind(match[0]);
      if (kind !== undefined) add(source, kind, match[0]);
    }
    for (const match of addressText.matchAll(/(?<![\w:])(?:[a-f0-9]{0,4}:){2,}[a-f0-9:.]{0,39}(?![\w:])/gi)) {
      const value = match[0].replace(/\.$/, '');
      if (isIP(value) === 6 && /^[23]/.test(value) && !/^2001:0?db8:/i.test(value)) add(source, 'ipv6', value);
    }
  });
  return findings;
}

function git(root: string, args: readonly string[], input?: string): Buffer {
  const result = spawnSync('git', [
    '-c', 'core.hooksPath=/dev/null', '-c', 'diff.external=', '-c', 'protocol.file.allow=never',
    ...args,
  ], { cwd: root, input, maxBuffer: 512 * 1024 * 1024, env: { ...process.env, GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: '/dev/null', GIT_TERMINAL_PROMPT: '0' } });
  if (result.error !== undefined || result.status !== 0) throw new Error('Git input could not be read');
  return result.stdout;
}

function commit(root: string, ref: string): string {
  return git(root, ['rev-parse', '--verify', '--end-of-options', `${ref}^{commit}`]).toString().trim();
}

function decodeText(data: Buffer): { text: string; utf16: boolean } | undefined {
  const le = data[0] === 255 && data[1] === 254;
  const be = data[0] === 254 && data[1] === 255;
  const pairs = Math.floor(data.length / 2);
  let odd = 0;
  let even = 0;
  for (let index = 0; index < pairs * 2; index += 2) {
    if (data[index] === 0) even += 1;
    if (data[index + 1] === 0) odd += 1;
  }
  const utf16 = le || be || (pairs >= 4 && Math.max(odd, even) / pairs > 0.6 && Math.min(odd, even) / pairs < 0.1);
  try {
    return { text: new TextDecoder(utf16 ? (be || even > odd ? 'utf-16be' : 'utf-16le') : 'utf-8', { fatal: true }).decode(data), utf16 };
  } catch { return undefined; }
}

function extractedText(data: Buffer, includeWide = true): string {
  const ascii = data.toString('latin1').match(/[\x20-\x7e]{8,}/g) ?? [];
  if (!includeWide) return ascii.join('\n');
  const wide: string[] = [];
  for (const offset of [0, 1]) {
    const value = data.subarray(offset, data.length - ((data.length - offset) % 2)).toString('utf16le');
    wide.push(...value.match(/[\x20-\x7e]{8,}/g) ?? []);
  }
  return [...ascii, ...wide].join('\n');
}

const treeCache = new Map<string, { kind: string | undefined; oid: string; path: string }[]>();
function treeEntries(root: string, sha: string) {
  const key = `${root}:${sha}`;
  const cached = treeCache.get(key);
  if (cached !== undefined) return cached;
  const entries = git(root, ['ls-tree', '-r', '-z', sha]).toString().split('\0').filter(Boolean).map((entry) => {
    const separator = entry.indexOf('\t');
    const header = entry.slice(0, separator).split(' ');
    return { kind: header[1], oid: header[2] ?? '', path: entry.slice(separator + 1) };
  });
  treeCache.set(key, entries);
  return entries;
}

function contentLines(root: string, sha: string, path: string, policy: Policy, skipped: Set<string>): TextLine[] {
  const entries = treeEntries(root, sha);
  const entry = entries.find((item) => item.path === path);
  if (entry === undefined) return [];
  if (entry.kind !== 'blob') {
    skipped.add(`unscanned:${path}`);
    return [{ path, line: 1, text: '', unscanned: true }];
  }
  const manifest = lockManifest(path);
  const isLock = manifest !== undefined && entries.some((item) => item.path === manifest && item.kind === 'blob');
  if (manifest !== undefined && !isLock) skipped.add(`lockfile-without-manifest:${path}`);
  const data = git(root, ['cat-file', 'blob', entry.oid]);
  const decoded = decodeText(data);
  const allowed = (policy.binaryExtensions ?? []).some((extension) => path.toLowerCase().endsWith(extension));
  if (decoded === undefined) skipped.add(`${allowed ? 'binary' : 'unscanned'}:${path}`);
  const content = (decoded?.text ?? extractedText(data)).split('\n');
  if (decoded?.utf16) {
    const decodedLines = new Set(content);
    content.push(...new Set(extractedText(data, false).split('\n').filter((line) => !decodedLines.has(line))));
  }
  const result: TextLine[] = [{ path, line: 1, text: '', ...(decoded === undefined && !allowed ? { unscanned: true } : {}) }];
  content.forEach((value, index) => result.push({ path, line: index + 1, text: value, lockfile: isLock }));
  return result;
}

const emptyChange = (): Change => ({ lines: [], patches: [], transient: [], messages: '', pullRequest: '', skipped: [], paths: [] });
const defaultPolicy: Policy = { detectors: {}, pathRules: [], allowlist: [] };

export function collectTree(root: string, ref: string, policy: Policy = defaultPolicy): Change {
  const sha = commit(root, ref);
  const change = emptyChange();
  const skipped = new Set<string>();
  change.paths = treeEntries(root, sha).map((entry) => entry.path);
  for (const path of change.paths) change.lines.push(...contentLines(root, sha, path, policy, skipped));
  change.skipped = [...skipped].sort();
  return change;
}

function pullRequestText(raw: string): string {
  if (!raw) return '';
  const value: unknown = JSON.parse(raw);
  if (!record(value) || typeof value.title !== 'string' || (value.body !== null && typeof value.body !== 'string')) throw new Error('Invalid pull request text');
  return `${value.title}\n${value.body ?? ''}`;
}

function patchAdditions(path: string, patch: string): TextLine[] {
  const lines: TextLine[] = [];
  let number = 0;
  let inHunk = false;
  for (const line of patch.split('\n')) {
    const header = /^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@/.exec(line);
    if (header !== null) { number = Number(header[1]); inHunk = true; continue; }
    if (!inHunk) continue;
    if (line.startsWith('+')) { lines.push({ path, line: number, text: line.slice(1) }); number += 1; }
    else if (line.startsWith(' ')) number += 1;
  }
  return lines;
}

function novelLines(lines: readonly TextLine[], previous: readonly TextLine[]): TextLine[] {
  const counts = new Map<string, number>();
  for (const line of previous) counts.set(line.text, (counts.get(line.text) ?? 0) + 1);
  return lines.filter((line) => {
    if (line.unscanned) return true;
    const count = counts.get(line.text) ?? 0;
    if (count === 0) return true;
    counts.set(line.text, count - 1);
    return false;
  });
}

export function collectDiff(root: string, base: string, head: string, prText = '', policy: Policy = defaultPolicy): Change {
  const baseSha = commit(root, base);
  const headSha = commit(root, head);
  const change = emptyChange();
  const skipped = new Set<string>();
  const seen = new Set<string>();
  const net = new Set<string>();
  const transientSeen = new Set<string>();
  const paths = new Set<string>();
  const add = (line: TextLine) => {
    const key = JSON.stringify([line.path, line.text, line.unscanned ?? false, line.lockfile ?? false]);
    if (!seen.has(key)) { seen.add(key); change.lines.push(line); }
  };
  const range = (from: string, to: string, netDiff: boolean, parents: string[] = []) => {
    const changed = git(root, ['diff', '--no-ext-diff', '--no-textconv', '--no-renames', '--name-only', '-z', from, to, '--']).toString().split('\0').filter(Boolean);
    const revisions = netDiff ? [] : [...new Set([baseSha, ...(parents.length > 1 ? parents : [])])];
    const currentObjects = new Map(netDiff ? [] : treeEntries(root, to).map((entry) => [entry.path, entry.oid]));
    const knownObjects = revisions.map((revision) => new Map(treeEntries(root, revision).map((entry) => [entry.path, entry.oid])));
    for (const path of changed) {
      const oid = currentObjects.get(path);
      if (oid !== undefined && knownObjects.some((objects) => objects.get(path) === oid)) continue;
      const fileSkipped = new Set<string>();
      const full = contentLines(root, to, path, policy, fileSkipped);
      const opaque = full.some((line) => line.unscanned) || fileSkipped.has(`binary:${path}`);
      const rawPatch = git(root, ['diff', '--no-ext-diff', '--no-textconv', '--no-renames', '--text', '--unified=3', from, to, '--', path]);
      let patch = rawPatch.toString('utf8');
      const encoded = rawPatch.includes(0) || decodeText(rawPatch) === undefined;
      let additions: TextLine[];
      if (encoded) {
        additions = full;
        if (!full.some((line) => line.unscanned) && !fileSkipped.has(`binary:${path}`)) {
          additions = novelLines(full, contentLines(root, from, path, policy, new Set<string>()));
        }
        patch = `diff --git ${JSON.stringify(path)} ${JSON.stringify(path)}\n@@ decoded additions @@\n${additions.filter((line) => line.text).map((line) => `+${line.text}`).join('\n')}\n`;
      } else {
        const byNumber = new Map(full.filter((line) => line.text !== '').map((line) => [line.line, line]));
        additions = patchAdditions(path, patch).map((line) => ({ ...line, lockfile: byNumber.get(line.line)?.lockfile ?? false }));
        additions.push(...full.filter((line) => line.unscanned));
      }
      if (!netDiff) {
        for (const revision of revisions) {
          const available = new Map<string, number>();
          for (const line of novelLines(full, contentLines(root, revision, path, policy, new Set<string>()))) {
            available.set(line.text, (available.get(line.text) ?? 0) + 1);
          }
          additions = additions.filter((line) => {
            if (line.unscanned) return true;
            const count = available.get(line.text) ?? 0;
            if (count === 0) return false;
            available.set(line.text, count - 1);
            return true;
          });
        }
        if (!additions.length && !opaque) continue;
      }
      paths.add(path);
      for (const item of fileSkipped) skipped.add(item);
      add({ path, line: 1, text: '' });
      if (netDiff) {
        change.patches.push({ path, content: patch });
        for (const line of additions) net.add(JSON.stringify([path, line.text]));
      } else {
        const transient = additions.filter((line) => {
          const key = JSON.stringify([path, line.text]);
          if (line.text === '' || net.has(key) || transientSeen.has(key)) return false;
          transientSeen.add(key);
          return true;
        });
        if (transient.length) change.transient.push({ path, content: `Path: ${JSON.stringify(path)}\n${transient.map((line) => `+${line.text}`).join('\n')}\n` });
      }
      additions.forEach(add);
    }
  };
  range(baseSha, headSha, true);
  const commits = git(root, ['rev-list', '--reverse', `${baseSha}..${headSha}`, '--']).toString().trim().split('\n').filter(Boolean);
  const emptyTree = git(root, ['hash-object', '-t', 'tree', '--stdin'], '').toString().trim();
  for (const sha of commits) {
    const parents = git(root, ['rev-list', '--parents', '-n', '1', sha]).toString().trim().split(' ');
    range(parents[1] ?? emptyTree, sha, false, parents.slice(1));
    change.messages += git(root, ['show', '-s', '--format=%B', sha]).toString() + '\n';
  }
  change.pullRequest = pullRequestText(prText);
  for (const [path, content] of [['<commit-messages>', change.messages], ['<pull-request>', change.pullRequest]]) {
    (content ?? '').split('\n').forEach((value, index) => { add({ path: path ?? '', line: index + 1, text: value }); });
  }
  change.paths = [...paths].sort();
  change.skipped = [...skipped].sort();
  return change;
}

export function publicFindings(findings: readonly Finding[]) {
  return {
    findings: findings.filter((finding) => finding.detector !== 'private-term'),
    privateTermCount: findings.filter((finding) => finding.detector === 'private-term').length,
  };
}

export function main(argv: readonly string[]): number {
  try {
    const args = [...argv];
    const root = process.cwd();
    let policyPath = join(fileURLToPath(new URL('..', import.meta.url)), '.github', 'oss-hygiene', 'policy.json');
    let mode: 'tree' | 'diff' | 'stdin' | undefined;
    let base = '';
    let head = 'HEAD';
    let prText = '';
    let json = false;
    while (args.length > 0) {
      const arg = args.shift();
      if (arg === '--json') json = true;
      else if (arg === '--policy' || arg === '--pr-file') {
        const value = args.shift();
        if (!value) throw new Error('Missing file argument');
        if (arg === '--policy') policyPath = resolve(value);
        else prText = readFileSync(value, 'utf8');
      } else if (arg === '--stdin' && mode === undefined) {
        mode = 'stdin';
      } else if (arg === '--tree' && mode === undefined) {
        mode = 'tree';
        if (args[0] !== undefined && !args[0].startsWith('--')) head = args.shift() ?? 'HEAD';
      } else if (arg === '--diff' && mode === undefined) {
        mode = 'diff'; base = args.shift() ?? ''; head = args.shift() ?? '';
        if (!base || !head || base.startsWith('--') || head.startsWith('--')) throw new Error('Missing diff refs');
      } else throw new Error('Usage: oss-hygiene.ts --diff <base> <head> | --tree [ref] [--pr-file file] [--policy file] [--json]');
    }
    if (mode === undefined) throw new Error('A scan mode is required');
    const policy = parsePolicy(JSON.parse(readFileSync(policyPath, 'utf8')));
    const change = mode === 'stdin' ? { ...emptyChange(), lines: readFileSync(0, 'utf8').split('\n').map((value, index) => ({ path: '<stdin>', line: index + 1, text: value })) }
      : mode === 'tree' ? collectTree(root, head, policy) : collectDiff(root, base, head, prText, policy);
    const terms = process.env.OSS_HYGIENE_PRIVATE_TERMS ?? '';
    const findings = scanLines(change.lines, policy, terms);
    const privateTerms = terms ? 'enabled' : 'absent; continuing without private terms';
    const summary = { findings: findings.length, lines: change.lines.length, skipped: change.skipped.length, privateTerms };
    const report = publicFindings(findings);
    if (json) console.log(JSON.stringify({ ...report, summary, skipped: change.skipped }));
    else {
      console.log(`OSS_HYGIENE_PRIVATE_TERMS: ${privateTerms}`);
      for (const finding of report.findings) console.log(`${JSON.stringify(finding.path)}:${String(finding.line)} ${finding.detector}${finding.evidence ? ` ${finding.evidence}` : ''}`);
      if (report.privateTermCount) console.log(`Private-term matches: ${String(report.privateTermCount)}. Maintainers must run the scanner locally with the terms file.`);
      console.log(`Summary: ${String(findings.length)} findings; ${String(change.lines.length)} lines; ${String(change.skipped.length)} skipped`);
    }
    if (process.env.GITHUB_OUTPUT) appendFileSync(process.env.GITHUB_OUTPUT, `completed=true\nfindings=${String(findings.length)}\nlines=${String(change.lines.length)}\nskipped=${String(change.skipped.length)}\n`);
    return findings.length > 0 ? 1 : 0;
  } catch {
    console.error('OSS hygiene usage or internal error; check arguments, policy, refs and private-term expressions.');
    return 2;
  }
}

if (process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = main(process.argv.slice(2));
}
