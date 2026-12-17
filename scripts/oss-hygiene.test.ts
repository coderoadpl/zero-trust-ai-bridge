import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { pathToFileURL } from 'node:url';

import { afterEach, describe, expect, it } from 'vitest';
import { z } from 'zod';

import { collectDiff, collectTree, detectors, globMatches, main, parsePolicy, publicFindings, scanLines } from './oss-hygiene.ts';
import type { Change, Detector, Patch, Policy } from './oss-hygiene.ts';

const reportSchema = z.object({
  findings: z.array(z.object({ detector: z.enum(detectors) })),
  skipped: z.array(z.string()),
});

const policy: Policy = { detectors: {}, pathRules: [], allowlist: [] };
const ip = (parts: number[]) => parts.join('.');
const publicAddress = ip([9, 8, 7, 6]);
const sharedAddress = ip([100, 70, 1, 2]);
const endpoint = `${ip([9, 8, 7, 6])}.sslip.io`;
const reference = ['op:/', 'synthetic-vault', 'synthetic-item', 'field'].join('/');
const syntheticHome = ['', 'home', 'synthetic-person'].join('/');
const scan = (text: string, path = 'example.txt', custom = policy, terms = '') =>
  scanLines(text.split('\n').map((line, index) => ({ path, line: index + 1, text: line })), custom, terms);

const tsxLoader = pathToFileURL(createRequire(import.meta.url).resolve('tsx')).href;

const runCli = (args: string[], options: { cwd?: string; input?: string; env?: NodeJS.ProcessEnv } = {}) =>
  spawnSync(process.execPath, ['--import', tsxLoader, join(import.meta.dirname, 'oss-hygiene.ts'), ...args], {
    cwd: options.cwd,
    input: options.input,
    encoding: 'utf8',
    env: options.env ?? { ...process.env, OSS_HYGIENE_PRIVATE_TERMS: '' },
  });

function run(root: string, args: string[]): string {
  const result = spawnSync('git', args, { cwd: root, encoding: 'utf8', env: { ...process.env, GIT_CONFIG_GLOBAL: '/dev/null', GIT_CONFIG_NOSYSTEM: '1' } });
  if (result.status !== 0) throw new Error('Fixture Git command failed');
  return result.stdout.trim();
}

const save = (root: string, message: string) => {
  run(root, ['add', '.']);
  run(root, ['-c', 'user.name=Example', '-c', 'user.email=user@example.com', '-c', 'commit.gpgsign=false', '-c', 'core.hooksPath=/dev/null', 'commit', '-m', message]);
  return run(root, ['rev-parse', 'HEAD']);
};

const repositories: string[] = [];
afterEach(() => {
  for (const root of repositories) rmSync(root, { recursive: true, force: true });
  repositories.length = 0;
});

const repository = () => {
  const root = mkdtempSync(join(tmpdir(), 'oss-hygiene-test-'));
  repositories.push(root);
  run(root, ['init', '-q']);
  writeFileSync(join(root, 'sample.txt'), 'https://example.com 192.0.2.1\n');
  return { root, base: save(root, 'Generic example') };
};

describe('OSS hygiene shapes', () => {
  it.each<[string, Detector]>([
    [publicAddress, 'ipv4'], [sharedAddress, 'shared-ipv4'],
    [['2606', '4700', '4700', '', '1111'].join(':'), 'ipv6'],
    [endpoint, 'address-host'], [`${publicAddress.replaceAll('.', '-')}.nip.io`, 'address-host'],
    [['2001-db8--1', 'sslip', 'io'].join('.'), 'address-host'],
    [`${publicAddress}.xip.io`, 'address-host'], [`${publicAddress}.traefik.me`, 'address-host'],
    [['host', 'synthetic-net', 'ts', 'net'].join('.'), 'tailnet-host'],
    [['vps-deadbeef', 'vps', 'ovh', 'net'].join('.'), 'provider-host'],
    [['ep-synthetic-name', 'eu-central-1', 'aws', 'neon', 'tech'].join('.'), 'provider-host'],
    [['product-a1b2c3d4-team', 'vercel', 'app'].join('.'), 'provider-host'],
    [reference, 'secret-reference'], [['', 'Users', 'synthetic-person', 'work', ''].join('/'), 'home-path'],
    [['', 'home', 'synthetic-person', 'work', ''].join('/'), 'home-path'],
    [['-----BEGIN ', 'OPENSSH PRIVATE KEY-----'].join(''), 'credential'],
    [`ghp_${'a'.repeat(36)}`, 'credential'], [`sk_live_${'a'.repeat(24)}`, 'credential'],
    [`sk-ant-${'a'.repeat(24)}`, 'credential'], [`AKIA${'A'.repeat(16)}`, 'credential'],
    [`xoxb-${'a'.repeat(24)}`, 'credential'], [`glpat-${'a'.repeat(24)}`, 'credential'],
    [`AIza${'a'.repeat(35)}`, 'credential'], [`npm_${'a'.repeat(36)}`, 'credential'],
    [`sk-proj-${'a'.repeat(32)}`, 'credential'], [`eyJ${'a'.repeat(10)}.${'b'.repeat(10)}.${'c'.repeat(10)}`, 'credential'],
  ])('detects %s as %s without printing its value', (value, detector) => {
    const findings = scan(value);
    expect(findings.some((finding) => finding.detector === detector)).toBe(true);
    expect(JSON.stringify(findings)).not.toContain(value);
    expect(findings.every((finding) => finding.evidence.endsWith(`${value.slice(0, 4)}…`))).toBe(true);
  });

  it.each([
    '0.0.0.0', '10.0.0.1', '127.0.0.1', '169.254.1.1', '172.16.0.1', '172.31.0.1',
    '192.168.1.1', '192.0.2.1', '198.51.100.1', '203.0.113.1', '224.0.0.1', '255.255.255.255',
    '2001:db8::1', '::1', 'fe80::1', 'fd00::1', '12:34:56', 'aabbccddeeff00112233445566778899',
    'https://example.com', 'op://<vault>/<item>/<field>', '/home/runner/work/', '/Users/example/work/',
    'version: 1.2.3.4', 'v1.2.3.4',
  ])('accepts generic and non-address text %s', (value) => {
    expect(scan(value)).toEqual([]);
  });

  it('does not exempt lockfile basenames without tree manifest evidence', () => {
    expect(scan(publicAddress, 'pnpm-lock.yaml')[0]?.detector).toBe('ipv4');
    expect(scan(`sha256:abc${publicAddress}def`)).toEqual([]);
    expect(scan(`<path d="${publicAddress}"/>`, 'icon.svg')).toEqual([]);
    expect(scan(reference, 'pnpm-lock.yaml')[0]?.detector).toBe('secret-reference');
  });

  it('honors switches, mandatory reasons and exact path-scoped exceptions', () => {
    expect(scan(publicAddress, 'doc.txt', { ...policy, detectors: { ipv4: false } })).toEqual([]);
    const custom = parsePolicy({ ...policy, allowlist: [{ path: 'docs/*.txt', detector: 'ipv4', value: publicAddress, reason: 'Synthetic detector fixture.' }] });
    expect(scan(publicAddress, 'docs/sample.txt', custom)).toEqual([]);
    expect(scan(publicAddress, 'scripts/sample.txt', custom)).toHaveLength(1);
    expect(scan(`${publicAddress} ${ip([8, 7, 6, 5])}`, 'docs/sample.txt', custom)).toHaveLength(1);
    expect(() => parsePolicy(null)).toThrow('Invalid policy');
    expect(() => parsePolicy({ ...policy, pathRules: [{ glob: '', message: 'x' }] })).toThrow('Invalid path rule');
    expect(() => parsePolicy({ ...policy, allowlist: [{ path: '**', detector: 'private-term', value: 'x', reason: 'r' }] })).toThrow('Private terms cannot be allowlisted');
    expect(() => parsePolicy({ ...policy, allowlist: [{ path: '**', detector: 'ipv4', value: publicAddress, reason: '' }] })).toThrow();
    expect(() => parsePolicy({ ...policy, allowlist: [{ path: '**', detector: 'ipv4', value: publicAddress, pattern: '.*', reason: 'Invalid ambiguity.' }] })).toThrow();
    expect(() => parsePolicy({ ...policy, detectors: { unknown: true } })).toThrow();
    expect(() => parsePolicy({ ...policy, binaryExtensions: [123] })).toThrow('Invalid policy list');
  });

  it('implements path rules, globstar and anchored allowlist patterns', () => {
    expect(globMatches('docs/sample.txt', '**/*.txt')).toBe(true);
    expect(globMatches('sample.txt', '**/*.txt')).toBe(true);
    expect(globMatches('docs/a.txt', 'docs/?.txt')).toBe(true);
    expect(globMatches('docs/sub/sample.txt', 'docs/*.txt')).toBe(false);
    const custom = parsePolicy({ ...policy, pathRules: [{ glob: 'operators/**', message: 'Keep instance data outside the product.' }] });
    expect(scan('generic text', 'operators/example.yaml', custom)[0]?.detector).toBe('forbidden-path');
    const allowed = parsePolicy({ ...policy, allowlist: [{ path: '**', detector: 'ipv4', pattern: publicAddress.replaceAll('.', '\\.'), reason: 'Synthetic exact pattern.' }] });
    expect(scan(publicAddress, 'x.txt', allowed)).toEqual([]);
    expect(scan(ip([19, 8, 7, 6]), 'x.txt', allowed)).toHaveLength(1);
  });

  it('uses extended private expressions without returning terms or matches', () => {
    const findings = scan('prefix synthetic-alpha\nsynthetic-beta', 'x.txt', policy, 'synthetic-(alpha|beta)');
    expect(findings).toEqual([
      { path: 'x.txt', line: 1, detector: 'private-term', evidence: '' },
      { path: 'x.txt', line: 2, detector: 'private-term', evidence: '' },
    ]);
    expect(scan('generic\nsynthetic-alpha', 'x.txt', policy, '\nsynthetic-(alpha|beta)\n\n')).toEqual([
      { path: 'x.txt', line: 2, detector: 'private-term', evidence: '' },
    ]);
    expect(scan('generic', 'x.txt', policy, '\n\n')).toEqual([]);
    expect(() => scan('x', 'x.txt', policy, '[')).toThrow('Invalid private-term');
  });
});

describe('OSS hygiene regression inputs', () => {
  it('ships enabled detectors, forbidden installation paths and bounded precise exceptions', () => {
    const shipped = parsePolicy(JSON.parse(readFileSync(new URL('../.github/oss-hygiene/policy.json', import.meta.url), 'utf8')));
    expect(shipped.detectors).toEqual(Object.fromEntries(detectors.map((detector) => [detector, true])));
    expect(shipped.pathRules.map((rule) => rule.glob)).toEqual([
      '.claude/**', 'ops/production-repo/**', 'docs/ops/production.md',
      'docs/ops/test-cluster.md', 'docs/ops/v7-test-1-trial.md',
      'tasks/backoffice-inventory*.md', 'tasks/plan-v7-deploy.md',
    ]);
    expect(shipped.binaryExtensions).toEqual([]);
    expect(shipped.allowlist.length).toBeLessThanOrEqual(70);
    for (const entry of shipped.allowlist) {
      expect(entry.path).not.toContain('*');
      expect(['ipv4', 'shared-ipv4', 'ipv6', 'address-host', 'registry-host']).toContain(entry.detector);
      expect(entry.reason.trim()).not.toBe('');
      expect(Number(entry.value !== undefined) + Number(entry.pattern !== undefined)).toBe(1);
    }
  });
  it.each([
    'import x from "../features/home/proposals/a.js"', 'GET /home/settings/profile',
    'const route = "/home/settings/profile"',
    'router.get("/home/settings/profile", handler)', '{ path: "/home/settings/profile" }',
    ...['vscode', 'linuxbrew', 'pwuser', 'ubuntu', 'codespace', 'root', 'runner'].map((user) => `/home/${user}/work/`),
    `path: 'M12 2c-2.72 0-3.06.01-4.12.06'`, 'Release 1.2.3.4 is available',
    `const version = '1.2.3.4'`,
  ])('accepts reproduced ordinary text %s', (value) => {
    expect(scan(value)).toEqual([]);
  });

  it('classifies home paths per match and never exempts a user directory as a route', () => {
    const home = ['', 'Users', 'synthetic-person', 'work', ''].join('/');
    const findings = scan(`const route = "/home/settings/profile"; const directory = "${home}"`);
    expect(findings.map((finding) => finding.detector)).toEqual(['home-path']);
    expect(scan(`GET ${home}`).map((finding) => finding.detector)).toEqual(['home-path']);
    expect(scan(`const href = "${home}"`).map((finding) => finding.detector)).toEqual(['home-path']);
  });

  it.each([
    [`export PATH="${syntheticHome}/bin:$PATH"`, 'environment.sh'],
    [`const path = "${syntheticHome}/data"`, 'example.ts'],
    [`path: "${syntheticHome}/data"`, 'manifest.yaml'],
    [`path: "${syntheticHome}/data"`, 'manifest.yml'],
    [`PATH: "${syntheticHome}/data"`, 'example.ts'],
  ])('reports filesystem assignments %s in %s', (text, path) => {
    expect(scan(text, path).map((finding) => finding.detector)).toEqual(['home-path']);
  });

  it('preserves lowercase TypeScript path fields and existing route assignments', () => {
    for (const text of ['{ path: "/home/settings/profile" }', 'router.get("/home/settings/profile", handler)', 'const href = "/home/settings/profile"', '{ to: "/home/settings/profile" }']) {
      expect(scan(text, 'routes.ts')).toEqual([]);
    }
  });

  it.each(['at', 'the'])('keeps quoted %s address prose visible', (prefix) => {
    expect(scan(`"${prefix} ${sharedAddress}"`).map((finding) => finding.detector)).toEqual(['shared-ipv4']);
  });

  it('keeps addresses in quoted prose and records while accepting complete path data', () => {
    for (const text of [`"A test endpoint is ${publicAddress}."`, `"A ${publicAddress}"`]) {
      expect(scan(text).map((finding) => finding.detector)).toEqual(['ipv4']);
    }
    const address = ['2606', '4700', '4700', '', '1111'].join(':');
    expect(scan(`"A test endpoint is ${address}."`).map((finding) => finding.detector)).toEqual(['ipv6']);
    expect(scan(`path: 'M12 2c-2.72 0-3.06.01-4.12.06'`)).toEqual([]);
    expect(scan(`<glyph d="${publicAddress}"/>`)).toEqual([]);
  });

  it('extracts lockfile network hosts independently of transport, userinfo and port', () => {
    const custom = { ...policy, registryHosts: ['registry.npmjs.org'] };
    for (const transport of ['git+ssh', 'ssh', 'git', 'git+https']) {
      for (const host of ['packages.example.org', publicAddress]) {
        const findings = scanLines([{ path: 'package-lock.json', line: 1, text: `resolved: ${transport}://git@${host}:2222/package.git`, lockfile: true }], custom);
        expect(findings.map((finding) => finding.detector)).toContain('registry-host');
        expect(findings.some((finding) => finding.detector === 'ipv4')).toBe(host === publicAddress);
      }
    }
    for (const host of ['packages.example.org', publicAddress]) {
      const findings = scanLines([{ path: 'package-lock.json', line: 1, text: `resolved: git@${host}:package.git`, lockfile: true }], custom);
      expect(findings.map((finding) => finding.detector)).toContain('registry-host');
      expect(findings.some((finding) => finding.detector === 'ipv4')).toBe(host === publicAddress);
    }
    expect(scanLines([{ path: 'package-lock.json', line: 1, text: 'resolved: https://registry.npmjs.org/package', lockfile: true }], custom)).toEqual([]);
  });

  it('scopes shipped policy exceptions strictly to their fixture paths', () => {
    const shipped = parsePolicy(JSON.parse(readFileSync(join(import.meta.dirname, '../.github/oss-hygiene/policy.json'), 'utf8')));
    expect(scan(`expect(valid('1.2.3.4')).toBe(false)`, 'scripts/oss-hygiene.test.ts', shipped)).toEqual([]);
    expect(scan(`const endpoint = '1.2.3.4'`, 'config.ts', shipped)[0]?.detector).toBe('ipv4');
    const deprecation = { line: 1, text: 'https://eslint.org/version-support', lockfile: true };
    expect(scanLines([{ ...deprecation, path: 'pnpm-lock.yaml' }], shipped)).toEqual([]);
    expect(scanLines([{ ...deprecation, path: 'package-lock.json' }], shipped)[0]?.detector).toBe('registry-host');
  });

  it('does not exempt sentence-final endpoints or arbitrary version-bearing prose', () => {
    expect(scan(`Connect to ${publicAddress}.`)[0]?.detector).toBe('ipv4');
    expect(scan(`The version endpoint is ${publicAddress}`)[0]?.detector).toBe('ipv4');
    expect(scan(`# version: ${ip([51, 68, 10, 20])}`)[0]?.detector).toBe('ipv4');
    const home = ['', 'home', 'synthetic-person', 'work', ''].join('/');
    expect(scan(`const home = '${home}'`)[0]?.detector).toBe('home-path');
  });

  it('matches private terms case-insensitively as text and exposes counts only', () => {
    const findings = scan('prefix\0 SYNTHETIC-ALPHA\nsynthetic-alpha', 'synthetic-path.txt', policy, 'Synthetic-Alpha');
    expect(findings).toHaveLength(2);
    expect(publicFindings(findings)).toEqual({ findings: [], privateTermCount: 2 });
    const serialized = JSON.stringify(publicFindings(findings));
    expect(serialized).not.toContain('synthetic-path');
    expect(serialized).not.toContain('line');
    expect(serialized.toLowerCase()).not.toContain('synthetic-alpha');
  });
});

describe('OSS hygiene Git data boundary', () => {
  it('scans only additions, full commit messages and optional PR text', () => {
    const { root, base } = repository();
    writeFileSync(join(root, 'sample.txt'), `https://example.com\n${publicAddress}\n`);
    const head = save(root, `Generic change\n\n${reference}`);
    const change: Change = collectDiff(root, base, head, JSON.stringify({ title: endpoint, body: '' }));
    const findings = scanLines(change.lines, policy);
    expect(findings.some((finding) => finding.path === 'sample.txt' && finding.line === 2 && finding.detector === 'ipv4')).toBe(true);
    expect(findings.some((finding) => finding.path === '<commit-messages>' && finding.detector === 'secret-reference')).toBe(true);
    expect(findings.some((finding) => finding.path === '<pull-request>' && finding.detector === 'address-host')).toBe(true);
    expect(change.messages).toContain(reference);
    expect(scanLines(collectDiff(root, head, head).lines, policy)).toEqual([]);
    expect(scanLines(collectTree(root, head).lines, policy).some((finding) => finding.detector === 'ipv4')).toBe(true);
  });

  it('fails closed on undecodable content and scans lockfiles without exemptions', () => {
    const { root, base } = repository();
    writeFileSync(join(root, 'binary.bin'), Buffer.from([255, 253, 128]));
    writeFileSync(join(root, 'pnpm-lock.yaml'), reference);
    const head = save(root, 'Add synthetic fixture');
    const change = collectDiff(root, base, head);
    expect(change.skipped).toEqual(['lockfile-without-manifest:pnpm-lock.yaml', 'unscanned:binary.bin']);
    expect(scanLines(change.lines, policy).map((finding) => finding.detector)).toEqual(expect.arrayContaining(['unscanned-content', 'secret-reference']));
    expect(change.patches.some((patch: Patch) => patch.content.includes(reference))).toBe(true);
  });

  it('covers transient additions, deduplicates content and keeps consecutive push ranges independent', () => {
    const { root, base } = repository();
    writeFileSync(join(root, 'sample.txt'), `${reference}\n`);
    const first = save(root, 'Add fixture');
    writeFileSync(join(root, 'sample.txt'), 'https://example.com\n');
    const second = save(root, 'Remove fixture');
    const combined = collectDiff(root, base, second);
    expect(scanLines(combined.lines, policy).filter((finding) => finding.detector === 'secret-reference')).toHaveLength(1);
    expect(combined.transient.some((patch) => patch.content.includes(reference))).toBe(true);
    expect(scanLines(collectDiff(root, base, first).lines, policy).some((finding) => finding.detector === 'secret-reference')).toBe(true);
    expect(scanLines(collectDiff(root, first, second).lines, policy)).toEqual([]);
  });

  it('does not import base content through a merge and retains merge-only additions', () => {
    const { root, base: initial } = repository();
    run(root, ['checkout', '-b', 'base-fixture']);
    run(root, ['checkout', '-b', 'feature-fixture']);
    writeFileSync(join(root, 'feature.txt'), 'Generic feature\n');
    save(root, 'Add generic feature');
    run(root, ['checkout', 'base-fixture']);
    writeFileSync(join(root, 'base-only.txt'), `${reference}\n`);
    const base = save(root, 'Add base fixture');
    run(root, ['checkout', 'feature-fixture']);
    run(root, ['-c', 'user.name=Example', '-c', 'user.email=user@example.com', '-c', 'commit.gpgsign=false', 'merge', '--no-ff', '--no-commit', base]);
    const merged = save(root, 'Merge base fixture');
    const change = collectDiff(root, base, merged);
    expect(scanLines(change.lines, policy)).toEqual([]);
    expect(change.transient).toEqual([]);
    expect(change.paths).not.toContain('base-only.txt');
    run(root, ['checkout', '-b', 'resolution-fixture', initial]);
    writeFileSync(join(root, 'resolution.txt'), 'Generic resolution\n');
    save(root, 'Add generic resolution');
    run(root, ['-c', 'user.name=Example', '-c', 'user.email=user@example.com', '-c', 'commit.gpgsign=false', 'merge', '--no-ff', '--no-commit', base]);
    writeFileSync(join(root, 'resolution.txt'), `${reference}\n`);
    save(root, 'Resolve merge fixture');
    writeFileSync(join(root, 'resolution.txt'), 'Generic resolution\n');
    const head = save(root, 'Remove resolution fixture');
    const resolved = collectDiff(root, base, head);
    expect(scanLines(resolved.lines, policy).map((finding) => [finding.path, finding.detector])).toEqual([['resolution.txt', 'secret-reference']]);
    expect(resolved.transient.some((patch) => patch.content.includes(reference))).toBe(true);
  });

  it.each(['sample.txt', 'sample.png'])('retains a transient opaque replacement of %s without printable runs', (path) => {
    const { root } = repository();
    const original = 'Generic fixture\n';
    const custom = { ...policy, binaryExtensions: ['.png'] };
    writeFileSync(join(root, path), original);
    const base = save(root, 'Initial text fixture');
    writeFileSync(join(root, path), Buffer.from([255, 253, 128]));
    save(root, 'Replace fixture');
    writeFileSync(join(root, path), original);
    const head = save(root, 'Restore fixture');
    const change = collectDiff(root, base, head, '', custom);
    const allowed = path.endsWith('.png');
    expect(change.paths).toEqual([path]);
    expect(change.skipped).toEqual([`${allowed ? 'binary' : 'unscanned'}:${path}`]);
    expect(scanLines(change.lines, custom).map((finding) => finding.detector)).toEqual(allowed ? [] : ['unscanned-content']);
    const policyPath = join(root, 'fixture-policy.json');
    writeFileSync(policyPath, JSON.stringify(custom));
    const result = runCli(['--diff', base, head, '--json', '--policy', policyPath], { cwd: root });
    expect(result.status, result.stderr).toBe(allowed ? 0 : 1);
    expect(reportSchema.parse(JSON.parse(result.stdout)).skipped).toEqual(change.skipped);
  });

  it.each(['sample.txt', 'sample.png'])('excludes base opaque %s and counts an introduced parent version once', (path) => {
    const { root } = repository();
    const custom = { ...policy, binaryExtensions: ['.png'] };
    run(root, ['checkout', '-b', 'base-fixture']);
    run(root, ['checkout', '-b', 'feature-fixture']);
    writeFileSync(join(root, 'feature.txt'), 'Generic feature\n');
    const base = save(root, 'Add generic feature');
    run(root, ['checkout', 'base-fixture']);
    writeFileSync(join(root, path), Buffer.from([255, 253, 128]));
    const opaque = save(root, 'Add opaque fixture');
    run(root, ['checkout', 'feature-fixture']);
    run(root, ['-c', 'user.name=Example', '-c', 'user.email=user@example.com', '-c', 'commit.gpgsign=false', 'merge', '--no-ff', '--no-commit', opaque]);
    const merged = save(root, 'Merge opaque fixture');
    const imported = collectDiff(root, opaque, merged, '', custom);
    expect(imported.skipped).toEqual([]);
    expect(imported.paths).not.toContain(path);
    expect(scanLines(imported.lines, custom)).toEqual([]);
    writeFileSync(join(root, path), 'Generic replacement\n');
    const head = save(root, 'Replace merged opaque fixture');
    const inherited = collectDiff(root, base, head, '', custom);
    const allowed = path.endsWith('.png');
    expect(inherited.skipped).toEqual([`${allowed ? 'binary' : 'unscanned'}:${path}`]);
    expect(scanLines(inherited.lines, custom).map((finding) => finding.detector)).toEqual(allowed ? [] : ['unscanned-content']);
    expect(inherited.lines.filter((line) => line.unscanned)).toHaveLength(allowed ? 0 : 1);
  });

  it('counts added occurrences relative to base rather than suppressing every equal line', () => {
    const { root } = repository();
    writeFileSync(join(root, 'sample.txt'), `${reference}\n`);
    const base = save(root, 'Initial counted fixture');
    writeFileSync(join(root, 'sample.txt'), `${reference}\n${reference}\n`);
    save(root, 'Add counted fixture');
    writeFileSync(join(root, 'sample.txt'), `${reference}\n`);
    const head = save(root, 'Remove counted fixture');
    const change = collectDiff(root, base, head);
    expect(scanLines(change.lines, policy).map((finding) => finding.detector)).toEqual(['secret-reference']);
    expect(change.transient).toHaveLength(1);
  });

  it('scans raw printable strings behind a UTF-16 BOM in diff and tree CLI modes', () => {
    const { root, base } = repository();
    const value = `${reference} ${publicAddress} ${['', 'Users', 'synthetic-person', 'work', ''].join('/')}\n`;
    const ascii = Buffer.from(value.length % 2 ? value + ' ' : value);
    const data = Buffer.concat([Buffer.from([255, 254]), ascii]);
    writeFileSync(join(root, 'encoded.txt'), data);
    const head = save(root, 'Add BOM fixture');
    const change = collectDiff(root, base, head);
    for (const collected of [change, collectTree(root, head)]) {
      expect(scanLines(collected.lines, policy).map((finding) => finding.detector)).toEqual(expect.arrayContaining(['secret-reference', 'ipv4', 'home-path']));
    }
    const aiInput = change.patches.map((patch) => patch.content).join('\n');
    expect(aiInput).toContain(reference);
    expect(aiInput).toContain(new TextDecoder('utf-16le').decode(data));
    for (const args of [['--diff', base, head], ['--tree', head]]) {
      const result = runCli([...args, '--json'], { cwd: root });
      expect(result.status, result.stderr).toBe(1);
      expect(reportSchema.parse(JSON.parse(result.stdout)).findings.map((finding) => finding.detector)).toEqual(expect.arrayContaining(['secret-reference', 'ipv4', 'home-path']));
    }
  });

  it.each(['utf16le', 'utf16be'])('deduplicates decoded and extracted findings for genuine %s text', (encoding) => {
    const { root, base } = repository();
    const data = Buffer.from(`${reference}\n`, 'utf16le');
    if (encoding === 'utf16be') data.swap16();
    writeFileSync(join(root, 'encoded.txt'), Buffer.concat([Buffer.from(encoding === 'utf16be' ? [254, 255] : [255, 254]), data]));
    const head = save(root, 'Add wide fixture');
    for (const change of [collectDiff(root, base, head), collectTree(root, head)]) {
      expect(scanLines(change.lines, policy).map((finding) => finding.detector)).toEqual(['secret-reference']);
    }
  });

  it.each(['utf16le', 'utf16be'])('counts references once in genuine %s CRLF text', (encoding) => {
    const { root, base } = repository();
    const data = Buffer.from(`${reference}\r\n`, 'utf16le');
    if (encoding === 'utf16be') data.swap16();
    writeFileSync(join(root, 'encoded.txt'), Buffer.concat([Buffer.from(encoding === 'utf16be' ? [254, 255] : [255, 254]), data]));
    const head = save(root, 'Add wide CRLF fixture');
    for (const change of [collectDiff(root, base, head), collectTree(root, head)]) {
      expect(scanLines(change.lines, policy).map((finding) => finding.detector)).toEqual(['secret-reference']);
    }
  });

  it('does not add a shifted reference when deleting a big-endian appendix and final newline', () => {
    const { root } = repository();
    const encoded = (text: string) => Buffer.concat([Buffer.from([254, 255]), Buffer.from(text, 'utf16le').swap16()]);
    writeFileSync(join(root, 'encoded.txt'), encoded(`${reference}\nGeneric appendix\n`));
    const base = save(root, 'Initial big-endian fixture');
    writeFileSync(join(root, 'encoded.txt'), encoded(reference));
    const head = save(root, 'Remove appendix');
    const change = collectDiff(root, base, head);
    expect(scanLines(change.lines, policy)).toEqual([]);
    expect(change.lines.filter((line) => line.path === 'encoded.txt' && line.text !== '')).toEqual([]);
    const result = runCli(['--diff', base, head, '--json'], { cwd: root });
    expect(result.status, result.stderr).toBe(0);
  });

  it.each(['utf16le', 'utf16be', 'utf16-no-bom', 'nul'])('scans %s text', (encoding) => {
    const { root, base } = repository();
    const value = `${reference}\n${publicAddress}\n`;
    let data = Buffer.from(value, 'utf16le');
    if (encoding === 'utf16le') data = Buffer.concat([Buffer.from([255, 254]), data]);
    if (encoding === 'utf16be') { data.swap16(); data = Buffer.concat([Buffer.from([254, 255]), data]); }
    if (encoding === 'nul') data = Buffer.from(`generic\0 ${value}`, 'utf8');
    writeFileSync(join(root, 'encoded.txt'), data);
    const head = save(root, 'Add encoded fixture');
    const change = collectDiff(root, base, head);
    expect(change.skipped).toEqual([]);
    expect(scanLines(change.lines, policy).map((finding) => finding.detector)).toEqual(expect.arrayContaining(['secret-reference', 'ipv4']));
  });

  it('does not rescan unchanged UTF-16 lines as additions', () => {
    const { root } = repository();
    const encoded = (value: string) => Buffer.concat([Buffer.from([255, 254]), Buffer.from(value, 'utf16le')]);
    writeFileSync(join(root, 'encoded.txt'), encoded(`${publicAddress}\n`));
    const base = save(root, 'Initial encoded fixture');
    writeFileSync(join(root, 'encoded.txt'), encoded(`${publicAddress}\nhttps://example.com\n`));
    const head = save(root, 'Add generic encoded text');
    expect(scanLines(collectDiff(root, base, head).lines, policy)).toEqual([]);
  });

  it('checks binary paths before content and extracts ASCII and UTF-16LE binary strings', () => {
    const { root, base } = repository();
    const custom: Policy = { ...policy, binaryExtensions: ['.png'], pathRules: [{ glob: '*.png', message: 'Synthetic path rule.' }] };
    const wide = ['host', 'synthetic-net', 'ts', 'net'].join('.');
    writeFileSync(join(root, 'sample.png'), Buffer.concat([Buffer.from([137, 255, 128, 0]), Buffer.from(reference), Buffer.from([0, 0, 255]), Buffer.from(wide, 'utf16le')]));
    const head = save(root, 'Add binary fixture');
    const change = collectDiff(root, base, head, '', custom);
    expect(change.skipped).toEqual(['binary:sample.png']);
    expect(scanLines(change.lines, custom).map((finding) => finding.detector)).toEqual(expect.arrayContaining(['forbidden-path', 'secret-reference', 'tailnet-host']));
    expect(scanLines(collectTree(root, head, custom).lines, custom).map((finding) => finding.detector)).toContain('forbidden-path');
  });

  it('recognizes sibling manifests and checks lockfile URLs, hosts and every other detector', () => {
    const { root, base } = repository();
    const custom = { ...policy, registryHosts: ['registry.npmjs.org'] };
    writeFileSync(join(root, 'package.json'), '{}');
    writeFileSync(join(root, 'pnpm-lock.yaml'), `version: ${publicAddress}\nresolved: https://${publicAddress}/package.tgz\nregistry: https://registry.npmjs.org/package\n${reference}\n`);
    const head = save(root, 'Add dependency fixture');
    const change = collectDiff(root, base, head, '', custom);
    expect(change.skipped).toEqual([]);
    const findings = scanLines(change.lines, custom);
    expect(findings.filter((finding) => finding.detector === 'ipv4')).toHaveLength(1);
    expect(findings.map((finding) => finding.detector)).toEqual(expect.arrayContaining(['registry-host', 'secret-reference']));
    expect(change.patches.map((patch) => patch.content).join('\n')).toContain('registry.npmjs.org');
  });

  it('does not parse package-manager locators as lockfile network hosts', () => {
    const { root, base } = repository();
    const custom = { ...policy, registryHosts: ['registry.npmjs.org'] };
    writeFileSync(join(root, 'package.json'), '{}');
    const descriptors = ['npm:^1.2.3', 'workspace:*', 'file:../package', 'link:../package', 'patch:package.patch', 'portal:../package', 'catalog:default'];
    writeFileSync(join(root, 'yarn.lock'), descriptors.map((descriptor) => `"synthetic-package@${descriptor}":\n  resolution: "synthetic-package@${descriptor.replace('^', '')}"`).join('\n') + '\n"synthetic-package@https://registry.npmjs.org/package":\n');
    const head = save(root, 'Add locator fixtures');
    const change = collectDiff(root, base, head, '', custom);
    expect(change.skipped).toEqual([]);
    expect(change.lines.some((line) => line.path === 'yarn.lock' && line.lockfile)).toBe(true);
    expect(scanLines(change.lines, custom)).toEqual([]);
    const findings = scanLines([{ path: 'yarn.lock', line: 1, text: 'synthetic-package@https://registry.npmjs.org/package', lockfile: true }], policy);
    expect(findings.map((finding) => [finding.detector, finding.evidence])).toEqual([['registry-host', 'regi…']]);
  });

  it('scans PR title and real body lines including tab boundaries', () => {
    const { root, base } = repository();
    const token = `ghp_${'a'.repeat(36)}`;
    const change = collectDiff(root, base, base, JSON.stringify({ title: endpoint, body: `Notes:\n${publicAddress}\n${token}\ntoken\t${token}` }));
    const findings = scanLines(change.lines, policy);
    expect(findings.map((finding) => [finding.line, finding.detector])).toEqual(expect.arrayContaining([[1, 'address-host'], [3, 'ipv4'], [4, 'credential'], [5, 'credential']]));
  });

  it('supports CLI text mode, GITHUB_OUTPUT, stdin, private-term summary and usage errors', () => {
    const { root, base } = repository();
    writeFileSync(join(root, 'sample.txt'), `https://example.com\nsynthetic-secret-term\n${publicAddress}\n`);
    const head = save(root, 'Add text fixture');
    const prFile = join(root, 'pr.json');
    const outputFile = join(root, 'github-output');
    writeFileSync(prFile, JSON.stringify({ title: 'Generic PR', body: null }));
    const fail = runCli(['--diff', base, head, '--pr-file', prFile], {
      cwd: root,
      env: { ...process.env, OSS_HYGIENE_PRIVATE_TERMS: 'synthetic-secret-term', GITHUB_OUTPUT: outputFile },
    });
    expect(fail.status).toBe(1);
    expect(fail.stdout).toContain('OSS_HYGIENE_PRIVATE_TERMS: enabled');
    expect(fail.stdout).toContain('Private-term matches: 1.');
    expect(fail.stdout).not.toContain('synthetic-secret-term');
    expect(readFileSync(outputFile, 'utf8')).toContain('completed=true');
    const stdinOk = runCli(['--stdin'], { cwd: root, input: 'https://example.com 192.0.2.1\n' });
    expect(stdinOk.status).toBe(0);
    expect(main([])).toBe(2);
    expect(main(['--diff', 'HEAD'])).toBe(2);
    expect(main(['--policy'])).toBe(2);
    expect(main(['--unknown'])).toBe(2);
    const originalCwd = process.cwd();
    const originalTerms = process.env.OSS_HYGIENE_PRIVATE_TERMS;
    const originalOutput = process.env.GITHUB_OUTPUT;
    try {
      process.chdir(root);
      process.env.OSS_HYGIENE_PRIVATE_TERMS = '';
      delete process.env.GITHUB_OUTPUT;
      expect(main(['--diff', base, base])).toBe(0);
      expect(main(['--tree', base, '--json'])).toBe(0);
      expect(main(['--diff', base, head, '--pr-file', prFile])).toBe(1);
    } finally {
      process.chdir(originalCwd);
      if (originalTerms === undefined) delete process.env.OSS_HYGIENE_PRIVATE_TERMS;
      else process.env.OSS_HYGIENE_PRIVATE_TERMS = originalTerms;
      if (originalOutput === undefined) delete process.env.GITHUB_OUTPUT;
      else process.env.GITHUB_OUTPUT = originalOutput;
    }
  });
});
