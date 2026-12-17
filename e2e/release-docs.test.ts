import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { beforeAll, describe, expect, it } from 'vitest';

const repoRoot = fileURLToPath(new URL('..', import.meta.url));

const flat = (text: string): string => text.replace(/\s+/gu, ' ').trim();

const sectionOf = (markdown: string, heading: string): string => {
  const start = markdown.indexOf(`${heading}\n`);
  if (start === -1) return '';
  const rest = markdown.slice(start + heading.length + 1);
  const level = /^#+/u.exec(heading)?.[0].length ?? 1;
  const next = rest.search(new RegExp(`^#{1,${String(level)}} `, 'mu'));
  return next === -1 ? rest : rest.slice(0, next);
};

const tableAfter = (text: string, lead: string): string[] => {
  const start = text.indexOf(lead);
  if (start === -1) return [];
  const lines = text.slice(start + lead.length).split('\n');
  const first = lines.findIndex((line) => line.startsWith('|'));
  if (first === -1) return [];
  const rows: string[] = [];
  for (const line of lines.slice(first)) {
    if (!line.startsWith('|')) break;
    rows.push(line);
  }
  return rows.slice(2);
};

const firstCell = (row: string): string => row.split('|')[1]?.trim() ?? '';

const residualItems = (text: string, from: number, to: number): Map<number, string> => {
  const items = new Map<number, string>();
  for (const match of text.matchAll(/^(\d+)\. ([\s\S]*?)(?=^\d+\. |^\*\*|^## |(?![\s\S]))/gmu)) {
    const number = Number(match[1]);
    if (number >= from && number <= to) items.set(number, flat(match[2] ?? ''));
  }
  return items;
};

describe('the secret release section of the threat model against PRD v4', () => {
  let prd = '';
  let threatModel = '';
  let release = '';

  beforeAll(async () => {
    prd = await readFile(join(repoRoot, 'tasks/prd-zero-trust-ai-bridge-v4.md'), 'utf8');
    threatModel = await readFile(join(repoRoot, 'docs/threat-model.md'), 'utf8');
    release = sectionOf(threatModel, '## 13. Secret release (PRD v4)');
  });

  it('carries the four assets of §3.47 row for row', () => {
    const prdAssets = tableAfter(sectionOf(prd, '### 3.47 Threat model delta'), '**New assets.**');

    expect(prdAssets.map(firstCell)).toEqual(['A5', 'A6', 'A7', 'A8']);
    expect(tableAfter(release, '**Assets.**')).toEqual(prdAssets);
  });

  it('carries every attacker row of §3.47 whole, apart from the PRD section references the threat model cannot carry (N-18)', () => {
    const prdGoals = tableAfter(sectionOf(prd, '### 3.47 Threat model delta'), '**Attacker goals and mitigations.**');
    const goals = tableAfter(release, '**Attacker goals and mitigations.**');
    const allowedDifferences = new Map<string, readonly [string, string]>([
      ['Get a value after the owner changed the configuration', ['collect re-checks every condition (§3.51);', 'collect re-checks every condition;']],
      ['Use the value outside the profile', ['(§3.52, residual 12)', '(residual 12)']],
    ]);
    const asInThreatModel = (row: string): string => {
      const difference = allowedDifferences.get(firstCell(row));
      return difference === undefined ? row : row.replace(...difference);
    };

    expect(prdGoals).toHaveLength(9);
    expect([...allowedDifferences.keys()].every((goal) => prdGoals.some((row) => firstCell(row) === goal && asInThreatModel(row) !== row))).toBe(true);
    expect(goals).toEqual(prdGoals.map(asInThreatModel));
    expect(goals.find((row) => row.includes('Use the value outside the profile'))).toContain('**not mitigated**');
  });

  it.each([
    ['at request', 'at request', 'at collect', ['the kill switch', 'the server switch', 'the grant check', 'the `clientRef` replay']],
    [
      'at collect',
      'at collect',
      '; the HTTP path',
      ['the kill switch', 'the server switch', 'the release status', 'the credential', 'the grant', 'the lease of a lease release', 'the profile', "the secret's revocation"],
    ],
  ] as const)('names in §3.47 row 1 every check the code runs %s before the release mode, in its order (N-17)', (_when, from, to, checks) => {
    const prdGoals = tableAfter(sectionOf(prd, '### 3.47 Threat model delta'), '**Attacker goals and mitigations.**');
    const mitigation = prdGoals[0]?.split('|')[3] ?? '';
    const span = mitigation.slice(mitigation.indexOf(from), mitigation.indexOf(to));
    const positions = checks.map((check) => span.indexOf(check));

    expect(mitigation).not.toContain('before any other check');
    expect(mitigation).toContain('release mode `off` refuses every new request and every collect (`release_disabled`); only these checks come first');
    expect(positions.every((position) => position >= 0)).toBe(true);
    expect(positions).toEqual([...positions].sort((left, right) => left - right));
  });

  it('states residuals 11 to 17 as §3.47 does, numbered after the ten of §12', () => {
    const prdResiduals = residualItems(sectionOf(prd, '### 3.47 Threat model delta'), 11, 17);
    const residuals = residualItems(release.slice(Math.max(0, release.indexOf('**Residual risks**'))), 11, 17);
    const normalised = (text: string): string => text.replaceAll('TM §1', '§1');

    expect([...prdResiduals.keys()]).toEqual([11, 12, 13, 14, 15, 16, 17]);
    expect([...residuals.keys()]).toEqual([11, 12, 13, 14, 15, 16, 17]);
    for (const [number, text] of prdResiduals) expect(residuals.get(number), `residual ${String(number)}`).toBe(normalised(text));
  });

  it('carries the table of §3.52 row for row', () => {
    const prdTable = tableAfter(sectionOf(prd, '### 3.52 What the device can and cannot enforce'), 'the CLI uses, and it runs under the same uid as the child.');

    expect(prdTable).toHaveLength(11);
    expect(tableAfter(release, 'uses, and it runs under the same uid as the child.')).toEqual(prdTable);
  });

  it('calls a releasable secret one the granted devices agents hold (SR-50)', () => {
    expect(flat(release)).toContain("A releasable secret is a secret the granted devices' agents hold");
  });

  it('opens §12 with SR-36 holding for every secret whose release mode is off', () => {
    const opening = flat(sectionOf(threatModel, '## 12. Secret pools (PRD v3)').split('**Assets.**')[0] ?? '');

    expect(opening).toContain('SR-36 (no value leaves the bridge) holds for every secret whose release mode is `off`');
    expect(opening).toContain('§13 (SR-44 to SR-50)');
  });

  it('names the five release doctor checks of §3.57', () => {
    const doctorControl = /\*Doctor\.\*.*?(?= - \*)/u.exec(flat(release))?.[0] ?? '';

    for (const id of ['release.enabled', 'release.lease', 'release.argv', 'release.stdout', 'release.overdue']) expect(doctorControl).toContain(`\`${id}\``);
  });
});

describe('the release section of the agent guides', () => {
  const guideSection = async (file: string): Promise<string> =>
    flat(sectionOf((await readFile(join(repoRoot, file), 'utf8')).replace(/^```[^\n]*\n[\s\S]*?^```$/gmu, ''), '## Secret release'));

  it.each([
    ['docs/agents/README.md', ['Never collect a value outside a profile command', 'Never store a released value', 'tell your user its id']],
    ['docs/agents/skill/SKILL.md', ['Never collect a value outside a profile command', 'Never store a released value', 'tell your user the release id']],
  ] as const)('%s states the three release rules', async (file, rules) => {
    const section = await guideSection(file);

    expect(section.length).toBeGreaterThan(0);
    for (const rule of rules) expect(section).toContain(rule);
    expect(section).toMatch(/hold the value|agents of the granted devices hold/u);
  });

  it('says the agent registry names the release mode, with no open owner question left (N-9)', async () => {
    const section = await guideSection('docs/agents/README.md');
    const guide = flat(await readFile(join(repoRoot, 'docs/agents/README.md'), 'utf8'));

    expect(section).toContain('`ztab secrets available` names the release mode of a secret you call through HTTP');
    expect(guide).toContain('and, for a secret the owner made releasable, its `releaseMode`');
    expect(guide).not.toContain('Open owner question');
  });
});
