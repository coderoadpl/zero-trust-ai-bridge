import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { describe, expect, it } from 'vitest';

import { re2PatternEngine } from '../adapters/regex/re2js.js';
import { testClusterOwnerEquivalence } from '../scripts/deploy-test-cluster.js';

const repoRoot = fileURLToPath(new URL('..', import.meta.url));
const broadPrefix = '/api/v1/.+';
const commandEndpoints = ['/api/v1/sync', '/api/v1/access_tokens', '/api/v1/access_tokens/migrate_personal_token'];
const resourcePaths = ['/api/v1/tasks', '/api/v1/tasks/123', '/api/v1/projects', '/api/v1/comments/9'];

const matcher = (regex: string): ((path: string) => boolean) => {
  const compiled = re2PatternEngine.compile({ regex, flags: undefined });
  if (!compiled.ok) throw new Error(`pattern ${regex} does not compile`);
  return (path) => compiled.value.test(path);
};

const pathPatterns = (doc: string): string[] => [...doc.matchAll(/path~=([^'`\s]+)/gu)].map((match) => match[1] ?? '');

describe('the Todoist path-prefix note of the secret docs', () => {
  it('shows that the broad prefix of the README grant admits the command and token endpoints', () => {
    const broad = matcher(broadPrefix);

    expect(commandEndpoints.filter(broad)).toEqual(commandEndpoints);
  });

  for (const file of ['README.md', 'docs/agents/README.md']) {
    it(`${file} names the endpoints the prefix admits and a narrower pattern that excludes them`, async () => {
      const doc = await readFile(join(repoRoot, file), 'utf8');
      const narrower = pathPatterns(doc).filter((pattern) => pattern !== broadPrefix);

      expect(doc).toContain('`/api/v1/sync`');
      expect(doc).toContain('`/api/v1/access_tokens`');
      expect(doc).toMatch(/advisory/u);
      expect(doc).toContain(`path~=${broadPrefix}`);
      expect(narrower).toHaveLength(1);
      const narrow = matcher(narrower[0] ?? '');
      expect(commandEndpoints.filter(narrow)).toEqual([]);
      expect(resourcePaths.filter(narrow)).toEqual(resourcePaths);
    });
  }
});

describe('the scrubbing control of the threat model', () => {
  const flattened = (text: string): string => text.replace(/\s+/gu, ' ');

  it('names exactly which character references are decoded and keeps the rest as residual 3', async () => {
    const doc = flattened(await readFile(join(repoRoot, 'docs/threat-model.md'), 'utf8'));
    const control = /\*Reflection is scrubbed\.\*.*?(?= - \*)/u.exec(doc)?.[0] ?? '';
    const residual = /3\. \*\*Scrubbing defends.*?(?= 4\. )/u.exec(doc)?.[0] ?? '';

    expect(control).toContain('decimal and hexadecimal character references and the named references of ASCII characters');
    expect(control).not.toContain('named HTML character references');
    expect(residual).toContain('a named reference of a non-ASCII character (`&auml;`) is not decoded');
  });
});

describe('the scrubber cost residual of the threat model', () => {
  it('states the four-decoding worst case without extrapolating other shapes', async () => {
    const doc = (await readFile(join(repoRoot, 'docs/threat-model.md'), 'utf8')).replace(/\s+/gu, ' ');
    const residual = /10\. \*\*.*?(?= \*\*Token scope|$)/u.exec(doc)?.[0] ?? '';

    expect(residual).toContain('four decodings, at most four first and sixteen second views');
    expect(residual).toContain('layout (text, parsed literals, unparsed literals) and value (absent, held once), at 1 MiB and 2 MiB, has 12 cells');
    expect(residual).toContain('The maximum is unparsed literals holding a value: 2.44 s at 2 MiB and 1.21 s at 1 MiB');
    expect(residual).toContain('386 MiB');
    expect(residual).toContain('3.7/7.4 s');
    for (const removed of ['6.88 s', '507 MiB', 'U+00FF', 'Latin-1', '4.52 s', 'every other shape stays within 20 %']) expect(residual).not.toContain(removed);
    expect(residual).not.toMatch(/\bsix\b/u);
  });

  it('builds the scrubbing control from four decodings with no value-dependent reading', async () => {
    const doc = (await readFile(join(repoRoot, 'docs/threat-model.md'), 'utf8')).replace(/\s+/gu, ' ');
    const control = /\*Reflection is scrubbed\.\*.*?(?= - \*)/u.exec(doc)?.[0] ?? '';

    expect(control).toContain('built from four decodings');
    expect(control).toContain('Secret values are printable ASCII, so no value set adds a reading of the escapes.');
    for (const removed of ['U+00FF', 'Latin-1', 'the list gains']) expect(control).not.toContain(removed);
  });
});

describe('the Phase 10 audit decision record', () => {
  it('includes the last entry in the opening paragraph entry range', async () => {
    const doc = await readFile(join(repoRoot, 'docs/secret-pools-decisions.md'), 'utf8');
    const section = doc.split('## Phase 10 audit')[1] ?? '';
    const opening = section.split('\n1. ')[0] ?? '';
    const entries = [...section.matchAll(/^(\d+)\. /gmu)].map((match) => Number(match[1]));
    const ranges = [...opening.matchAll(/entries (\d+) to (\d+)|entry (\d+) records/giu)];
    const lastRange = ranges.at(-1);
    const rangeStart = Number(lastRange?.[1] ?? lastRange?.[3]);
    const rangeEnd = Number(lastRange?.[2] ?? lastRange?.[3]);

    expect(entries.length).toBeGreaterThan(0);
    expect(entries).toEqual(Array.from({ length: entries.length }, (_, index) => index + 1));
    expect(lastRange).toBeDefined();
    expect(entries.at(-1)).toBeGreaterThanOrEqual(rangeStart);
    expect(entries.at(-1)).toBeLessThanOrEqual(rangeEnd);
    expect(opening).toContain('`fea2cd8..79fb08a`');
    expect(opening).toContain('`79fb08a..HEAD`');
    expect(opening).toContain('K-28 to K-34');
    expect(opening.replace(/\s+/gu, ' ')).toContain('FR-1 of the final read with two wiring tests in `deea23c`');
    expect(opening.replace(/\s+/gu, ' ')).toContain('Entries 26, 44 and 54 are rewritten in place for K-35; entry 56 records its remaining choice.');
    expect(opening.replace(/\s+/gu, ' ')).toContain('Entries 22, 27, 31, 42, 46, 50 and 51 are rewritten in place for FR-2; entry 57 records the decision.');
  });
});

describe('the FR-2 removal in the audit report', () => {
  const sectionOf = (doc: string, heading: string): string => doc.split(`### ${heading}`)[1]?.split('\n### ')[0]?.split('\n## ')[0] ?? '';

  it('records the owner decision, drops the two acceptance lines and keeps every pending count true', async () => {
    const doc = await readFile(join(repoRoot, 'docs/audits/secret-pools-audit.md'), 'utf8');
    const pending = doc.split('## 4. Pending owner acceptance')[1]?.split('\n## 5.')[0] ?? '';
    const acceptanceLines = pending.split('\n').filter((line) => line.startsWith('Accepted by:'));
    const flat = (text: string): string => text.replace(/\s+/gu, ' ');

    expect(flat(sectionOf(doc, '4.14 The one-byte-per-escape decodings act only on values the domain refuses'))).toContain(
      'The owner chose removal (option a) on 2026-11-19; it was done in the commit named `🐛 Review F-1: remove the Latin-1 decodings of the scrubber`.',
    );
    expect(sectionOf(doc, '4.14 The one-byte-per-escape decodings act only on values the domain refuses')).not.toContain('Accepted by:');
    expect(sectionOf(doc, '4.13 K-36 stays open (low)')).not.toContain('Accepted by:');
    expect(flat(sectionOf(doc, '4.13 K-36 stays open (low)'))).toContain('not applicable (removed with FR-2)');
    expect(doc).toContain('| K-36 | low | four budget rows of ruling T removed without a decision | not applicable (removed with FR-2) |');
    expect(doc).toMatch(/\| FR-2 \| low \| code \| .* \| fixed after the audit \(the commit named `🐛 Review F-1: remove the Latin-1 decodings of the scrubber`\) \|/u);
    expect(acceptanceLines).toHaveLength(12);
    expect(flat(pending)).toContain(`are the ${String(acceptanceLines.length)} items the orchestrator lists for acceptance`);
  });
});

describe('the provisional acceptance of the audit report', () => {
  it('notes the provisional acceptance of 2026-11-19 at the top of section 4 and leaves every acceptance line blank', async () => {
    const doc = await readFile(join(repoRoot, 'docs/audits/secret-pools-audit.md'), 'utf8');
    const pending = doc.split('## 4. Pending owner acceptance')[1]?.split('\n## 5.')[0] ?? '';
    const beforeFirstEntry = (pending.split('\n### ')[0] ?? '').replace(/\s+/gu, ' ');

    expect(beforeFirstEntry).toContain(
      'On 2026-11-19 the owner wrote in the project thread that he accepts every entry of this section for now, before his own testing; the acceptance lines stay blank until he confirms after testing.',
    );
    expect(pending.split('\n').filter((line) => line.startsWith('Accepted by:'))).toEqual(Array.from({ length: 12 }, () => 'Accepted by: ____ on ____'));
  });
});

describe('the explicit sandbox exceptions', () => {
  const flattenedDoc = async (file: string): Promise<string> => (await readFile(join(repoRoot, file), 'utf8')).replace(/\s+/gu, ' ');
  const exceptionsSection = (doc: string): string => doc.split('## Sandbox-only exceptions')[1]?.split(' ## ')[0] ?? '';
  const threatModelSection = (doc: string, heading: string): string => doc.split(`## ${heading}`)[1]?.split(' ## ')[0] ?? '';
  const ownerConfirmation =
    'Both sandbox exceptions require explicit operator acceptance before use; they permit only synthetic or agent-readable values and never authorize production custody.';

  it('requires explicit operator acceptance and synthetic-only custody for both exceptions', async () => {
    const ops = await flattenedDoc('docs/ops/test-server.md');
    const threatModel = await flattenedDoc('docs/threat-model.md');
    const coLocated = threatModelSection(threatModel, '1. The co-located agent (SR-23)');
    const pathHosting = /Path hosting \(`ZTAB_PUBLIC_BASE_PATH`.*?(?= Owner token rotation is refused)/u.exec(threatModel)?.[0] ?? '';

    for (const text of [exceptionsSection(ops), coLocated, pathHosting]) expect(text).toContain(ownerConfirmation);
  });

  it('the self-hosting doc and threat model retain the owner-equivalence warning', async () => {
    const ops = await flattenedDoc('docs/ops/test-server.md');
    const threatModel = await flattenedDoc('docs/threat-model.md');
    const coLocated = threatModelSection(threatModel, '1. The co-located agent (SR-23)');

    for (const text of [exceptionsSection(ops), coLocated]) {
      expect(text).toContain(testClusterOwnerEquivalence);
      expect(text).toContain('a recorded exception to the deployment rule of threat model §1, limited to the test cluster');
      expect(text).toContain('the owner initialises and holds the owner token, and agents hold no access to its namespace');
    }
    expect(ops).not.toContain('the owner token stays on the deploying host');
    expect(ops).not.toMatch(/\(approval mode, `http\.request`/u);
  });

  it('the self-hosting doc says the peer guard admits every ingress client', async () => {
    const ops = await flattenedDoc('docs/ops/test-server.md');
    const threatModel = await flattenedDoc('docs/threat-model.md');
    const peerGuardAdmitsAll =
      'Behind the ingress the owner peer allowlist and the session peer binding admit every client of the ingress, so owner access rests on the owner token or session alone.';
    const pathHosting = /Path hosting \(`ZTAB_PUBLIC_BASE_PATH`.*?(?= Owner token rotation is refused)/u.exec(threatModel)?.[0] ?? '';

    for (const text of [exceptionsSection(ops), pathHosting]) {
      expect(text).toContain(peerGuardAdmitsAll);
      expect(text).toContain('a recorded exception to threat model §1a, limited to the test cluster');
    }
    expect(ops).not.toContain('is reached by nothing else');
  });
});

describe('the server-side lint boundary of the threat model', () => {
  it('names the Google and test exemptions in the A3 allow-list clause and the webhook network exemption', async () => {
    const doc = await readFile(join(repoRoot, 'docs/threat-model.md'), 'utf8');
    const asset = doc.split('\n').find((line) => line.startsWith('| A3 | The bridge host')) ?? '';
    const clause = /for admitted.*?allow-lists:/u.exec(asset)?.[0] ?? '';

    expect(clause).toContain('outside the Google adapters (`adapters/google/**/*.ts`) and tests');
    expect(clause).toContain('the egress adapter and the owner webhook included');
    expect(asset).toContain('outside the owner webhook (`apps/server/src/notifier.ts`), the Google adapters and tests');
    expect(asset).toContain('`.jsx`, `.cjs`, `.cts`, `.mjs` and `.mts` files as a whole');
    expect(asset).toContain('no `package.json` between the repository root and any server-side file');
    expect(asset).toContain("the nearest `package.json` of every server-side file is the repository root's, whose `type` must be `module`");
    expect(asset).toContain('the CommonJS scope objects `module` and `exports` is refused by the scope-aware `no-restricted-globals` rule');
    expect(asset).not.toContain('no nested `package.json`');
    expect(asset).toContain('server-side-stays-inside');
    expect(asset).toContain('server-side-resolves');
    expect(asset).toContain('`apps/server/src/version.ts` reading the root `package.json` as version data');
    expect(asset).toContain('a review tripwire, not a sandbox');
    expect(asset).toContain('`process.stdout.constructor`');
    expect(asset).toContain('third-party packages and code built at run time');
  });
});
