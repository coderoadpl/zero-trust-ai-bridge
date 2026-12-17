import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import { describe, expect, it } from 'vitest';
import { z } from 'zod';

import { validateSecretValue, type SecretPlacement, type SecretValue } from '#core/domain/index.js';

import { randomSource, type Random } from '../../e2e/random-source.js';
import { exposedForms, listedForms } from '../../e2e/scrub-oracle.js';
import { createScrubber, DECODINGS, secretMarker } from './scrub.js';

const token = 'tok_live_9f8e7d6c5b4a3210';
const marker = '[ztab-secret:apis/todoist]';
const tokenScrubber = createScrubber({ pool: 'apis', name: 'todoist', values: [{ kind: 'token', value: token }] });

const printable = Array.from({ length: 0x7e - 0x21 + 1 }, (_, index) => String.fromCharCode(0x21 + index));

const generatedValue = (random: Random): string => Array.from({ length: random.int(16, 256) }, () => random.pick(printable)).join('');

const FILLER_WORDS = ['alpha', 'Beta', 'id=42', '100%', 'a&b', 'C:\\path', '1+1', '&amp;', '&#169;', '%zz', '\\q', 'café', '中文', '😀', '"quoted"', 'x/y', '<tag>', 'é=é', '#hash'];

const filler = (random: Random, words: number): string => Array.from({ length: words }, () => random.pick(FILLER_WORDS)).join(' ');

const jsonUnicodeDecoded = (text: string): string => text.replace(/\\u([0-9a-fA-F]{4})/gu, (_, unit: string) => String.fromCharCode(Number.parseInt(unit, 16)));

const twoLayerViews = (text: string): readonly string[] => {
  const unescaped = jsonUnicodeDecoded(text);
  return [
    unescaped.replace(/%([0-9a-fA-F]{2})/gu, (_, hex: string) => String.fromCharCode(Number.parseInt(hex, 16))),
    unescaped.replace(/&#([0-9]+);?/gu, (_, decimal: string) => String.fromCharCode(Number.parseInt(decimal, 10))).replaceAll('&amp;', '&'),
  ];
};

const scrubberFor = (values: readonly string[]) =>
  createScrubber({ pool: 'apis', name: 'todoist', values: values.map((value): SecretValue => ({ kind: 'token', value })) });

describe('createScrubber', () => {
  it('builds the marker from the pool and the secret name', () => {
    expect(secretMarker('apis', 'todoist')).toBe(marker);
    expect(tokenScrubber.marker).toBe(marker);
  });

  it('replaces every literal occurrence of the value and counts the replacements', () => {
    expect(tokenScrubber.scrub(`a ${token} b ${token}${token}`)).toEqual({ text: `a ${marker} b ${marker}${marker}`, count: 3 });
    expect(tokenScrubber.scrub('nothing to see')).toEqual({ text: 'nothing to see', count: 0 });
  });

  it('covers every undestroyed version and treats regular-expression characters literally', () => {
    const previous = 'old.value+(with)[re]{chars}|^$\\/?*';
    const scrubber = createScrubber({ pool: 'apis', name: 'todoist', values: [{ kind: 'token', value: token }, { kind: 'token', value: previous }] });

    expect(scrubber.scrub(`${previous} and ${token} but not oldXvalue`)).toEqual({ text: `${marker} and ${marker} but not oldXvalue`, count: 2 });
    expect(scrubber.scrub(Buffer.from(previous).toString('base64'))).toEqual({ text: marker, count: 1 });
  });

  it('scrubs the basic password alone and username:password as one occurrence, never the username alone', () => {
    const scrubber = createScrubber({
      pool: 'dev',
      name: 'registry',
      values: [{ kind: 'basic', username: 'robot account', password: 'p4ssw0rd-0123456789' }],
    });
    const pair = 'robot account:p4ssw0rd-0123456789';

    expect(scrubber.scrub(`${pair} / p4ssw0rd-0123456789 / robot account`)).toEqual({
      text: '[ztab-secret:dev/registry] / [ztab-secret:dev/registry] / robot account',
      count: 2,
    });
    expect(scrubber.scrub(`${Buffer.from(pair).toString('base64')} ${new URLSearchParams([['u', pair]]).toString()}`)).toEqual({
      text: '[ztab-secret:dev/registry] u=[ztab-secret:dev/registry]',
      count: 2,
    });
    expect(scrubber.scrub(Buffer.from('robot account').toString('base64'))).toEqual({ text: Buffer.from('robot account').toString('base64'), count: 0 });
  });

  it('leaves text unchanged when no value is known', () => {
    expect(createScrubber({ pool: 'apis', name: 'todoist', values: [] }).scrub(token)).toEqual({ text: token, count: 0 });
  });

  const bytes = Buffer.from(token);
  const percentEvery = [...bytes].map((byte) => `%${byte.toString(16)}`).join('');
  const embedded = (prefix: string) => Buffer.concat([Buffer.from(prefix), bytes, Buffer.from('!tail')]).toString('base64');

  it.each([
    ['standard base64 with padding', bytes.toString('base64')],
    ['standard base64 without padding', bytes.toString('base64').replace(/=+$/u, '')],
    ['base64url without padding', bytes.toString('base64url')],
    ['base64url with padding', `${bytes.toString('base64url')}==`],
    ['lowercase hex', bytes.toString('hex')],
    ['uppercase hex', bytes.toString('hex').toUpperCase()],
    ['the encodeURIComponent form', encodeURIComponent(token)],
    ['the every-byte percent form with lowercase escapes', percentEvery],
    ['the every-byte percent form with uppercase escapes', percentEvery.toUpperCase()],
    ['the JSON string-escaped form', JSON.stringify(token).slice(1, -1)],
    ['arbitrary \\u escaping', Array.from(token).map((character, index) => (index % 3 === 0 ? `\\u${character.charCodeAt(0).toString(16).padStart(4, '0')}` : character)).join('')],
    ['decimal character references', Array.from(token).map((character) => `&#${String(character.charCodeAt(0))};`).join('')],
    ['hex character references without semicolons', Array.from(token).map((character) => `&#X${character.charCodeAt(0).toString(16)}`).join('')],
  ])('replaces %s of the value with the marker', (_name, form) => {
    expect(tokenScrubber.scrub(`before ${form} after`)).toEqual({ text: `before ${marker} after`, count: 1 });
  });

  it.each([
    ['no prefix', ''],
    ['a one-byte prefix', 'x'],
    ['a two-byte prefix', 'xy'],
  ])('finds the value inside a longer base64 blob with %s', (_name, prefix) => {
    const scrubbed = tokenScrubber.scrub(`blob=${embedded(prefix)}`);

    expect(scrubbed.count).toBe(1);
    expect(scrubbed.text).toContain(marker);
    expect(exposedForms(scrubbed.text, [token])).toEqual([]);
  });

  it('scrubs JSON, slash-escaped and named-entity forms of a value that holds special characters', () => {
    const special = 'k3y/with"quote\\and&amp;<tag>+plus%41';
    const scrubber = scrubberFor([special]);
    const html = special.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;').replaceAll('"', '&quot;').replaceAll('/', '&sol;');
    const forms = [
      JSON.stringify(special).slice(1, -1),
      JSON.stringify(special).slice(1, -1).replaceAll('/', '\\/'),
      html,
      encodeURIComponent(special),
      new URLSearchParams([['k', special]]).toString().slice(2),
      encodeURIComponent(Buffer.from(special).toString('base64')),
      encodeURIComponent(Buffer.from(special).toString('base64url')),
    ];

    for (const form of forms) expect(scrubber.scrub(`[ ${form} ]`)).toEqual({ text: `[ ${marker} ]`, count: 1 });
  });

  it('handles a short value behind long padded numeric entities written as JSON escapes', () => {
    const padded = Array.from(token).map((character) => `\\u0026#${'0'.repeat(10_000)}${String(character.charCodeAt(0))};`).join('');

    expect(tokenScrubber.scrub(padded)).toEqual({ text: marker, count: 1 });
  });

  it('keeps entities, escapes and percent sequences that do not decode to the value, including astral characters', () => {
    const text = `&#x1F600;&bogus;&#0;&#9999999;\\q%zz+ ${Array.from(token).map((character) => `&#${String(character.charCodeAt(0))};`).join('')} &#x1F600;`;

    expect(tokenScrubber.scrub(text)).toEqual({ text: `&#x1F600;&bogus;&#0;&#9999999;\\q%zz+ ${marker} &#x1F600;`, count: 1 });
  });

  it('reads percent runs as UTF-8 and a run that is not UTF-8 one byte per character', () => {
    const utf8 = 'clé_ключ_😀_0123456789';
    const latin1 = 'café_À¯_0123456789';

    expect(scrubberFor([utf8]).scrub(`a ${encodeURIComponent(utf8)} b`)).toEqual({ text: `a ${marker} b`, count: 1 });
    expect(scrubberFor([latin1]).scrub('a caf%E9_%C0%AF_0123456789 b')).toEqual({ text: `a ${marker} b`, count: 1 });
  });

  it('leaves a named reference of a non-ASCII character as residual 3', () => {
    const scrubber = scrubberFor(['p\u00e4sswort_0123456789']);

    expect(scrubber.scrub('<p>p&auml;sswort_0123456789</p>')).toEqual({ text: '<p>p&auml;sswort_0123456789</p>', count: 0 });
    expect(scrubber.scrub('<p>p&#228;sswort_0123456789</p>')).toEqual({ text: `<p>${marker}</p>`, count: 1 });
  });

  it('scrubs a percent-encoded value hidden behind a JSON escape in plain text and in a JSON body', () => {
    const value = 'k3y/with+plus=eq-0123456789';
    const scrubber = scrubberFor([value]);
    const hidden = encodeURIComponent(value).replaceAll('%', '\\u0025');

    expect(scrubber.scrub(`a ${hidden} b`)).toEqual({ text: `a ${marker} b`, count: 1 });
    expect(scrubber.scrubBody(`{"echo":"${hidden}"}`, 'application/json')).toEqual({ body: { encoding: 'json', value: { echo: marker } }, count: 1 });
  });

  const digits = '12345678901234567890';
  const ampersandValue = 'tok&live_9f8e7d6c5b4a3210';
  const percentBehindJsonEscape = (value: string): string => [...Buffer.from(value)].map((byte) => `\\u0025${byte.toString(16)}`).join('');

  it.each([
    ['a digits-only value reflected as a JSON number', digits, `{"n":${digits},"u":"${percentBehindJsonEscape(digits)}"}`],
    ['a number that overflows a double next to a percent form', token, `{"n":1e400,"u":"${percentBehindJsonEscape(token)}"}`],
    ['a number that overflows a double next to an escaped entity form', ampersandValue, `{"n":1e400,"u":"${ampersandValue.replace('&', '\\u0026amp;')}"}`],
  ])('scrubBody runs the decoded-string pass when the scrubbed JSON cannot be returned as JSON: %s', (_name, value, document) => {
    const scrubbed = scrubberFor([value]).scrubBody(document, 'application/json');
    if (scrubbed.body.encoding !== 'text') throw new Error('expected a text body');
    const delivered = scrubbed.body.value;

    expect(scrubbed.count).toBeGreaterThanOrEqual(1);
    expect(exposedForms(delivered, [value])).toEqual([]);
    for (const view of twoLayerViews(delivered)) expect(view).not.toContain(value);
  });

  const goEscapedValue = "tok&live'9f8e7d6c5b4a3210";
  const percentWithOneUnicodeEscape = [...bytes].map((byte, index) => (index === 2 ? `\\u${byte.toString(16).padStart(4, '0')}` : `%${byte.toString(16)}`)).join('');
  const deliveredTextTypes = ['text/plain', 'text/json', 'text/javascript', 'text/html', 'application/xml', 'application/x-www-form-urlencoded'];
  const twoLayerDocuments = [
    ['the every-byte percent form with % written as a JSON escape', token, `{"u":"${percentBehindJsonEscape(token)}"}`],
    ['entity references for & and an apostrophe behind JSON escapes', goEscapedValue, `{"error":"bad token tok\\u0026amp;live\\u0026#39;9f8e7d6c5b4a3210"}`],
    ['the percent form with one character written as a JSON escape', token, `{"u":"${percentWithOneUnicodeEscape}"}`],
  ] as const;

  it.each(deliveredTextTypes.flatMap((type) => twoLayerDocuments.map(([name, value, document]) => [type, name, value, document] as const)))(
    'scrubBody finds a value behind a JSON escape plus one more encoding under every delivered text type: %s, %s',
    (type, _name, value, document) => {
      const scrubbed = scrubberFor([value]).scrubBody(document, type);
      const delivered = scrubbed.body.encoding === 'text' ? scrubbed.body.value : JSON.stringify(scrubbed.body.value);

      expect(scrubbed.count).toBeGreaterThanOrEqual(1);
      expect(exposedForms(delivered, [value])).toEqual([]);
      for (const view of twoLayerViews(delivered)) expect(view).not.toContain(value);
    },
  );

  it('scrubs the literals of an unparseable JSON body as deep as the strings of a parsed one', () => {
    const doubleEscaped = [...bytes].map((byte) => `\\\\u0025${byte.toString(16)}`).join('');
    const doubleUnicode = [...bytes].map((byte) => `\\\\u${byte.toString(16).padStart(4, '0')}`).join('');
    const parsed = tokenScrubber.scrubBody(`{"u":"${doubleEscaped}"}`, 'application/json');
    const unparsed = tokenScrubber.scrubBody(`{"n":1e400,"u":"${doubleEscaped}"}`, 'application/json');

    expect(tokenScrubber.scrub(doubleUnicode)).toEqual({ text: marker, count: 1 });
    expect(parsed).toEqual({ body: { encoding: 'json', value: { u: marker } }, count: 1 });
    expect(unparsed).toEqual({ body: { encoding: 'text', value: `{"n":1e400,"u":"${marker}"}` }, count: 1 });
  });

  it('keeps string literals of an unparseable JSON body that do not decode or hold no value', () => {
    const document = `{"n":1e400,"bad":"\\q ${token}","plain":"\\u0041"}`;

    expect(tokenScrubber.scrubBody(document, 'application/json')).toEqual({
      body: { encoding: 'text', value: `{"n":1e400,"bad":"\\q ${marker}","plain":"\\u0041"}` },
      count: 1,
    });
  });

  it('delivers JSON media types as parsed JSON with scrubbed keys and strings, and anything else as scrubbed text', () => {
    expect(tokenScrubber.scrubBody(`{"${token}":[1,null,"x ${token}"]}`, 'application/problem+json')).toEqual({
      body: { encoding: 'json', value: { [marker]: [1, null, `x ${marker}`] } },
      count: 2,
    });
    expect(tokenScrubber.scrubBody(`{"broken": "${token}"`, 'application/json')).toEqual({ body: { encoding: 'text', value: `{"broken": "${marker}"` }, count: 1 });
    expect(tokenScrubber.scrubBody(`{"a":"${token}"}`, 'text/plain')).toEqual({ body: { encoding: 'text', value: `{"a":"${marker}"}` }, count: 1 });
  });

  it('scrubs error details deeply, keys included, and keeps non-string values', () => {
    const details = { reason: 'x', url: `https://h/?k=${encodeURIComponent(token)}`, list: [token, 3, null, { [token]: true }], nested: { at: 1 } };

    expect(tokenScrubber.scrubDetails(details)).toEqual({ reason: 'x', url: `https://h/?k=${marker}`, list: [marker, 3, null, { [marker]: true }], nested: { at: 1 } });
    expect(tokenScrubber.scrubDetails(undefined)).toBeUndefined();
    expect(tokenScrubber.scrubDetails(`message ${token}`)).toBe(`message ${marker}`);
  });
});

describe('scrubbing every one or two layers of encoding', () => {
  const lowerEscapes = (text: string): string => text.replace(/%[0-9A-F]{2}/gu, (escape) => escape.toLowerCase());
  const everyBytePercent = (text: string): string => [...Buffer.from(text)].map((byte) => `%${byte.toString(16).padStart(2, '0').toUpperCase()}`).join('');
  const codePoints = (text: string): readonly number[] => Array.from(text, (character) => character.codePointAt(0) ?? 0);
  const NAMED_REFERENCES: ReadonlyMap<string, string> = new Map(
    Object.entries({
      '"': 'quot', '&': 'amp', "'": 'apos', '<': 'lt', '>': 'gt', '/': 'sol', '\\': 'bsol', '+': 'plus', '%': 'percnt', '=': 'equals', ':': 'colon',
      ';': 'semi', '!': 'excl', '#': 'num', $: 'dollar', '(': 'lpar', ')': 'rpar', '*': 'ast', ',': 'comma', '.': 'period', '?': 'quest', '@': 'commat',
      '[': 'lsqb', ']': 'rsqb', '^': 'Hat', _: 'lowbar', '`': 'grave', '{': 'lcub', '|': 'verbar', '}': 'rcub',
    }),
  );

  const ENCODERS: readonly (readonly [name: string, encode: (text: string) => string])[] = [
    ['json', (text) => JSON.stringify(text).slice(1, -1)],
    ['json with \\/', (text) => JSON.stringify(text).slice(1, -1).replaceAll('/', '\\/')],
    ['json \\u for every unit', (text) => Array.from({ length: text.length }, (_, index) => `\\u${text.charCodeAt(index).toString(16).padStart(4, '0')}`).join('')],
    ['encodeURIComponent upper', encodeURIComponent],
    ['encodeURIComponent lower', (text) => lowerEscapes(encodeURIComponent(text))],
    ['every byte upper', everyBytePercent],
    ['every byte lower', (text) => lowerEscapes(everyBytePercent(text))],
    ['form', (text) => new URLSearchParams([['k', text]]).toString().slice(2)],
    ['named entities', (text) => Array.from(text, (character) => { const name = NAMED_REFERENCES.get(character); return name === undefined ? character : `&${name};`; }).join('')],
    ['decimal entities', (text) => codePoints(text).map((code) => `&#${String(code)};`).join('')],
    ['hex entities', (text) => codePoints(text).map((code) => `&#x${code.toString(16)};`).join('')],
  ];
  const encodings = [
    ...ENCODERS.map(([name, encode]) => ({ name, encode })),
    ...ENCODERS.flatMap(([inner, encodeInner]) => ENCODERS.map(([outer, encodeOuter]) => ({ name: `${inner} then ${outer}`, encode: (text: string) => encodeOuter(encodeInner(text)) }))),
  ];

  const base64Secret = 'key_a>t07aipw3?dl';
  const base64Text = Buffer.from(base64Secret).toString('base64');
  const cases = [
    { label: 'ascii specials and a non-ASCII letter', secret: `tok"li\\ve/9f&8e'7d<6c 5b+4a%32é10`, plain: `tok"li\\ve/9f&8e'7d<6c 5b+4a%32é10` },
    { label: 'a Cyrillic sentence with specials', secret: `ключ "key" & 'val' <x> 1+1=2 100% a/b \\ end`, plain: `ключ "key" & 'val' <x> 1+1=2 100% a/b \\ end` },
    { label: 'the padded base64 form', secret: base64Secret, plain: base64Text },
  ];
  const rows = cases.flatMap((entry) =>
    encodings.map((encoding) => ({ ...entry, encoding: encoding.name, encoded: encoding.encode(entry.plain) })).filter((row) => row.encoded !== row.plain),
  );
  const deliveredTypes = [
    'text/plain',
    'text/html',
    'text/xml',
    'text/javascript',
    'application/json',
    'application/problem+json',
    'application/xml',
    'application/atom+xml',
    'application/x-www-form-urlencoded',
  ];

  it('builds every single encoder and every ordered pair over values that hold every special character', () => {
    expect(encodings).toHaveLength(ENCODERS.length + ENCODERS.length ** 2);
    expect(Array.from(base64Text).filter((character) => '+/='.includes(character)).sort()).toEqual(['+', '/', '=']);
    expect(rows).toHaveLength(394);
  });

  it.each(deliveredTypes)('scrubs each generated row delivered as %s', (type) => {
    const failures = rows.flatMap((row) => {
      const scrubbed = scrubberFor([row.secret]).scrubBody(`start ${row.encoded} end`, type);
      const delivered = scrubbed.body.encoding === 'text' ? scrubbed.body.value : JSON.stringify(scrubbed.body.value);
      const exposed = exposedForms(delivered, [row.secret]);
      return scrubbed.count >= 1 && exposed.length === 0 ? [] : [`${row.label} / ${row.encoding}: count=${String(scrubbed.count)} exposed=${String(exposed.length)}`];
    });

    expect(failures).toEqual([]);
  });
});

describe('the ASCII premise of the four decodings', () => {
  const sixteen = 'abcdefghijklmnop';
  const placements: readonly SecretPlacement[] = [
    { kind: 'header', name: 'X-Api-Key', scheme: 'bearer' },
    { kind: 'header', name: 'X-Api-Key', scheme: 'token' },
    { kind: 'header', name: 'X-Api-Key', scheme: 'raw' },
    { kind: 'header', name: 'X-Api-Key', scheme: 'prefix', prefix: 'Key ' },
    { kind: 'query', name: 'key' },
    { kind: 'json_body', path: ['auth', 'token'] },
    { kind: 'cookie', name: 'session' },
    { kind: 'basic' },
  ];
  const latin1Supplement = Array.from({ length: 0x80 }, (_, index) => String.fromCharCode(0x80 + index));
  const valuesHolding = (placement: SecretPlacement, character: string): readonly SecretValue[] =>
    placement.kind === 'basic'
      ? [{ kind: 'basic', username: `me${character}`, password: sixteen }, { kind: 'basic', username: 'me', password: `${sixteen}${character}` }]
      : [{ kind: 'token', value: `${sixteen}${character}` }];
  const reasonOf = (placement: SecretPlacement, value: SecretValue): unknown => {
    const result = validateSecretValue(placement, value);
    return result.ok ? 'ok' : z.object({ reason: z.string() }).parse(result.error.details).reason;
  };

  it('every value kind and placement refuses each character from U+0080 to U+00FF as value_not_encodable, so no stored value needs a one-byte-per-escape reading', () => {
    const rows = placements.flatMap((placement) => latin1Supplement.flatMap((character) => valuesHolding(placement, character).map((value) => ({ placement, value }))));
    const admitted = rows.filter(({ placement, value }) => reasonOf(placement, value) !== 'value_not_encodable');

    expect(rows).toHaveLength(9 * 128);
    expect(admitted).toEqual([]);
    for (const placement of placements) for (const value of valuesHolding(placement, '')) expect(reasonOf(placement, value)).toBe('ok');
  });

  it('builds its views from exactly four decodings, for any value set', () => {
    const refusedValue = 'pw_\u00c2\u00a3_0123456789';
    const scrubber = scrubberFor([refusedValue, token]);

    expect(DECODINGS.map((decoding) => decoding.trigger)).toEqual(['\\', '%', '+', '&']);
    expect(scrubber.scrub(`a pw_%C2%A3_0123456789 ${encodeURIComponent(token)} b`)).toEqual({ text: `a pw_%C2%A3_0123456789 ${marker} b`, count: 1 });
  });
});

interface NodeRun {
  readonly status: number | null;
  readonly signal: NodeJS.Signals | null;
  readonly stdout: string;
  readonly stderr: string;
}

const runNode = (args: readonly string[], options: { readonly cwd: string; readonly timeout?: number }): Promise<NodeRun> =>
  new Promise((resolve) => {
    const child = spawn(process.execPath, args, { cwd: options.cwd, timeout: options.timeout });
    let stdout = '';
    let stderr = '';
    child.stdout.setEncoding('utf8').on('data', (chunk: string) => {
      stdout += chunk;
    });
    child.stderr.setEncoding('utf8').on('data', (chunk: string) => {
      stderr += chunk;
    });
    child.on('error', (cause) => {
      resolve({ status: null, signal: null, stdout, stderr: `${stderr}${cause.message}` });
    });
    child.on('close', (status, signal) => {
      resolve({ status, signal, stdout, stderr });
    });
  });

describe('scrubbing cost on a hostile body', () => {
  const scrubberModule = JSON.stringify(new URL('./scrub.ts', import.meta.url).href);
  const repositoryRoot = fileURLToPath(new URL('../../', import.meta.url));
  const everyDecodingTwice = '\\\\%2525&amp;amp;+%2B';

  it('scrubs 2 MiB bodies that trigger every decoding, once and at both layers, inside a 64 MiB old-space heap', async () => {
    const rows = [
      { repeated: false, unit: '%41&amp;\\n+', tail: ` ${encodeURIComponent(token).replaceAll('_', '%5F')} ` },
      { repeated: false, unit: everyDecodingTwice, tail: ` ${encodeURIComponent(encodeURIComponent(token).replaceAll('_', '%5F'))} ` },
      { repeated: true, unit: `${token} `, tail: '' },
    ];
    const script = `
      import { createScrubber } from ${scrubberModule};
      const scrubber = createScrubber({ pool: 'apis', name: 'todoist', values: [{ kind: 'token', value: ${JSON.stringify(token)} }] });
      const results = ${JSON.stringify(rows)}.map(({ unit, tail, repeated }) => {
        const head = repeated ? ${JSON.stringify(everyDecodingTwice)} : '';
        const occurrences = Math.floor((2_097_152 - head.length - tail.length) / unit.length);
        const start = performance.now();
        const scrubbed = scrubber.scrubBody(head + unit.repeat(occurrences) + tail, 'text/plain');
        return { count: scrubbed.count, expected: repeated ? occurrences : 1, tail: scrubbed.body.value.slice(-40), ms: performance.now() - start, maxRssMiB: process.resourceUsage().maxRSS / 1024 };
      });
      process.stdout.write(JSON.stringify(results));
    `;
    const child = await runNode(['--max-old-space-size=64', '--import', 'tsx', '--input-type=module', '-e', script], { cwd: repositoryRoot });

    expect({ status: child.status, signal: child.signal, outOfMemory: child.stderr.includes('heap out of memory') }).toEqual({ status: 0, signal: null, outOfMemory: false });
    const results = z.array(z.object({ count: z.number(), expected: z.number(), tail: z.string(), ms: z.number(), maxRssMiB: z.number() })).parse(JSON.parse(child.stdout));
    expect(results).toHaveLength(rows.length);
    expect(results.at(-1)?.count).toBe(80_658);
    for (const [index, result] of results.entries()) {
      const row = z.object({ repeated: z.boolean(), unit: z.string() }).parse(rows[index]);
      expect(result.count).toBe(result.expected);
      expect(result.tail).toBe(row.repeated ? `${marker} `.repeat(4).slice(-40) : `${row.unit.repeat(4)} ${marker} `.slice(-40));
      console.info(`heap row ${String(index)} / RSS ${result.maxRssMiB.toFixed(0)} MiB | 2 MiB | ${result.ms.toFixed(0)} ms`);
    }
  }, 60_000);

  it('scrubs 2 MiB bodies of many short string literals and of every decoding at both layers inside fixed budgets', async () => {
    const everyDecodingLiteral = '\\\\%25&amp;+%2B';
    const shapes = [
      { name: 'shortLiteralsParsed', unit: 'ab', layout: 'literals', budget: 500 },
      { name: 'shortLiteralsUnparsed', unit: 'ab', layout: 'literalsBesideOverflow', budget: 850 },
      { name: 'everyDecodingLiteralsParsed', unit: everyDecodingLiteral, layout: 'literals', budget: 5_000 },
      { name: 'everyDecodingLiteralsUnparsed', unit: everyDecodingLiteral, layout: 'literalsBesideOverflow', budget: 5_000 },
      { name: 'everyDecodingTwiceText', unit: everyDecodingTwice, layout: 'text', budget: 2_000 },
      { name: 'everyDecodingTwiceTextWithValue', unit: everyDecodingTwice, layout: 'textWithValue', budget: 4_500 },
      { name: 'noTriggers', unit: 'a', layout: 'text', budget: 35 },
      { name: 'everyDecodingOnce', unit: '%41&amp;\\n+', layout: 'text', budget: 1_700 },
      { name: 'unicodeOverflow', unit: Array.from(token, (character) => `\\u${character.charCodeAt(0).toString(16).padStart(4, '0')}`).join(''), layout: 'literalsBesideOverflow', budget: 450 },
      ...['escapedQuotes', 'loneBackslashTail', 'lonelyLiterals'].map((layout) => ({ name: layout, unit: 'unused', layout, budget: 450 })),
      ...[1, 2].map((sizeMiB) => ({ name: `worstFour@${String(sizeMiB)}`, sizeMiB, unit: everyDecodingLiteral, layout: 'literalsBesideOverflowWithValue', budget: sizeMiB === 1 ? 3_700 : 7_400 })),
    ];
    const script = `
      import { createScrubber } from ${scrubberModule};
      const token = ${JSON.stringify(token)};
      const scrubber = createScrubber({ pool: 'apis', name: 'todoist', values: [{ kind: 'token', value: token }] });
      let size = 2_097_152;
      const literals = (unit, prefix, held = false) => '{' + prefix + '"a":[' + (held ? JSON.stringify(token) + ',' : '') + ('"' + unit + '",').repeat(Math.floor((size - 64) / (unit.length + 3))) + '"x"]}';
      const repeated = (unit, tail) => unit.repeat(Math.floor((size - tail.length) / unit.length)) + tail;
      const layouts = {
        literals: (unit) => [literals(unit, ''), 'application/json'],
        literalsBesideOverflow: (unit) => [literals(unit, '"n":1e400,'), 'application/json'],
        literalsBesideOverflowWithValue: (unit) => [literals(unit, '"n":1e400,', true), 'application/json'],
        text: (unit) => [repeated(unit, ''), 'text/plain'],
        textWithValue: (unit) => [repeated(unit, ' ' + token), 'text/plain'],
        escapedQuotes: () => ['"' + '\\\\"'.repeat(size / 2), 'application/json'],
        loneBackslashTail: () => ['"' + '\\\\"'.repeat(size / 2 - 1) + '\\\\', 'application/json'],
        lonelyLiterals: () => ['[' + '"a\\\\'.repeat(Math.floor(size / 3)), 'application/json'],
      };
      const elapsed = Object.fromEntries(${JSON.stringify(shapes)}.map(({ name, unit, layout, sizeMiB = 2 }) => {
        size = sizeMiB * 1_048_576;
        const [body, type] = layouts[layout](unit);
        const start = process.cpuUsage();
        scrubber.scrubBody(body, type);
        const elapsed = process.cpuUsage(start);
        return [name, (elapsed.user + elapsed.system) / 1000];
      }));
      process.stdout.write(JSON.stringify(elapsed));
    `;
    const child = await runNode(['--import', 'tsx', '--input-type=module', '-e', script], { cwd: repositoryRoot, timeout: 100_000 });

    expect({ status: child.status, signal: child.signal }).toEqual({ status: 0, signal: null });
    const elapsed = z.record(z.string(), z.number()).parse(JSON.parse(child.stdout));
    expect(Object.keys(elapsed)).toEqual(shapes.map(({ name }) => name));
    expect(shapes.filter(({ name }) => name.startsWith('worst'))).toHaveLength(2);
    for (const [name, milliseconds] of Object.entries(elapsed)) console.info(`${name} | ${name.endsWith('@1') ? '1' : '2'} MiB | ${milliseconds.toFixed(0)} ms CPU`);
    for (const { name, budget } of shapes) expect(elapsed[name], name).toBeLessThan(budget);
  }, 120_000);
});

describe('scrubbing an unparseable JSON body in linear time', () => {
  it('scrubs 2 MiB JSON bodies whose string literals never close inside a fixed budget', async () => {
    const script = `
      import { createScrubber } from ${JSON.stringify(new URL('./scrub.ts', import.meta.url).href)};
      const scrubber = createScrubber({ pool: 'apis', name: 'todoist', values: [{ kind: 'token', value: ${JSON.stringify(token)} }] });
      const size = 2_097_152;
      const shapes = {
        escapedQuotes: '"' + '\\\\"'.repeat(size / 2),
        loneBackslashTail: '"' + '\\\\"'.repeat(size / 2 - 1) + '\\\\',
        lonelyLiterals: '[' + '"a\\\\'.repeat(Math.floor(size / 3)),
      };
      const elapsed = Object.fromEntries(Object.entries(shapes).map(([name, body]) => {
        const start = performance.now();
        scrubber.scrubBody(body, 'application/json');
        return [name, performance.now() - start];
      }));
      process.stdout.write(JSON.stringify(elapsed));
    `;
    const child = await runNode(['--import', 'tsx', '--input-type=module', '-e', script], {
      cwd: fileURLToPath(new URL('../../', import.meta.url)),
      timeout: 50_000,
    });

    expect({ status: child.status, signal: child.signal }).toEqual({ status: 0, signal: null });
    const elapsed = z.record(z.string(), z.number()).parse(JSON.parse(child.stdout));
    expect(Object.keys(elapsed)).toEqual(['escapedQuotes', 'loneBackslashTail', 'lonelyLiterals']);
    for (const milliseconds of Object.values(elapsed)) expect(milliseconds).toBeLessThan(5000);
  }, 60_000);

  it('scrubs a final literal that never closes, with or without a trailing lone backslash', () => {
    const doubleEscaped = [...Buffer.from(token)].map((byte) => `\\\\u0025${byte.toString(16)}`).join('');

    expect(tokenScrubber.scrubBody(`{"n":1e400,"u":"${doubleEscaped}`, 'application/json')).toEqual({ body: { encoding: 'text', value: `{"n":1e400,"u":"${marker}` }, count: 1 });
    expect(tokenScrubber.scrubBody(`{"n":1e400,"u":"${doubleEscaped} \\`, 'application/json')).toEqual({ body: { encoding: 'text', value: `{"n":1e400,"u":"${marker} ` }, count: 1 });
    expect(tokenScrubber.scrubBody('{"n":1e400,"u":"\\q', 'application/json')).toEqual({ body: { encoding: 'text', value: '{"n":1e400,"u":"\\q' }, count: 0 });
  });
});

describe('scrubbing properties', () => {
  const runs = 150;

  it('removes every listed form embedded at random offsets in generated text and changes nothing else', () => {
    const random = randomSource(0x5eed0001);
    for (let run = 0; run < runs; run += 1) {
      const value = generatedValue(random);
      const scrubber = scrubberFor([value]);
      const forms = listedForms(value);
      const pieces = Array.from({ length: random.int(1, 3) }, () => ({ before: filler(random, random.int(0, 6)), form: random.pick(forms) }));
      const tail = filler(random, random.int(0, 6));
      const text = `${pieces.map(({ before, form }) => `${before} ${form} `).join('')}${tail}`;

      const scrubbed = scrubber.scrub(text);

      expect(exposedForms(scrubbed.text, [value])).toEqual([]);
      expect(scrubbed.text).toBe(`${pieces.map(({ before }) => `${before} ${marker} `).join('')}${tail}`);
      expect(scrubbed.count).toBe(pieces.length);
    }
  });

  it('leaves generated text without the value unchanged', () => {
    const random = randomSource(0x5eed0002);
    for (let run = 0; run < runs; run += 1) {
      const text = filler(random, random.int(1, 40));
      expect(scrubberFor([generatedValue(random)]).scrub(text)).toEqual({ text, count: 0 });
    }
  });

  const jsonEscaped = (random: Random, text: string): string =>
    `"${Array.from(text)
      .map((character) => {
        const plain = JSON.stringify(character).slice(1, -1);
        if (character === '/' && random.chance(0.5)) return '\\/';
        if (!random.chance(0.3)) return plain;
        return Array.from({ length: character.length }, (_, unit) => {
          const hex = character.charCodeAt(unit).toString(16).padStart(4, '0');
          return `\\u${random.chance(0.5) ? hex : hex.toUpperCase()}`;
        }).join('');
      })
      .join('')}"`;

  type Model = string | number | boolean | null | readonly Model[] | { readonly [key: string]: Model };

  const serialise = (random: Random, model: Model): string => {
    if (typeof model === 'string') return jsonEscaped(random, model);
    if (typeof model !== 'object' || model === null) return JSON.stringify(model);
    if (Array.isArray(model)) return `[${model.map((item: Model) => serialise(random, item)).join(',')}]`;
    return `{${Object.entries(model)
      .map(([key, child]) => `${jsonEscaped(random, key)}:${serialise(random, child)}`)
      .join(',')}}`;
  };

  const generatedModel = (random: Random, depth: number, leaf: () => string): Model => {
    if (depth === 0 || random.chance(0.3)) return random.chance(0.8) ? leaf() : random.pick([1, true, null]);
    if (random.chance(0.4)) return Array.from({ length: random.int(1, 3) }, () => generatedModel(random, depth - 1, leaf));
    return Object.fromEntries(Array.from({ length: random.int(1, 3) }, (_, index) => [`${leaf()}${String(index)}`, generatedModel(random, depth - 1, leaf)]));
  };

  const replacedIn = (model: Model, value: string): Model => {
    if (typeof model === 'string') return model.replaceAll(value, marker);
    if (typeof model !== 'object' || model === null) return model;
    if (Array.isArray(model)) return model.map((item: Model) => replacedIn(item, value));
    return Object.fromEntries(Object.entries(model).map(([key, child]) => [key.replaceAll(value, marker), replacedIn(child, value)]));
  };

  it('removes the value from generated JSON with arbitrary \\u escaping and keeps the rest of the document', () => {
    const random = randomSource(0x5eed0003);
    for (let run = 0; run < runs; run += 1) {
      const value = generatedValue(random);
      let planted = 0;
      const leaf = (): string => {
        if (!random.chance(0.25)) return filler(random, random.int(0, 3));
        planted += 1;
        return random.chance(0.5) ? value : `${filler(random, 1)} ${value} ${filler(random, 1)}`;
      };
      const model: Model = { anchor: value, data: generatedModel(random, 3, leaf) };

      const scrubbed = scrubberFor([value]).scrubBody(serialise(random, model), 'application/json');

      expect(scrubbed.body.encoding).toBe('json');
      expect(scrubbed.body.value).toEqual(replacedIn(model, value));
      expect(exposedForms(JSON.stringify(scrubbed.body.value), [value])).toEqual([]);
      expect(scrubbed.count).toBe(planted + 1);
    }
  });

  it('removes the value from generated JSON that holds a number past double range, so it comes back as text', () => {
    const random = randomSource(0x5eed0008);
    for (let run = 0; run < runs; run += 1) {
      const value = generatedValue(random);
      let planted = 0;
      const leaf = (): string => {
        if (!random.chance(0.25)) return filler(random, random.int(0, 3));
        planted += 1;
        return random.chance(0.5) ? value : `${filler(random, 1)} ${value} ${filler(random, 1)}`;
      };
      const model = { anchor: value, data: generatedModel(random, 3, leaf) };
      const document = `{"overflow":1e400,${serialise(random, model).slice(1)}`;

      const scrubbed = scrubberFor([value]).scrubBody(document, 'application/json');
      if (scrubbed.body.encoding !== 'text') throw new Error('expected a text body');
      const delivered = scrubbed.body.value;

      expect(JSON.parse(delivered.replace('"overflow":1e400', '"overflow":null'))).toEqual(replacedIn({ overflow: null, ...model }, value));
      expect(exposedForms(delivered, [value])).toEqual([]);
      for (const view of twoLayerViews(delivered)) expect(view).not.toContain(value);
      expect(scrubbed.count).toBe(planted + 1);
    }
  });

  it('leaves generated JSON without the value unchanged', () => {
    const random = randomSource(0x5eed0004);
    for (let run = 0; run < runs; run += 1) {
      const model = generatedModel(random, 3, () => filler(random, random.int(0, 3)));
      expect(scrubberFor([generatedValue(random)]).scrubBody(serialise(random, model), 'application/json')).toEqual({ body: { encoding: 'json', value: model }, count: 0 });
    }
  });

  const NAMED: Readonly<Record<string, string>> = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&apos;', '/': '&sol;', ':': '&colon;', '=': '&equals;' };

  const entityEncoded = (random: Random, value: string): string =>
    Array.from(value)
      .map((character, index) => {
        const code = character.charCodeAt(0);
        const named = NAMED[character];
        const semicolon = index === value.length - 1 && random.chance(0.5) ? '' : ';';
        const choice = random.int(0, 3);
        if (choice === 0) return named ?? character;
        if (choice === 1) return `&#${'0'.repeat(random.int(0, 2))}${String(code)}${semicolon}`;
        if (choice === 2) return `&#${random.chance(0.5) ? 'x' : 'X'}${random.chance(0.5) ? code.toString(16) : code.toString(16).toUpperCase()}${semicolon}`;
        return named ?? `&#${String(code)};`;
      })
      .join('');

  const htmlFiller = (random: Random): string => random.pick(['<p>', '</p>', '<a href="/x?a=1&amp;b=2">', 'Error &#169; 2026', '<pre>', '&lt;b&gt;', 'plain text', '<br/>']);

  it('removes the value from generated HTML where any character may be entity-encoded', () => {
    const random = randomSource(0x5eed0005);
    for (let run = 0; run < runs; run += 1) {
      const value = generatedValue(random);
      const before = Array.from({ length: random.int(0, 4) }, () => htmlFiller(random)).join('');
      const after = Array.from({ length: random.int(0, 4) }, () => htmlFiller(random)).join('');

      const scrubbed = scrubberFor([value]).scrub(`${before} ${entityEncoded(random, value)} ${after}`);

      expect(exposedForms(scrubbed.text, [value])).toEqual([]);
      expect(scrubbed).toEqual({ text: `${before} ${marker} ${after}`, count: 1 });
    }
  });

  it('leaves generated HTML without the value unchanged', () => {
    const random = randomSource(0x5eed0006);
    for (let run = 0; run < runs; run += 1) {
      const html = Array.from({ length: random.int(1, 12) }, () => htmlFiller(random)).join('');
      expect(scrubberFor([generatedValue(random)]).scrub(html)).toEqual({ text: html, count: 0 });
    }
  });

  it('removes the value from generated base64 blobs at every byte offset, in both alphabets, padded or not', () => {
    const random = randomSource(0x5eed0007);
    for (let run = 0; run < runs; run += 1) {
      const value = generatedValue(random);
      const blob = Buffer.concat([random.bytes(random.int(0, 40)), Buffer.from(value), random.bytes(random.int(0, 40))]);
      const encoded = blob.toString(random.chance(0.5) ? 'base64' : 'base64url');
      const text = `data: ${random.chance(0.5) ? encoded : encoded.replace(/=+$/u, '')} end`;

      const scrubbed = scrubberFor([value, generatedValue(random)]).scrub(text);

      expect(exposedForms(scrubbed.text, [value])).toEqual([]);
      expect(scrubbed.count).toBe(1);
    }
  });
});
