import { jsonValueSchema, type JsonValue } from '#core/domain/canonical-json.ts';
import type { SecretValue } from '#core/domain/secret.ts';
import type { EgressResponseBody } from '#core/server/egress.ts';

interface ScrubResult {
  text: string;
  count: number;
}

interface ScrubbedBody {
  body: EgressResponseBody;
  count: number;
}

export interface Scrubber {
  marker: string;
  scrub: (text: string) => ScrubResult;
  scrubBody: (text: string, mediaType: string) => ScrubbedBody;
  scrubDetails: (details: unknown) => unknown;
  holdsFoldedValue: (text: string) => boolean;
}

export const secretMarker = (pool: string, name: string): string => `[ztab-secret:${pool}/${name}]`;

const valueStrings = (values: readonly SecretValue[]): readonly string[] =>
  values.flatMap((value) => (value.kind === 'token' ? [value.value] : [`${value.username}:${value.password}`, value.password]));

const BASE64_ALIGNMENTS = [
  { offset: 0, skip: 0 },
  { offset: 1, skip: 2 },
  { offset: 2, skip: 3 },
] as const;

const BASE64_ALPHABETS = ['base64', 'base64url'] as const;

const withoutPadding = (base64: string): string => base64.replace(/=+$/u, '');

const withPadding = (base64: string): string => `${base64}${'='.repeat((4 - (base64.length % 4)) % 4)}`;

const base64Core = (bytes: Buffer, alignment: (typeof BASE64_ALIGNMENTS)[number], alphabet: (typeof BASE64_ALPHABETS)[number]): string =>
  Buffer.concat([Buffer.alloc(alignment.offset), bytes])
    .toString(alphabet)
    .slice(alignment.skip, Math.floor((alignment.offset + bytes.byteLength) / 3) * 4);

const base64Forms = (bytes: Buffer): readonly string[] => [
  ...BASE64_ALPHABETS.flatMap((alphabet) => {
    const encoded = withoutPadding(bytes.toString(alphabet));
    return [encoded, withPadding(encoded)];
  }),
  ...BASE64_ALIGNMENTS.flatMap((alignment) => BASE64_ALPHABETS.map((alphabet) => base64Core(bytes, alignment, alphabet))),
];

const escapeRegExp = (text: string): string => text.replace(/[\\^$.*+?()[\]{}|/]/gu, '\\$&');

const anyCaseHex = (bytes: Buffer): string => bytes.toString('hex').replace(/[a-f]/gu, (digit) => `[${digit}${digit.toUpperCase()}]`);

interface Form {
  pattern: string;
  length: number;
}

const formsOf = (value: string): readonly Form[] => {
  const bytes = Buffer.from(value, 'utf8');
  const literals = [value, ...base64Forms(bytes)].filter((form) => form.length > 0);
  return [
    ...literals.map((form) => ({ pattern: escapeRegExp(form), length: form.length })),
    { pattern: anyCaseHex(bytes), length: bytes.byteLength * 2 },
  ];
};

const formsPattern = (values: readonly SecretValue[]): RegExp | null => {
  const forms = valueStrings(values)
    .filter((value) => value.length > 0)
    .flatMap(formsOf)
    .sort((left, right) => right.length - left.length);
  const patterns = [...new Set(forms.map((form) => form.pattern))];
  return patterns.length === 0 ? null : new RegExp(patterns.join('|'), 'gu');
};

interface SourceOffsets {
  starts: Uint32Array;
  ends: Uint32Array;
}

interface Decoding {
  trigger: string;
  token: RegExp;
  decode: (token: string) => string | null;
}

const JSON_ESCAPES: ReadonlyMap<string, string> = new Map([
  ['"', '"'],
  ['\\', '\\'],
  ['/', '/'],
  ['b', '\b'],
  ['f', '\f'],
  ['n', '\n'],
  ['r', '\r'],
  ['t', '\t'],
]);

const NAMED_ENTITIES: ReadonlyMap<string, string> = new Map([
  ['Tab', '\t'],
  ['NewLine', '\n'],
  ['excl', '!'],
  ['quot', '"'],
  ['QUOT', '"'],
  ['num', '#'],
  ['dollar', '$'],
  ['percnt', '%'],
  ['amp', '&'],
  ['AMP', '&'],
  ['apos', "'"],
  ['lpar', '('],
  ['rpar', ')'],
  ['ast', '*'],
  ['midast', '*'],
  ['plus', '+'],
  ['comma', ','],
  ['period', '.'],
  ['sol', '/'],
  ['colon', ':'],
  ['semi', ';'],
  ['lt', '<'],
  ['LT', '<'],
  ['equals', '='],
  ['gt', '>'],
  ['GT', '>'],
  ['quest', '?'],
  ['commat', '@'],
  ['lsqb', '['],
  ['lbrack', '['],
  ['bsol', '\\'],
  ['rsqb', ']'],
  ['rbrack', ']'],
  ['Hat', '^'],
  ['lowbar', '_'],
  ['UnderBar', '_'],
  ['grave', '`'],
  ['DiacriticalGrave', '`'],
  ['lcub', '{'],
  ['lbrace', '{'],
  ['verbar', '|'],
  ['vert', '|'],
  ['VerticalLine', '|'],
  ['rcub', '}'],
  ['rbrace', '}'],
]);

const codePoint = (digits: string, radix: number): string | null => {
  const code = Number.parseInt(digits, radix);
  return code > 0 && code <= 0x10ffff ? String.fromCodePoint(code) : null;
};

const charFromHex = (hex: string): string => String.fromCharCode(Number.parseInt(hex, 16));

const PERCENT_ESCAPE =
  '%(?:[cdCD][0-9a-fA-F]%[89abAB][0-9a-fA-F]|[eE][0-9a-fA-F](?:%[89abAB][0-9a-fA-F]){2}|[fF][0-7](?:%[89abAB][0-9a-fA-F]){3}|[0-9a-fA-F]{2})';

// why: a percent run that is not well-formed UTF-8 is read one byte per character, as a Latin-1 host would have written it; a lone escape is one byte either way
const percentDecoded = (escape: string): string => {
  if (escape.length === 3) return charFromHex(escape.slice(1));
  const bytes = Buffer.from(escape.replaceAll('%', ''), 'hex');
  const text = bytes.toString('utf8');
  return Buffer.from(text, 'utf8').equals(bytes) ? text : bytes.toString('latin1');
};

const numericReference = (reference: string): string | null => {
  const digits = reference.endsWith(';') ? reference.slice(2, -1) : reference.slice(2);
  return digits.startsWith('x') || digits.startsWith('X') ? codePoint(digits.slice(1), 16) : codePoint(digits, 10);
};

export const DECODINGS: readonly Decoding[] = [
  {
    trigger: '\\',
    token: /\\(?:u[0-9a-fA-F]{4}|.)/gsu,
    decode: (escape) => (escape.length === 6 ? charFromHex(escape.slice(2)) : (JSON_ESCAPES.get(escape.slice(1)) ?? null)),
  },
  {
    trigger: '%',
    token: new RegExp(PERCENT_ESCAPE, 'gu'),
    decode: percentDecoded,
  },
  {
    trigger: '+',
    token: new RegExp(`${PERCENT_ESCAPE}|\\+`, 'gu'),
    decode: (escape) => (escape === '+' ? ' ' : percentDecoded(escape)),
  },
  {
    trigger: '&',
    token: /&#[xX]0*[0-9a-fA-F]{1,6};?|&#0*[0-9]{1,7};?|&[A-Za-z][A-Za-z0-9]{1,31};/gu,
    decode: (reference) => (reference.startsWith('&#') ? numericReference(reference) : (NAMED_ENTITIES.get(reference.slice(1, -1)) ?? null)),
  },
];

const decodedText = (text: string, decoding: Decoding): string | null => {
  let replacements = 0;
  const decoded = text.replace(decoding.token, (token: string) => {
    const value = decoding.decode(token);
    if (value === null) return token;
    replacements += 1;
    return value;
  });
  return replacements === 0 ? null : decoded;
};

const sourceOffsets = (text: string, decoding: Decoding): SourceOffsets => {
  // why: every decoding turns a token into at most as many code units as it spans, so the source length bounds both offset tables
  const starts = new Uint32Array(text.length);
  const ends = new Uint32Array(text.length);
  let length = 0;
  const keep = (from: number, to: number): void => {
    for (let index = from; index < to; index += 1) {
      starts[length] = index;
      ends[length] = index + 1;
      length += 1;
    }
  };
  let cursor = 0;
  decoding.token.lastIndex = 0;
  for (let match = decoding.token.exec(text); match !== null; match = decoding.token.exec(text)) {
    const decoded = decoding.decode(match[0]);
    if (decoded === null) continue;
    keep(cursor, match.index);
    cursor = match.index + match[0].length;
    starts.fill(match.index, length, length + decoded.length);
    ends.fill(cursor, length, length + decoded.length);
    length += decoded.length;
  }
  keep(cursor, text.length);
  return { starts, ends };
};

interface Span {
  from: number;
  to: number;
}

// why: matchAll clones the expression on every call, which dominated the cost of the many short strings of a JSON body
const identitySpans = (text: string, pattern: RegExp): Span[] => {
  const spans: Span[] = [];
  pattern.lastIndex = 0;
  for (let match = pattern.exec(text); match !== null; match = pattern.exec(text)) spans.push({ from: match.index, to: match.index + match[0].length });
  return spans;
};

// why: both offset tables are non-decreasing, so the first start and the last end bound the source of the whole span
const sourceSpans = (offsets: SourceOffsets, spans: readonly Span[]): readonly Span[] =>
  spans.map((span) => ({ from: Number(offsets.starts[span.from]), to: Number(offsets.ends[span.to - 1]) }));

const mergedSpans = (left: readonly Span[], right: readonly Span[]): readonly Span[] => {
  const merged: Span[] = [];
  const append = (span: Span): void => {
    const last = merged.at(-1);
    if (last !== undefined && span.from < last.to) last.to = Math.max(last.to, span.to);
    else merged.push({ ...span });
  };
  const remaining = left.values();
  let next = remaining.next();
  for (const span of right) {
    while (!next.done && next.value.from <= span.from) {
      append(next.value);
      next = remaining.next();
    }
    append(span);
  }
  while (!next.done) {
    append(next.value);
    next = remaining.next();
  }
  return merged;
};

const triggeredDecodings = (text: string): readonly Decoding[] => DECODINGS.filter((decoding) => text.includes(decoding.trigger));

// why: a host may apply any two of the decodings in either order, the same one twice included, under any media type; offsets back to the source are built only for a view that holds a match
const matchingSpans = (text: string, pattern: RegExp): readonly Span[] => {
  let merged: readonly Span[] = identitySpans(text, pattern);
  for (const outer of triggeredDecodings(text)) {
    const first = decodedText(text, outer);
    if (first === null) continue;
    let offsets: SourceOffsets | undefined;
    const merge = (spans: readonly Span[]): void => {
      if (spans.length === 0) return;
      offsets ??= sourceOffsets(text, outer);
      merged = mergedSpans(merged, sourceSpans(offsets, spans));
    };
    merge(identitySpans(first, pattern));
    for (const inner of triggeredDecodings(first)) {
      const second = decodedText(first, inner);
      const spans = second === null ? [] : identitySpans(second, pattern);
      if (spans.length > 0) merge(sourceSpans(sourceOffsets(first, inner), spans));
    }
  }
  return merged;
};

const scrubText = (text: string, pattern: RegExp, marker: string): ScrubResult => {
  const spans = matchingSpans(text, pattern);
  if (spans.length === 0) return { text, count: 0 };
  const pieces: string[] = [];
  let cursor = 0;
  for (const span of spans) {
    pieces.push(text.slice(cursor, span.from), marker);
    cursor = span.to;
  }
  pieces.push(text.slice(cursor));
  return { text: pieces.join(''), count: spans.length };
};

const isJsonMediaType = (mediaType: string): boolean => mediaType === 'application/json' || /^application\/[^/]+\+json$/u.test(mediaType);

const parsedJson = (text: string): JsonValue | undefined => {
  try {
    return jsonValueSchema.parse(JSON.parse(text));
  } catch {
    return undefined;
  }
};

interface Literal {
  from: number;
  to: number;
  source: string;
  closed: boolean;
}

const stringLiterals = (text: string): readonly Literal[] => {
  const literals: Literal[] = [];
  let from = text.indexOf('"');
  while (from !== -1) {
    let cursor = from + 1;
    while (cursor < text.length && text[cursor] !== '"') cursor += text[cursor] === '\\' ? 2 : 1;
    const closed = cursor < text.length;
    const to = Math.min(cursor + 1, text.length);
    // why: a literal cut off by the end of the body is decoded as if it closed there, minus a trailing lone backslash that would escape the added quote
    const source = closed ? text.slice(from, to) : `${text.slice(from, cursor > text.length ? text.length - 1 : text.length)}"`;
    literals.push({ from, to, source, closed });
    from = text.indexOf('"', to);
  }
  return literals;
};

const decodedLiteral = (literal: string): string | null => {
  try {
    const decoded: unknown = JSON.parse(literal);
    return String(decoded);
  } catch {
    return null;
  }
};

const isPlainRecord = (value: unknown): value is Readonly<Record<string, unknown>> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

export const createScrubber = (input: { pool: string; name: string; values: readonly SecretValue[] }): Scrubber => {
  const marker = secretMarker(input.pool, input.name);
  const pattern = formsPattern(input.values);
  const foldedValues = valueStrings(input.values)
    .filter((value) => value.length > 0)
    .map((value) => value.toLowerCase());
  const scrub = (text: string): ScrubResult => (pattern === null ? { text, count: 0 } : scrubText(text, pattern, marker));

  const scrubJson = (value: JsonValue): { value: JsonValue; count: number } => {
    if (typeof value === 'string') {
      const scrubbed = scrub(value);
      return { value: scrubbed.text, count: scrubbed.count };
    }
    if (typeof value !== 'object' || value === null) return { value, count: 0 };
    let count = 0;
    const scrubChild = (child: JsonValue): JsonValue => {
      const scrubbed = scrubJson(child);
      count += scrubbed.count;
      return scrubbed.value;
    };
    if (Array.isArray(value)) return { value: value.map(scrubChild), count };
    const entries = Object.entries(value).map(([key, child]) => {
      const scrubbedKey = scrub(key);
      count += scrubbedKey.count;
      return [scrubbedKey.text, scrubChild(child)] as const;
    });
    return { value: Object.fromEntries(entries), count };
  };

  const scrubStringLiterals = (text: string): ScrubResult => {
    let count = 0;
    let cursor = 0;
    const pieces: string[] = [];
    for (const literal of stringLiterals(text)) {
      const decoded = decodedLiteral(literal.source);
      const scrubbed = decoded === null ? null : scrub(decoded);
      if (scrubbed === null || scrubbed.count === 0) continue;
      count += scrubbed.count;
      const replacement = JSON.stringify(scrubbed.text);
      pieces.push(text.slice(cursor, literal.from), literal.closed ? replacement : replacement.slice(0, -1));
      cursor = literal.to;
    }
    pieces.push(text.slice(cursor));
    return { text: pieces.join(''), count };
  };

  const scrubDetails = (details: unknown): unknown => {
    if (typeof details === 'string') return scrub(details).text;
    if (Array.isArray(details)) return details.map(scrubDetails);
    if (!isPlainRecord(details)) return details;
    return Object.fromEntries(Object.entries(details).map(([key, child]) => [scrub(key).text, scrubDetails(child)]));
  };

  return {
    marker,
    scrub,
    scrubBody: (text, mediaType) => {
      const scrubbed = scrub(text);
      if (!isJsonMediaType(mediaType)) return { body: { encoding: 'text', value: scrubbed.text }, count: scrubbed.count };
      const json = parsedJson(scrubbed.text);
      if (json === undefined) {
        // why: a parsed body has every string scrubbed after JSON decoding, so the literals of one that does not parse get the same depth
        const literals = scrubStringLiterals(scrubbed.text);
        return { body: { encoding: 'text', value: literals.text }, count: scrubbed.count + literals.count };
      }
      const decoded = scrubJson(json);
      return { body: { encoding: 'json', value: decoded.value }, count: scrubbed.count + decoded.count };
    },
    scrubDetails,
    holdsFoldedValue: (text) => {
      const folded = text.toLowerCase();
      return foldedValues.some((value) => folded.includes(value));
    },
  };
};
