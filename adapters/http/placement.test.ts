import { describe, expect, it } from 'vitest';
import { z } from 'zod';

import { ok, SecretPlacementSchema, type Secret } from '#core/domain/index.js';
import type { PreparedRequest } from '#core/server/index.js';

import { publicAddressPolicy } from './address-policy.js';
import { createEgressClient, type TransportRequest } from './egress-client.js';
import { prepareRequest } from './operations/prepare-request.js';
import { readableAsPlacementName } from './placement.js';

const token = 'tok_live_9f8e7d6c5b4a3210';
const secretId = '00000000-0000-4000-8000-0000000000a1';
const now = '2026-11-15T10:00:00.000Z';

const boundSecret = (placement: Secret['placement']): Secret => ({
  id: secretId,
  poolId: '00000000-0000-4000-8000-0000000000b1',
  name: 'todoist',
  description: '',
  placement,
  hosts: [{ host: 'api.example.com', scheme: 'https' }],
  extraRequestHeaders: [],
  approvalPolicy: 'batch',
  rateLimit: { callsPerMinute: 60, callsPerDay: 2000 },
  graceSeconds: 0,
  configVersion: 1,
  currentVersion: 1,
  createdAt: now,
  updatedAt: now,
  lastUsedAt: null,
  revokedAt: null,
});

type Pairs = readonly (readonly [string, string])[];

interface Shape {
  context: string;
  placement: (name: string) => Secret['placement'];
  query: (agentName: string) => Pairs;
  body: (agentName: string) => PreparedRequest['body'];
}

const queryPlacement = (name: string): Secret['placement'] => ({ kind: 'query', name });

const SHAPES: readonly Shape[] = [
  { context: 'a form field beside a query placement', placement: queryPlacement, query: () => [], body: (agentName) => ({ kind: 'form', fields: [[agentName, 'mine']] }) },
  { context: 'a query pair beside a query placement', placement: queryPlacement, query: (agentName) => [[agentName, 'mine']], body: () => null },
  { context: 'a top-level JSON key beside a query placement', placement: queryPlacement, query: () => [], body: (agentName) => ({ kind: 'json', value: { [agentName]: 'mine' } }) },
  {
    context: 'a query pair beside a json_body placement',
    placement: (name) => ({ kind: 'json_body', path: [name, 'inner'] }),
    query: (agentName) => [[agentName, 'mine']],
    body: () => ({ kind: 'json', value: { other: 1 } }),
  },
  {
    context: 'a sibling key beside a json_body placement',
    placement: (name) => ({ kind: 'json_body', path: [name] }),
    query: () => [],
    body: (agentName) => ({ kind: 'json', value: { [agentName]: 'mine' } }),
  },
];

const toFullWidth = (letter: string): string => String.fromCodePoint(letter.charCodeAt(0) - 0x21 + 0xff01);

const REWRITES: readonly (readonly [name: string, rewrite: (name: string) => string])[] = [
  ['case change', (name) => Array.from(name, (character) => (character === character.toLowerCase() ? character.toUpperCase() : character.toLowerCase())).join('')],
  ['dot for underscore', (name) => name.replaceAll('_', '.')],
  ['space for underscore', (name) => name.replaceAll('_', ' ')],
  ['hyphen for underscore', (name) => name.replaceAll('_', '-')],
  ['underscore removed', (name) => name.replaceAll('_', '')],
  ['camelCase', (name) => name.replace(/[_-]([a-z])/gu, (_, letter: string) => letter.toUpperCase())],
  ['leading space', (name) => ` ${name}`],
  ['leading bracket', (name) => `[${name}`],
  ['wrapped in brackets', (name) => `[${name}]`],
  ['trailing closing bracket', (name) => `${name}]`],
  ['trailing []', (name) => `${name}[]`],
  ['trailing [0]', (name) => `${name}[0]`],
  ['trailing [x]', (name) => `${name}[x]`],
  ['trailing .x', (name) => `${name}.x`],
  ['NUL then more text', (name) => `${name}\u0000more`],
  ['one character percent-encoded', (name) => `%${name.charCodeAt(0).toString(16).padStart(2, '0').toUpperCase()}${name.slice(1)}`],
  ['one full-width letter', (name) => name.replace(/[A-Za-z](?=[^A-Za-z]*$)/u, toFullWidth)],
  ['dotless i for i', (name) => name.replaceAll('i', '\u0131')],
  ['sharp s for ss', (name) => name.replaceAll('ss', '\u00df')],
];

const PLACEMENT_NAMES = ['api_key', 'key', 'access_token', 'Api-Key', '_', '-', '~', '.', '__', '$', '@'];

const generated = PLACEMENT_NAMES.flatMap((placementName) => {
  const singles = REWRITES.map(([label, rewrite]) => ({ label, agentName: rewrite(placementName) }));
  const pairs = singles
    .filter(({ agentName }) => agentName.length > 0)
    .flatMap((single) => REWRITES.map(([second, rewriteSecond]) => ({ label: `${single.label} then ${second}`, agentName: rewriteSecond(single.agentName) })));
  return [...singles, ...pairs].map((row) => ({ ...row, placementName })).filter(({ agentName }) => agentName.length > 0);
});

const admitted = (shape: Shape, placementName: string): boolean => SecretPlacementSchema.safeParse(shape.placement(placementName)).success;

const generatedFor = (shape: Shape) => generated.filter(({ placementName }) => admitted(shape, placementName));

const ACCEPTED = ['api', 'api_key2', 'xapi_key', 'key_api', 'token', 'x[api_key]'];

const GENERATED_EMPTY_NAMES = 50;
const GENERATED_ROWS_PER_SHAPE = [3370, 3370, 3370, 4130, 4130];

const PRINTABLE_ASCII = Array.from({ length: 0x7f - 0x20 }, (_, index) => String.fromCharCode(0x20 + index));
const QUERY_NAME_CHARACTERS = PRINTABLE_ASCII.filter((character) => SecretPlacementSchema.safeParse(queryPlacement(character)).success);
const REFLEXIVE_NAMES = [
  ...new Set([
    ...QUERY_NAME_CHARACTERS,
    ...QUERY_NAME_CHARACTERS.flatMap((first) => QUERY_NAME_CHARACTERS.map((second) => `${first}${second}`)),
    ...PRINTABLE_ASCII,
    '\u20ac',
  ]),
];

const CASE_AND_COMPATIBILITY_MAPPINGS: readonly ((text: string) => string)[] = [
  (text) => text.normalize('NFKC'),
  (text) => text.normalize('NFKD'),
  (text) => text.toUpperCase(),
  (text) => text.toLowerCase(),
];

const imagesUpToThreeDeep = (character: string): ReadonlySet<string> => {
  const images = new Set<string>();
  let layer: readonly string[] = [character];
  for (let depth = 0; depth < 3 && layer.length > 0; depth += 1) {
    layer = [...new Set(layer.flatMap((text) => CASE_AND_COMPATIBILITY_MAPPINGS.map((mapping) => mapping(text))))].filter((image) => image !== character && !images.has(image));
    for (const image of layer) images.add(image);
  }
  return images;
};

const isSurrogate = (code: number): boolean => code >= 0xd800 && code <= 0xdfff;

const scalarValues = (): readonly string[] =>
  Array.from({ length: 0x110000 - 0x80 }, (_, index) => 0x80 + index)
    .filter((code) => !isSurrogate(code))
    .map((code) => String.fromCodePoint(code));

const ASCII_LETTERS_OR_DIGITS = /^[A-Za-z0-9]{1,4}$/u;

const input = (shape: Shape, agentName: string, headers: Pairs) => {
  const body = shape.body(agentName);
  return {
    pool: 'apis',
    secret: 'todoist',
    method: 'POST',
    host: 'api.example.com',
    path: '/v1/items',
    query: shape.query(agentName),
    ...(headers.length === 0 ? {} : { headers: Object.fromEntries(headers) }),
    ...(body === null ? {} : { body }),
  };
};

const reasonSchema = z.object({ reason: z.string() }).loose();

const preparedReason = (shape: Shape, agentName: string, placementName: string, headers: Pairs = []): string => {
  const result = prepareRequest(input(shape, agentName, headers), { pool: 'apis', secret: { ...boundSecret(shape.placement(placementName)), name: 'todoist' } }, { maxRequestBytes: 65_536 });
  return result.ok ? 'prepared' : reasonSchema.parse(result.error.details).reason;
};

const sentThroughAdapter = async (shape: Shape, agentName: string, placementName: string, headers: Pairs = []) => {
  const requests: TransportRequest[] = [];
  const secret = boundSecret(shape.placement(placementName));
  const client = createEgressClient({
    resolver: { resolve: () => Promise.resolve([{ address: '192.0.43.10', family: 4 }]) },
    addressPolicy: publicAddressPolicy,
    transport: {
      exchange: (request) => {
        requests.push(request);
        return Promise.resolve({ ok: true, response: { status: 200, headers: [], body: { [Symbol.asyncIterator]: async function* empty() {} }, tls: 'TLSv1.3', close: () => undefined } });
      },
    },
    material: { read: () => Promise.resolve(ok({ pool: 'apis', secret, version: 1, value: { kind: 'token', value: token }, scrubValues: [{ kind: 'token', value: token }] })) },
    connectTimeoutMs: 1000,
    timeoutMs: 2000,
    maxRequestBytes: 65_536,
    maxResponseBytes: 1024,
    userAgent: 'zero-trust-ai-bridge/test',
  });
  const prepared: PreparedRequest = { configVersion: 1, method: 'POST', scheme: 'https', host: 'api.example.com', port: 443, path: '/v1/items', query: shape.query(agentName), headers, body: shape.body(agentName) };
  const call = await client.send(prepared, { secretId });
  return { ok: call.outcome.ok, reason: call.outcome.ok ? null : reasonSchema.parse(call.outcome.error.details).reason, transportRequests: requests.length, requestSent: call.record.requestSent };
};

describe('readableAsPlacementName', () => {
  it('generates every single rewrite and every ordered pair of rewrites of each placement name the schema admits', () => {
    expect(REWRITES.length + REWRITES.length ** 2).toBe(380);
    expect(generated).toHaveLength(PLACEMENT_NAMES.length * 380 - GENERATED_EMPTY_NAMES);
    expect(SHAPES.map((shape) => generatedFor(shape).length)).toEqual(GENERATED_ROWS_PER_SHAPE);
  });

  it.each(SHAPES.map((shape) => [shape.context, shape] as const))('refuses every generated name as %s in prepareRequest', (_context, shape) => {
    const accepted = generatedFor(shape).filter(({ agentName, placementName }) => preparedReason(shape, agentName, placementName) !== 'placement_collision');

    expect(accepted.map(({ label, agentName, placementName }) => `${placementName} / ${label}: ${JSON.stringify(agentName)}`)).toEqual([]);
  });

  it.each(SHAPES.map((shape) => [shape.context, shape] as const))('refuses every generated name as %s in the egress client before any request', async (_context, shape) => {
    const outcomes = await Promise.all(generatedFor(shape).map(async (row) => ({ row, sent: await sentThroughAdapter(shape, row.agentName, row.placementName) })));
    const leaked = outcomes.filter(({ sent }) => sent.ok || sent.reason !== 'placement_collision' || sent.transportRequests !== 0 || sent.requestSent);

    expect(leaked.map(({ row }) => `${row.placementName} / ${row.label}: ${JSON.stringify(row.agentName)}`)).toEqual([]);
  });

  it.each(SHAPES.map((shape) => [shape.context, shape] as const))('prepares and sends names that share no reduction with any placement name as %s', async (_context, shape) => {
    for (const placementName of PLACEMENT_NAMES.filter((name) => admitted(shape, name))) {
      for (const agentName of ACCEPTED) {
        expect({ agentName, placementName, reason: preparedReason(shape, agentName, placementName) }).toEqual({ agentName, placementName, reason: 'prepared' });
        expect({ agentName, placementName, ...(await sentThroughAdapter(shape, agentName, placementName)) }).toEqual({
          agentName,
          placementName,
          ok: true,
          reason: null,
          transportRequests: 1,
          requestSent: true,
        });
      }
    }
  });

  it('cuts a name at a DEL as at any other control character and reads a name of separators alone as the empty reduction', () => {
    expect(readableAsPlacementName('api_key\u007fmore', 'api_key')).toBe(true);
    expect(readableAsPlacementName('[].', 'api_key')).toBe(false);
    expect(readableAsPlacementName('[].', '_')).toBe(true);
    expect(readableAsPlacementName('\u0000api_key', '-')).toBe(true);
    expect(readableAsPlacementName('a_', '_')).toBe(false);
  });

  it('refuses the identical name for every placement name the schema admits', async () => {
    const rows = SHAPES.flatMap((shape) => REFLEXIVE_NAMES.filter((name) => admitted(shape, name)).map((name) => ({ shape, name })));
    const outcomes = await Promise.all(
      rows.map(async ({ shape, name }) => ({
        row: `${shape.context}: ${JSON.stringify(name)}`,
        readable: readableAsPlacementName(name, name),
        prepared: preparedReason(shape, name, name),
        sent: await sentThroughAdapter(shape, name, name),
      })),
    );
    const leaked = outcomes.filter(({ readable, prepared, sent }) => !readable || prepared !== 'placement_collision' || sent.ok || sent.reason !== 'placement_collision' || sent.transportRequests !== 0 || sent.requestSent);

    expect(REFLEXIVE_NAMES).toHaveLength(4452);
    expect(rows).toHaveLength(22_170);
    expect(leaked.map(({ row }) => row)).toEqual([]);
  });

  it('refuses every code point that a case or compatibility mapping turns into ASCII letters or digits', () => {
    const pairs = scalarValues().flatMap((character) =>
      Array.from(imagesUpToThreeDeep(character))
        .filter((image) => ASCII_LETTERS_OR_DIGITS.test(image))
        .map((image) => ({ agentName: `x${character}y_key`, placementName: `x${image.toLowerCase()}y_key` })),
    );
    const accepted = pairs.filter(({ agentName, placementName }) => !readableAsPlacementName(agentName, placementName));

    expect(pairs.length).toBeGreaterThan(1200);
    expect(accepted.map(({ agentName, placementName }) => `${JSON.stringify(agentName)} beside ${placementName}`)).toEqual([]);
  });

  it('decodes nested percent escapes and refuses a name that still changes after the last decoding round', () => {
    expect(readableAsPlacementName(`%${'25'.repeat(3)}61pi_key`, 'api_key')).toBe(true);
    expect(readableAsPlacementName(`%${'25'.repeat(3)}61`, 'unrelated')).toBe(false);
    expect(readableAsPlacementName(`%${'25'.repeat(9)}61`, 'unrelated')).toBe(true);
    expect(readableAsPlacementName('unrelated', `%${'25'.repeat(9)}61`)).toBe(true);
  });
});

const FORM_TYPE = 'application/x-www-form-urlencoded';
const HEADER_ALPHABET = ['\t', ...Array.from({ length: 0x7f - 0x20 }, (_, index) => String.fromCharCode(0x20 + index))];
const FORM_SPELLINGS = [FORM_TYPE, 'Application/X-WWW-Form-Urlencoded'];

const HOST_READINGS: readonly ((value: string) => boolean)[] = [
  (value) => (value.split(';')[0] ?? '').trim().toLowerCase() === FORM_TYPE,
  (value) => (value.split(/[;,]/u)[0] ?? '').trimEnd().toLowerCase() === FORM_TYPE,
  (value) => (value.split(/[;, ]/u)[0] ?? '').toLowerCase() === FORM_TYPE,
  (value) => value.toLowerCase().startsWith(FORM_TYPE),
];

const JOINED_CONTENT_TYPES = FORM_SPELLINGS.flatMap((spelling) =>
  HEADER_ALPHABET.flatMap((joint) => [`${spelling}${joint}+json`, `${spelling}${joint}+json; charset=utf-8`]),
);

const REFUSED_CONTENT_TYPES = [
  'application/json; charset=utf-8; x=y',
  'application/json; x=y',
  'application/json; charset=iso-8859-1',
  'application/json; charset="utf-8"',
  'application/json;; charset=utf-8',
  'application/json; charset=utf-8;',
  'application/json, application/json',
  'application/json,application/x-www-form-urlencoded',
  'application/vnd.api+json, text/plain',
  'application /json',
  ' application/json',
  `application/${'v'.repeat(65)}+json`,
  'application/vnd+api+json',
];

const ADMITTED_CONTENT_TYPES = [
  'application/json',
  'application/json; charset=utf-8',
  'application/merge-patch+json; charset=utf-8',
  'application/vnd.api+json',
  'application/problem+json',
  'Application/JSON;charset=UTF-8',
  `application/${'v'.repeat(64)}+json`,
];

const HIDDEN_FORM_PAIR: Shape = { context: 'a json body that hides a form pair', placement: queryPlacement, query: () => [], body: () => ({ kind: 'json', value: { note: '&api_key=mine&' } }) };

const contentTypeOutcome = async (contentType: string) => ({
  contentType,
  prepared: preparedReason(HIDDEN_FORM_PAIR, 'note', 'api_key', [['Content-Type', contentType]]),
  sent: await sentThroughAdapter(HIDDEN_FORM_PAIR, 'note', 'api_key', [['Content-Type', contentType]]),
});

describe('agentContentTypeRefusal', () => {
  it('refuses every agent Content-Type that a host could read as another body kind', async () => {
    const readAsForm = JOINED_CONTENT_TYPES.filter((contentType) => HOST_READINGS.some((reading) => reading(contentType)));
    const outcomes = await Promise.all([...readAsForm, ...REFUSED_CONTENT_TYPES].map(contentTypeOutcome));
    const leaked = outcomes.filter(({ prepared, sent }) => prepared !== 'content_type_mismatch' || sent.ok || sent.reason !== 'content_type_mismatch' || sent.transportRequests !== 0 || sent.requestSent);

    expect(JOINED_CONTENT_TYPES).toHaveLength(384);
    expect(readAsForm).toHaveLength(384);
    expect(outcomes).toHaveLength(384 + REFUSED_CONTENT_TYPES.length);
    expect(leaked.map(({ contentType }) => JSON.stringify(contentType))).toEqual([]);
  });

  it('prepares and sends a json body under application/json, a +json type and the one charset parameter', async () => {
    const outcomes = await Promise.all(ADMITTED_CONTENT_TYPES.map(contentTypeOutcome));

    expect(outcomes).toEqual(ADMITTED_CONTENT_TYPES.map((contentType) => ({ contentType, prepared: 'prepared', sent: { ok: true, reason: null, transportRequests: 1, requestSent: true } })));
  });

  it('admits the form type with the one charset parameter for a form body and nothing else', async () => {
    const form: Shape = { context: 'a form body', placement: queryPlacement, query: () => [], body: () => ({ kind: 'form', fields: [['note', 'x']] }) };
    const reasons = ['application/x-www-form-urlencoded', 'APPLICATION/X-WWW-FORM-URLENCODED ;\tcharset=utf-8', 'application/x-www-form-urlencoded; charset=latin1', 'application/x-www-form-urlencoded, application/json'].map((contentType) =>
      preparedReason(form, 'note', 'api_key', [['Content-Type', contentType]]),
    );
    const sent = await sentThroughAdapter(form, 'note', 'api_key', [['Content-Type', 'application/x-www-form-urlencoded; charset=latin1']]);

    expect(reasons).toEqual(['prepared', 'prepared', 'content_type_mismatch', 'content_type_mismatch']);
    expect(sent).toEqual({ ok: false, reason: 'content_type_mismatch', transportRequests: 0, requestSent: false });
  });
});
