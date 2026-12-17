const percentEveryByte = (bytes: Buffer, upper: boolean): string =>
  [...bytes].map((byte) => `%${byte.toString(16).padStart(2, '0')}`).map((escape) => (upper ? escape.toUpperCase() : escape)).join('');

const lowerEscapes = (text: string): string => text.replace(/%[0-9A-F]{2}/gu, (escape) => escape.toLowerCase());

const ALIGNMENTS: readonly (readonly [offset: number, skip: number])[] = [
  [0, 0],
  [1, 2],
  [2, 3],
];

const alignedCore = (bytes: Buffer, [offset, skip]: readonly [number, number], alphabet: 'base64' | 'base64url'): string =>
  Buffer.concat([Buffer.alloc(offset, 0xff), bytes])
    .toString(alphabet)
    .slice(skip, Math.floor((offset + bytes.byteLength) / 3) * 4);

export const listedForms = (value: string): readonly string[] => {
  const bytes = Buffer.from(value, 'utf8');
  const base64 = bytes.toString('base64');
  const base64url = bytes.toString('base64url');
  const base64Variants = [base64, base64.replace(/=+$/u, ''), `${base64url}${'='.repeat((4 - (base64url.length % 4)) % 4)}`, base64url];
  const percent = encodeURIComponent(value);
  const form = new URLSearchParams([['k', value]]).toString().slice(2);
  const json = JSON.stringify(value).slice(1, -1);
  return [
    value,
    ...base64Variants,
    ...ALIGNMENTS.flatMap((alignment) => [alignedCore(bytes, alignment, 'base64'), alignedCore(bytes, alignment, 'base64url')]),
    bytes.toString('hex'),
    bytes.toString('hex').toUpperCase(),
    percent,
    lowerEscapes(percent),
    percentEveryByte(bytes, true),
    percentEveryByte(bytes, false),
    percent.replaceAll('%20', '+'),
    form,
    lowerEscapes(form),
    ...base64Variants.map((variant) => encodeURIComponent(variant)),
    json,
    json.replaceAll('/', '\\/'),
  ];
};

const NAMED_ENTITIES: readonly (readonly [string, string])[] = [
  ['&lt;', '<'],
  ['&gt;', '>'],
  ['&quot;', '"'],
  ['&apos;', "'"],
  ['&amp;', '&'],
];

const entityDecoded = (text: string): string =>
  NAMED_ENTITIES.reduce(
    (decoded, [entity, character]) => decoded.replaceAll(entity, character),
    text
      .replace(/&#[xX]([0-9a-fA-F]+);?/gu, (_, hex: string) => String.fromCodePoint(Number.parseInt(hex, 16)))
      .replace(/&#([0-9]+);?/gu, (_, decimal: string) => String.fromCodePoint(Number.parseInt(decimal, 10))),
  );

const jsonUnescaped = (text: string): string =>
  text.replace(/\\u([0-9a-fA-F]{4})/gu, (_, unit: string) => String.fromCharCode(Number.parseInt(unit, 16))).replace(/\\(["\\/])/gu, '$1');

export const exposedForms = (text: string, values: readonly string[]): readonly string[] => {
  const views = [text, entityDecoded(text), jsonUnescaped(text)];
  return values.flatMap((value) => listedForms(value).filter((form) => views.some((view) => view.includes(form))));
};
