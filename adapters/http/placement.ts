import type { JsonValue } from '#core/domain/canonical-json.ts';
import { validation, type AppError } from '#core/domain/errors.ts';
import { err, ok, type Result } from '#core/domain/result.ts';
import type { SecretPlacement, SecretValue } from '#core/domain/secret.ts';

export type PlacementTarget =
  | { slot: 'header'; name: string; prefix: string; encoding: 'raw' | 'basic' }
  | { slot: 'query'; name: string }
  | { slot: 'json_body'; path: readonly string[] };

export interface PlacementPlan {
  marker: string;
  target: PlacementTarget;
}

const headerPrefix = (placement: Extract<SecretPlacement, { kind: 'header' }>): string => {
  if (placement.scheme === 'bearer') return 'Bearer ';
  if (placement.scheme === 'token') return 'token ';
  if (placement.scheme === 'prefix') return placement.prefix;
  return '';
};

const placementTarget = (placement: SecretPlacement): PlacementTarget => {
  if (placement.kind === 'header') return { slot: 'header', name: placement.name.toLowerCase(), prefix: headerPrefix(placement), encoding: 'raw' };
  if (placement.kind === 'cookie') return { slot: 'header', name: 'cookie', prefix: `${placement.name}=`, encoding: 'raw' };
  if (placement.kind === 'basic') return { slot: 'header', name: 'authorization', prefix: 'Basic ', encoding: 'basic' };
  if (placement.kind === 'query') return { slot: 'query', name: placement.name };
  return { slot: 'json_body', path: [...placement.path] };
};

export const placementPlan = (placement: SecretPlacement, marker: string): PlacementPlan => ({ marker, target: placementTarget(placement) });

export const placedValue = (plan: PlacementPlan, value: SecretValue): string | null => {
  const { target } = plan;
  if (target.slot === 'header' && target.encoding === 'basic') {
    return value.kind === 'basic' ? `${target.prefix}${Buffer.from(`${value.username}:${value.password}`).toString('base64')}` : null;
  }
  if (value.kind !== 'token') return null;
  return target.slot === 'header' ? `${target.prefix}${value.value}` : value.value;
};

const isJsonObject = (value: JsonValue): value is { readonly [key: string]: JsonValue } =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

const collision = (path: readonly string[]): AppError =>
  validation('The JSON body already holds the placement field', { reason: 'placement_collision', field: path.join('.') });

export const sameName = (left: string, right: string): boolean => left.toLowerCase() === right.toLowerCase();

const CHARSET_UTF8_PARAMETER = '(?:[ \\t]*;[ \\t]*charset=utf-8)?';

// why: hosts read a header up to a comma, a blank or a second parameter, or only by its prefix, so anything beyond one exact type and one charset parameter could be read as a form while the bridge checked a JSON body
const AGENT_JSON_CONTENT_TYPE = new RegExp(`^application/(?:json|(?!x-www-form-urlencoded)[a-z0-9!#$&^_.-]{1,64}\\+json)${CHARSET_UTF8_PARAMETER}$`, 'iu');

const AGENT_FORM_CONTENT_TYPE = new RegExp(`^application/x-www-form-urlencoded${CHARSET_UTF8_PARAMETER}$`, 'iu');

const QUERY_PLACEMENT_TEXT_TYPE = /^text\/plain(?:[ \t]*;[ \t]*charset=(?:utf-8|us-ascii))?$/iu;

type RequestBody =
  | { kind: 'json'; value: JsonValue }
  | { kind: 'text'; value: string; contentType: string }
  | { kind: 'form'; fields: readonly (readonly [string, string])[] };

const contentTypeFits = (contentType: string, body: RequestBody): boolean => {
  if (body.kind === 'json') return AGENT_JSON_CONTENT_TYPE.test(contentType);
  if (body.kind === 'form') return AGENT_FORM_CONTENT_TYPE.test(contentType);
  return sameName(contentType.trim(), body.contentType.trim());
};

export const agentContentTypeRefusal = (header: string, contentType: string, body: RequestBody | null | undefined): AppError | null => {
  if (body === null || body === undefined) return validation('A content type needs a request body', { reason: 'forbidden_header', header });
  return contentTypeFits(contentType, body) ? null : validation('The content type does not match the body kind', { reason: 'content_type_mismatch', header });
};

const PERCENT_RUN = /(?:%[0-9a-fA-F]{2})+/gu;
const NAME_SEGMENT_SEPARATORS: ReadonlySet<string> = new Set(['[', ']', '.']);
const LETTER_OR_DIGIT = /^[\p{L}\p{N}]$/u;
const MAX_NAME_DECODING_ROUNDS = 8;

// why: hosts compare names by upper-casing as well as by lower-casing, and a character such as U+0131 or U+00DF reaches ASCII only through the upper-case image
const foldedName = (name: string): string => name.normalize('NFKC').toUpperCase().toLowerCase().normalize('NFKC');

const percentDecodedName = (name: string): string => name.replace(PERCENT_RUN, (run) => Buffer.from(run.replaceAll('%', ''), 'hex').toString('utf8'));

const canonicalName = (name: string): string | null => {
  let current = name;
  for (let round = 0; round < MAX_NAME_DECODING_ROUNDS; round += 1) {
    const folded = foldedName(current);
    const decoded = percentDecodedName(folded);
    if (folded === current && decoded === current) return current;
    current = decoded;
  }
  return null;
};

const beforeControlCharacter = (name: string): string => {
  for (let index = 0; index < name.length; index += 1) {
    const code = name.charCodeAt(index);
    if (code <= 0x1f || code === 0x7f) return name.slice(0, index);
  }
  return name;
};

// why: a reduction longer than every reduction of the other name can never match, so an agent name is walked only as far as the placement name reaches
const segmentReductions = (variant: string, limit: number): readonly string[] => {
  const reductions: string[] = [];
  let kept = '';
  for (const character of variant) {
    if (NAME_SEGMENT_SEPARATORS.has(character) && kept !== reductions.at(-1)) reductions.push(kept);
    else if (LETTER_OR_DIGIT.test(character)) kept += character;
    if (kept.length > limit) return reductions;
  }
  return [...reductions, kept];
};

const nameReductions = (name: string, limit: number): ReadonlySet<string> | null => {
  const canonical = canonicalName(name);
  return canonical === null ? null : new Set([canonical, beforeControlCharacter(canonical)].flatMap((variant) => segmentReductions(variant, limit)));
};

// why: hosts rewrite incoming names before reading them (PHP turns dots and spaces into underscores and stops at a NUL, Rack strips brackets, PHP and Rails read `a[b]` as `a`, ASP.NET ignores case), so this over-approximates every such reader by comparing each prefix that ends at a bracket or a dot, and the whole name, stripped of all but letters and digits, the empty reduction of a name of symbols included so that the rule stays reflexive; a host that maps an unrelated name onto the placement through a table of its own stays out of reach
export const readableAsPlacementName = (agentName: string, placementName: string): boolean => {
  const placement = nameReductions(placementName, Number.POSITIVE_INFINITY);
  if (placement === null) return true;
  const agent = nameReductions(agentName, Math.max(0, ...Array.from(placement, (reduction) => reduction.length)));
  return agent === null || Array.from(agent).some((reduction) => placement.has(reduction));
};

const collidesWithBody = (body: Exclude<RequestBody, { kind: 'text' }>, name: string): boolean => {
  if (body.kind === 'form') return body.fields.some(([field]) => readableAsPlacementName(field, name));
  return isJsonObject(body.value) && Object.keys(body.value).some((key) => readableAsPlacementName(key, name));
};

const queryPlacementBodyCollision = (body: RequestBody | null | undefined, name: string, contentTypeHeader: string | null): AppError | null => {
  if (body === null || body === undefined) return null;
  if (body.kind === 'text') {
    // why: hosts read field names out of many text spellings and some match on the whole header value, so only plain text, which names no fields, travels beside the placed value
    const plain = [body.contentType, contentTypeHeader ?? body.contentType].every((type) => QUERY_PLACEMENT_TEXT_TYPE.test(type.trim()));
    return plain
      ? null
      : validation('Only a text/plain body can travel with a query placement; send a form or json body, whose field names are checked', {
          reason: 'body_not_allowed',
        });
  }
  // why: frameworks that merge query and body parameters (PHP $_REQUEST, Rails params) would let a body field shadow the placed value
  return collidesWithBody(body, name)
    ? validation('A body field collides with the query placement', { reason: 'placement_collision', parameter: name })
    : null;
};

const queryCollision = (parameter: string): AppError => validation('Query collides with the secret placement', { reason: 'placement_collision', parameter });

export const placementNameCollision = (
  target: PlacementTarget,
  query: readonly (readonly [string, string])[],
  body: RequestBody | null | undefined,
  contentTypeHeader: string | null,
): AppError | null => {
  if (target.slot === 'query') {
    if (query.some(([name]) => readableAsPlacementName(name, target.name))) return queryCollision(target.name);
    return queryPlacementBodyCollision(body, target.name, contentTypeHeader);
  }
  const [first] = target.slot === 'json_body' ? target.path : [];
  // why: Rails merges query parameters over body parameters key by top-level key, so a query pair can shadow the first segment of any json_body path
  return first !== undefined && query.some(([name]) => readableAsPlacementName(name, first)) ? queryCollision(first) : null;
};

const withField = (root: JsonValue, path: readonly string[], full: readonly string[], value: string): Result<JsonValue, AppError> => {
  const [key, ...rest] = path;
  if (key === undefined || !isJsonObject(root)) return err(collision(full));
  if (Object.keys(root).some((existing) => existing !== key && readableAsPlacementName(existing, key))) return err(collision(full));
  const existing = root[key];
  if (rest.length === 0) return existing === undefined ? ok({ ...root, [key]: value }) : err(collision(full));
  const child = withField(existing ?? {}, rest, full, value);
  return child.ok ? ok({ ...root, [key]: child.value }) : child;
};

export const withJsonField = (root: JsonValue, path: readonly string[], value: string): Result<JsonValue, AppError> =>
  withField(root, path, path, value);
