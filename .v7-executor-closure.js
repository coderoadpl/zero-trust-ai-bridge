import { isBuiltin } from 'node:module';
import { dirname, join, relative, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

import ts from 'typescript';

const entry = 'apps/executor/src/main.ts';
const scheduler = 'scripts/v7-executor-step.ts';
const roots = Object.freeze([entry, scheduler]);
const runtime = 'adapters/v7-executor/effect-runtime.ts';
const planner = 'adapters/v7-executor/seat-record.ts';
const builtinEdges = Object.freeze({
  [runtime]: ['crypto', 'fs', 'fs/promises', 'path'],
  [planner]: ['path'],
  'adapters/crypto/v7-approval.ts': ['crypto'],
  'adapters/crypto/v7-credentials.ts': ['crypto'],
  'adapters/crypto/v7-enrollment.ts': ['crypto'],
  'adapters/crypto/v7-hpke.ts': ['crypto'],
  'adapters/crypto/v7-keys.ts': ['crypto'],
  'adapters/crypto/v7-local-store.ts': ['crypto', 'fs', 'fs/promises', 'path'],
  'adapters/crypto/v7-object-id.ts': ['crypto'],
  'adapters/crypto/v7-process-lock.ts': ['crypto', 'fs/promises', 'path'],
  'adapters/crypto/v7-record.ts': ['crypto'],
  'adapters/http/v7-relay-transport.ts': ['crypto', 'http', 'tls'],
  'adapters/http/v7-scoped-read.ts': ['crypto', 'http', 'tls'],
  'apps/executor/src/approval/composition.ts': ['path'],
  'apps/executor/src/composition.ts': ['path'],
});
const packageTargets = Object.freeze({ zod: 'zod/index.js', '@hpke/core': '@hpke/core/esm/mod.js' });
const zodConsumers = new Set([
  runtime,
  'adapters/crypto/v7-approval-seal.ts', 'adapters/crypto/v7-hpke.ts', 'adapters/crypto/v7-local-store.ts', 'adapters/crypto/v7-process-lock.ts',
  'adapters/http/v7-relay-transport.ts', 'adapters/http/v7-scoped-read.ts',
  'core/contract/v7-approval.ts', 'core/contract/v7-enrollment.ts', 'core/contract/v7-mailbox.ts', 'core/contract/v7-record.ts',
  'core/contract/v7-relay.ts', 'core/contract/v7-scoped-read.ts', 'core/contract/v7-seat.ts', 'core/contract/v7-wire.ts',
  'core/domain/canonical-json.ts', 'core/domain/primitives.ts', 'core/domain/v7-identity.ts',
]);
const packageEdges = (file) => file === 'adapters/crypto/v7-hpke.ts' ? ['@hpke/core', 'zod'] : zodConsumers.has(file) ? ['zod'] : [];
const acceptsPackage = (file, specifier) => packageEdges(file).includes(specifier);
const forbiddenPackage = (file, specifier) => !isBuiltin(specifier) && !/^[.#/]/u.test(specifier) && !acceptsPackage(file, specifier);
const networkPackages = Object.freeze(['undici', 'ws', 'axios', 'node-fetch', 'got', 'ky', 'superagent', 'needle', 'request', 'gaxios']);
const networkPackage = (specifier) => networkPackages.find((name) => specifier === name || String(specifier).startsWith(`${name}/`));
const builtinName = (specifier) => isBuiltin(specifier) ? String(specifier).replace(/^node:/u, '') : networkPackage(specifier);
const forbiddenBuiltin = (file, specifier) => {
  const name = builtinName(specifier);
  return name !== undefined && !builtinEdges[file]?.includes(name) ? name : undefined;
};
const timeSources = Object.freeze({
  [runtime]: ['session-clock', 'monotonic-budget'],
});
const ambientTime = new Set(['Date', 'File', 'FormData', 'Response', 'Request', 'fetch', 'performance', 'Intl', 'Temporal', 'globalThis',
  'Event', 'CustomEvent', 'MessageEvent', 'PerformanceEntry', 'PerformanceMark', 'PerformanceMeasure', 'PerformanceObserver']);
const constants = new WeakMap();
const lexicalScope = (node) => ts.isBlock(node) || ts.isSourceFile(node) || ts.isModuleBlock(node) || ts.isCaseBlock(node) ||
  ts.isForStatement(node) || ts.isForOfStatement(node) || ts.isForInStatement(node);
const constantsOf = (file) => {
  const known = constants.get(file);
  if (known) return known;
  const found = new Map();
  const visit = (node) => {
    if (ts.isVariableDeclarationList(node) && (node.flags & ts.NodeFlags.Const) !== 0) {
      const scope = ts.findAncestor(node.parent, lexicalScope);
      for (const { name, initializer } of node.declarations) {
        if (ts.isIdentifier(name) && initializer && scope) found.set(name.text, [...found.get(name.text) ?? [], { initializer, scope }]);
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(file);
  constants.set(file, found);
  return found;
};
const encloses = (scope, node) => ts.findAncestor(node, (ancestor) => ancestor === scope) !== undefined;
const innermostConstant = (node, file) => (constantsOf(file).get(node.text) ?? [])
  .filter(({ scope }) => encloses(scope, node))
  .reduce((inner, declared) => inner === undefined || encloses(inner.scope, declared.scope) ? declared : inner, undefined);
const typeOnlyWrapper = (node) => ts.isAsExpression(node) || ts.isSatisfiesExpression(node) || ts.isNonNullExpression(node) ||
  ts.isTypeAssertionExpression(node) || ts.isParenthesizedExpression(node);
const staticKeys = (node, depth = 0) => {
  if (!node || depth > 8) return [];
  if (ts.isStringLiteralLike(node)) return [node.text];
  if (typeOnlyWrapper(node)) return staticKeys(node.expression, depth + 1);
  if (ts.isConditionalExpression(node)) return [...staticKeys(node.whenTrue, depth + 1), ...staticKeys(node.whenFalse, depth + 1)];
  if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.PlusToken) {
    const right = staticKeys(node.right, depth + 1);
    return staticKeys(node.left, depth + 1).flatMap((left) => right.map((tail) => left + tail));
  }
  if (ts.isTemplateExpression(node)) {
    return node.templateSpans.reduce((heads, span) => {
      const values = staticKeys(span.expression, depth + 1);
      return heads.flatMap((head) => values.map((value) => head + value + span.literal.text));
    }, [node.head.text]);
  }
  if (ts.isIdentifier(node)) {
    const file = ts.findAncestor(node, ts.isSourceFile);
    const declared = file ? innermostConstant(node, file) : undefined;
    return declared ? staticKeys(declared.initializer, depth + 1) : [];
  }
  return [];
};
const bodyParsers = new Set(['formData', 'parseBody']);
const members = (node) => {
  const parent = node.parent;
  if (ts.isPropertyAccessExpression(parent) && parent.expression === node) return [parent.name.text];
  if (ts.isElementAccessExpression(parent) && parent.expression === node) return staticKeys(parent.argumentExpression);
  return [];
};
const member = (node) => {
  const keys = members(node);
  return keys.find((key) => bodyParsers.has(key)) ?? keys[0];
};
const parserKey = (node) => staticKeys(node).find((name) => bodyParsers.has(name));
const propertyKey = (node) => node && ts.isComputedPropertyName(node) ? parserKey(node.expression) :
  node && (ts.isIdentifier(node) || ts.isStringLiteralLike(node)) && bodyParsers.has(node.text) ? node.text : undefined;
const reflectors = Object.freeze({ Reflect: ['get', 'getOwnPropertyDescriptor', 'has'], Object: ['getOwnPropertyDescriptor'] });
const reflector = (node) => {
  const target = node && (ts.isPropertyAccessExpression(node) || ts.isElementAccessExpression(node)) ? node.expression : undefined;
  const owner = target && ts.isIdentifier(target) && target.text in reflectors ? target.text : undefined;
  const method = owner ? member(target) : undefined;
  return owner && method && reflectors[owner].includes(method) ? `${owner}.${method}` : undefined;
};
const reflectedName = (node) => {
  const callee = ts.isCallExpression(node) ? node.expression : undefined;
  const target = callee && (ts.isPropertyAccessExpression(callee) || ts.isElementAccessExpression(callee)) ? callee.expression : undefined;
  const owner = target && ts.isIdentifier(target) && target.text in reflectors ? target.text : undefined;
  const method = owner ? member(target) : undefined;
  if (owner === undefined || method === undefined) return undefined;
  if (owner === 'Object' && method === 'getOwnPropertyDescriptors') return `${owner}.${method}`;
  if (owner === 'Reflect' && method === 'apply') {
    const keys = node.arguments.flatMap((argument) => ts.isArrayLiteralExpression(argument) ? argument.elements : [argument]);
    const [applied, , list] = node.arguments;
    const key = list && ts.isArrayLiteralExpression(list) ? list.elements[1] : undefined;
    const dynamic = reflector(applied) !== undefined && (key === undefined || staticKeys(key).length === 0);
    return keys.map(parserKey).find((name) => name !== undefined) ?? (dynamic ? `${owner}.${method}` : undefined);
  }
  if (!reflectors[owner].includes(method)) return undefined;
  const key = node.arguments[1];
  return key && staticKeys(key).length > 0 ? parserKey(key) : `${owner}.${method}`;
};
const destructuringTarget = (node) => {
  let target = node;
  while (target.parent && (ts.isArrayLiteralExpression(target.parent) || ts.isSpreadElement(target.parent) || ts.isSpreadAssignment(target.parent) ||
    ts.isParenthesizedExpression(target.parent) || ts.isObjectLiteralExpression(target.parent) ||
    ts.isPropertyAssignment(target.parent) && target.parent.initializer === target)) target = target.parent;
  const holder = target.parent;
  return holder !== undefined && (ts.isBinaryExpression(holder) && holder.operatorToken.kind === ts.SyntaxKind.EqualsToken && holder.left === target ||
    (ts.isForOfStatement(holder) || ts.isForInStatement(holder)) && holder.initializer === target);
};
const implicitBodyParser = (node) => {
  const accessed = ts.isPropertyAccessExpression(node) || ts.isElementAccessExpression(node) ? member(node.expression) : undefined;
  const pattern = ts.isObjectBindingPattern(node) || ts.isObjectLiteralExpression(node) && destructuringTarget(node);
  const bound = pattern ? node.elements?.map((element) => propertyKey(element.propertyName ?? element.name)).find((name) => name !== undefined) ??
    node.properties?.map((property) => propertyKey(property.name)).find((name) => name !== undefined) : undefined;
  const name = bodyParsers.has(accessed ?? '') ? accessed : bound ?? reflectedName(node);
  return name;
};
const declaringParameter = (node) => {
  for (let scope = node.parent; scope; scope = scope.parent) {
    if (!ts.isFunctionLike(scope)) continue;
    const parameter = scope.parameters.find(({ name }) => ts.isIdentifier(name) && name.text === node.text);
    if (parameter) return parameter;
  }
  return undefined;
};
const vagueTypes = new Set([ts.SyntaxKind.AnyKeyword, ts.SyntaxKind.UnknownKeyword, ts.SyntaxKind.UndefinedKeyword, ts.SyntaxKind.VoidKeyword]);
const explicitTime = (value) => {
  if (ts.isNumericLiteral(value)) return true;
  const parameter = ts.isIdentifier(value) ? declaringParameter(value) : undefined;
  return parameter !== undefined && !parameter.questionToken && !parameter.initializer && !parameter.dotDotDotToken &&
    parameter.type !== undefined && !ts.isUnionTypeNode(parameter.type) && !vagueTypes.has(parameter.type.kind);
};
const explicitFileTime = (args) => {
  const options = args[2];
  if (args.length !== 3 || !ts.isObjectLiteralExpression(options)) return false;
  const fields = options.properties;
  const times = fields.filter((field) => ts.isPropertyAssignment(field) && field.name.getText() === 'lastModified');
  return fields.every((field) => ts.isPropertyAssignment(field) && !ts.isComputedPropertyName(field.name)) &&
    times.length === 1 && explicitTime(times[0].initializer);
};
const processClocks = new Set(['hrtime', 'uptime']);
const boundKeys = (pattern) => {
  if (ts.isObjectBindingPattern(pattern)) {
    return pattern.elements.map((element) => element.dotDotDotToken ? undefined : element.propertyName ?? element.name);
  }
  return pattern.properties.map((property) => ts.isSpreadAssignment(property) ? undefined : property.name);
};
const clockKey = (key) => key === undefined || ts.isComputedPropertyName(key) && staticKeys(key.expression).length === 0 ||
  (ts.isComputedPropertyName(key) ? staticKeys(key.expression) : ts.isIdentifier(key) || ts.isStringLiteralLike(key) ? [key.text] : [])
    .some((name) => processClocks.has(name));
const outermostValue = (node) => {
  let value = node;
  while (value.parent && typeOnlyWrapper(value.parent)) value = value.parent;
  return value;
};
const processRead = (node) => {
  if (members(node).some((name) => processClocks.has(name))) return true;
  const value = outermostValue(node);
  const holder = value.parent;
  if (ts.isVariableDeclaration(holder) && holder.initializer === value && ts.isObjectBindingPattern(holder.name)) return boundKeys(holder.name).some(clockKey);
  if (ts.isBinaryExpression(holder) && holder.operatorToken.kind === ts.SyntaxKind.EqualsToken && holder.right === value) {
    let target = holder.left;
    while (ts.isParenthesizedExpression(target)) target = target.expression;
    return ts.isObjectLiteralExpression(target) && boundKeys(target).some(clockKey);
  }
  if (!ts.isCallExpression(holder) || holder.arguments[0] !== value || holder.expression === value) return false;
  const read = reflector(holder.expression);
  if (read === 'Object.getOwnPropertyDescriptor' || read === 'Reflect.getOwnPropertyDescriptor' || read === 'Reflect.get') {
    const key = holder.arguments[1];
    const keys = key ? staticKeys(key) : [];
    return keys.length === 0 || keys.some((name) => processClocks.has(name));
  }
  return false;
};
const clockUse = (node) => {
  const name = String(node.text);
  const parent = node.parent;
  const candidates = members(node);
  const property = candidates.length === 1 ? candidates[0] : undefined;
  if (name === 'process') return processRead(node) ? 'wall-clock:process' : undefined;
  if (!ambientTime.has(name)) return undefined;
  if (ts.isNewExpression(parent) && parent.expression === node && parent.arguments &&
    parent.arguments.every((argument) => !ts.isSpreadElement(argument))) {
    if (name === 'Date' && parent.arguments.length === 1 || name === 'File' && explicitFileTime(parent.arguments)) return undefined;
  }
  const holder = parent.parent;
  if (name === 'Date' && property === 'now' && (ts.isParameter(holder) && holder.initializer === parent ||
    ts.isBinaryExpression(holder) && holder.operatorToken.kind === ts.SyntaxKind.QuestionQuestionToken && holder.right === parent)) return 'session-clock';
  const reader = holder?.parent;
  if (name === 'performance' && property === 'now' && ts.isCallExpression(holder) && holder.expression === parent && holder.arguments.length === 0 &&
    reader && ts.isArrowFunction(reader) && reader.body === holder && reader.parameters.length === 0 &&
    ts.isParameter(reader.parent) && reader.parent.initializer === reader) return 'monotonic-budget';
  return 'wall-clock:' + name;
};
const eventTimes = new Set(['timeStamp', 'startTime']);
const eventKey = (key) => key !== undefined && (ts.isComputedPropertyName(key) ? staticKeys(key.expression).some((name) => eventTimes.has(name)) :
  (ts.isIdentifier(key) || ts.isStringLiteralLike(key)) && eventTimes.has(key.text));
const eventTimeRead = (node) => {
  const accessed = ts.isPropertyAccessExpression(node) ? eventTimes.has(node.name.text) :
    ts.isElementAccessExpression(node) && staticKeys(node.argumentExpression).some((name) => eventTimes.has(name));
  const bound = (ts.isObjectBindingPattern(node) || ts.isObjectLiteralExpression(node) && destructuringTarget(node)) && boundKeys(node).some(eventKey);
  return accessed || bound ? 'wall-clock:event-time' : undefined;
};
const terminalType = 'V7Terminal';
const mentionsTerminal = (type) => type !== undefined && (ts.isUnionTypeNode(type) ? type.types.some(mentionsTerminal) :
  ts.isTypeReferenceNode(type) && ts.isIdentifier(type.typeName) && type.typeName.text === terminalType);
const terminalParameter = (node) => {
  let type = node.parent;
  while (type && ts.isUnionTypeNode(type.parent)) type = type.parent;
  const parameter = type?.parent;
  return ts.isTypeReferenceNode(node.parent) && parameter !== undefined && ts.isParameter(parameter) && parameter.type === type && ts.isIdentifier(parameter.name);
};
const declarationName = (node) => node.parent !== undefined && 'name' in node.parent && node.parent.name === node &&
  !ts.isShorthandPropertyAssignment(node.parent);
const handedOn = (node) => ts.isCallExpression(node.parent) && node.parent.arguments.includes(node) && ts.isIdentifier(node.parent.expression);
const terminalLeak = (node) => {
  if (!ts.isIdentifier(node)) return undefined;
  if (node.text === terminalType) return ts.isImportSpecifier(node.parent) || terminalParameter(node) ? undefined : 'terminal-type';
  if (declarationName(node)) return undefined;
  const parameter = declaringParameter(node);
  return parameter && mentionsTerminal(parameter.type) && !handedOn(node) ? 'terminal-use' : undefined;
};
const anchored = (patterns = ['']) => `^(?:${patterns.map((pattern) => pattern.replace(/[.*+?^${}()|[\]\\]/gu, '\\$&')).join('|')})$`;

const inspectProductionClosure = (directory = dirname(fileURLToPath(import.meta.url)), readSource = ts.sys.readFile) => {
  const config = ts.readConfigFile(join(directory, 'tsconfig.json'), ts.sys.readFile);
  const options = ts.convertCompilerOptionsFromJson(config.config?.compilerOptions ?? {}, directory).options;
  const resolution = ts.createModuleResolutionCache(directory, (path) => path, options);
  const pending = [...roots];
  const files = new Set();
  const refusedPackages = [];
  while (pending.length > 0) {
    const path = pending.pop();
    if (path === undefined || files.has(path)) continue;
    const fullPath = join(directory, path);
    const text = readSource(fullPath);
    if (text === undefined) throw new Error(`Missing executor closure module: ${path}`);
    files.add(path);
    for (const { fileName } of ts.preProcessFile(text, true, true).importedFiles) {
      if (isBuiltin(fileName)) continue;
      const target = ts.resolveModuleName(fileName, fullPath, options, ts.sys, resolution, undefined, ts.ModuleKind.ESNext).resolvedModule;
      if (!target) throw new Error(`Unresolved executor closure edge: ${path} -> ${fileName}`);
      const local = relative(directory, target.resolvedFileName).split(sep).join('/');
      if (target.isExternalLibraryImport || local.split('/').includes('node_modules')) {
        if (!acceptsPackage(path, fileName)) refusedPackages.push({ file: path, specifier: fileName });
        continue;
      }
      if (local.startsWith('../')) throw new Error(`Executor closure edge escapes the repository: ${path} -> ${fileName}`);
      pending.push(local);
    }
  }
  return { files: Array.from(files, String).sort(), refusedPackages };
};

const productionClosure = () => {
  const { files, refusedPackages } = inspectProductionClosure();
  if (refusedPackages.length > 0) {
    throw new Error(`Undeclared executor package edges: ${refusedPackages.map(({ file, specifier }) => `${file} -> ${specifier}`).join(', ')}`);
  }
  return files;
};

export { packageEdges, packageTargets, forbiddenPackage, inspectProductionClosure, entry, scheduler, roots, runtime, planner, builtinEdges, networkPackages, forbiddenBuiltin, clockUse, implicitBodyParser, eventTimeRead, terminalLeak, timeSources, anchored, productionClosure };
