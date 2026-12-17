import { readdir, readFile } from 'node:fs/promises';
import { join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';

import ts from 'typescript';
import { describe, expect, it } from 'vitest';

const repositoryRoot = fileURLToPath(new URL('../', import.meta.url));

const descendants = (node: ts.Node): ts.Node[] => {
  const found: ts.Node[] = [node];
  node.forEachChild((child) => { found.push(...descendants(child)); });
  return found;
};

const callName = (call: ts.CallExpression): string => ts.isPropertyAccessExpression(call.expression) ? call.expression.name.text : call.expression.getText();

const bindingOf = (call: ts.CallExpression): string | undefined => {
  const parent = ts.isAwaitExpression(call.parent) ? call.parent.parent : call.parent;
  if (ts.isVariableDeclaration(parent)) return parent.name.getText();
  if (ts.isBinaryExpression(parent) && parent.operatorToken.kind === ts.SyntaxKind.EqualsToken) return parent.left.getText();
  return undefined;
};

const recursiveRemoval = (node: ts.Node): node is ts.CallExpression => {
  if (!ts.isCallExpression(node) || !['rm', 'rmSync'].includes(callName(node))) return false;
  const options = node.arguments[1];
  if (options === undefined || !ts.isObjectLiteralExpression(options)) return false;
  return ['recursive', 'force'].every((name) => options.properties.some((property) => ts.isPropertyAssignment(property) && property.name.getText() === name && property.initializer.kind === ts.SyntaxKind.TrueKeyword));
};

const enclosingFunction = (node: ts.Node): ts.SignatureDeclaration | undefined => {
  for (let parent = node.parent; !ts.isSourceFile(parent); parent = parent.parent) {
    if (ts.isFunctionLike(parent)) return parent;
  }
  return undefined;
};

const enclosingClass = (node: ts.Node): ts.ClassDeclaration | undefined => {
  for (let parent = node.parent; !ts.isSourceFile(parent); parent = parent.parent) {
    if (ts.isClassDeclaration(parent)) return parent;
  }
  return undefined;
};

const moduleOrDescribe = (owner: ts.SignatureDeclaration | undefined): boolean => owner === undefined || (ts.isCallExpression(owner.parent) && /^describe(?:\.|$)/u.test(owner.parent.expression.getText()));

const declarationFor = (nodes: ts.Node[], reference: ts.Node, name: string): ts.VariableDeclaration | undefined => {
  let owner = enclosingFunction(reference);
  for (;;) {
    const declaration = nodes.find((node): node is ts.VariableDeclaration => ts.isVariableDeclaration(node) && node.name.getText() === name && enclosingFunction(node) === owner);
    if (declaration !== undefined || owner === undefined) return declaration;
    owner = enclosingFunction(owner);
  }
};

const missingRemovals = (source: string): string[] => {
  const tree = ts.createSourceFile('fixture.ts', source, ts.ScriptTarget.Latest, true);
  const nodes = descendants(tree);
  const calls = nodes.filter(ts.isCallExpression);
  return calls.filter((call) => ['mkdtemp', 'mkdtempSync'].includes(callName(call))).flatMap((call) => {
    const binding = bindingOf(call);
    const owner = enclosingFunction(call);
    const declaration = binding === undefined ? undefined : declarationFor(nodes, call, binding);
    const bindingOwner = declaration === undefined ? owner : enclosingFunction(declaration);
    const scopes: ts.Node[] = [];
    for (const node of nodes) {
      if (ts.isTryStatement(node) && node.finallyBlock !== undefined && enclosingFunction(node) === owner) scopes.push(node.finallyBlock);
      if (ts.isMethodDeclaration(node) && ['close', 'cleanup'].includes(node.name.getText()) && node.body !== undefined && enclosingClass(call) !== undefined && enclosingClass(node) === enclosingClass(call)) scopes.push(node.body);
      if (ts.isPropertyAssignment(node) && node.name.getText() === 'cleanup' && enclosingFunction(node) === owner) scopes.push(node.initializer);
      if (ts.isCallExpression(node) && ['afterEach', 'afterAll'].includes(callName(node)) && moduleOrDescribe(bindingOwner) && enclosingFunction(node) === bindingOwner) scopes.push(...node.arguments);
    }
    const hookScopes = calls.filter((node) => ['afterEach', 'afterAll'].includes(callName(node))).flatMap((node) => [...node.arguments]);
    for (const node of nodes) {
      if (ts.isVariableDeclaration(node) && enclosingFunction(node) === bindingOwner && node.initializer !== undefined && ts.isArrowFunction(node.initializer) && scopes.some((scope) => new RegExp(`\\b${node.name.getText()}\\s*\\(`, 'u').test(scope.getText()))) scopes.push(node.initializer);
      if (ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression) && node.expression.name.text === 'push' && enclosingFunction(node) === owner) {
        const collection = node.expression.expression.getText();
        if (hookScopes.some((scope) => descendants(scope).some((reference) => ts.isIdentifier(reference) && reference.text === collection && declarationFor(nodes, reference, collection) === declarationFor(nodes, node, collection)))) scopes.push(...node.arguments.filter(ts.isArrowFunction));
      }
    }
    const scopedNodes = scopes.flatMap(descendants);
    if (binding !== undefined && scopedNodes.some((removal) => recursiveRemoval(removal) && ((removal.arguments[0]?.getText() === binding && declarationFor(nodes, removal, binding) === declaration) || (removal.arguments[0]?.getText() === `this.${binding}` && owner !== undefined && descendants(owner).some((created) => ts.isNewExpression(created) && created.expression.getText() === enclosingClass(call)?.name?.text && (created.arguments ?? []).some((argument) => argument.getText() === binding)))))) return [];
    if (binding !== undefined && owner !== undefined) {
      const factoryName = ts.isFunctionDeclaration(owner) ? owner.name?.text : ts.isVariableDeclaration(owner.parent) ? owner.parent.name.getText() : undefined;
      const returns = descendants(owner).filter((node): node is ts.ReturnStatement => ts.isReturnStatement(node) && enclosingFunction(node) === owner);
      const returnsBinding = returns.some((node) => node.expression?.getText() === binding);
      const returnedProperties = returns.flatMap((statement) => statement.expression !== undefined && ts.isObjectLiteralExpression(statement.expression) ? statement.expression.properties : []).filter((property) => ts.isShorthandPropertyAssignment(property) ? property.name.getText() === binding : ts.isPropertyAssignment(property) && property.initializer.getText() === binding).map((property) => property.name?.getText());
      const factoryCalls = calls.filter((factoryCall) => factoryCall.expression.getText() === factoryName);
      if (factoryCalls.length > 0 && factoryCalls.every((factoryCall) => {
        const receiver = bindingOf(factoryCall);
        return receiver !== undefined && nodes.some((node) => ts.isTryStatement(node) && node.finallyBlock !== undefined && enclosingFunction(node) === enclosingFunction(factoryCall) && descendants(node.finallyBlock).some((removal) => recursiveRemoval(removal) && ((returnsBinding && removal.arguments[0]?.getText() === receiver) || returnedProperties.some((property) => removal.arguments[0]?.getText() === `${receiver}.${property ?? ''}`))));
      })) return [];
    }
    if (binding !== undefined && calls.some((registration) => {
      if (enclosingFunction(registration) !== owner || !ts.isPropertyAccessExpression(registration.expression) || registration.expression.name.text !== 'push' || !registration.arguments.some((argument) => argument.getText() === binding)) return false;
      const collection = registration.expression.expression.getText();
      const lifecycleScopes = nodes.flatMap((node) => ts.isTryStatement(node) && node.finallyBlock !== undefined ? [node.finallyBlock] : []);
      return [...scopes, ...hookScopes, ...lifecycleScopes].some((scope) => descendants(scope).some((node) => {
        if (declarationFor(nodes, node, collection) !== declarationFor(nodes, registration, collection)) return false;
        if (ts.isForOfStatement(node) && node.expression.getText() === collection && ts.isVariableDeclarationList(node.initializer)) {
          const iterator = node.initializer.declarations[0]?.name.getText();
          return descendants(node.statement).some((removal) => recursiveRemoval(removal) && removal.arguments[0]?.getText() === iterator);
        }
        return ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression) && node.expression.name.text === 'map' && (node.expression.expression.getText() === collection || node.expression.expression.getText().startsWith(`${collection}.`)) && descendants(node).some(recursiveRemoval);
      }));
    })) return [];
    const line = tree.getLineAndCharacterOfPosition(call.getStart()).line + 1;
    return [`${binding ?? call.getText()}: line ${String(line)}`];
  });
};

const scannedFiles = async (directory: string): Promise<string[]> => {
  const files: string[] = [];
  for (const entry of await readdir(directory, { withFileTypes: true })) {
    const path = join(directory, entry.name);
    if (entry.isDirectory()) files.push(...await scannedFiles(path));
    else if (/\.(?:test|spec)\.tsx?$/u.test(entry.name) || path === join(repositoryRoot, 'e2e/harness.ts') || path === join(repositoryRoot, 'scripts/smoke.ts') || path === join(repositoryRoot, 'scripts/test-postgres.ts')) files.push(path);
  }
  return files;
};

describe('temporary directory lifecycle', () => {
  it('rejects success-only, unrelated and non-recursive removals', () => {
    const fixture = 'async function cleaned() { const dir = await mkdtemp(prefix); try { use(dir); } finally { await rm(dir, { recursive: true, force: true }); } } async function leaked() { const dir = await mkdtemp(prefix); return dir; }';
    expect(missingRemovals(fixture)).not.toEqual([]);
    expect(missingRemovals('class Holder { dir = \'\'; async start() { const dir = await mkdtemp(prefix); return dir.length; } async close() { await rm(this.dir, { recursive: true, force: true }); } }')).not.toEqual([]);
    expect(missingRemovals('class Holder { dir; constructor(dir) { this.dir = dir; } static async start() { const dir = await mkdtemp(prefix); return new Holder(dir); } async close() { await rm(this.dir, { recursive: true, force: true }); } }')).toEqual([]);
    expect(missingRemovals('class Holder { dir; async start() { this.dir = await mkdtemp(prefix); return this.dir.length; } async close() { await rm(this.dir, { recursive: true, force: true }); } }')).toEqual([]);
    expect(missingRemovals('const cleanups = []; afterEach(async () => { await Promise.all(cleanups.splice(0).map((cleanup) => cleanup())); }); async function leaks() { const cleanups = []; const dir = await mkdtemp(prefix); cleanups.push(() => rm(dir, { recursive: true, force: true })); return dir.length; }')).not.toEqual([]);
    expect(missingRemovals('const cleanups = []; afterEach(async () => { await Promise.all(cleanups.splice(0).map((cleanup) => cleanup())); }); async function leaks() { const dir = await mkdtemp(prefix); cleanups.push(() => rm(dir, { recursive: true, force: true })); return dir.length; }')).toEqual([]);
    expect(missingRemovals('async function f() { const dir = await mkdtemp(prefix); return { dir }; } async function a() { const value = await f(); try { use(value); } finally { await rm(value.dir, { recursive: true, force: true }); } } async function b() { const value = await f(); return value.dir; }')).not.toEqual([]);
    expect(missingRemovals('async function f() { const dir = await mkdtemp(prefix); return dir; } async function a() { const r = await f(); try { use(r); } finally { await rm(r, { recursive: true, force: true }); } } async function b() { const r = await f(); return r; }')).not.toEqual([]);
    expect(missingRemovals('async function f() { const dir = await mkdtemp(prefix); return dir; } async function a() { const r = await f(); try { use(r); } finally { await rm(r, { recursive: true, force: true }); } }')).toEqual([]);
    expect(missingRemovals('afterEach(() => rm(dir, { recursive: true, force: true })); async function leaked() { const dir = await mkdtemp(prefix); return dir; }')).not.toEqual([]);
    expect(missingRemovals('async function factory() { const dir = await mkdtemp(prefix); return { dir }; } async function caller() { const value = await factory(); try { use(value); } finally { await rm(value.dir, { recursive: true, force: true }); } }')).toEqual([]);
    expect(missingRemovals('async function leaked() { const dir = await mkdtemp(prefix); try { use(dir); } finally { const cleanup = () => { const dir = other; return rm(dir, { recursive: true, force: true }); }; cleanup(); } }')).not.toEqual([]);
    expect(missingRemovals('const dir = await mkdtemp(prefix); await rm(dir, { recursive: true, force: true });')).not.toEqual([]);
    expect(missingRemovals('const dir = await mkdtemp(prefix); afterEach(() => rm(other, { recursive: true, force: true }));')).not.toEqual([]);
    expect(missingRemovals('const dir = await mkdtemp(prefix); afterEach(() => rm(dir, { force: true }));')).not.toEqual([]);
    expect(missingRemovals('const dir = await mkdtemp(prefix); afterEach(() => rm(dir, { recursive: true, force: true }));')).toEqual([]);
    expect(missingRemovals('const dir = mkdtempSync(prefix); try { use(dir); } finally { rmSync(dir, { recursive: true, force: true }); }')).toEqual([]);
    expect(missingRemovals('const dataDir = await mkdtemp(prefix); dirs.push(dataDir); afterEach(() => dirs.splice(0).map(dir => rm(dir, { recursive: true, force: true })));')).toEqual([]);
    expect(missingRemovals('const dir = await mkdtemp(prefix); cleanups.push(() => rm(dir, { recursive: true, force: true })); afterEach(() => cleanups.reverse().map(cleanup => cleanup()));')).toEqual([]);
  });

  it('keeps a scoped recursive removal for directory-creating tests, web specs and gate scripts', async () => {
    const violations: string[] = [];
    for (const area of ['core', 'adapters', 'apps', 'e2e', 'e2e-web', 'scripts']) {
      for (const file of await scannedFiles(join(repositoryRoot, area))) {
        for (const missing of missingRemovals(await readFile(file, 'utf8'))) violations.push(`${relative(repositoryRoot, file)}: ${missing}`);
      }
    }
    expect(violations).toEqual([]);
  });
});
