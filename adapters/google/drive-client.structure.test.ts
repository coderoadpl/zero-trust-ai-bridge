import { readFile } from 'node:fs/promises';

import ts from 'typescript';
import { describe, expect, it } from 'vitest';

const EXPECTED_CALLS = [
  'files.copy',
  'files.create',
  'files.export',
  'files.get',
  'files.list',
  'files.update',
  'revisions.get',
  'revisions.update',
] as const;

const FORBIDDEN_PARAMETERS = new Set(['supportsAllDrives', 'includeItemsFromAllDrives', 'corpora', 'driveId']);
const DRIVE_RESOURCES = new Set([
  'about',
  'accessproposals',
  'apps',
  'changes',
  'channels',
  'comments',
  'drives',
  'files',
  'operations',
  'permissions',
  'replies',
  'revisions',
  'teamdrives',
]);

interface DriveClientStructure {
  calls: readonly string[];
  forbiddenParameters: readonly string[];
  aliases: readonly string[];
}

const propertyNameText = (name: ts.PropertyName): string | null => {
  if (ts.isIdentifier(name) || ts.isStringLiteral(name) || ts.isNumericLiteral(name)) return name.text;
  return null;
};

const memberName = (node: ts.Expression): string | null => {
  if (ts.isPropertyAccessExpression(node)) return node.name.text;
  if (ts.isElementAccessExpression(node) && ts.isStringLiteral(node.argumentExpression)) return node.argumentExpression.text;
  return null;
};

const receiver = (node: ts.Expression): ts.Expression | null => {
  if (ts.isPropertyAccessExpression(node) || ts.isElementAccessExpression(node)) return node.expression;
  return null;
};

const rootName = (node: ts.Expression): string | null => {
  if (ts.isIdentifier(node)) return node.text;
  if (ts.isPropertyAccessExpression(node) && node.expression.kind === ts.SyntaxKind.ThisKeyword && node.name.text === 'api') return 'api';
  const next = receiver(node);
  return next === null ? null : rootName(next);
};

const driveCallName = (node: ts.CallExpression, aliases: ReadonlySet<string>): string | null => {
  const method = memberName(node.expression);
  const target = receiver(node.expression);
  if (method === null || target === null) return null;
  if (ts.isIdentifier(target) && aliases.has(target.text) && DRIVE_RESOURCES.has(target.text)) return `${target.text}.${method}`;
  if (ts.isPropertyAccessExpression(target) || ts.isElementAccessExpression(target)) {
    const resource = memberName(target);
    const root = rootName(target);
    return resource !== null && root !== null && DRIVE_RESOURCES.has(resource) ? `${resource}.${method}` : null;
  }
  return null;
};

const collectForbiddenParameters = (node: ts.Node, found: Set<string>): void => {
  if (ts.isIdentifier(node) && node.text !== 'driveId' && FORBIDDEN_PARAMETERS.has(node.text)) {
    found.add(node.text);
  }
  if (ts.isObjectLiteralExpression(node)) {
    const names = node.properties.flatMap((property) =>
      ts.isPropertyAssignment(property) || ts.isShorthandPropertyAssignment(property)
        ? [propertyNameText(property.name)].filter((name) => name !== null)
        : [],
    );
    if (names.some((name) => name !== 'driveId' && FORBIDDEN_PARAMETERS.has(name))) {
      for (const name of names) {
        if (FORBIDDEN_PARAMETERS.has(name)) found.add(name);
      }
    }
  }
  if (ts.isPropertyAssignment(node) || ts.isShorthandPropertyAssignment(node)) {
    const name = propertyNameText(node.name);
    if (name !== null && name !== 'driveId' && FORBIDDEN_PARAMETERS.has(name)) found.add(name);
  }
  ts.forEachChild(node, (child) => {
    collectForbiddenParameters(child, found);
  });
};

const aliasName = (node: ts.Node): string | null => {
  if (!ts.isVariableDeclaration(node)) return null;
  if (ts.isObjectBindingPattern(node.name) && node.initializer !== undefined && rootName(node.initializer) === 'api') {
    return node.name.elements.map((element) => element.name.getText()).join(',');
  }
  return null;
};

const inspectDriveClientSource = (source: string): DriveClientStructure => {
  const file = ts.createSourceFile('drive-client.ts', source, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
  const calls = new Set<string>();
  const forbiddenParameters = new Set<string>();
  const aliases = new Set<string>();

  const visit = (node: ts.Node): void => {
    const alias = aliasName(node);
    if (alias !== null) aliases.add(alias);
    if (ts.isCallExpression(node)) {
      const call = driveCallName(node, aliases);
      if (call !== null) {
        calls.add(call);
      }
    }
    collectForbiddenParameters(node, forbiddenParameters);
    ts.forEachChild(node, visit);
  };

  visit(file);
  return {
    calls: [...calls].sort(),
    forbiddenParameters: [...forbiddenParameters].sort(),
    aliases: [...aliases].sort(),
  };
};

describe('drive-client generated API surface', () => {
  it('uses only the Drive v3 calls allowlisted by the PRD', async () => {
    const source = await readFile(new URL('./drive-client.ts', import.meta.url), 'utf8');
    const structure = inspectDriveClientSource(source);

    expect(structure.calls).toEqual([...EXPECTED_CALLS].sort());
    expect(structure.forbiddenParameters).toEqual([]);
    expect(structure.aliases).toEqual([]);
  });

  it('catches denied Drive resources and element access', () => {
    const source = "api.permissions.create({}); api.changes.watch({}); api.files['delete']({ fileId: 'x' });";

    expect(inspectDriveClientSource(source).calls).toEqual(['changes.watch', 'files.delete', 'permissions.create']);
  });

  it('catches aliasing and shared-drive parameters held outside the call literal', () => {
    const source = "const { files } = api; files.delete({}); const p = { supportsAllDrives: true, includeItemsFromAllDrives: true, corpora: 'drive', driveId: 'x' }; api.files.list(p);";
    const inspected = inspectDriveClientSource(source);

    expect(inspected.calls).toContain('files.delete');
    expect(inspected.aliases).toEqual(['files']);
    expect(inspected.forbiddenParameters).toEqual([
      'corpora',
      'driveId',
      'includeItemsFromAllDrives',
      'supportsAllDrives',
    ]);
  });
});
