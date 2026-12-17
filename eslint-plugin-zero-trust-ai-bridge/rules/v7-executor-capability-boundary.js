import { relative } from 'node:path';

import { clockUse, eventTimeRead, implicitBodyParser, forbiddenBuiltin, forbiddenPackage, planner, runtime, terminalLeak, timeSources } from '../../.v7-executor-closure.js';

const explicitNew = (identifier, acceptsArguments) => {
  const parent = identifier.parent;
  return parent.type === 'NewExpression' && parent.callee === identifier &&
    acceptsArguments(parent.arguments.length) && parent.arguments.every(({ type }) => type !== 'SpreadElement');
};

const pureReference = (identifier) => {
  switch (identifier.name) {
    case 'Infinity':
    case 'NaN':
    case 'undefined': return true;
    case 'Set': return explicitNew(identifier, (count) => count <= 1);
    case 'Date': return explicitNew(identifier, (count) => count === 1);
    default: return false;
  }
};

export default {
  meta: {
    type: 'problem',
    schema: [{
      type: 'object', additionalProperties: false, required: ['mode'],
      properties: {
        mode: { const: 'closure' },
      },
    }],
    messages: {
      ambient: "The v7 executor planner cannot use the ambient binding '{{name}}' here.",
      loading: 'The v7 executor closure cannot load modules dynamically.',
      rawImport: 'Raw primitive {{name}} is outside this executor module boundary.',
      externalPackage: 'External package edge {{name}} is not approved for this executor module.',
      escape: 'The v7 executor planner cannot declare ambient authority or suppress boundary checks.',
      clock: "The v7 executor closure reads time only through the session clock or the monotonic budget, not '{{name}}'.",
      terminal: "Only the v7 effect runtime may build, read or write the terminal handle; '{{name}}' may only be handed on as a call argument.",
    },
  },
  create(context) {
    const policy = context.options[0];
    const path = relative(context.cwd, context.filename);
    const pure = !policy || path === planner;
    const checkImport = (node) => {
      if (!policy || !node.source) return;
      const name = forbiddenBuiltin(path, node.source.value);
      if (name) context.report({ node, messageId: 'rawImport', data: { name } });
      else if (forbiddenPackage(path, node.source.value)) context.report({ node, messageId: 'externalPackage', data: { name: node.source.value } });
    };
    return {
      'ImportDeclaration, ExportNamedDeclaration, ExportAllDeclaration': checkImport,
      'MemberExpression, ObjectPattern, CallExpression'(node) {
        if (!policy) return;
        const tsNode = context.sourceCode.parserServices.esTreeNodeToTSNodeMap.get(node);
        const name = implicitBodyParser(tsNode);
        if (name) context.report({ node, messageId: 'clock', data: { name } });
        if (path !== runtime && eventTimeRead(tsNode)) context.report({ node, messageId: 'clock', data: { name: 'event-time' } });
      },
      Identifier(node) {
        if (!policy || path === runtime) return;
        if (terminalLeak(context.sourceCode.parserServices.esTreeNodeToTSNodeMap.get(node))) {
          context.report({ node, messageId: 'terminal', data: { name: node.name } });
        }
      },
      ImportExpression(node) {
        context.report({ node, messageId: 'loading' });
      },
      'TSModuleDeclaration, TSDeclareFunction, TSImportEqualsDeclaration, VariableDeclaration[declare=true]'(node) {
        context.report({ node, messageId: 'escape' });
      },
      'Program:exit'() {
        for (const scope of context.sourceCode.scopeManager.scopes) {
          for (const { identifier, resolved, isValueReference } of scope.references) {
            if (!isValueReference || resolved && resolved.defs.length > 0) continue;
            if (pure ? !pureReference(identifier) : ['require', 'createRequire', 'getBuiltinModule'].includes(identifier.name)) {
              context.report({ node: identifier, messageId: 'ambient', data: { name: identifier.name } });
            } else if (policy) {
              const source = clockUse(context.sourceCode.parserServices.esTreeNodeToTSNodeMap.get(identifier));
              if (source && !timeSources[path]?.includes(source)) context.report({ node: identifier, messageId: 'clock', data: { name: identifier.name } });
            }
          }
        }
        for (const comment of context.sourceCode.getAllComments()) {
          if (/^\s*(?:eslint(?:-\S+)?\b|@ts-(?:ignore|expect-error|nocheck)\b)/u.test(comment.value)) {
            context.report({ node: comment, messageId: 'escape' });
          }
        }
      },
    };
  },
};
