export default {
  meta: {
    type: 'problem',
    docs: {
      description: 'disallow direct clock and uuid reads inside use-cases',
    },
    schema: [],
    messages: {
      directClock: 'Use the injected Clock port instead of Date.now() inside use-cases.',
      directUuid: 'Use the injected IdGenerator port instead of crypto.randomUUID() inside use-cases.',
    },
  },
  create(context) {
    const importedRandomUuidNames = new Set();
    return {
      ImportSpecifier(node) {
        if (
          node.parent.source.value === 'node:crypto' &&
          node.imported.type === 'Identifier' &&
          node.imported.name === 'randomUUID'
        ) {
          importedRandomUuidNames.add(node.local.name);
        }
      },
      CallExpression(node) {
        const callee = node.callee;
        if (callee.type === 'Identifier' && importedRandomUuidNames.has(callee.name)) {
          context.report({ node, messageId: 'directUuid' });
          return;
        }
        if (callee.type !== 'MemberExpression' || callee.computed) return;
        if (callee.object.type !== 'Identifier' || callee.property.type !== 'Identifier') return;
        if (callee.object.name === 'Date' && callee.property.name === 'now') {
          context.report({ node, messageId: 'directClock' });
        }
        if (callee.property.name === 'randomUUID') {
          context.report({ node, messageId: 'directUuid' });
        }
      },
    };
  },
};
