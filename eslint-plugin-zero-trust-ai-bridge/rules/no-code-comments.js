const ALLOWED_PREFIXES = ['eslint-', 'why:', 'TODO(', '@ts-expect-error', '@vitest-'];

export default {
  meta: {
    type: 'suggestion',
    docs: {
      description:
        'disallow narrating comments; only a justified directive or a `why:` note the code cannot express',
    },
    schema: [],
    messages: {
      unexpected:
        'Comments must not narrate code. Refactor until it is self-describing, or state the non-obvious reason as `why: ...`.',
    },
  },
  create(context) {
    return {
      Program() {
        for (const comment of context.sourceCode.getAllComments()) {
          const value = comment.value.trim();
          if (ALLOWED_PREFIXES.some((prefix) => value.startsWith(prefix))) continue;
          context.report({ loc: comment.loc, messageId: 'unexpected' });
        }
      },
    };
  },
};
