import { ESLint } from 'eslint';
import { describe, expect, it } from 'vitest';

const eslint = new ESLint({
  overrideConfig: { languageOptions: { parserOptions: { projectService: false } } },
  ruleFilter: ({ ruleId }) => ruleId.startsWith('boundaries/') || ruleId === 'no-restricted-syntax',
});

const lint = async (filePath: string, text: string) => {
  const [result] = await eslint.lintText(text, { filePath });
  return result?.messages.map(({ ruleId }) => ruleId);
};

describe('broker boundary', () => {
  it('rejects imports from production layers and reverse imports into them', async () => {
    await expect(lint('broker/server.ts', "import '../core/server/index.js';")).resolves.toContain('boundaries/element-types');
    await expect(lint('core/server/index.ts', "import '../../broker/server.ts';")).resolves.toContain('boundaries/element-types');
    await expect(lint('broker/server.ts', "import 'zod';")).resolves.toContain('no-restricted-syntax');
  });
});
