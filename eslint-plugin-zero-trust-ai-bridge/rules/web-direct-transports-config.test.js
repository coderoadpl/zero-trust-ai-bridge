import { Linter } from 'eslint';
import { expect, it } from 'vitest';

import config from '../../eslint.config.js';

const webConfig = config.find((item) => JSON.stringify(item.files ?? []).includes('apps/web'));

it('blocks direct browser transports in apps/web', () => {
  if (webConfig?.rules === undefined) throw new Error('Expected apps/web ESLint override');
  const linter = new Linter({ configType: 'flat' });
  const messages = linter.verify(
    [
      "void fetch('/api/projects');",
      "void window.fetch('/api/projects');",
      "void globalThis.fetch('/api/projects');",
      "new XMLHttpRequest();",
      "new window.XMLHttpRequest();",
      "new EventSource('/api/projects');",
      "navigator.sendBeacon('/api/projects', 'x');",
    ].join('\n'),
    {
      languageOptions: {
        ecmaVersion: 2023,
        sourceType: 'module',
        globals: {
          EventSource: 'readonly',
          XMLHttpRequest: 'readonly',
          fetch: 'readonly',
          globalThis: 'readonly',
          navigator: 'readonly',
          window: 'readonly',
        },
      },
      rules: {
        'no-restricted-globals': webConfig.rules['no-restricted-globals'],
        'no-restricted-syntax': webConfig.rules['no-restricted-syntax'],
      },
    },
  );

  expect(messages).toHaveLength(8);
  expect(messages.map((message) => message.ruleId)).toContain('no-restricted-globals');
  expect(messages.map((message) => message.ruleId)).toContain('no-restricted-syntax');
});
