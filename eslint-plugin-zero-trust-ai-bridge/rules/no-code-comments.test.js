import { RuleTester } from 'eslint';
import tseslint from 'typescript-eslint';
import { it } from 'vitest';

import rule from './no-code-comments.js';

const ruleTester = new RuleTester({
  languageOptions: { ecmaVersion: 2023, sourceType: 'module', parser: tseslint.parser },
});

it('no-code-comments', () => {
  ruleTester.run('no-code-comments', rule, {
    valid: [
      { code: 'const answer = 42;' },
      { code: '// why: the vendor SDK rejects an AbortSignal from another realm\nconst a = 1;' },
      { code: '// eslint-disable-next-line no-console\nconsole.log(1);' },
      { code: '// TODO(ztab-12): replace once the provider ships pagination\nconst a = 1;' },
    ],
    invalid: [
      { code: '// fetch the user\nconst a = 1;', errors: [{ messageId: 'unexpected' }] },
      { code: '/* section: helpers */\nconst a = 1;', errors: [{ messageId: 'unexpected' }] },
    ],
  });
});
