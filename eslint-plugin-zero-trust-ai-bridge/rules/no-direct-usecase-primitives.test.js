import { RuleTester } from 'eslint';
import tseslint from 'typescript-eslint';
import { it } from 'vitest';

import rule from './no-direct-usecase-primitives.js';

const ruleTester = new RuleTester({
  languageOptions: { ecmaVersion: 2023, sourceType: 'module', parser: tseslint.parser },
});

it('no-direct-usecase-primitives', () => {
  ruleTester.run('no-direct-usecase-primitives', rule, {
    valid: [
      { code: 'const now = deps.clock.nowIso();' },
      { code: 'const id = deps.ids.nextId();' },
      { code: 'const timestamp = new Date(input).toISOString();' },
    ],
    invalid: [
      { code: 'const now = Date.now();', errors: [{ messageId: 'directClock' }] },
      {
        code: "import { randomUUID } from 'node:crypto';\nconst id = randomUUID();",
        errors: [{ messageId: 'directUuid' }],
      },
      { code: 'const id = crypto.randomUUID();', errors: [{ messageId: 'directUuid' }] },
    ],
  });
});
