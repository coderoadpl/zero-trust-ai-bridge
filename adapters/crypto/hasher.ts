import { createHash } from 'node:crypto';

import type { HasherPort } from '#core/server/index.js';

export const sha256Hasher: HasherPort = {
  sha256Hex: (input) => createHash('sha256').update(input, 'utf8').digest('hex'),
};
