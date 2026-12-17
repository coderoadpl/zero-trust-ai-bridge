import { z } from 'zod';

const PATH_CHARACTERS = /^(?:[A-Za-z0-9\-._~!$&'()*+,=:@/]|%[0-9A-Fa-f]{2})*$/u;
const ENCODED_SEPARATORS = /%(?:2e|2f|5c)/iu;

export const isRequestPath = (path: string): boolean =>
  path.startsWith('/') &&
  !path.startsWith('//') &&
  PATH_CHARACTERS.test(path) &&
  !ENCODED_SEPARATORS.test(path) &&
  path.split('/').slice(1).every((segment) => segment !== '.' && !segment.startsWith('..'));

export const httpPathSchema = z.string().min(1).max(2048).refine(isRequestPath, { message: 'path_invalid' });
