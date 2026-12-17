import { z } from 'zod';

import { jsonValueSchema } from '../../canonical-json.js';
import { httpPathSchema } from '../../http-path.js';
import type { OperationMetaWithoutCustody } from '../../operation.js';
import { hostNameSchema, secretSlugSchema } from '../../secret.js';

const TOKEN = "[!#$%&'*+.^_`|~0-9A-Za-z-]+";

const headerNameSchema = z.string().min(1).max(128).regex(new RegExp(`^${TOKEN}$`, 'u'));

const headerValueSchema = z.string().max(8192).regex(/^[^\r\n\0]*$/u);

const mediaTypeSchema = z
  .string()
  .min(3)
  .max(256)
  .regex(new RegExp(`^${TOKEN}/${TOKEN}(?:[ \\t]*;[ \\t]*${TOKEN}=(?:${TOKEN}|"[^"\\\\\\r\\n\\0]*"))*$`, 'u'));

const namedPairSchema = z.tuple([z.string().min(1).max(256), z.string().max(4096)]);

const input = z.strictObject({
  pool: secretSlugSchema,
  secret: secretSlugSchema,
  method: z.enum(['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE']),
  host: hostNameSchema,
  port: z.number().int().min(1).max(65_535).optional(),
  path: httpPathSchema,
  query: namedPairSchema.array().max(100).optional(),
  headers: z.record(headerNameSchema, headerValueSchema).optional(),
  body: z
    .discriminatedUnion('kind', [
      z.strictObject({ kind: z.literal('json'), value: jsonValueSchema }),
      z.strictObject({ kind: z.literal('text'), value: z.string(), contentType: mediaTypeSchema }),
      z.strictObject({ kind: z.literal('form'), fields: z.tuple([z.string(), z.string()]).array().max(200) }),
    ])
    .optional(),
});

export const httpRequestMeta = {
  id: 'http.request',
  provider: 'http',
  version: '1',
  title: 'Call a third-party API through a stored secret',
  scopes: [],
  input,
  constrainable: [
    { path: 'pool', mustConstrain: true },
    { path: 'secret', mustConstrain: true },
    { path: 'method' },
    { path: 'host' },
    { path: 'port', absenceWidens: true, absenceWidening: 'an absent port means the default port of the matching host rule' },
    {
      path: 'path',
      advisory:
        'endpoints that carry the operation in the body (GraphQL, JSON-RPC, batch endpoints) are not bounded by a path constraint; the enforceable limit is the token scope at the provider',
    },
  ],
  idempotent: false,
  readOnly: false,
  reversible: false,
  riskClass: 'irreversible',
  resourceAutoPolicy: true,
} satisfies OperationMetaWithoutCustody;
