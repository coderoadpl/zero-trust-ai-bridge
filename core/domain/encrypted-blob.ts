import { z } from 'zod';

export const EncryptedBlobSchema = z
  .object({
    v: z.union([z.literal(1), z.literal(2)]),
    kid: z.string().min(1),
    iv: z.base64(),
    ct: z.base64(),
    tag: z.base64(),
  })
  .strict();

export type EncryptedBlob = z.infer<typeof EncryptedBlobSchema>;
