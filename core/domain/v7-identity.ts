import { z } from 'zod';

export const v7KeyPurposeSchema = z.enum([
  'root-signing',
  'owner-signing',
  'owner-review',
  'executor-signing',
  'executor-recipient',
  'agent-signing',
  'agent-reply',
  'recovery-recipient',
]);

export type V7KeyPurpose = z.infer<typeof v7KeyPurposeSchema>;

export type V7RecipientPurpose = Extract<V7KeyPurpose, 'executor-recipient' | 'recovery-recipient'>;
