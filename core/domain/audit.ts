import { z } from 'zod';

import { EncryptedBlobSchema } from './encrypted-blob.js';
import { hashSchema, isoDateTimeSchema, uuidSchema } from './primitives.js';

export const auditActorSchema = z.discriminatedUnion('kind', [
  z
    .object({
      kind: z.literal('agent'),
      credentialId: uuidSchema,
    })
    .strict(),
  z
    .object({
      kind: z.literal('owner'),
      authId: uuidSchema.nullable().optional(),
    })
    .strict(),
  z
    .object({
      kind: z.literal('system'),
    })
    .strict(),
]);

export const auditActionSchema = z.enum([
  'credential.issued',
  'credential.revoked',
  'connection.created',
  'connection.reconnected',
  'connection.revoked',
  'project.created',
  'project.submitted',
  'project.rejected',
  'project.cancelled',
  'operation.proposed',
  'approval.granted',
  'approval.rejected',
  'operation.executing',
  'operation.executed',
  'operation.failed',
  'operation.interrupted',
  'undo.requested',
  'operation.undone',
  'google.call',
  'read.served',
  'keys.rotated',
  'owner.initialised',
  'owner.token_rotated',
  'owner.session_created',
  'owner.session_revoked',
  'owner.reset',
  'owner.auth_failed',
  'backup.created',
  'notification.delivered',
  'notification.failed',
  'secret.pool_created',
  'secret.pool_deleted',
  'secret.created',
  'secret.config_changed',
  'secret.rotated',
  'secret.rolled_back',
  'secret.revoked',
  'secret.version_destroyed',
  'http.call',
  'websocket.opened',
  'websocket.closed',
  'secret.release_mode_changed',
  'release.profile_created',
  'release.profile_changed',
  'release.profile_deleted',
  'release.grant_added',
  'release.grant_removed',
  'release.lease_opened',
  'release.lease_ended',
  'release.requested',
  'release.approved',
  'release.rejected',
  'release.cancelled',
  'release.expired',
  'release.refused',
  'release.collected',
  'release.reported',
]);

export const auditSubjectSchema = z
  .object({
    projectId: uuidSchema.optional(),
    operationRecordId: uuidSchema.optional(),
    credentialId: uuidSchema.optional(),
    connectionId: uuidSchema.optional(),
    secretId: uuidSchema.optional(),
    releaseId: uuidSchema.optional(),
    profileId: uuidSchema.optional(),
  })
  .strict();

export const googleCallKindSchema = z.enum(['execute', 'capture', 'preview', 'undo', 'refresh', 'probe', 'resolve', 'revoke']);

const outboundCallKinds: Readonly<Record<string, readonly GoogleCallKind[] | undefined>> = {
  'google.call': googleCallKindSchema.options,
  'http.call': ['execute', 'probe'],
};

const callKindMatchesAction = (action: AuditAction, callKind: GoogleCallKind | null): boolean => {
  const allowed = outboundCallKinds[action];
  return allowed === undefined ? callKind === null : callKind !== null && allowed.includes(callKind);
};

export const AuditEventSchema = z
  .object({
    id: uuidSchema,
    seq: z.number().int().positive(),
    at: isoDateTimeSchema,
    actor: auditActorSchema,
    action: auditActionSchema,
    subject: auditSubjectSchema,
    callKind: googleCallKindSchema.nullable(),
    payload: EncryptedBlobSchema.nullable(),
    payloadHash: hashSchema,
    prevHash: hashSchema,
    hash: hashSchema,
  })
  .strict()
  .refine((event) => callKindMatchesAction(event.action, event.callKind), {
    path: ['callKind'],
  });

export type AuditActor = z.infer<typeof auditActorSchema>;

export type AuditAction = z.infer<typeof auditActionSchema>;

export type AuditSubject = z.infer<typeof auditSubjectSchema>;

export type GoogleCallKind = z.infer<typeof googleCallKindSchema>;

export type AuditEvent = z.infer<typeof AuditEventSchema>;
