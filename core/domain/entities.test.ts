import type { ZodType } from 'zod';
import { describe, expect, it } from 'vitest';

import {
  type Approval,
  approvalDecisionSchema,
  ApprovalSchema,
  type ApprovalDecision,
  type ArgPath,
  isProjectExpiredAt,
  type AuditAction,
  type AuditActor,
  auditActionSchema,
  auditActorSchema,
  type AuditEvent,
  AuditEventSchema,
  auditSubjectSchema,
  type AuditSubject,
  ConstraintSchema,
  type Constraint,
  type Credential,
  type CredentialRateLimit,
  CredentialRateLimitSchema,
  CredentialSchema,
  type EncryptedBlob,
  EncryptedBlobSchema,
  type ExecutionMode,
  executionModeSchema,
  type GoogleCallKind,
  googleCallKindSchema,
  type GoogleConnection,
  GoogleConnectionSchema,
  googleConnectionStatusSchema,
  type GoogleConnectionStatus,
  type Grant,
  GrantSchema,
  type OperationError,
  OperationErrorSchema,
  type OperationKind,
  operationKindSchema,
  type OperationRecord,
  OperationRecordSchema,
  type OperationStatus,
  operationStatusSchema,
  type OwnerSession,
  OwnerSessionSchema,
  type OwnerToken,
  OwnerTokenSchema,
  type Project,
  ProjectSchema,
  type ProjectStatus,
  projectStatusSchema,
} from './index.js';

const id = '123e4567-e89b-42d3-a456-426614174000';
const otherId = '123e4567-e89b-42d3-a456-426614174001';
const thirdId = '123e4567-e89b-42d3-a456-426614174002';
const now = '2026-09-22T08:00:00.000Z';

const encryptedBlob = {
  v: 1,
  kid: 'local',
  iv: 'MTIzNDU2Nzg5MDEy',
  ct: 'Y2lwaGVydGV4dA==',
  tag: 'dGFndGFndGFndGFn',
};

const grant = {
  operationId: 'gmail.messages.modify',
  constraints: {
    id: { kind: 'pattern', regex: '[0-9a-f]+' },
    addLabelIds: { kind: 'one_of', values: ['Label_9'] },
    maxResults: { kind: 'range', min: 1, max: 100, required: true },
    includeSpamTrash: { kind: 'exact', value: false },
  },
};

const credential = {
  id,
  name: 'inbox-triage-agent',
  connectionId: otherId,
  secretHash: 'scrypt:hash',
  executionMode: 'approval',
  grants: [grant],
  expiresAt: null,
  rateLimit: {
    requestsPerMinute: 600,
    googleCallsPerMinute: 1200,
    googleCallsPerDay: 20000,
  },
  allowHighRiskAuto: false,
  revokedAt: null,
  createdAt: now,
  lastUsedAt: now,
};

const googleConnection = {
  id,
  label: 'personal',
  accountEmail: 'owner@example.com',
  providers: ['gmail'],
  grantedScopes: ['https://www.googleapis.com/auth/gmail.modify'],
  refreshTokenCipher: encryptedBlob,
  accessTokenCipher: encryptedBlob,
  accessTokenExpiresAt: now,
  status: 'active',
  refreshTokenIssuedAt: now,
  createdAt: now,
  lastRefreshedAt: now,
  lastUsedAt: now,
};

const project = {
  id,
  name: 'newsletter triage',
  credentialId: otherId,
  connectionId: thirdId,
  status: 'submitted',
  note: 'clean up old promotions',
  createdAt: now,
  submittedAt: now,
  decidedAt: null,
  startedAt: null,
  finishedAt: null,
  expiresAt: now,
  projectHash: 'project-hash',
  previewedAt: null,
  boundExecutionMode: null,
  boundAllowHighRiskAuto: null,
};

const operationRecord = {
  id,
  projectId: otherId,
  sequence: 1,
  operationId: 'gmail.messages.modify',
  kind: 'write',
  clientRef: 'line-1',
  input: encryptedBlob,
  inputHash: 'input-hash',
  status: 'proposed',
  preState: null,
  preStateHash: null,
  preStatePurgedAt: null,
  preview: encryptedBlob,
  previewedAt: now,
  resultPreview: null,
  result: null,
  error: null,
  attempts: 0,
  undoesOperationId: null,
  undoneByOperationId: null,
  boundRegistryVersion: null,
  proposedAt: now,
  decidedAt: null,
  startedAt: null,
  finishedAt: null,
};

const approval = {
  id,
  projectId: otherId,
  operationRecordId: thirdId,
  decision: 'approve',
  boundCredentialId: id,
  boundOperationId: 'gmail.messages.modify',
  boundInputHash: 'input-hash',
  boundResourceIds: ['message-1'],
  boundConstraintsHash: 'constraints-hash',
  boundRegistryVersion: '2026-09-22',
  boundPreStateHash: null,
  allowStale: false,
  nonce: 'nonce-1',
  expiresAt: now,
  consumedAt: null,
  decidedAt: now,
};

const ownerToken = {
  id,
  tokenHash: 'owner-token-hash',
  createdAt: now,
  lastUsedAt: null,
  revokedAt: null,
};

const ownerSession = {
  id,
  sessionHash: 'owner-session-hash',
  ownerTokenId: otherId,
  createdAt: now,
  lastSeenAt: now,
  idleExpiresAt: now,
  absoluteExpiresAt: now,
  revokedAt: null,
  peer: '127.0.0.1',
};

const auditEvent = {
  id,
  seq: 1,
  at: now,
  actor: { kind: 'agent', credentialId: otherId },
  action: 'google.call',
  subject: {
    projectId: id,
    operationRecordId: otherId,
    credentialId: thirdId,
  },
  callKind: 'execute',
  payload: encryptedBlob,
  payloadHash: 'payload-hash',
  prevHash: 'previous-hash',
  hash: 'event-hash',
};

const schemas: readonly { name: string; schema: ZodType; value: Record<string, unknown> }[] = [
  {
    name: 'EncryptedBlob',
    schema: EncryptedBlobSchema,
    value: encryptedBlob,
  },
  {
    name: 'GoogleConnection',
    schema: GoogleConnectionSchema,
    value: googleConnection,
  },
  {
    name: 'Grant',
    schema: GrantSchema,
    value: grant,
  },
  {
    name: 'Credential',
    schema: CredentialSchema,
    value: credential,
  },
  {
    name: 'Project',
    schema: ProjectSchema,
    value: project,
  },
  {
    name: 'OperationRecord',
    schema: OperationRecordSchema,
    value: operationRecord,
  },
  {
    name: 'Approval',
    schema: ApprovalSchema,
    value: approval,
  },
  {
    name: 'OwnerToken',
    schema: OwnerTokenSchema,
    value: ownerToken,
  },
  {
    name: 'OwnerSession',
    schema: OwnerSessionSchema,
    value: ownerSession,
  },
  {
    name: 'AuditEvent',
    schema: AuditEventSchema,
    value: auditEvent,
  },
];

describe('domain entity schemas', () => {
  it.each(schemas)('round-trips $name', ({ schema, value }) => {
    expect(schema.parse(value)).toEqual(value);
  });

  it.each(schemas)('rejects unknown keys for $name', ({ schema, value }) => {
    expect(schema.safeParse({ ...value, extra: 'nope' }).success).toBe(false);
  });

  it('admits a connection-less credential and project and nothing but a uuid or null as connection', () => {
    expect(CredentialSchema.parse({ ...credential, connectionId: null }).connectionId).toBeNull();
    expect(ProjectSchema.parse({ ...project, connectionId: null }).connectionId).toBeNull();
    expect(CredentialSchema.safeParse({ ...credential, connectionId: undefined }).success).toBe(false);
    expect(ProjectSchema.safeParse({ ...project, connectionId: 'not-a-uuid' }).success).toBe(false);
  });

  it('exports inferred entity types matching the schemas', () => {
    const typedEncryptedBlob: EncryptedBlob = EncryptedBlobSchema.parse(encryptedBlob);
    const typedGrant: Grant = GrantSchema.parse(grant);
    const typedGoogleConnection: GoogleConnection = GoogleConnectionSchema.parse(googleConnection);
    const typedCredential: Credential = CredentialSchema.parse(credential);
    const typedProject: Project = ProjectSchema.parse(project);
    const typedOperationRecord: OperationRecord = OperationRecordSchema.parse(operationRecord);
    const typedApproval: Approval = ApprovalSchema.parse(approval);
    const typedOwnerToken: OwnerToken = OwnerTokenSchema.parse(ownerToken);
    const typedOwnerSession: OwnerSession = OwnerSessionSchema.parse(ownerSession);
    const typedAuditEvent: AuditEvent = AuditEventSchema.parse(auditEvent);

    expect([
      typedEncryptedBlob.kid,
      typedGrant.operationId,
      typedGoogleConnection.accountEmail,
      typedCredential.name,
      typedProject.name,
      typedOperationRecord.operationId,
      typedApproval.decision,
      typedOwnerToken.tokenHash,
      typedOwnerSession.sessionHash,
      typedAuditEvent.action,
    ]).toEqual([
      'local',
      'gmail.messages.modify',
      'owner@example.com',
      'inbox-triage-agent',
      'newsletter triage',
      'gmail.messages.modify',
      'approve',
      'owner-token-hash',
      'owner-session-hash',
      'google.call',
    ]);
  });

  it('exports supporting value-object schemas and inferred types', () => {
    const googleConnectionStatus: GoogleConnectionStatus = googleConnectionStatusSchema.parse('active');
    const executionMode: ExecutionMode = executionModeSchema.parse('approval');
    const credentialRateLimit: CredentialRateLimit = CredentialRateLimitSchema.parse(credential.rateLimit);
    const argPath: ArgPath = 'addLabelIds';
    const constraint: Constraint = ConstraintSchema.parse({ kind: 'one_of', values: ['Label_9'] });
    const projectStatus: ProjectStatus = projectStatusSchema.parse('submitted');
    const operationStatus: OperationStatus = operationStatusSchema.parse('proposed');
    const operationKind: OperationKind = operationKindSchema.parse('write');
    const operationError: OperationError = OperationErrorSchema.parse({
      code: 'provider_error',
      message: 'Google failed',
      providerStatus: 503,
      details: { retryable: true },
    });
    const approvalDecision: ApprovalDecision = approvalDecisionSchema.parse('approve');
    const auditActor: AuditActor = auditActorSchema.parse({ kind: 'owner', authId: null });
    const auditAction: AuditAction = auditActionSchema.parse('google.call');
    const auditSubject: AuditSubject = auditSubjectSchema.parse({ credentialId: id });
    const googleCallKind: GoogleCallKind = googleCallKindSchema.parse('execute');

    expect({
      googleConnectionStatus,
      executionMode,
      credentialRateLimit,
      argPath,
      constraint,
      projectStatus,
      operationStatus,
      operationKind,
      operationError,
      approvalDecision,
      auditActor,
      auditAction,
      auditSubject,
      googleCallKind,
    }).toEqual({
      googleConnectionStatus: 'active',
      executionMode: 'approval',
      credentialRateLimit: credential.rateLimit,
      argPath: 'addLabelIds',
      constraint: { kind: 'one_of', values: ['Label_9'] },
      projectStatus: 'submitted',
      operationStatus: 'proposed',
      operationKind: 'write',
      operationError: {
        code: 'provider_error',
        message: 'Google failed',
        providerStatus: 503,
        details: { retryable: true },
      },
      approvalDecision: 'approve',
      auditActor: { kind: 'owner', authId: null },
      auditAction: 'google.call',
      auditSubject: { credentialId: id },
      googleCallKind: 'execute',
    });
  });

  it('rejects nested unknown keys', () => {
    expect(
      CredentialSchema.safeParse({
        ...credential,
        rateLimit: {
          ...credential.rateLimit,
          burst: 1,
        },
      }).success,
    ).toBe(false);
  });

  it('rejects nested constraint paths', () => {
    expect(
      GrantSchema.safeParse({
        operationId: 'gmail.messages.modify',
        constraints: {
          'message.id': { kind: 'pattern', regex: '[0-9a-f]+' },
        },
      }).success,
    ).toBe(false);
  });

  it('binds audit callKind to google.call', () => {
    expect(AuditEventSchema.safeParse({ ...auditEvent, action: 'operation.executed', callKind: 'execute' }).success).toBe(
      false,
    );
    expect(AuditEventSchema.safeParse({ ...auditEvent, callKind: null }).success).toBe(false);
    expect(AuditEventSchema.safeParse({ ...auditEvent, action: 'operation.executed', callKind: null }).success).toBe(
      true,
    );
  });

  it('rejects read operation records carrying a sequence', () => {
    expect(OperationRecordSchema.safeParse({ ...operationRecord, kind: 'read', sequence: 1 }).success).toBe(false);
    expect(OperationRecordSchema.safeParse({ ...operationRecord, kind: 'read', sequence: null }).success).toBe(true);
  });

  it('requires undo links exactly for undo operation records', () => {
    expect(OperationRecordSchema.safeParse({ ...operationRecord, kind: 'undo', undoesOperationId: null }).success).toBe(
      false,
    );
    expect(
      OperationRecordSchema.safeParse({ ...operationRecord, kind: 'undo', undoesOperationId: otherId }).success,
    ).toBe(true);
    expect(
      OperationRecordSchema.safeParse({ ...operationRecord, kind: 'write', undoesOperationId: otherId }).success,
    ).toBe(false);
  });

  it('keeps plaintext secrets and tokens out of serializable entity fields', () => {
    const fields = [
      ...Object.keys(GoogleConnectionSchema.shape),
      ...Object.keys(CredentialSchema.shape),
      ...Object.keys(GrantSchema.shape),
      ...Object.keys(ProjectSchema.shape),
      ...Object.keys(OperationRecordSchema.shape),
      ...Object.keys(ApprovalSchema.shape),
      ...Object.keys(OwnerTokenSchema.shape),
      ...Object.keys(OwnerSessionSchema.shape),
      ...Object.keys(AuditEventSchema.shape),
      ...Object.keys(EncryptedBlobSchema.shape),
    ];

    const plaintextFields = fields.filter((field) =>
      ['secret', 'token', 'refreshToken', 'ownerToken', 'setupCode', 'sessionId'].includes(field),
    );

    expect(plaintextFields).toEqual([]);
    expect(fields).toContain('secretHash');
    expect(fields).toContain('tokenHash');
    expect(fields).toContain('sessionHash');
    expect(fields).toContain('refreshTokenCipher');
    expect(fields).toContain('accessTokenCipher');
  });
});

describe('connection provider set', () => {
  it('admits the connection-custody providers and refuses the secrets-custody provider, which needs no connection', () => {
    expect(GoogleConnectionSchema.safeParse({ ...googleConnection, providers: ['gmail', 'drive'] }).success).toBe(true);
    expect(GoogleConnectionSchema.safeParse({ ...googleConnection, providers: ['http'] }).success).toBe(false);
    expect(GoogleConnectionSchema.safeParse({ ...googleConnection, providers: ['gmail', 'http'] }).success).toBe(false);
  });
});

describe('isProjectExpiredAt', () => {
  const expiresAt = '2026-09-22T09:00:00.000Z';

  it.each([
    { nowIso: '2026-09-22T08:59:59.999Z', expired: false },
    { nowIso: expiresAt, expired: false },
    { nowIso: '2026-09-22T09:00:00.001Z', expired: true },
  ])('treats $nowIso as expired=$expired', ({ nowIso, expired }) => {
    expect(isProjectExpiredAt(expiresAt, nowIso)).toBe(expired);
  });

  it('never expires a project without a deadline', () => {
    expect(isProjectExpiredAt(null, '2030-01-01T00:00:00.000Z')).toBe(false);
  });
});
