import { describe, expect, it } from 'vitest';
import { z } from 'zod';

import {
  anchorContradicted,
  auditAnchorLine,
  auditRestoreMarkerLine,
  firstCorruptAuditAnchorLine,
  parseAuditAnchorHistory,
  parseLastAuditAnchor,
} from './audit-anchor.js';
import { backupManifestSchema } from './backup.js';
import {
  API_ROUTE_DOCS,
  API_PATHS,
  API_ROUTES,
  auditVerifyOutputSchema,
  credentialIssueOutputSchema,
  credentialIssueInputSchema,
  healthOutputSchema,
  ownerHealthOutputSchema,
  healthReadyOutputSchema,
  operationsCatalogOutputSchema,
  projectCreateInputSchema,
  projectSubmitInputSchema,
  secretCreateInputSchema,
  secretCreateOutputSchema,
  secretPoolDeleteOutputSchema,
  secretPoolPublicSchema,
  secretPoolsListOutputSchema,
  secretProbeInputSchema,
  secretProbeOutputSchema,
  secretPublicSchema,
  secretRevokeOutputSchema,
  secretRollbackOutputSchema,
  secretRotateInputSchema,
  secretRotateOutputSchema,
  secretsAvailableOutputSchema,
  secretsListOutputSchema,
  secretUpdateInputSchema,
  secretUpdateOutputSchema,
  secretUsageOutputSchema,
} from './routes.js';

const propertyNames = (node: unknown): readonly string[] => {
  if (Array.isArray(node)) return node.flatMap(propertyNames);
  if (typeof node !== 'object' || node === null) return [];
  return Object.entries(node).flatMap(([key, child]: [string, unknown]) =>
    key === 'properties' && typeof child === 'object' && child !== null
      ? Object.entries(child).flatMap(([name, nested]: [string, unknown]) => [name, ...propertyNames(nested)])
      : propertyNames(child),
  );
};

const secretPublic = {
  id: '00000000-0000-4000-8000-000000000041',
  pool: 'personal-apis',
  name: 'todoist',
  description: '',
  placement: { kind: 'header', name: 'Authorization', scheme: 'bearer' },
  hosts: [{ host: 'api.todoist.com', scheme: 'https' }],
  extraRequestHeaders: [],
  approvalPolicy: 'batch',
  rateLimit: { callsPerMinute: 60, callsPerDay: 2000 },
  graceSeconds: 0,
  configVersion: 1,
  currentVersion: 1,
  versions: [
    { version: 1, valueLength: 32, createdAt: '2026-11-13T08:00:00.000Z', supersededAt: null, usableUntil: null, destroyedAt: null },
  ],
  createdAt: '2026-11-13T08:00:00.000Z',
  updatedAt: '2026-11-13T08:00:00.000Z',
  lastUsedAt: null,
  revokedAt: null,
};

describe('secret contract schemas', () => {
  it('has no value field in any secret response schema', () => {
    const forbidden = new Set(['value', 'password', 'username', 'plaintext', 'token', 'secretValue', 'rawValue', 'valueCipher']);
    const responses = [
      secretPoolPublicSchema,
      secretPoolsListOutputSchema,
      secretPoolDeleteOutputSchema,
      secretPublicSchema,
      secretsListOutputSchema,
      secretCreateOutputSchema,
      secretUpdateOutputSchema,
      secretRotateOutputSchema,
      secretRollbackOutputSchema,
      secretRevokeOutputSchema,
      secretUsageOutputSchema,
    ];
    const names = responses.flatMap((schema) => propertyNames(z.toJSONSchema(schema, { io: 'output' })));

    expect(names).toContain('valueLength');
    expect(names.filter((name) => forbidden.has(name))).toEqual([]);
    expect(secretPublicSchema.safeParse(secretPublic).success).toBe(true);
    expect(secretPublicSchema.safeParse({ ...secretPublic, value: 'planted-secret-value-0123' }).success).toBe(false);
    expect(
      secretPublicSchema.safeParse({ ...secretPublic, versions: [{ ...secretPublic.versions[0], value: 'planted-secret-value-0123' }] }).success,
    ).toBe(false);
    expect(secretCreateOutputSchema.safeParse({ secret: secretPublic, warnings: [], value: 'planted' }).success).toBe(false);
  });

  it('lists only public discovery metadata, including explicitly granted WebSocket targets', () => {
    const items = z.toJSONSchema(secretsAvailableOutputSchema, { io: 'output' });
    const names = propertyNames(items);
    const available = { pool: 'personal-apis', name: 'todoist', placement: secretPublic.placement, hosts: secretPublic.hosts, approvalPolicy: 'batch' };

    const allowed = new Set(['pool', 'name', 'placement', 'hosts', 'approvalPolicy', 'kind', 'scheme', 'prefix', 'path', 'host', 'port', 'releaseMode', 'effectiveApproval', 'websocketPath', 'websocketTargets', 'origin']);

    expect(names.filter((name) => !allowed.has(name))).toEqual([]);
    expect(names).toEqual(expect.arrayContaining(['pool', 'name', 'placement', 'hosts', 'approvalPolicy']));
    expect(names.filter((name) => ['description', 'versions', 'currentVersion', 'configVersion', 'valueLength', 'value', 'password', 'username', 'token', 'id', 'rateLimit'].includes(name))).toEqual([]);
    expect(secretsAvailableOutputSchema.safeParse([available]).success).toBe(true);
    expect(secretsAvailableOutputSchema.safeParse([{ ...available, hosts: available.hosts.map((host) => ({ ...host, websocketPath: '/custom/ws' })) }]).success).toBe(true);
    expect(secretsAvailableOutputSchema.safeParse([{ ...available, hosts: available.hosts.map((host) => ({ ...host, websocketPath: '//outside.example' })) }]).success).toBe(false);
    expect(secretsAvailableOutputSchema.safeParse([{ ...available, websocketTargets: [{ origin: 'wss://ha.example.org', path: '/api/websocket' }] }]).success).toBe(true);
    expect(secretsAvailableOutputSchema.safeParse([{ ...available, websocketTargets: [{ origin: 'https://ha.example.org', path: '/api/websocket' }] }]).success).toBe(false);
    for (const extra of [{ description: 'Todoist' }, { currentVersion: 1 }, { versions: [] }, { value: 'planted-secret-value-0123' }, { id: secretPublic.id }]) {
      expect(secretsAvailableOutputSchema.safeParse([{ ...available, ...extra }]).success).toBe(false);
    }
  });

  it('says per available secret whether the call runs by itself, waits for the owner or is refused, and tolerates an older server', () => {
    const available = { pool: 'personal-apis', name: 'todoist', placement: secretPublic.placement, hosts: secretPublic.hosts, approvalPolicy: 'batch' };

    expect(['auto', 'owner', 'refused'].map((effectiveApproval) => secretsAvailableOutputSchema.safeParse([{ ...available, effectiveApproval }]).success)).toEqual([true, true, true]);
    expect(secretsAvailableOutputSchema.safeParse([available]).success).toBe(true);
    expect(secretsAvailableOutputSchema.safeParse([{ ...available, effectiveApproval: 'batch' }]).success).toBe(false);
  });

  it('limits the probe to GET or HEAD and returns only the scrubbed third-party body under a value key', () => {
    const outputNames = propertyNames(z.toJSONSchema(secretProbeOutputSchema, { io: 'output' }));
    const bodyNames = propertyNames(z.toJSONSchema(secretProbeOutputSchema.shape.response.shape.body, { io: 'output' }));

    expect(outputNames.filter((name) => ['password', 'username', 'plaintext', 'token', 'secretValue', 'rawValue', 'valueCipher'].includes(name))).toEqual([]);
    expect(outputNames.filter((name) => name === 'value')).toEqual(bodyNames.filter((name) => name === 'value'));
    expect(secretProbeInputSchema.safeParse({ method: 'GET', path: '/x' }).success).toBe(true);
    expect(secretProbeInputSchema.safeParse({ method: 'HEAD', host: 'api.todoist.com', path: '/x', query: [['a', 'b']] }).success).toBe(true);
    for (const method of ['POST', 'PUT', 'PATCH', 'DELETE']) expect(secretProbeInputSchema.safeParse({ method, path: '/x' }).success).toBe(false);
    expect(secretProbeInputSchema.safeParse({ method: 'GET', path: '/x', headers: { Range: 'bytes=0-1' } }).success).toBe(false);
    expect(secretProbeInputSchema.safeParse({ method: 'GET', path: '/x', body: { kind: 'json', value: {} } }).success).toBe(false);
    expect(secretProbeInputSchema.safeParse({ method: 'GET', path: '/x', value: 'planted' }).success).toBe(false);
  });

  it('carries values only in the create and rotate request bodies', () => {
    expect(secretCreateInputSchema.shape.value.safeParse({ username: 'me', password: 'pw' }).success).toBe(true);
    expect(secretRotateInputSchema.shape.value.safeParse('a-token').success).toBe(true);
    expect(secretUpdateInputSchema.safeParse({ value: 'a-token' }).success).toBe(false);
    expect(secretUpdateInputSchema.safeParse({}).success).toBe(false);
    expect(secretUpdateInputSchema.safeParse({ description: undefined }).success).toBe(false);
    expect(secretUpdateInputSchema.safeParse({ approvalPolicy: 'auto' }).success).toBe(true);
  });
});

describe('API routes', () => {
  it('exposes every health path as a GET route', () => {
    for (const route of [API_ROUTES.health, API_ROUTES.healthLive, API_ROUTES.healthReady]) {
      expect(route.method).toBe('GET');
      expect(Object.values(API_PATHS)).toContain(route.path);
    }
  });

  it('exposes audit verification as a POST route', () => {
    expect(API_ROUTES.auditVerify).toEqual({
      method: 'POST',
      path: '/api/audit/verify',
    });
  });

  it('accepts a health payload and rejects a down readiness payload', () => {
    const payload = {
      status: 'ok',
      version: '0.1.0',
      sha: 'local',
      database: 'down',
      ownerAllowRemote: false,
      ownerPeerAllowlist: ['127.0.0.0/8', '::1/128'],
      auditAnchor: 'configured',
      killSwitch: 'off',
      retentionDays: 0,
      sweepIntervalSeconds: null,
      warnings: [],
      providerAdapter: 'real',
      providerAdapters: { gmail: 'real', drive: 'real' },
      ownerAuth: 'not_initialised',
      globalLimiter: 'shared',
    };
    expect(ownerHealthOutputSchema.safeParse(payload).success).toBe(true);
    expect(healthOutputSchema.safeParse(payload).success).toBe(false);
    expect(healthOutputSchema.safeParse({ sha: 'local', brokerSha: null, migrationsHead: null, database: 'down', broker: 'down', lastVerifiedBackupAt: null }).success).toBe(true);
    expect(healthReadyOutputSchema.safeParse(payload).success).toBe(false);
  });

  it('documents every route key exactly once', () => {
    const routeKeys = Object.keys(API_ROUTES).sort();
    const documentedKeys = API_ROUTE_DOCS.map((doc) => doc.route).sort();
    expect(documentedKeys).toEqual(routeKeys);
    expect(new Set(documentedKeys).size).toBe(documentedKeys.length);
  });

  it('documents the validation, conflict and internal errors from creating a backup', () => {
    expect(API_ROUTE_DOCS.find((doc) => doc.route === 'ownerBackupCreate')?.notableErrors).toEqual([
      'validation', 'conflict', 'internal',
    ]);
  });

  it('accepts an empty operations catalog', () => {
    expect(operationsCatalogOutputSchema.parse([])).toEqual([]);
  });

  it('accepts an audit verification head', () => {
    expect(
      auditVerifyOutputSchema.parse({
        seq: 1,
        hash: 'head-hash',
      }),
    ).toEqual({
      seq: 1,
      hash: 'head-hash',
    });
  });

  it('accepts metadata-only operation descriptors', () => {
    expect(
      operationsCatalogOutputSchema.parse([
        {
          id: 'gmail.messages.modify',
          provider: 'gmail',
          version: '1',
          title: 'Modify message labels',
          scopes: ['https://www.googleapis.com/auth/gmail.modify'],
          kind: 'write',
          readOnly: false,
          reversible: true,
          undoReversible: true,
          idempotent: true,
          riskClass: 'medium',
          custody: 'google',
          constrainable: [{ path: 'id' }],
        },
      ]),
    ).toHaveLength(1);
  });

  it('carries custody, the auto policy flag and must-constrain arguments in the catalog', () => {
    const item = {
      id: 'outbound.call',
      provider: 'outbound',
      version: '1',
      title: 'Outbound call',
      scopes: [],
      kind: 'write',
      readOnly: false,
      reversible: false,
      idempotent: false,
      riskClass: 'irreversible',
      custody: 'secrets',
      resourceAutoPolicy: true,
      constrainable: [{ path: 'pool', mustConstrain: true }],
    };

    expect(operationsCatalogOutputSchema.parse([item])).toEqual([item]);
    expect(operationsCatalogOutputSchema.safeParse([{ ...item, custody: undefined }]).success).toBe(false);
    expect(operationsCatalogOutputSchema.safeParse([{ ...item, custody: 'vault' }]).success).toBe(false);
  });

  it('admits a dry-run secret update only next to a field that changes', () => {
    expect(secretUpdateInputSchema.parse({ approvalPolicy: 'auto', dryRun: true })).toEqual({ approvalPolicy: 'auto', dryRun: true });
    expect(secretUpdateInputSchema.safeParse({ dryRun: true }).success).toBe(false);
    expect(secretUpdateInputSchema.safeParse({ approvalPolicy: 'auto', dryRun: false }).success).toBe(false);
  });

  it('maps the public wholeDrive waiver onto the provider-neutral grant field', () => {
    expect(
      credentialIssueInputSchema.parse({
        name: 'agent',
        connectionId: '00000000-0000-4000-8000-000000000001',
        executionMode: 'approval',
        grants: [{ operationId: 'drive.files.list', constraints: {}, wholeDrive: true }],
      }).grants,
    ).toEqual([{ operationId: 'drive.files.list', constraints: {}, containmentWaived: true }]);
  });

  it('takes an optional connection at issuance and returns a nullable one', () => {
    const issue = { name: 'agent', executionMode: 'approval', grants: [{ operationId: 'outbound.call', constraints: {} }] };
    expect(credentialIssueInputSchema.parse(issue)).not.toHaveProperty('connectionId');
    expect(credentialIssueInputSchema.safeParse({ ...issue, connectionId: null }).success).toBe(false);
    const credential = credentialIssueOutputSchema.shape.credential;
    expect(credential.shape.connectionId.safeParse(null).success).toBe(true);
    expect(credential.shape.connectionId.safeParse(undefined).success).toBe(false);
  });

  it('requires a machine-readable credential warning reason', () => {
    const warning = { operationId: 'gmail.messages.list', path: 'q', message: 'q is advisory only' };
    const schema = credentialIssueOutputSchema.shape.warnings.element;
    expect(schema.safeParse(warning).success).toBe(false);
    expect(schema.safeParse({ ...warning, reason: 'advisory_constraint' }).success).toBe(true);
  });
});

const forbiddenKeys = ['secretHash', 'refreshToken', 'accessToken', 'masterKey', 'clientSecret', 'codeVerifier'];

interface ZodNode {
  def: {
    type: string;
    shape?: Record<string, ZodNode> | undefined;
    element?: ZodNode | undefined;
    innerType?: ZodNode | undefined;
    options?: readonly ZodNode[] | undefined;
    valueType?: ZodNode | undefined;
  };
}

const zodNodeSchema: z.ZodType<ZodNode> = z.object({
  def: z.object({
    type: z.string(),
    shape: z.record(z.string(), z.lazy(() => zodNodeSchema)).optional(),
    element: z.lazy(() => zodNodeSchema).optional(),
    innerType: z.lazy(() => zodNodeSchema).optional(),
    options: z.lazy(() => zodNodeSchema).array().optional(),
    valueType: z.lazy(() => zodNodeSchema).optional(),
  }),
});

const leakedKeys = (node: ZodNode, path: readonly string[], seen: Set<ZodNode>): readonly string[] => {
  if (seen.has(node)) return [];
  seen.add(node);
  const { def } = node;
  if (def.shape !== undefined) {
    return Object.entries(def.shape).flatMap(([key, child]) => [
      ...(forbiddenKeys.includes(key) || key === 'token' ? [[...path, key].join('.')] : []),
      ...leakedKeys(child, [...path, key], seen),
    ]);
  }
  const children = [def.element, def.innerType, def.valueType, ...(def.options ?? [])].filter(
    (child): child is ZodNode => child !== undefined,
  );
  return children.flatMap((child) => leakedKeys(child, path, seen));
};

describe('output schema secret hygiene', () => {
  it('never exposes a token-shaped key outside the one-time credential token', async () => {
    const routes: Record<string, unknown> = await import('./routes.js');
    const outputSchemas = Object.entries(routes).flatMap(([name, schema]) =>
      name.endsWith('OutputSchema') ? [[name, zodNodeSchema.parse(schema)] as const] : [],
    );

    expect(outputSchemas.length).toBeGreaterThan(10);
    const leaks = outputSchemas.flatMap(([name, schema]) => leakedKeys(schema, [name], new Set()));

    expect(leaks).toEqual(['credentialIssueOutputSchema.token']);
  });
});

describe('project note bounds', () => {
  it('refuses a note over the 2000-character cap', () => {
    expect(projectCreateInputSchema.safeParse({ name: 'p', note: 'x'.repeat(2000) }).success).toBe(true);
    expect(projectCreateInputSchema.safeParse({ name: 'p', note: 'x'.repeat(2001) }).success).toBe(false);
  });
});

describe('project submit input', () => {
  it('rejects owner-only stale approval fields', () => {
    expect(projectSubmitInputSchema.safeParse({}).success).toBe(true);
    expect(projectSubmitInputSchema.safeParse({ allowStale: true }).success).toBe(false);
  });
});

describe('audit anchors', () => {
  it('locates the first line that is neither an anchor nor a restore marker', () => {
    const marker = auditRestoreMarkerLine({ kind: 'restore', at: '2026-09-22T08:00:00.000Z', from: '/backups/one', forced: false, seq: 1, hash: 'h' });
    expect(firstCorruptAuditAnchorLine('')).toBeNull();
    expect(firstCorruptAuditAnchorLine(`${auditAnchorLine({ seq: 1, hash: 'h' })}\n${marker}`)).toBeNull();
    expect(firstCorruptAuditAnchorLine(`${auditAnchorLine({ seq: 1, hash: 'h' })}{`)).toBe(2);
    expect(firstCorruptAuditAnchorLine(`${marker}${JSON.stringify({ seq: 'nope', hash: 'head' })}\n`)).toBe(2);
    expect(firstCorruptAuditAnchorLine('[]\n')).toBe(1);
  });

  it('ignores invalid stored anchor shapes', () => {
    expect(parseLastAuditAnchor(`${JSON.stringify({ seq: 'nope', hash: 'head' })}\n`)).toBeNull();
  });

  it('parses the last valid anchor and detects contradictions', () => {
    const anchor = { seq: 2, hash: 'hash-2' };
    expect(parseLastAuditAnchor(`${auditAnchorLine({ seq: 1, hash: 'hash-1' })}${auditAnchorLine(anchor)}`)).toEqual(anchor);
    expect(parseLastAuditAnchor('')).toBeNull();
    expect(parseLastAuditAnchor('{')).toBeNull();
    expect(anchorContradicted(anchor, { seq: 1, hash: 'hash-1' })).toBe(true);
    expect(anchorContradicted(anchor, { seq: 2, hash: 'other' })).toBe(true);
    expect(anchorContradicted(anchor, { seq: 3, hash: 'hash-3', hashAtSeq: 'other' })).toBe(true);
    expect(anchorContradicted(anchor, { seq: 3, hash: 'hash-3', hashAtSeq: 'hash-2' })).toBe(false);
    expect(anchorContradicted(anchor, { seq: 3, hash: 'hash-3' })).toBe(false);
    expect(anchorContradicted({ seq: 0, hash: 'genesis' }, { seq: 0, hash: 'other' })).toBe(false);
  });

  it('skips forced restore marker lines while preserving marker history', () => {
    const head = { seq: 2, hash: 'hash-2' };
    const marker = auditRestoreMarkerLine({
      kind: 'restore',
      at: '2026-09-22T08:00:00.000Z',
      from: '/backups/one',
      forced: true,
      ...head,
    });
    const history = parseAuditAnchorHistory(`${auditAnchorLine({ seq: 9, hash: 'future' })}${marker}${auditAnchorLine(head)}`);
    expect(history.anchors).toEqual([{ seq: 9, hash: 'future' }, head]);
    expect(history.anchorsSinceLastRestore).toEqual([head]);
    expect(history.last).toEqual(head);
    expect(history.hasRestoreMarker).toBe(true);
    expect(parseLastAuditAnchor(`${auditAnchorLine(head)}${marker}`)).toEqual(head);
  });
});

describe('backup manifest', () => {
  it('is strict and excludes master keys and token-shaped values', () => {
    const manifest = backupManifestSchema.parse({
      format: 'ztab-backup/1',
      createdAt: '2026-09-22T08:00:00.000Z',
      appVersion: '0.1.0',
      commit: 'local',
      dbDriver: 'pglite',
      archiveFile: 'pgdata.tar.gz',
      archiveSha256: 'a'.repeat(64),
      archiveBytes: 123,
      auditHead: { seq: 3, hash: 'head' },
      migrationsHead: 'migration-head',
      masterKeyKid: 'kid-current',
      anchorFile: 'audit.anchor',
      anchorSha256: 'b'.repeat(64),
    });
    expect(backupManifestSchema.safeParse({ ...manifest, ZTAB_MASTER_KEY: 'secret' }).success).toBe(false);
    expect(JSON.stringify(manifest)).not.toMatch(/ZTAB_MASTER_KEY|ztabo_|ztabs_|ztab_[0-9a-f-]+_/u);
  });
});
