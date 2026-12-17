import { readFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { describe, expect, it } from 'vitest';
import { z } from 'zod';

import { STORED_NOTIFICATION_EVENTS } from '#core/contract/index.js';
import { auditActionSchema } from '#core/domain/index.js';

export interface RawDatabase {
  run: (statement: string) => Promise<void>;
  rows: (query: string) => Promise<readonly unknown[]>;
  close: () => Promise<void>;
}

const migrationsDir = join(dirname(fileURLToPath(import.meta.url)), '../../drizzle');
const bindingMigration = '0016_project_execution_binding';

const journalSchema = z.object({ entries: z.object({ tag: z.string() }).array() });

const boundRowSchema = z.object({
  id: z.string(),
  bound_execution_mode: z.enum(['auto', 'approval']).nullable(),
  bound_allow_high_risk_auto: z.boolean().nullable(),
});

const journalTags = async (): Promise<readonly string[]> => {
  const journal = journalSchema.parse(JSON.parse(await readFile(join(migrationsDir, 'meta/_journal.json'), 'utf8')));
  return journal.entries.map((entry) => entry.tag);
};

const applyMigration = async (db: RawDatabase, tag: string): Promise<void> => {
  const source = await readFile(join(migrationsDir, `${tag}.sql`), 'utf8');
  for (const statement of source.split('--> statement-breakpoint')) {
    if (statement.trim() !== '') await db.run(statement);
  }
};

const connectionId = '00000000-0000-4000-8000-00000000c001';
const autoCredentialId = '00000000-0000-4000-8000-00000000a001';
const approvalCredentialId = '00000000-0000-4000-8000-00000000a002';
const submittedAutoProjectId = '00000000-0000-4000-8000-00000000b001';
const submittedApprovalProjectId = '00000000-0000-4000-8000-00000000b002';
const draftProjectId = '00000000-0000-4000-8000-00000000b003';
const at = '2026-11-01T08:00:00.000Z';

const insertCredential = (id: string, mode: 'auto' | 'approval', allowHighRiskAuto: boolean): string =>
  `insert into credentials (id, name, connection_id, secret_hash, execution_mode, grants, rate_limit, allow_high_risk_auto, created_at, last_used_at)
   values ('${id}', 'agent-${mode}', '${connectionId}', 'secret-hash-${mode}', '${mode}', '[]', '{}', ${String(allowHighRiskAuto)}, '${at}', '${at}')`;

const insertProject = (id: string, credentialId: string, status: 'draft' | 'submitted'): string =>
  `insert into projects (id, name, credential_id, connection_id, status, created_at, submitted_at)
   values ('${id}', 'project-${id.slice(-4)}', '${credentialId}', '${connectionId}', '${status}', '${at}', ${status === 'draft' ? 'null' : `'${at}'`})`;

export const executionBindingBackfillSuite = (label: string, openEmpty: () => Promise<RawDatabase>): void => {
  describe(`${bindingMigration} backfill (${label})`, () => {
    it('binds each submitted project to its credential and leaves drafts unbound', async () => {
      const tags = await journalTags();
      const bindingIndex = tags.indexOf(bindingMigration);
      expect(bindingIndex).toBeGreaterThan(0);
      const db = await openEmpty();
      try {
        for (const tag of tags.slice(0, bindingIndex)) await applyMigration(db, tag);
        await db.run(
          `insert into google_connections (id, label, account_email, providers, granted_scopes, refresh_token_cipher, status, refresh_token_issued_at, created_at, last_refreshed_at, last_used_at)
           values ('${connectionId}', 'personal', 'owner@example.com', '["gmail"]', '[]', '{}', 'active', '${at}', '${at}', '${at}', '${at}')`,
        );
        await db.run(insertCredential(autoCredentialId, 'auto', true));
        await db.run(insertCredential(approvalCredentialId, 'approval', false));
        await db.run(insertProject(submittedAutoProjectId, autoCredentialId, 'submitted'));
        await db.run(insertProject(submittedApprovalProjectId, approvalCredentialId, 'submitted'));
        await db.run(insertProject(draftProjectId, autoCredentialId, 'draft'));

        await applyMigration(db, bindingMigration);

        const rows = boundRowSchema
          .array()
          .parse(await db.rows('select id, bound_execution_mode, bound_allow_high_risk_auto from projects order by id'));
        expect(rows).toEqual([
          { id: submittedAutoProjectId, bound_execution_mode: 'auto', bound_allow_high_risk_auto: true },
          { id: submittedApprovalProjectId, bound_execution_mode: 'approval', bound_allow_high_risk_auto: false },
          { id: draftProjectId, bound_execution_mode: null, bound_allow_high_risk_auto: null },
        ]);
      } finally {
        await db.close();
      }
    }, 60_000);
  });
};

const connectionlessMigration = '0018_connectionless_credentials';

const connectionRowSchema = z.object({ id: z.string(), connection_id: z.string().nullable() });

const connectionRows = async (db: RawDatabase, table: 'credentials' | 'projects'): Promise<unknown> =>
  connectionRowSchema.array().parse(await db.rows(`select id, connection_id from ${table} order by id`));

export const connectionlessMigrationSuite = (label: string, openEmpty: () => Promise<RawDatabase>): void => {
  describe(`${connectionlessMigration} (${label})`, () => {
    it('keeps existing connection ids and admits connection-less credentials and projects', async () => {
      const tags = await journalTags();
      const migrationIndex = tags.indexOf(connectionlessMigration);
      expect(migrationIndex).toBeGreaterThan(0);
      const db = await openEmpty();
      try {
        for (const tag of tags.slice(0, migrationIndex)) await applyMigration(db, tag);
        await db.run(insertCredential(autoCredentialId, 'auto', true));
        await db.run(insertProject(submittedAutoProjectId, autoCredentialId, 'submitted'));
        const connectionlessCredential = insertCredential(approvalCredentialId, 'approval', false).replace(`'${connectionId}'`, 'null');
        await expect(db.run(connectionlessCredential)).rejects.toThrow();

        await applyMigration(db, connectionlessMigration);

        expect(await connectionRows(db, 'credentials')).toEqual([{ id: autoCredentialId, connection_id: connectionId }]);
        expect(await connectionRows(db, 'projects')).toEqual([{ id: submittedAutoProjectId, connection_id: connectionId }]);
        await db.run(connectionlessCredential);
        await db.run(insertProject(draftProjectId, approvalCredentialId, 'draft').replace(`'${connectionId}'`, 'null'));
        expect(await connectionRows(db, 'credentials')).toEqual([
          { id: autoCredentialId, connection_id: connectionId },
          { id: approvalCredentialId, connection_id: null },
        ]);
        expect(await connectionRows(db, 'projects')).toEqual([
          { id: submittedAutoProjectId, connection_id: connectionId },
          { id: draftProjectId, connection_id: null },
        ]);
      } finally {
        await db.close();
      }
    }, 60_000);
  });
};

const releaseMigration = '0019_secret_release';
const poolId = '00000000-0000-4000-8000-00000000d001';
const existingSecretId = '00000000-0000-4000-8000-00000000d002';
const laterSecretId = '00000000-0000-4000-8000-00000000d003';

const insertSecret = (id: string, name: string): string =>
  `insert into secrets (id, pool_id, name, description, placement, hosts, extra_request_headers, approval_policy, rate_limit, grace_seconds, config_version, current_version, created_at, updated_at)
   values ('${id}', '${poolId}', '${name}', '', '{"kind":"header","name":"Authorization","scheme":"bearer"}', '[{"host":"api.example.com","scheme":"https"}]', '[]', 'batch', '{"callsPerMinute":60,"callsPerDay":2000}', 0, 3, 1, '${at}', '${at}')`;

const releaseModeRowSchema = z.object({ id: z.string(), release_mode: z.string() });

const tableNamesSchema = z.object({ table_name: z.string() });

const websocketActions = new Set(['websocket.opened', 'websocket.closed']);
const auditActions = async (db: RawDatabase): Promise<string[]> =>
  z.object({ action: z.string() }).array().parse(await db.rows('select unnest(enum_range(null::audit_action))::text as action')).map((row) => row.action).sort();
const auditActionsBeforeWebsocket = (): string[] => auditActionSchema.options.filter((action) => !websocketActions.has(action)).sort();

const releaseTables = ['release_grants', 'release_profiles', 'secret_releases'];

export const releaseMigrationSuite = (label: string, openEmpty: () => Promise<RawDatabase>): void => {
  describe(`${releaseMigration} (${label})`, () => {
    it('reads every existing secret as release mode off and leaves existing credentials and secrets otherwise unchanged', async () => {
      const tags = await journalTags();
      const migrationIndex = tags.indexOf(releaseMigration);
      expect(migrationIndex).toBeGreaterThan(0);
      const db = await openEmpty();
      try {
        for (const tag of tags.slice(0, migrationIndex)) await applyMigration(db, tag);
        await db.run(insertCredential(autoCredentialId, 'auto', true));
        await db.run(insertCredential(approvalCredentialId, 'approval', false).replace(`'${connectionId}'`, 'null'));
        await db.run(`insert into secret_pools (id, name, description, created_at, updated_at) values ('${poolId}', 'apis', '', '${at}', '${at}')`);
        await db.run(insertSecret(existingSecretId, 'todoist'));
        const credentialsBefore = await db.rows('select * from credentials order by id');
        const secretsBefore = await db.rows('select * from secrets order by id');
        expect(credentialsBefore).toHaveLength(2);

        await applyMigration(db, releaseMigration);

        expect(await db.rows('select * from credentials order by id')).toEqual(credentialsBefore);
        expect(await db.rows('select * from secrets order by id')).toEqual(secretsBefore.map((row) => ({ ...z.looseObject({}).parse(row), release_mode: 'off' })));
        await db.run(insertSecret(laterSecretId, 'github'));
        expect(releaseModeRowSchema.array().parse(await db.rows('select id, release_mode from secrets order by id'))).toEqual([
          { id: existingSecretId, release_mode: 'off' },
          { id: laterSecretId, release_mode: 'off' },
        ]);
        await expect(db.run(`update secrets set release_mode = 'auto' where id = '${existingSecretId}'`)).rejects.toThrow();
        const tables = tableNamesSchema
          .array()
          .parse(await db.rows(`select table_name from information_schema.tables where table_name in ('release_profiles', 'release_grants', 'secret_releases') order by table_name`));
        expect(tables.map((row) => row.table_name)).toEqual(releaseTables);
        for (const table of releaseTables) expect(await db.rows(`select * from ${table}`)).toEqual([]);
        expect(await auditActions(db)).toEqual(auditActionsBeforeWebsocket());
      } finally {
        await db.close();
      }
    }, 60_000);
  });
};

const notificationMigration = '0020_release_notification';

export const releaseNotificationMigrationSuite = (label: string, openEmpty: () => Promise<RawDatabase>): void => {
  describe(`${notificationMigration} (${label})`, () => {
    it('adds release.awaiting_approval to the stored notification events and leaves queued deliveries unchanged', async () => {
      const tags = await journalTags();
      const migrationIndex = tags.indexOf(notificationMigration);
      expect(migrationIndex).toBeGreaterThan(0);
      const db = await openEmpty();
      try {
        for (const tag of tags.slice(0, migrationIndex)) await applyMigration(db, tag);
        await db.run(
          `insert into notification_deliveries (id, event, dedupe_key, payload, status, attempts, created_at, next_attempt_at) values ('00000000-0000-4000-8000-00000000f001', 'test', null, '{"event":"test"}', 'pending', 0, '${at}', '${at}')`,
        );
        const before = await db.rows('select * from notification_deliveries');
        await applyMigration(db, notificationMigration);
        expect(await db.rows('select * from notification_deliveries')).toEqual(before);
        const events = z.object({ event: z.string() }).array().parse(await db.rows('select unnest(enum_range(null::notification_event))::text as event'));
        expect(events.map((row) => row.event)).toEqual([...STORED_NOTIFICATION_EVENTS]);
      } finally {
        await db.close();
      }
    }, 60_000);
  });
};

const leaseOpenedMigration = '0021_release_lease_opened_at';
const leaseProfileId = '00000000-0000-4000-8000-00000000f101';
const leasedGrantRow = { credential_id: approvalCredentialId, lease_until: '2026-11-01T10:00:00+00:00', lease_seconds: 7200 };

const grantLeaseRowSchema = z.object({ credential_id: z.string(), opened_epoch: z.number().int().nullable() });

export const releaseLeaseOpenedMigrationSuite = (label: string, openEmpty: () => Promise<RawDatabase>): void => {
  describe(`${leaseOpenedMigration} (${label})`, () => {
    it('backfills the opening of every running lease from its end and length and leaves grants without a lease unopened', async () => {
      const tags = await journalTags();
      const migrationIndex = tags.indexOf(leaseOpenedMigration);
      expect(migrationIndex).toBeGreaterThan(0);
      const db = await openEmpty();
      try {
        for (const tag of tags.slice(0, migrationIndex)) await applyMigration(db, tag);
        await db.run(insertCredential(autoCredentialId, 'auto', true).replace(`'${connectionId}'`, 'null'));
        await db.run(insertCredential(approvalCredentialId, 'approval', false).replace(`'${connectionId}'`, 'null'));
        await db.run(`insert into secret_pools (id, name, description, created_at, updated_at) values ('${poolId}', 'apis', '', '${at}', '${at}')`);
        await db.run(insertSecret(existingSecretId, 'todoist'));
        await db.run(
          `insert into release_profiles (id, name, description, secret_id, target, command, argv_acknowledged, config_version, created_at, updated_at)
           values ('${leaseProfileId}', 'todoist-print', '', '${existingSecretId}', '{"kind":"stdout"}', null, false, 1, '${at}', '${at}')`,
        );
        await db.run(
          `insert into release_grants (profile_id, credential_id, mode, lease_seconds, releases_per_day, lease_until, lease_config_version, created_at)
           values ('${leaseProfileId}', '${leasedGrantRow.credential_id}', 'lease', ${String(leasedGrantRow.lease_seconds)}, 5, '${leasedGrantRow.lease_until}', 1, '${at}'),
                  ('${leaseProfileId}', '${autoCredentialId}', 'lease', 600, 5, null, null, '${at}')`,
        );

        await applyMigration(db, leaseOpenedMigration);

        const rows = grantLeaseRowSchema
          .array()
          .parse(await db.rows('select credential_id, extract(epoch from lease_opened_at)::int as opened_epoch from release_grants order by credential_id'));
        expect(rows).toEqual([
          { credential_id: autoCredentialId, opened_epoch: null },
          { credential_id: approvalCredentialId, opened_epoch: Date.parse('2026-11-01T08:00:00.000Z') / 1000 },
        ]);
      } finally {
        await db.close();
      }
    }, 60_000);
  });
};

const websocketAuditMigration = '0022_websocket_audit';

export const websocketAuditMigrationSuite = (label: string, openEmpty: () => Promise<RawDatabase>): void => {
  describe(`${websocketAuditMigration} (${label})`, () => {
    it('adds only the WebSocket lifecycle audit actions to an existing database', async () => {
      const tags = await journalTags();
      const index = tags.indexOf(websocketAuditMigration);
      expect(index).toBeGreaterThan(0);
      const db = await openEmpty();
      try {
        for (const tag of tags.slice(0, index)) await applyMigration(db, tag);
        expect(await auditActions(db)).toEqual(auditActionsBeforeWebsocket());
        await applyMigration(db, websocketAuditMigration);
        expect(await auditActions(db)).toEqual([...auditActionSchema.options].sort());
      } finally {
        await db.close();
      }
    }, 60_000);
  });
};
