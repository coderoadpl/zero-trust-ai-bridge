import { readFile, unlink, writeFile } from 'node:fs/promises';
import { join } from 'node:path';

import {
  auditListOutputSchema, auditVerifyOutputSchema, backupCreateOutputSchema,
  connectionCompleteOutputSchema, connectionsListOutputSchema, connectionProbeOutputSchema,
  credentialIssueOutputSchema, credentialRevokeOutputSchema, doctorOutputSchema,
  ownerHealthOutputSchema, operationGetOutputSchema, operationsCatalogOutputSchema,
  projectCreateOutputSchema, projectGetOutputSchema, projectOperationProposeOutputSchema,
  projectPreviewOutputSchema, projectSubmitOutputSchema,
} from '#core/contract/index.js';
import { operationPreviewSchema } from '#core/domain/index.js';
import { z } from 'zod';

import { auditContainment } from './audit-check.js';
import { observeDriveFile } from './drive-file.js';
import { type ZtabRunner, ZtabFailure, requireZtab } from './ztab.js';
import { credentialArgs, driveBootstrap, driveWorker, driveWorkspaceTrash, gmailCreator, gmailWorker, sharedAuto, type CredentialSpec } from './grants.js';
import { confirm, confirmTyped, type Prompt } from './prompt.js';
import { renderReport } from './report.js';
import { rewriteObserved, type ProbeObservation } from './scope-matrix.js';
import { loadState, newState, reconcileAction, savePrivate, saveState, tokenPath, transition, type LiveState } from './state.js';
import { driveRestored, gmailRestored, historyChanged, idStable, sharingInherited } from './verdicts.js';
import type { Flags } from './plan.js';

const readResultSchema = z.object({ operationId: z.string(), result: z.unknown() }).loose();
const resultIdSchema = z.object({ id: z.string().min(1) }).loose();
const gmailMessageSchema = z.object({ id: z.string(), threadId: z.string(), labelIds: z.string().array(), historyId: z.string().optional() }).loose();
const driveFileSchema = z.object({ id: z.string(), name: z.string(), mimeType: z.string().optional(), parents: z.string().array(), trashed: z.boolean(), explicitlyTrashed: z.boolean().optional(), version: z.union([z.string(), z.number()]).optional(), modifiedTime: z.string().optional(), md5Checksum: z.string().optional(), shared: z.boolean().optional() }).loose();
const labelCreateResultSchema = z.object({ id: z.string(), name: z.string() }).loose();
const sendResultSchema = z.object({ id: z.string(), threadId: z.string() }).loose();
const driveContentSchema = z.object({ content: z.string(), mimeType: z.string() }).loose();
const pinnedRevisionSchema = z.object({ pinnedRevisionId: z.string(), headRevisionId: z.string(), md5Checksum: z.string() }).loose();
const markdownSample = '# Kit sample\n\n- One\n- Two\n\n[Link](https://example.com)\n\n| A | B |\n|---|---|\n| 1 | 2 |\n\n`code`\n';
const normalizeMarkdown = (value: string): string => value.replace(/\r\n/gu, '\n').trim().replace(/\n{3,}/gu, '\n\n');

export class KitStop extends Error {
  constructor(readonly exitCode: 1 | 2 | 3 | 4, message: string) { super(message); }
}

export interface EngineDeps {
  ztab: ZtabRunner;
  prompt: Prompt;
  repoRoot: string;
  now: () => string;
  allowFake?: boolean;
  env?: NodeJS.ProcessEnv;
}

export class LiveEngine {
  private constructor(private readonly deps: EngineDeps, private state: LiveState) {}

  static async open(deps: EngineDeps, flags: Flags): Promise<LiveEngine> {
    const state = await loadState(deps.repoRoot) ?? newState(flags, deps.now());
    return new LiveEngine(deps, state);
  }

  get snapshot(): LiveState { return this.state; }

  private skipped(id: string): boolean { return this.state.steps[id]?.status === 'skipped'; }

  private async save(): Promise<void> {
    await saveState(this.deps.repoRoot, this.state);
    const path = join(this.deps.repoRoot, 'docs', `live-results-${this.state.startedAt.slice(0, 10)}.md`);
    await writeFile(path, renderReport(this.state));
  }

  private async begin(id: string): Promise<boolean> {
    if (['done', 'skipped'].includes(this.state.steps[id]?.status ?? '')) return false;
    this.state = transition(this.state, id, 'in_progress', this.deps.now());
    await this.save();
    return true;
  }

  private async done(id: string, observations: Record<string, unknown> = {}): Promise<void> {
    this.state = transition(this.state, id, 'done', this.deps.now());
    const current = this.state.steps[id];
    if (current !== undefined) this.state.steps[id] = { ...current, observations: { ...current.observations, ...observations } };
    await this.save();
  }

  private async run<T>(args: string[], schema: z.ZodType<T>, agent = false): Promise<T> {
    const result = await this.deps.ztab.run(agent ? args : ['--as-owner', ...args], schema, agent ? tokenPath(this.deps.repoRoot) : undefined);
    try { return requireZtab(result); }
    catch (error) {
      if (error instanceof ZtabFailure && error.code === 'forbidden') throw new KitStop(1, error.message);
      if (error instanceof ZtabFailure) throw new KitStop(4, `${error.code}: ${error.message}`);
      throw error;
    }
  }

  private async connection(provider: 'gmail' | 'drive'): Promise<string> {
    const label = `ztab-live-${provider}`;
    const existing = (await this.run(['google', 'list'], connectionsListOutputSchema)).find((item) => item.label === label && item.status === 'active');
    if (existing !== undefined) {
      this.state.connections[provider] = existing.id;
      if (provider === 'gmail') this.state.accountEmail = existing.accountEmail;
      if (existing.refreshTokenIssuedAt !== undefined) this.state.observations[`refresh-${provider}`] = { issuedAt: existing.refreshTokenIssuedAt, predictedExpiry: new Date(Date.parse(existing.refreshTokenIssuedAt) + 7 * 24 * 3_600_000).toISOString() };
      if (existing.refreshTokenIssuedAt !== undefined) this.deps.prompt.show(`${provider} Testing refresh-token check: return before ${new Date(Date.parse(existing.refreshTokenIssuedAt) + 7 * 24 * 3_600_000).toISOString()}`);
      await this.save();
      return existing.id;
    }
    if (!await confirm(this.deps.prompt, `Connect ${provider} account as ${label}?`)) throw new KitStop(1, 'Stopped before consent');
    const args = ['google', 'connect', '--label', label, ...(provider === 'drive' ? ['--provider', 'drive'] : [])];
    const output = requireZtab(await this.deps.ztab.run(args, connectionCompleteOutputSchema, undefined, (line) => { this.deps.prompt.show(line.trimEnd()); }));
    const connection = output.connection;
    this.state.connections[provider] = connection.id;
    if (provider === 'gmail') this.state.accountEmail = connection.accountEmail;
    if (connection.refreshTokenIssuedAt !== undefined) this.state.observations[`refresh-${provider}`] = { issuedAt: connection.refreshTokenIssuedAt, predictedExpiry: new Date(Date.parse(connection.refreshTokenIssuedAt) + 7 * 24 * 3_600_000).toISOString() };
    if (connection.refreshTokenIssuedAt !== undefined) this.deps.prompt.show(`${provider} Testing refresh-token check: return before ${new Date(Date.parse(connection.refreshTokenIssuedAt) + 7 * 24 * 3_600_000).toISOString()}`);
    const interstitial = await this.deps.prompt.answer('Was an unverified-app interstitial shown? ');
    const descriptions = await this.deps.prompt.answer('Which scope descriptions were listed? ');
    const restricted = await this.deps.prompt.answer('Was any restricted-scope wording shown? ');
    this.state.observations[`consent-${provider}`] = { interstitial, descriptions, restricted };
    await this.save();
    return connection.id;
  }

  async preflight(): Promise<void> {
    if (!await this.begin('P0')) return;
    const health = await this.run(['owner', 'health'], ownerHealthOutputSchema);
    if (health.killSwitch !== 'off') throw new KitStop(3, 'Preflight: kill switch must be off');
    if (this.deps.allowFake !== true && (health.providerAdapters.gmail !== 'real' || health.providerAdapters.drive !== 'real')) {
      throw new KitStop(3, 'Preflight: Gmail and Drive providers must be real');
    }
    const doctor = await this.run(['doctor'], doctorOutputSchema);
    const resumed = Object.values(this.state.steps).some((step) => step.status === 'done');
    const failure = doctor.checks.find((check) => check.status === 'fail' && !(resumed && check.id === 'refresh_token.age'));
    if (failure !== undefined) throw new KitStop(3, `Preflight: ${failure.id}: ${failure.message}`);
    const isolation = doctor.checks.find((check) => check.id === 'owner.token_isolation');
    if (isolation?.status === 'warn' && isolation.message.includes('agent token')) throw new KitStop(3, 'Preflight: ZTAB_TOKEN must be unset');
    const catalog = await this.run(['ops', 'catalog'], operationsCatalogOutputSchema);
    if (this.state.flags.withDocReplace && !catalog.some((item) => item.id === 'drive.files.replaceDocContent')) {
      throw new KitStop(3, 'Preflight: Doc replace is not registered');
    }
    this.state.bridgeVersion = health.version;
    this.state.bridgeSha = health.sha;
    this.state.observations.catalog = catalog.map((item) => ({ id: item.id, provider: item.provider }));
    const publishing = (await this.deps.prompt.answer('Publishing status (testing/production): ')).trim().toLowerCase();
    if (publishing !== 'testing' && publishing !== 'production') throw new KitStop(3, 'Preflight: publishing status is required');
    const doctorStatus = doctor.checks.find((check) => check.id === 'refresh_token.age')?.message.includes('OAuth app status is production') === true ? 'production' : 'testing';
    if (publishing !== doctorStatus) throw new KitStop(3, 'Preflight: publishing status differs from doctor');
    this.state.publishingStatus = publishing;
    if (publishing === 'testing') {
      const since = (await this.deps.prompt.answer('When was Testing set? ISO date/time: ')).trim();
      if (!z.iso.datetime().safeParse(since).success) throw new KitStop(3, 'Preflight: invalid Testing timestamp');
      this.state.testingSince = since;
    }
    const backup = await this.run(['backup', 'create'], backupCreateOutputSchema);
    this.state.backupManifest = backup.manifest.archiveFile;
    await this.done('P0');
  }

  async connect(): Promise<void> {
    if (await this.begin('C1')) { await this.connection('gmail'); await this.done('C1'); }
    if (await this.begin('C2')) { await this.connection('drive'); await this.done('C2'); }
  }

  async probes(): Promise<void> {
    if (!await this.begin('P1')) return;
    const catalog = await this.run(['ops', 'catalog'], operationsCatalogOutputSchema);
    const observations: ProbeObservation[] = [];
    for (const operation of catalog) {
      const connection = this.state.connections[operation.provider];
      if (connection === undefined) continue;
      const result = await this.run(['google', 'probe', '--operation', operation.id, '--connection', connection], connectionProbeOutputSchema);
      observations.push({ operationId: operation.id, outcome: result.outcome, status: result.status, errorCode: result.errorCode, at: this.deps.now() });
      if (['gmail.drafts.create', 'gmail.labels.create', 'drive.files.create', 'drive.files.copy'].includes(operation.id) && result.outcome === 'granted') {
        const answer = await this.deps.prompt.answer(`Check for a side effect from ${operation.id}. What did you find? `);
        this.state.observations[`probe-${operation.id}`] = answer;
      }
      await this.save();
    }
    const path = join(this.deps.repoRoot, 'docs', 'scope-matrix.md');
    await writeFile(path, rewriteObserved(await readFile(path, 'utf8'), observations));
    this.state.observations.probes = observations;
    await this.done('P1', { count: observations.length });
  }

  private async issue(spec: CredentialSpec, connectionId: string): Promise<void> {
    const active = this.state.activeCredentialName;
    if (active !== undefined && active !== spec.name) await this.revoke(active);
    const current = this.state.credentials[spec.name];
    if (current !== undefined) {
      if (this.state.activeCredentialName === spec.name) {
        const tokenPresent = await readFile(tokenPath(this.deps.repoRoot)).then(() => true, () => false);
        if (tokenPresent && Date.parse(this.state.credentialExpiresAt[spec.name] ?? '') - Date.parse(this.deps.now()) > 5 * 60_000) return;
        await this.revoke(spec.name);
      } else await this.revoke(spec.name);
    }
    const expiry = new Date(new Date(this.deps.now()).getTime() + 2 * 60 * 60 * 1000).toISOString();
    const issued = await this.run(credentialArgs(spec, connectionId, expiry, this.deps.allowFake === true ? 1200 : 60), credentialIssueOutputSchema);
    await savePrivate(tokenPath(this.deps.repoRoot), `${issued.token}\n`);
    this.state.credentials[spec.name] = issued.credential.id;
    this.state.credentialExpiresAt[spec.name] = expiry;
    this.state.activeCredentialName = spec.name;
    this.state.observations[`warnings-${spec.name}`] = issued.warnings.map((warning) => warning.reason);
    await this.save();
  }

  private async revoke(name: string): Promise<void> {
    const id = this.state.credentials[name];
    if (id !== undefined) {
      await this.run(['cred', 'revoke', id], credentialRevokeOutputSchema);
      this.state.credentials = Object.fromEntries(Object.entries(this.state.credentials).filter(([key]) => key !== name));
      this.state.credentialExpiresAt = Object.fromEntries(Object.entries(this.state.credentialExpiresAt).filter(([key]) => key !== name));
    }
    if (this.state.activeCredentialName === name) {
      await unlink(tokenPath(this.deps.repoRoot)).catch(() => {});
      delete this.state.activeCredentialName;
    }
    await this.save();
  }

  private async writeOperation(id: string, operation: string, input: Record<string, unknown>, promptText: string, typed?: string): Promise<unknown> {
    const prior = this.state.steps[id];
    if (prior?.status === 'done' && prior.operationId !== undefined) {
      return (await this.run(['op', 'show', prior.operationId], operationGetOutputSchema)).result;
    }
    await this.begin(id);
    let projectId = this.state.steps[id]?.projectId;
    if (projectId !== undefined) {
      const old = await this.run(['project', 'show', projectId], projectGetOutputSchema);
      const oldRecord = old.operations.find((item) => item.id === this.state.steps[id]?.operationId);
      const action = reconcileAction(this.state.steps[id] ?? { status: 'pending', observations: {}, attempt: 1 }, oldRecord?.status ?? null, ['gmail.messages.send', 'gmail.drafts.create', 'drive.files.create', 'drive.files.copy', 'drive.files.replaceDocContent'].includes(operation));
      if (old.project.status === 'executed' && oldRecord?.status === 'executed' && action === 'complete') {
        await this.done(id);
        return oldRecord.result;
      }
      const currentCredentialId = this.state.credentials[this.state.activeCredentialName ?? ''];
      if (['expired', 'rejected', 'cancelled'].includes(old.project.status) || (currentCredentialId !== undefined && old.project.credentialId !== currentCredentialId)) {
        if (oldRecord !== undefined && !['proposed', 'failed', 'rejected', 'cancelled', 'expired'].includes(oldRecord.status)) throw new KitStop(4, `${id} has an uncertain ledger outcome. Inspect it before resuming.`);
        if (old.project.status === 'submitted') await this.rejectAdhoc(projectId, old.operations);
        const step = this.state.steps[id];
        if (step !== undefined) this.state.steps[id] = { ...step, projectId: undefined, operationId: undefined, attempt: step.attempt + 1 };
        projectId = undefined;
        await this.save();
      } else if (action === 'inspect' && ['executing', 'undoing', 'undo_failed'].includes(oldRecord?.status ?? '')) {
        throw new KitStop(4, `${id} has an uncertain ledger outcome. Inspect it before resuming.`);
      }
    }
    if (projectId === undefined) {
      const created = await this.run(['project', 'create', '--name', `ztab-live-test ${id}`], projectCreateOutputSchema, true);
      projectId = created.project.id;
      const step = this.state.steps[id];
      if (step !== undefined) this.state.steps[id] = { ...step, projectId };
      await this.save();
    }
    let operationId = this.state.steps[id]?.operationId;
    if (operationId === undefined) {
      const proposed = await this.run([
        'op', 'propose', operation, '--project', projectId, '--input', JSON.stringify(input),
        '--client-ref', `live-${this.state.runId}-${id}-a${this.state.steps[id]?.attempt ?? 1}`,
      ], projectOperationProposeOutputSchema, true);
      operationId = proposed.records[0]?.id;
      if (operationId === undefined) throw new KitStop(4, `No operation record for ${id}`);
      const step = this.state.steps[id];
      if (step !== undefined) this.state.steps[id] = { ...step, operationId };
      await this.save();
    }
    let shown = await this.run(['project', 'show', projectId], projectGetOutputSchema);
    if (shown.project.status === 'draft') {
      await this.run(['project', 'submit', projectId], projectSubmitOutputSchema, true);
      shown = await this.run(['project', 'show', projectId], projectGetOutputSchema);
    }
    if (shown.project.status === 'submitted') {
      const preview = await this.run(['project', 'preview', projectId, '--all'], projectPreviewOutputSchema);
      const validPreview = operationPreviewSchema.safeParse(preview.operations[0]?.preview);
      if (!validPreview.success) throw new KitStop(4, `Invalid bridge preview for ${id}: ${validPreview.error.issues.map((issue) => issue.path.join('.')).join(', ')}`);
      if (id === 'G1') {
        const shape = z.object({ block: z.object({ blocks: z.array(z.object({ kind: z.string(), label: z.string().optional(), value: z.number().optional() }).loose()) }).loose() }).loose().safeParse(preview.operations[0]?.preview);
        const count = shape.success ? shape.data.block.blocks.find((item) => item.label === 'Existing labels with this name')?.value : undefined;
        if (count === undefined || count > 0) {
          await this.run(['project', 'reject', projectId], projectGetOutputSchema);
          throw new KitStop(4, count === undefined ? 'The label preview had no same-name evidence.' : 'conflict: A pre-existing ztab-live-test label exists. The kit refuses to adopt it.');
        }
      }
      if (id === 'D0') {
        const shape = z.object({ block: z.object({ blocks: z.array(z.object({ kind: z.string(), label: z.string().optional(), value: z.number().optional() }).loose()) }).loose() }).loose().safeParse(preview.operations[0]?.preview);
        const count = shape.success ? shape.data.block.blocks.find((item) => item.label === 'Same-name files in destination')?.value : undefined;
        if (count === undefined || count > 0) {
          await this.run(['project', 'reject', projectId], projectGetOutputSchema);
          throw new KitStop(3, count === undefined ? 'The workspace preview had no same-name evidence. The kit stopped before creation.' : 'A pre-existing ztab-live-test folder exists. The kit refuses to adopt it.');
        }
      }
      this.deps.prompt.show(`Bridge preview for ${id}:\n${JSON.stringify(preview.operations.map((item) => item.preview), null, 2)}`);
      const accepted = typed === undefined
        ? await confirm(this.deps.prompt, promptText)
        : await confirmTyped(this.deps.prompt, promptText, typed);
      if (!accepted) throw new KitStop(1, `Stopped before ${id}`);
      shown = await this.run(['project', 'approve', projectId, '--all', '--wait'], projectGetOutputSchema);
    }
    if (shown.project.status !== 'executed') {
      const failed = shown.operations.find((item) => item.status === 'failed' && item.error !== null);
      throw new KitStop(4, failed?.error === null || failed?.error === undefined ? `${id} ended ${shown.project.status}` : `${failed.error.code}: ${failed.error.message}`);
    }
    const record = shown.operations.find((item) => item.id === operationId);
    if (record?.status !== 'executed') throw new KitStop(4, `${id} operation did not execute`);
    await this.done(id);
    return record.result;
  }

  private async readOperation<T>(operation: string, input: Record<string, unknown>, schema: z.ZodType<T>): Promise<T> {
    const output = await this.run(['read', operation, '--input', JSON.stringify(input)], readResultSchema, true);
    const parsed = schema.safeParse(output.result);
    if (!parsed.success) throw new KitStop(4, `Invalid ${operation} result`);
    return parsed.data;
  }

  private async adhocProject(id: string, name: string): Promise<string> {
    await this.begin(id);
    const saved = this.state.steps[id]?.projectId;
    if (saved !== undefined) {
      const shown = await this.run(['project', 'show', saved], projectGetOutputSchema);
      const currentCredentialId = this.state.credentials[this.state.activeCredentialName ?? ''];
      const stale = ['expired', 'rejected', 'cancelled'].includes(shown.project.status)
        || (currentCredentialId !== undefined && shown.project.credentialId !== currentCredentialId);
      if (!stale) return saved;
      if (shown.operations.some((item) => ['executing', 'executed', 'undoing', 'undone', 'undo_failed'].includes(item.status))) {
        throw new KitStop(4, `${id} has an uncertain ledger outcome. Inspect it before resuming.`);
      }
      if (shown.project.status === 'submitted') await this.rejectAdhoc(saved, shown.operations);
      const step = this.state.steps[id];
      if (step !== undefined) this.state.steps[id] = { ...step, projectId: undefined, operationId: undefined, attempt: step.attempt + 1 };
      await this.save();
    }
    const project = await this.run(['project', 'create', '--name', name], projectCreateOutputSchema, true);
    const step = this.state.steps[id];
    if (step !== undefined) this.state.steps[id] = { ...step, projectId: project.project.id };
    await this.save();
    return project.project.id;
  }

  private async adhocPropose(id: string, projectId: string, operation: string, input: Record<string, unknown>): Promise<void> {
    if (this.state.steps[id]?.operationId !== undefined) return;
    const proposed = await this.run(['op', 'propose', operation, '--project', projectId, '--input', JSON.stringify(input), '--client-ref', `live-${this.state.runId}-${id}-a${this.state.steps[id]?.attempt ?? 1}`], projectOperationProposeOutputSchema, true);
    const operationId = proposed.records[0]?.id;
    if (operationId === undefined) throw new KitStop(4, `No operation record for ${id}`);
    const step = this.state.steps[id];
    if (step !== undefined) this.state.steps[id] = { ...step, operationId };
    await this.save();
  }

  private async cleanupAdhoc(id: string): Promise<void> {
    const projectId = this.state.steps[id]?.projectId;
    if (projectId === undefined) return;
    const shown = await this.run(['project', 'show', projectId], projectGetOutputSchema);
    if (shown.project.status === 'draft') await this.run(['project', 'cancel', projectId], projectGetOutputSchema);
    if (shown.project.status === 'submitted') await this.rejectAdhoc(projectId, shown.operations);
    await this.undo(id);
  }

  private async rejectAdhoc(projectId: string, operations: readonly { status: string }[]): Promise<void> {
    const rejected = await this.deps.ztab.run(['--as-owner', 'project', 'reject', projectId], projectGetOutputSchema);
    if (rejected.ok) return;
    if (rejected.error?.code === 'conflict' && operations.every((item) => ['proposed', 'failed', 'rejected', 'expired'].includes(item.status))) return;
    if (rejected.error?.code === 'forbidden') throw new KitStop(1, rejected.error.message);
    throw new KitStop(4, `${rejected.error?.code ?? 'internal'}: ${rejected.error?.message ?? 'Project rejection failed'}`);
  }

  private async undo(id: string): Promise<void> {
    const recordId = this.state.steps[id]?.operationId;
    if (recordId === undefined) return;
    const record = await this.run(['op', 'show', recordId], operationGetOutputSchema);
    if (record.status === 'undone') return;
    if (record.status === 'failed' && ['conflict', 'stale_target', 'validation', 'forbidden'].includes(record.error?.code ?? '')) return;
    if (['executing', 'undoing', 'undo_failed', 'failed'].includes(record.status)) {
      throw new KitStop(2, `${id} has an uncertain ledger outcome. ${this.undoRemedy(id)}`);
    }
    if (record.status !== 'executed') return;
    const result = await this.run(['op', 'undo', recordId], z.object({ original: z.object({ status: z.string() }).loose(), undoRecord: z.object({ status: z.string() }).loose() }).loose());
    if (result.original.status !== 'undone' || result.undoRecord.status !== 'executed') {
      this.state.observations.restorationFailed = true;
      await this.save();
      throw new KitStop(2, `Undo failed for ${id}. ${this.undoRemedy(id)}`);
    }
  }

  private undoRemedy(id: string): string {
    if (id === 'D0') return 'Trash ztab-live-test in Drive.';
    if (id === 'G1') return 'Delete the empty ztab-live-test label in Gmail.';
    if (id === 'G2' && this.state.flags.draftOnly) return 'Delete the kit draft in Gmail.';
    return 'Inspect the kit item in Google and restore the saved snapshot manually.';
  }

  private resource(name: string): string {
    const id = this.state.resources[name];
    if (id === undefined) throw new KitStop(4, `Missing kit resource ${name}`);
    return id;
  }

  private async hydrateCreatedResources(): Promise<void> {
    const resources: readonly (readonly [string, string])[] = [
      ['G1', 'label'], ['G6b', 'replyDraft'], ['D0', 'ztab-live-test'],
      ['D1a', 'A'], ['D1b', 'B'], ['D1c', 'f.txt'], ['D1d', 'g.txt'],
      ['D5a', 'ztab-live-test-doc.md'], ['D7a1', 'S'], ['D7a2', 'C'], ['D7a3', 'h.txt'],
    ];
    for (const [stepId, name] of resources) {
      if (this.state.resources[name] !== undefined) continue;
      const operationId = this.state.steps[stepId]?.operationId;
      if (operationId === undefined) continue;
      const record = await this.run(['op', 'show', operationId], operationGetOutputSchema);
      if (['executing', 'undoing', 'undo_failed'].includes(record.status)) throw new KitStop(4, `${stepId} outcome is still unknown. Inspect the bridge ledger before cleanup.`);
      if (record.status !== 'executed' && record.status !== 'undone') continue;
      const result = resultIdSchema.safeParse(record.result);
      if (!result.success) throw new KitStop(4, `Cannot recover the kit-created ${name} id from the bridge ledger`);
      this.state.resources[name] = result.data.id;
    }
    if (this.state.resources.message === undefined && this.state.steps.G2?.operationId !== undefined) {
      const record = await this.run(['op', 'show', this.state.steps.G2.operationId], operationGetOutputSchema);
      if (['executing', 'undoing', 'undo_failed'].includes(record.status)) throw new KitStop(4, 'The send outcome is unknown. Inspect the bridge ledger and Gmail before cleanup.');
      if (record.status === 'executed' || record.status === 'undone') {
        if (this.state.flags.draftOnly) {
          const draft = z.object({ id: z.string(), message: sendResultSchema }).safeParse(record.result);
          if (!draft.success) throw new KitStop(4, 'Cannot recover the kit draft ids from the bridge ledger');
          this.state.resources.draft = draft.data.id;
          this.state.resources.message = draft.data.message.id;
          this.state.resources.thread = draft.data.message.threadId;
        } else {
          const sent = sendResultSchema.safeParse(record.result);
          if (!sent.success) throw new KitStop(4, 'Cannot recover the kit message ids from the bridge ledger');
          this.state.resources.message = sent.data.id;
          this.state.resources.thread = sent.data.threadId;
        }
      }
    }
    await this.save();
  }

  private async gmailGet(id: string): Promise<z.output<typeof gmailMessageSchema>> {
    return this.readOperation('gmail.messages.get', { id }, gmailMessageSchema);
  }

  private async driveGet(fileId: string): Promise<z.output<typeof driveFileSchema>> {
    return this.readOperation('drive.files.get', { fileId }, driveFileSchema);
  }

  private async g8aExecuted(): Promise<boolean> {
    if (this.state.steps.G8a?.status === 'done') return true;
    const operationId = this.state.steps.G8a?.operationId;
    return operationId !== undefined && (await this.run(['op', 'show', operationId], operationGetOutputSchema)).status === 'executed';
  }

  private async checkRestored(id: string, before: unknown, after: unknown, kind: 'gmail' | 'drive'): Promise<void> {
    const restored = kind === 'gmail' ? gmailRestored(before, after) : driveRestored(before, after);
    if (!restored) {
      this.state.observations.restorationFailed = true;
      await this.save();
      throw new KitStop(2, `${id} restoration differs. Inspect the ${kind === 'gmail' ? 'message labels and thread' : 'file name, parents and trash state'} in Google and restore the saved snapshot manually.`);
    }
  }

  async gmail(): Promise<void> {
    if (this.state.steps.G8?.status === 'done') return;
    if (this.skipped('C1') || this.skipped('G1')) return;
    const connectionId = this.state.connections.gmail;
    const email = this.state.accountEmail;
    if (connectionId === undefined || email === undefined) throw new KitStop(3, 'Gmail connection is missing');
    await this.issue(gmailCreator(email), connectionId);
    const label = labelCreateResultSchema.safeParse(await this.writeOperation('G1', 'gmail.labels.create', { name: 'ztab-live-test' }, 'Create the ztab-live-test label?'));
    if (!label.success) throw new KitStop(4, 'Invalid label creation result');
    this.state.resources.label = label.data.id;
    await this.save();
    if (this.skipped('G2')) {
      await this.revoke('ztab-live-gmail-1');
      return;
    }
    const refreshed = (await this.run(['google', 'list'], connectionsListOutputSchema)).find((item) => item.id === connectionId);
    if (refreshed?.accountEmail !== email) throw new KitStop(3, 'Connected account changed');
    const subject = `[ztab-live-test] id stability ${this.state.runId}`;
    const body = 'This fixed test message was sent to the account owner by the zero-trust-ai-bridge live test kit.';
    const messageResult = await this.writeOperation(
      'G2', this.state.flags.draftOnly ? 'gmail.drafts.create' : 'gmail.messages.send',
      { to: [email], subject, body },
      this.state.flags.draftOnly ? 'Create an owner-addressed draft?' : 'Send the fixed message to your own account?',
      this.state.flags.draftOnly ? undefined : email,
    );
    if (this.state.flags.draftOnly) {
      const draft = z.object({ id: z.string(), message: sendResultSchema }).safeParse(messageResult);
      if (!draft.success) throw new KitStop(4, 'Invalid draft result');
      this.state.resources.draft = draft.data.id;
      this.state.resources.message = draft.data.message.id;
      this.state.resources.thread = draft.data.message.threadId;
    } else {
      const sent = sendResultSchema.safeParse(messageResult);
      if (!sent.success) throw new KitStop(4, 'Invalid send result');
      this.state.resources.message = sent.data.id;
      this.state.resources.thread = sent.data.threadId;
    }
    await this.save();
    await this.revoke('ztab-live-gmail-1');
    await this.issue(gmailWorker(email, this.resource('label'), [this.resource('message')], [this.resource('thread')]), connectionId);

    if (await this.begin('G3')) {
      const thread = await this.readOperation('gmail.threads.get', { id: this.resource('thread') }, z.object({ messages: gmailMessageSchema.array() }).loose());
      this.state.observations.gmailThreadMessages = thread.messages.map((item) => ({ id: item.id, threadId: item.threadId, labelIds: item.labelIds, historyId: item.historyId }));
      await this.done('G3', { count: thread.messages.length });
    }

    const messageId = this.resource('message');
    const labelId = this.resource('label');
    const recordedBefore = gmailMessageSchema.safeParse(this.state.observations.gmailG4Before);
    const before = recordedBefore.success ? recordedBefore.data : await this.gmailGet(messageId);
    if (!recordedBefore.success) {
      this.state.observations.gmailG4Before = before;
      await this.save();
    }
    let archived = before;
    const recordedG4 = z.object({ archived: gmailMessageSchema }).safeParse(this.state.observations.gmailG4);
    if (this.state.steps.G4?.status === 'done' && recordedG4.success) archived = recordedG4.data.archived;
    else if (!this.skipped('G4')) {
      await this.writeOperation('G4a', 'gmail.messages.modify', { id: messageId, addLabelIds: [labelId] }, 'Add the kit label to the kit message?');
      const labelled = await this.gmailGet(messageId);
      if (!labelled.labelIds.includes(labelId)) throw new KitStop(2, 'Kit label is missing after modify. Inspect the kit message manually.');
      const listed = await this.readOperation('gmail.messages.list', { labelIds: [labelId], includeSpamTrash: false }, z.object({ messages: z.object({ id: z.string() }).loose().array() }).loose());
      if (!listed.messages.some((item) => item.id === messageId)) throw new KitStop(2, 'G4 label search did not find the kit message. Inspect its labels in Gmail manually.');
      await this.writeOperation('G4b', 'gmail.messages.modify', { id: messageId, removeLabelIds: ['INBOX'] }, 'Archive the kit message?');
      archived = await this.gmailGet(messageId);
      this.state.observations.gmailG4 = { before, labelled, archived };
      await this.done('G4', { stable: before.id === labelled.id && before.id === archived.id, listed: true });
    } else {
      await this.undo('G4b');
      await this.undo('G4a');
      await this.checkRestored('G4', before, await this.gmailGet(messageId), 'gmail');
    }

    if (this.state.steps.G5?.status !== 'done' && !this.skipped('G5')) {
      await this.writeOperation('G5a', 'gmail.messages.trash', { id: messageId }, 'Trash the kit message temporarily?');
      const trashed = await this.gmailGet(messageId);
      await this.writeOperation('G5b', 'gmail.messages.untrash', { id: messageId }, 'Untrash the kit message?');
      const untrashed = await this.gmailGet(messageId);
      await this.undo('G5b');
      await this.undo('G5a');
      await this.checkRestored('G5', archived, await this.gmailGet(messageId), 'gmail');
      await this.writeOperation('G5c', 'gmail.threads.modify', { id: this.resource('thread'), addLabelIds: [labelId] }, 'Add the kit label to the kit thread?');
      await this.undo('G5c');
      await this.writeOperation('G5d', 'gmail.threads.modify', { id: this.resource('thread'), removeLabelIds: [labelId] }, 'Remove the kit label from the kit thread?');
      await this.undo('G5d');
      await this.checkRestored('G5 thread', archived, await this.gmailGet(messageId), 'gmail');
      this.state.observations.gmailG5 = { trashed, untrashed };
      await this.done('G5', { stable: trashed.id === messageId && untrashed.id === messageId, restored: true });
    } else if (this.skipped('G5')) {
      for (const id of ['G5d', 'G5c', 'G5b', 'G5a']) await this.undo(id);
      await this.checkRestored('G5', archived, await this.gmailGet(messageId), 'gmail');
    }

    if (this.state.steps.G6?.status !== 'done' && !this.skipped('G6')) {
      const readBefore = await this.gmailGet(messageId);
      const readAfter = await this.gmailGet(messageId);
      await this.writeOperation('G6a', 'gmail.messages.modify', { id: messageId, addLabelIds: [labelId] }, 'Repeat the existing label as a no-op?');
      const noopAfter = await this.gmailGet(messageId);
      await this.undo('G6a');
      const reply = await this.writeOperation('G6b', 'gmail.drafts.create', { to: [email], subject, body: 'Fixed reply draft.', threadId: this.resource('thread') }, 'Create a reply draft in the kit thread?');
      const replyDraft = resultIdSchema.safeParse(reply);
      if (!replyDraft.success) throw new KitStop(4, 'Invalid reply draft result');
      this.state.resources.replyDraft = replyDraft.data.id;
      await this.save();
      const draftAfter = await this.gmailGet(messageId);
      await this.undo('G6b');
      const undoAfter = await this.gmailGet(messageId);
      await this.done('G6', { readBumped: readBefore.historyId !== readAfter.historyId, noopBumped: readAfter.historyId !== noopAfter.historyId, draftBumped: noopAfter.historyId !== draftAfter.historyId, undoBumped: draftAfter.historyId !== undoAfter.historyId, restored: gmailRestored(readBefore, undoAfter) });
      this.state.observations.gmailHistory = { readBefore, readAfter, noopAfter, draftAfter };
      await this.save();
    } else if (this.skipped('G6')) {
      for (const id of ['G6b', 'G6a']) await this.undo(id);
    }

    await this.undo('G4b');
    await this.undo('G4a');
    if (!await this.g8aExecuted()) await this.checkRestored('G4', before, await this.gmailGet(messageId), 'gmail');
    if (await this.begin('G7')) {
      if (this.state.steps.G7B?.status === 'done') {
        await this.undo('G7B');
        const step = this.state.steps.G7B;
        this.state.steps.G7B = { ...step, status: 'pending', projectId: undefined, operationId: undefined, attempt: step.attempt + 1 };
        delete this.state.observations.gmailG7Before;
        delete this.state.observations.gmailG7After;
        await this.save();
      }
      const aId = await this.adhocProject('G7A', 'ztab-live-test stale A');
      await this.adhocPropose('G7A', aId, 'gmail.messages.modify', { id: messageId, addLabelIds: [labelId] });
      if ((await this.run(['project', 'show', aId], projectGetOutputSchema)).project.status === 'draft') await this.run(['project', 'submit', aId], projectSubmitOutputSchema, true);
      if (this.state.observations.gmailG7Before === undefined) {
        const previewA = await this.run(['project', 'preview', aId, '--all'], projectPreviewOutputSchema);
        this.deps.prompt.show(`Bridge preview for G7 A:\n${JSON.stringify(previewA.operations.map((item) => item.preview), null, 2)}`);
        if (!await confirm(this.deps.prompt, 'Execute separately approved project B to change the kit message before deciding A?')) throw new KitStop(1, 'Stopped before G7 B');
      }
      const savedBefore = gmailMessageSchema.safeParse(this.state.observations.gmailG7Before);
      const staleBefore = savedBefore.success ? savedBefore.data : await this.gmailGet(messageId);
      this.state.observations.gmailG7Before = staleBefore;
      await this.save();
      await this.writeOperation('G7B', 'gmail.messages.modify', { id: messageId, removeLabelIds: ['INBOX'] }, 'Remove INBOX from the kit message in project B?');
      const savedAfter = gmailMessageSchema.safeParse(this.state.observations.gmailG7After);
      const staleAfter = savedAfter.success ? savedAfter.data : await this.gmailGet(messageId);
      this.state.observations.gmailG7After = staleAfter;
      await this.save();
      if (!await confirm(this.deps.prompt, 'Approve project A separately to test stale-target refusal?')) throw new KitStop(1, 'Stopped before G7 A');
      const currentA = await this.run(['project', 'show', aId], projectGetOutputSchema);
      const decided = currentA.project.status === 'submitted'
        ? await this.run(['project', 'approve', aId, '--all', '--wait'], projectGetOutputSchema)
        : currentA;
      const outcome = decided.operations[0]?.error?.code ?? 'none';
      if (decided.operations.some((item) => item.status === 'executed')) await this.undo('G7A');
      await this.undo('G7B');
      await this.checkRestored('G7', staleBefore, await this.gmailGet(messageId), 'gmail');
      if (outcome !== 'stale_target' && outcome !== 'none') {
        if (decided.project.status === 'draft') await this.run(['project', 'cancel', aId], projectGetOutputSchema);
        if (decided.project.status === 'submitted') await this.rejectAdhoc(aId, decided.operations);
        const step = this.state.steps.G7A;
        if (step !== undefined) this.state.steps.G7A = { ...step, projectId: undefined, operationId: undefined, attempt: step.attempt + 1 };
        await this.save();
        throw new KitStop(4, 'G7 A could not be decided; rerun.');
      }
      if (outcome !== 'stale_target') throw new KitStop(2, 'G7 did not refuse the stale target. Inspect the kit message and project A manually.');
      await this.done('G7A', { status: outcome });
      await this.done('G7', { status: outcome, historyChanged: historyChanged(staleBefore, staleAfter) });
    }
    if (this.state.flags.draftOnly) await this.undo('G2');
    else await this.writeOperation('G8a', 'gmail.messages.trash', { id: messageId }, 'Trash the self-sent kit message for final cleanup?');
    await this.undo('G1');
    await this.revoke('ztab-live-gmail-2');
    await this.done('G8', { restored: true });
  }

  private async createdFile(stepId: string, name: string, parentId: string | undefined, mimeType: string, content?: string, convertTo?: string): Promise<string> {
    const result = await this.writeOperation(stepId, 'drive.files.create', {
      ...(parentId === undefined ? {} : { parentId }), name, mimeType,
      ...(content === undefined ? {} : { content }),
      ...(convertTo === undefined ? {} : { convertTo }),
    }, `Create kit file ${name}?`);
    const parsed = resultIdSchema.safeParse(result);
    if (!parsed.success) throw new KitStop(4, `Invalid create result for ${name}`);
    this.state.resources[name] = parsed.data.id;
    await this.save();
    return parsed.data.id;
  }

  async drive(): Promise<void> {
    if (this.state.steps.D5?.status === 'done' && (!this.state.flags.withDocReplace || this.state.steps.D6?.status === 'done') && (!this.state.flags.withSharing || this.state.steps.D7e?.status === 'done')) return;
    if (this.skipped('C2') || this.skipped('D0')) return;
    const connectionId = this.state.connections.drive;
    if (connectionId === undefined) throw new KitStop(3, 'Drive connection is missing');
    await this.issue(driveBootstrap(), connectionId);
    const workspace = await this.createdFile('D0', 'ztab-live-test', undefined, 'application/vnd.google-apps.folder');
    await this.revoke('ztab-live-drive-bootstrap');
    await this.issue(driveWorker(workspace, this.state.flags.withDocReplace), connectionId);
    if (this.skipped('D1')) return;
    const folderA = await this.createdFile('D1a', 'A', workspace, 'application/vnd.google-apps.folder');
    const folderB = await this.createdFile('D1b', 'B', workspace, 'application/vnd.google-apps.folder');
    const file = await this.createdFile('D1c', 'f.txt', folderA, 'text/plain', 'Fixed kit text, first revision.\n');
    const gFile = await this.createdFile('D1d', 'g.txt', folderA, 'text/plain', 'Fixed kit sibling text.\n');
    await this.done('D1', { count: 4 });
    const recordedD2 = driveFileSchema.safeParse(this.state.observations.driveD2Before);
    const before = recordedD2.success ? recordedD2.data : await this.driveGet(file);
    if (!recordedD2.success) {
      this.state.observations.driveD2Before = before;
      await this.save();
    }
    if (!this.skipped('D2')) {
      await this.writeOperation('D2a', 'drive.files.rename', { fileId: file, name: 'ztab-live-test-f-renamed.txt' }, 'Rename the kit text file?');
      const renamed = await this.driveGet(file);
      await this.writeOperation('D2b', 'drive.files.move', { fileId: file, newParentId: folderB }, 'Move the kit text file from A to B?');
      const moved = await this.driveGet(file);
      await this.writeOperation('D2c', 'drive.files.trash', { fileId: file }, 'Trash the kit text file temporarily?');
      const trashed = await this.driveGet(file);
      await this.writeOperation('D2d', 'drive.files.untrash', { fileId: file }, 'Untrash the kit text file?');
      const untrashed = await this.driveGet(file);
      for (const id of ['D2d', 'D2c', 'D2b', 'D2a']) await this.undo(id);
      await this.checkRestored('D2', before, await this.driveGet(file), 'drive');
      await this.done('D2', { stable: idStable([before, renamed, moved, trashed, untrashed]), restored: true });
    } else {
      for (const id of ['D2d', 'D2c', 'D2b', 'D2a']) await this.undo(id);
      await this.checkRestored('D2', before, await this.driveGet(file), 'drive');
    }
    if (!this.skipped('D3')) {
      const recordedD3 = driveFileSchema.safeParse(this.state.observations.driveD3Before);
      const siblingBefore = recordedD3.success ? recordedD3.data : await this.driveGet(gFile);
      if (!recordedD3.success) {
        this.state.observations.driveD3Before = siblingBefore;
        await this.save();
      }
      await this.writeOperation('D3a', 'drive.files.trash', { fileId: folderA }, 'Trash kit folder A temporarily?');
      const implicit = await this.driveGet(gFile);
      const probeProjectId = await this.adhocProject('D3probe', 'ztab-live-test implicit untrash');
      const existingProbe = await this.run(['project', 'show', probeProjectId], projectGetOutputSchema);
      const proposal = existingProbe.project.status === 'draft' && this.state.steps.D3probe?.operationId === undefined
        ? await this.deps.ztab.run(['op', 'propose', 'drive.files.untrash', '--project', probeProjectId, '--input', JSON.stringify({ fileId: gFile }), '--client-ref', `live-${this.state.runId}-D3-probe`], projectOperationProposeOutputSchema, tokenPath(this.deps.repoRoot))
        : { ok: this.state.steps.D3probe?.operationId !== undefined, value: undefined, error: undefined };
      if (proposal.value?.records[0]?.id !== undefined) {
        const step = this.state.steps.D3probe;
        if (step !== undefined) this.state.steps.D3probe = { ...step, operationId: proposal.value.records[0].id };
        await this.save();
      }
      const proposalReason = z.object({ reason: z.string() }).safeParse(proposal.error?.details);
      let refusal = typeof this.state.observations.D3ProbeRefusal === 'string'
        ? this.state.observations.D3ProbeRefusal
        : proposalReason.success ? proposalReason.data.reason : proposal.error?.code ?? 'none';
      if (proposal.ok && existingProbe.project.status !== 'rejected') {
        if (existingProbe.project.status === 'draft') await this.run(['project', 'submit', probeProjectId], projectSubmitOutputSchema, true);
        const preview = await this.deps.ztab.run(['--as-owner', 'project', 'preview', probeProjectId, '--all'], projectPreviewOutputSchema);
        const reason = z.object({ reason: z.string() }).safeParse(preview.error?.details);
        refusal = reason.success ? reason.data.reason : preview.error?.code ?? preview.value?.operations[0]?.error?.code ?? 'not refused';
        this.state.observations.D3ProbeRefusal = refusal;
        await this.save();
        await this.run(['project', 'reject', probeProjectId], projectGetOutputSchema);
      }
      await this.undo('D3a');
      await this.checkRestored('D3', siblingBefore, await this.driveGet(gFile), 'drive');
      await this.done('D3probe', { untrashRefusal: refusal });
      await this.done('D3', { status: implicit.trashed && implicit.explicitlyTrashed !== true ? 'implicit trash' : 'inconclusive', untrashRefusal: refusal });
    } else await this.undo('D3a');
    if (!this.skipped('D4')) {
      const recordedD4 = driveContentSchema.safeParse(this.state.observations.driveD4BeforeContent);
      const beforeContent = recordedD4.success ? recordedD4.data : await this.readOperation('drive.files.readContent', { fileId: file }, driveContentSchema);
      if (!recordedD4.success) {
        this.state.observations.driveD4BeforeContent = beforeContent;
        await this.save();
      }
      const updatedResult = pinnedRevisionSchema.safeParse(await this.writeOperation('D4a', 'drive.files.updateContent', { fileId: file, content: 'Fixed kit text, second revision.\n' }, 'Update the kit text file content?'));
      if (!updatedResult.success) throw new KitStop(4, 'Invalid pinned revision result');
      const recordedUpdated = driveFileSchema.safeParse(this.state.observations.driveD4Updated);
      const updated = recordedUpdated.success ? recordedUpdated.data : await this.driveGet(file);
      const recordedUpdatedContent = driveContentSchema.safeParse(this.state.observations.driveD4UpdatedContent);
      const updatedContent = recordedUpdatedContent.success ? recordedUpdatedContent.data : await this.readOperation('drive.files.readContent', { fileId: file }, driveContentSchema);
      this.state.observations.driveD4Updated = updated;
      this.state.observations.driveD4UpdatedContent = updatedContent;
      await this.save();
      await this.undo('D4a');
      const updateRecordId = this.state.steps.D4a?.operationId;
      if (updateRecordId === undefined) throw new KitStop(4, 'Missing D4 update record');
      const updateRecord = await this.run(['op', 'show', updateRecordId], operationGetOutputSchema);
      if (updateRecord.undoneByOperationId === null) throw new KitStop(4, 'Missing D4 undo record');
      const undoRecord = await this.run(['op', 'show', updateRecord.undoneByOperationId], operationGetOutputSchema);
      const undoPin = pinnedRevisionSchema.safeParse(undoRecord.result);
      if (!undoPin.success) throw new KitStop(4, 'Invalid D4 undo revision result');
      const restored = await this.driveGet(file);
      const restoredContent = await this.readOperation('drive.files.readContent', { fileId: file }, driveContentSchema);
      if (before.md5Checksum !== restored.md5Checksum || beforeContent.content !== restoredContent.content) throw new KitStop(2, 'D4 content differs after undo. Restore the original fixed kit text in Drive manually.');
      this.state.observations.driveRevision = { pinnedRevisionId: updatedResult.data.pinnedRevisionId, headRevisionId: updatedResult.data.headRevisionId, undoPinnedRevisionId: undoPin.data.pinnedRevisionId, newMd5: updatedResult.data.md5Checksum, updatedContent: updatedContent.content, restoredContent: restoredContent.content };
      await this.done('D4', { sameMd5: true, version: updated.version ?? 'unknown', readbackChanged: beforeContent.content !== updatedContent.content, undoPinned: undoPin.data.pinnedRevisionId === updatedResult.data.headRevisionId });
    } else await this.undo('D4a');
    if (!this.skipped('D5')) {
      await this.createdFile('D5a', 'ztab-live-test-doc.md', workspace, 'text/markdown', markdownSample, 'document');
      const doc = this.resource('ztab-live-test-doc.md');
      const markdown = await this.readOperation('drive.files.readContent', { fileId: doc, exportMimeType: 'text/markdown' }, driveContentSchema);
      const plain = await this.readOperation('drive.files.readContent', { fileId: doc, exportMimeType: 'text/plain' }, driveContentSchema);
      this.state.observations.docExports = { markdown: markdown.content, plain: plain.content };
      const sourceLines = normalizeMarkdown(markdownSample).split('\n');
      const exportedLines = normalizeMarkdown(markdown.content).split('\n');
      const difference = Array.from({ length: Math.max(sourceLines.length, exportedLines.length) }, (_, index) => ({ line: index + 1, source: sourceLines[index] ?? '', exported: exportedLines[index] ?? '' })).filter((line) => line.source !== line.exported);
      this.state.observations.docDiff = difference;
      await this.done('D5', { mimeType: (await this.driveGet(doc)).mimeType ?? 'unknown', normalizedMatch: difference.length === 0, normalizedDifferenceCount: difference.length });
      if (this.state.flags.withDocReplace) await this.docReplace(doc);
    } else {
      for (const id of [...(this.state.flags.withDocReplace ? ['D6'] : []), ...(this.state.flags.withDriveFile ? ['F1-F4'] : [])]) {
        if (this.state.steps[id]?.status !== 'done') this.state = transition(this.state, id, 'skipped', this.deps.now());
      }
      await this.save();
    }
    if (this.state.flags.withSharing) await this.sharing(workspace);
  }

  private async docReplace(doc: string): Promise<void> {
    if (this.skipped('D6')) return;
    const before = await this.driveGet(doc);
    await this.writeOperation('D6', 'drive.files.replaceDocContent', {
      fileId: doc, sourceMimeType: 'text/markdown', content: '# Kit replacement\n\nFixed replacement text.\n',
    }, 'Replace the kit Doc content irreversibly?', 'REPLACE');
    const after = await this.driveGet(doc);
    const exported = await this.readOperation('drive.files.readContent', { fileId: doc, exportMimeType: 'text/markdown' }, driveContentSchema);
    await this.done('D6', { version: after.version ?? 'unknown', modifiedTime: after.modifiedTime ?? 'unknown', normalizedMatch: normalizeMarkdown(exported.content) === normalizeMarkdown('# Kit replacement\n\nFixed replacement text.\n') });
    this.state.observations.docReplace = { before, after };
    await this.save();
  }

  private async waitForShared(fileId: string, expected: boolean): Promise<void> {
    for (let attempt = 0; attempt < 12; attempt += 1) {
      const file = await this.driveGet(fileId);
      if (file.shared === expected) return;
      await new Promise<void>((resolve) => { setTimeout(resolve, 2000); });
    }
    if (!await confirm(this.deps.prompt, `Still waiting for shared=${String(expected)}. Continue polling?`)) {
      throw new KitStop(1, 'Stopped while waiting for Drive sharing to change');
    }
    await this.waitForShared(fileId, expected);
  }

  private async sharing(workspace: string): Promise<void> {
    if (this.skipped('D7a')) return;
    const folderS = await this.createdFile('D7a1', 'S', workspace, 'application/vnd.google-apps.folder');
    const folderC = await this.createdFile('D7a2', 'C', folderS, 'application/vnd.google-apps.folder');
    const hFile = await this.createdFile('D7a3', 'h.txt', folderC, 'text/plain', 'Fixed kit sharing test.\n');
    if (!await confirm(this.deps.prompt, 'Share only folder S as Viewer in the Drive UI, then continue?')) throw new KitStop(1, 'Stopped before sharing');
    await this.waitForShared(folderS, true);
    await this.done('D7a', { shared: true });
    const observed = await Promise.all([folderS, folderC, hFile].map(async (id) => (await this.driveGet(id)).shared ?? null));
    this.state.observations.sharing = observed;
    if (!this.skipped('D7b')) await this.done('D7b', { shared: sharingInherited(observed) });
    await this.revoke('ztab-live-drive-1');
    const connectionId = this.state.connections.drive;
    if (connectionId === undefined) throw new KitStop(4, 'Drive connection missing');
    if (!this.skipped('D7c')) {
      const approvalSpec: CredentialSpec = {
        name: 'ztab-live-sharing-approval', mode: 'approval', operations: ['drive.files.create'],
        constraints: [
          `drive.files.create:parentId!:within=${folderC}`,
          'drive.files.create:name=ztab-live-test-c4.txt',
          'drive.files.create:mimeType=text/plain',
        ],
      };
      await this.issue(approvalSpec, connectionId);
      const projectId = await this.adhocProject('D7c', 'ztab-live-test shared preview');
      await this.adhocPropose('D7c', projectId, 'drive.files.create', { parentId: folderC, name: 'ztab-live-test-c4.txt', mimeType: 'text/plain', content: 'Fixed kit sharing preview.\n' });
      const current = await this.run(['project', 'show', projectId], projectGetOutputSchema);
      if (current.project.status === 'draft') await this.run(['project', 'submit', projectId], projectSubmitOutputSchema, true);
      if (current.project.status === 'draft' || current.project.status === 'submitted') {
        const preview = await this.run(['project', 'preview', projectId, '--all'], projectPreviewOutputSchema);
        this.deps.prompt.show(`Bridge preview for D7c:\n${JSON.stringify(preview.operations.map((item) => item.preview), null, 2)}`);
        this.state.observations.sharingPreview = { warning: JSON.stringify(preview.operations[0]?.preview).includes('visible') };
        await this.save();
        const toReject = await this.run(['project', 'show', projectId], projectGetOutputSchema);
        if (toReject.project.status === 'submitted') await this.rejectAdhoc(projectId, toReject.operations);
      }
      await this.revoke('ztab-live-sharing-approval');
      await this.done('D7c', { status: 'rejected after preview' });
    } else await this.revoke('ztab-live-sharing-approval');
    if (!this.skipped('D7d')) {
      await this.issue(sharedAuto(folderC), connectionId);
      if (!await confirm(this.deps.prompt, 'Probe whether auto create under shared C is refused?')) throw new KitStop(1, 'Stopped before shared auto probe');
      const autoProjectId = await this.adhocProject('D7d', 'ztab-live-test shared auto');
      const existingAuto = await this.run(['project', 'show', autoProjectId], projectGetOutputSchema);
      const proposed = existingAuto.project.status === 'draft' && this.state.steps.D7d?.operationId === undefined
        ? await this.deps.ztab.run(['op', 'propose', 'drive.files.create', '--project', autoProjectId, '--input', JSON.stringify({ parentId: folderC, name: 'ztab-live-test-c4.txt', mimeType: 'text/plain', content: 'Fixed kit sharing auto probe.\n' }), '--client-ref', `live-${this.state.runId}-D7d`], projectOperationProposeOutputSchema, tokenPath(this.deps.repoRoot))
        : { ok: this.state.steps.D7d?.operationId !== undefined, value: undefined, error: undefined };
      if (proposed.value?.records[0]?.id !== undefined) {
        const step = this.state.steps.D7d;
        if (step !== undefined) this.state.steps.D7d = { ...step, operationId: proposed.value.records[0].id };
        await this.save();
      }
      if (proposed.ok) {
        const submitted = existingAuto.project.status === 'draft'
          ? await this.deps.ztab.run(['project', 'submit', autoProjectId, '--wait'], projectGetOutputSchema, tokenPath(this.deps.repoRoot))
          : { ok: true, value: existingAuto, error: undefined };
        if (!submitted.ok) this.state.observations.sharingAuto = submitted.error?.code ?? 'unknown';
        else if (submitted.value?.project.status === 'executed') {
          const created = resultIdSchema.safeParse(submitted.value.operations[0]?.result);
          if (!created.success) throw new KitStop(4, 'Cannot recover the shared auto probe file id');
          if (!this.state.dummyIds.includes(created.data.id)) this.state.dummyIds.push(created.data.id);
          await this.save();
          await this.undo('D7d');
          await this.issue(driveWorker(workspace, this.state.flags.withDocReplace), connectionId);
          if (!(await this.driveGet(created.data.id)).trashed) throw new KitStop(2, 'Shared auto dummy remains untrashed. Trash it in Drive.');
          this.state.observations.sharingAuto = 'unexpectedly allowed';
        } else this.state.observations.sharingAuto = submitted.value?.operations[0]?.error?.code ?? submitted.value?.project.status ?? 'unknown';
      } else this.state.observations.sharingAuto = proposed.error?.code ?? 'unknown';
      await this.revoke('ztab-live-sharing-auto');
      await this.done('D7d', { status: typeof this.state.observations.sharingAuto === 'string' ? this.state.observations.sharingAuto : 'unknown' });
    } else await this.revoke('ztab-live-sharing-auto');
    await this.issue(driveWorker(workspace, this.state.flags.withDocReplace), connectionId);
    const unshareStartedAt = Date.parse(this.deps.now());
    if (!await confirm(this.deps.prompt, 'Remove sharing from S in the Drive UI, then continue?')) throw new KitStop(1, 'Stopped before unsharing');
    for (const id of [folderS, folderC, hFile]) await this.waitForShared(id, false);
    await this.done('D7e', { shared: false, durationSeconds: Math.max(0, (Date.parse(this.deps.now()) - unshareStartedAt) / 1000) });
  }

  async driveFile(): Promise<void> {
    if (!this.state.flags.withDriveFile || !await this.begin('F1-F4')) return;
    const env = this.deps.env ?? process.env;
    const clientId = env.GOOGLE_CLIENT_ID;
    const clientSecret = env.GOOGLE_CLIENT_SECRET;
    if (clientId === undefined || clientSecret === undefined) throw new KitStop(3, 'drive.file requires GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET on this machine');
    const own = (await this.deps.prompt.answer('Optional id of your own file dropped into the workspace (blank to skip): ')).trim();
    const result = await observeDriveFile({
      clientId, clientSecret,
      workspaceId: this.resource('ztab-live-test'),
      fileId: this.resource('f.txt'),
      bridgeDocId: this.resource('ztab-live-test-doc.md'),
      ...(own === '' ? {} : { ownFileId: own }),
      prompt: this.deps.prompt,
    });
    if (result.workspaceVisible && result.createdDocId === null) {
      this.state.observations.driveFile = result;
      await this.save();
      throw new KitStop(1, 'Stopped before drive.file Doc and Sheet creation');
    }
    if (result.createdDocId !== null) this.state.resources.driveFileDoc = result.createdDocId;
    if (result.createdSheetId !== null) this.state.resources.driveFileSheet = result.createdSheetId;
    if (own !== '') {
      if (!await confirm(this.deps.prompt, 'Move your own file out of the kit workspace in Drive, then continue?')) throw new KitStop(1, 'Stopped before owner file removal');
      const listed = await this.readOperation('drive.files.list', { parentId: this.resource('ztab-live-test'), includeTrashed: false }, z.object({ files: z.object({ id: z.string() }).loose().array() }).loose());
      if (listed.files.some((item) => item.id === own)) throw new KitStop(2, 'Your own file remains in the kit workspace. Move it out in Drive before teardown.');
    }
    this.state.observations.driveFile = result;
    await this.done('F1-F4', { visible: result.workspaceVisible });
  }

  async expiry(): Promise<void> {
    if (this.skipped('E1')) return;
    const gmailId = this.state.connections.gmail;
    const driveId = this.state.connections.drive;
    if (gmailId === undefined || driveId === undefined) throw new KitStop(3, 'Expiry watch needs both connections');
    const at = this.deps.now();
    const observations = [];
    for (const [operation, connection] of [['gmail.labels.list', gmailId], ['drive.files.list', driveId]]) {
      if (operation === undefined || connection === undefined) continue;
      const result = await this.deps.ztab.run(['google', 'probe', '--operation', operation, '--connection', connection], connectionProbeOutputSchema);
      observations.push({ operation, outcome: result.ok ? result.value?.outcome : result.error?.code ?? 'unknown' });
    }
    const connections = await this.run(['google', 'list'], connectionsListOutputSchema);
    const doctor = await this.run(['doctor'], doctorOutputSchema);
    const ageHours = this.state.testingSince === undefined ? null : (Date.parse(at) - Date.parse(this.state.testingSince)) / 3_600_000;
    const previous = z.unknown().array().safeParse(this.state.observations.expiry);
    this.state.observations.expiry = [...(previous.success ? previous.data : []), {
      at, ageHours, observations,
      connectionStatus: connections.map((item) => ({ label: item.label, status: item.status })),
      doctorRefreshCheck: doctor.checks.find((item) => item.id === 'refresh_token.age')?.status ?? 'missing',
    }];
    await this.done('E1', { ageHours: ageHours ?? 0 });
  }

  async revocation(): Promise<void> {
    if (!this.state.flags.withRevocation || !await this.begin('R1')) return;
    if (!await confirm(this.deps.prompt, 'A throwaway Gmail disconnect may revoke sibling grants. Continue?')) throw new KitStop(1, 'Stopped before revocation test');
    const third = requireZtab(await this.deps.ztab.run(['google', 'connect', '--label', 'ztab-live-revoke'], connectionCompleteOutputSchema, undefined, (line) => { this.deps.prompt.show(line.trimEnd()); }));
    await this.run(['google', 'disconnect', third.connection.id], z.unknown());
    const outcomes = [];
    let reconnected = 0;
    for (const [operation, connection] of [['gmail.labels.list', this.state.connections.gmail], ['drive.files.list', this.state.connections.drive]]) {
      if (operation === undefined || connection === undefined) continue;
      const result = await this.deps.ztab.run(['google', 'probe', '--operation', operation, '--connection', connection], connectionProbeOutputSchema);
      outcomes.push({ operation, outcome: result.ok ? result.value?.outcome : result.error?.code ?? 'unknown' });
      if (!result.ok && result.error?.code === 'reauth_required') {
        if (!await confirm(this.deps.prompt, `Reconnect ${operation} survivor now?`)) throw new KitStop(1, 'Stopped before survivor reconnection');
        requireZtab(await this.deps.ztab.run(['google', 'reconnect', connection], connectionCompleteOutputSchema, undefined, (line) => { this.deps.prompt.show(line.trimEnd()); }));
        reconnected += 1;
      }
    }
    this.state.observations.revocation = outcomes;
    await this.done('R1', { status: outcomes.some((item) => item.outcome === 'reauth_required') ? 'coupled' : outcomes.every((item) => item.outcome === 'granted') ? 'survived' : 'inconclusive', reconnected });
  }

  async teardown(): Promise<void> {
    if (!await this.begin('T1')) return;
    await this.hydrateCreatedResources();
    for (const id of ['G7A', 'D3probe', 'D7c', 'D7d']) await this.cleanupAdhoc(id);
    for (const id of ['G7B', 'G6b', 'G6a', 'G5d', 'G5c', 'G5b', 'G5a', 'G4b', 'G4a']) await this.undo(id);
    const gmailBefore = gmailMessageSchema.safeParse(this.state.observations.gmailG4Before);
    const gmailMessageId = this.state.resources.message;
    if (this.state.steps.G8?.status !== 'done' && !await this.g8aExecuted() && gmailBefore.success && gmailMessageId !== undefined) {
      const gmailConnectionId = this.state.connections.gmail;
      const email = this.state.accountEmail;
      const labelId = this.state.resources.label;
      const threadId = this.state.resources.thread;
      if (gmailConnectionId === undefined || email === undefined || labelId === undefined || threadId === undefined) throw new KitStop(3, 'Gmail cleanup needs its saved connection and kit ids');
      await this.issue(gmailWorker(email, labelId, [gmailMessageId], [threadId]), gmailConnectionId);
      await this.checkRestored('Gmail teardown', gmailBefore.data, await this.gmailGet(gmailMessageId), 'gmail');
    }
    if (this.state.steps.G8?.status !== 'done') {
      const messageId = this.state.resources.message;
      if (messageId !== undefined) {
        if (this.state.flags.draftOnly) await this.undo('G2');
        else if (this.state.steps.G8a?.status !== 'done') {
          const gmailId = this.state.connections.gmail;
          const email = this.state.accountEmail;
          const labelId = this.state.resources.label;
          const threadId = this.state.resources.thread;
          if (gmailId === undefined || email === undefined || labelId === undefined || threadId === undefined) throw new KitStop(3, 'Gmail cleanup needs its saved connection and kit ids');
          for (const name of Object.keys(this.state.credentials)) await this.revoke(name);
          await this.issue(gmailWorker(email, labelId, [messageId], [threadId]), gmailId);
          await this.writeOperation('G8a', 'gmail.messages.trash', { id: messageId }, 'Trash the self-sent kit message for final cleanup?');
        }
      }
      await this.undo('G1');
      await this.revoke('ztab-live-gmail-2');
      await this.done('G8', { restored: true });
    }
    for (const id of ['D4a', 'D3a', 'D2d', 'D2c', 'D2b', 'D2a']) await this.undo(id);
    for (const name of Object.keys(this.state.credentials)) await this.revoke(name);
    const sharedFolder = this.state.resources.S;
    const workspaceId = this.state.resources['ztab-live-test'];
    const driveConnectionId = this.state.connections.drive;
    const workspaceRecordId = this.state.steps.D0?.operationId;
    const workspaceStatus = workspaceRecordId === undefined ? null : (await this.run(['op', 'show', workspaceRecordId], operationGetOutputSchema)).status;
    if (sharedFolder !== undefined && workspaceId !== undefined && driveConnectionId !== undefined && workspaceStatus === 'executed') {
      await this.issue(driveWorker(workspaceId, this.state.flags.withDocReplace), driveConnectionId);
      if ((await this.driveGet(sharedFolder)).shared === true) {
        if (!await confirm(this.deps.prompt, 'Remove sharing from kit folder S in Drive before teardown?')) throw new KitStop(1, 'Stopped before kit folder unsharing');
      }
      for (const name of ['S', 'C', 'h.txt']) {
        const id = this.state.resources[name];
        if (id !== undefined) await this.waitForShared(id, false);
      }
      await this.revoke('ztab-live-drive-1');
    }
    if (!this.state.flags.keepWorkspace && workspaceStatus === 'executed') {
      if (!await confirm(this.deps.prompt, 'Trash the kit workspace through its creation undo?')) throw new KitStop(1, 'Stopped before workspace trash');
      try {
        await this.undo('D0');
      } catch (error) {
        const record = workspaceRecordId === undefined ? null : await this.run(['op', 'show', workspaceRecordId], operationGetOutputSchema);
        const guard = z.object({ details: z.object({ guard: z.string() }) }).safeParse(record?.error?.details);
        if (!(error instanceof KitStop) || record?.status !== 'undo_failed' || !guard.success || !['version', 'modifiedTime'].includes(guard.data.details.guard)) throw error;
        if (driveConnectionId === undefined || workspaceId === undefined) throw error;
        await this.issue(driveWorkspaceTrash(workspaceId), driveConnectionId);
        await this.writeOperation('T1workspace', 'drive.files.trash', { fileId: workspaceId }, 'Creation undo was guarded. Trash ztab-live-test through an approved write?');
      }
      const workspace = this.state.resources['ztab-live-test'];
      const driveId = this.state.connections.drive;
      if (driveId !== undefined && workspace !== undefined) {
        await this.issue(driveWorker(workspace, this.state.flags.withDocReplace), driveId);
        const file = await this.driveGet(workspace);
        if (!file.trashed) throw new KitStop(2, 'Workspace is not trashed. Inspect ztab-live-test in Drive and trash it manually.');
        await this.revoke('ztab-live-drive-1');
      }
    }
    await unlink(tokenPath(this.deps.repoRoot)).catch(() => {});
    const events: unknown[] = [];
    let cursor: number | null = null;
    do {
      const listed: z.output<typeof auditListOutputSchema> = await this.run(['audit', 'list', '--since', this.state.startedAt, '--limit', '500', ...(cursor === null ? [] : ['--cursor', String(cursor)])], auditListOutputSchema);
      events.push(...listed.events);
      cursor = listed.nextCursor;
    } while (cursor !== null);
    const violations = auditContainment(events, new Set([...Object.values(this.state.resources), ...this.state.dummyIds]), new Set(Object.values(this.state.connections)));
    if (violations.length > 0) {
      this.state.observations.auditContainmentFailed = true;
      await this.save();
      throw new KitStop(2, `Audit containment failed: ${violations.join('; ')}`);
    }
    await this.run(['audit', 'verify'], auditVerifyOutputSchema);
    await this.done('T1', { status: 'verified' });
  }

  async execute(): Promise<void> {
    if (this.state.steps.T1?.status === 'done') {
      await this.revocation();
      return;
    }
    await this.preflight();
    await this.connect();
    await this.probes();
    await this.gmail();
    await this.drive();
    await this.driveFile();
    await this.teardown();
    await this.revocation();
  }
}
