import { z } from 'zod';

import { redactDiagnostic } from '../redact-diagnostic.js';
import type { LiveState } from './state.js';
import { expiryBracket, historyChanged, idStable, sharingInherited } from './verdicts.js';

const questions = [
  ['Q1', 'Scope per operation', 'P1', 'v1 OQ6; OA-3; OA-4'],
  ['Q2', 'Gmail id stability', 'G5', 'v1 OQ3; OA-8'],
  ['Q3', 'Gmail historyId and staleness', 'G7', 'v1 OQ5; v2 OQ4'],
  ['Q4', 'Drive id stability and implicit trash', 'D3', 'OA-8'],
  ['Q5', 'Markdown conversion and export', 'D5', 'OA-5'],
  ['Q6', 'Pinned revision undo', 'D4', 'OA-6'],
  ['Q7', 'Doc content replacement', 'D6', 'OA-4; US-051'],
  ['Q8', 'Sharing inheritance', 'D7e', 'owner decision #3'],
  ['Q9', 'drive.file semantics', 'F1-F4', 'v1 OQ2; v2 OQ12'],
  ['Q10', 'Testing refresh-token expiry', 'E1', 'v1 OQ1; OA-2'],
  ['Q11', 'Revocation coupling', 'R1', 'v2 OQ9; OA-7'],
  ['Q12', 'Consent-screen behaviour', 'C2', 'OA-9'],
] as const;

const safeEvidenceKeys = new Set([
  'outcome', 'status', 'httpStatus', 'errorCode', 'at', 'count', 'stable', 'restored',
  'shared', 'mimeType', 'version', 'modifiedTime', 'sameMd5', 'historyChanged',
  'visible', 'doctorRefreshCheck', 'connectionStatus', 'ageHours', 'durationSeconds',
  'listed', 'readbackChanged', 'normalizedMatch', 'normalizedDifferenceCount', 'undoPinned',
  'untrashRefusal', 'readBumped', 'noopBumped', 'draftBumped', 'undoBumped', 'reconnected',
]);
const consentSchema = z.object({ interstitial: z.string(), descriptions: z.string(), restricted: z.string() });
const expirySchema = z.object({ at: z.iso.datetime(), observations: z.object({ outcome: z.string().optional() }).loose().array() }).loose().array();
const probeSchema = z.object({ operationId: z.string().regex(/^(gmail|drive)\.[A-Za-z.]+$/u), outcome: z.enum(['granted', 'scope_missing', 'inconclusive']), status: z.number().int().nullable(), errorCode: z.string().nullable() }).loose().array();
const yesNo = (value: string): string => {
  const normalized = value.trim().toLowerCase();
  if (normalized === 'yes' || normalized === 'y' || normalized.startsWith('yes ')) return 'yes';
  if (normalized === 'no' || normalized === 'n' || normalized.startsWith('no ')) return 'no';
  return 'unclear';
};

const safeValue = (value: unknown): string | null => {
  if (typeof value === 'boolean' || typeof value === 'number') return String(value);
  if (typeof value !== 'string' || value.length > 120) return null;
  if (value.includes('@') || /ztabo?_[A-Za-z0-9_-]+|ztabs_[A-Za-z0-9_-]+/u.test(value)) return null;
  if (!/^[A-Za-z0-9 _.:/+-]+$/u.test(value)) return null;
  return value;
};

const statusFor = (state: LiveState, stepId: string): string => {
  if (stepId === 'C2') {
    if (state.steps.C2?.status !== 'done') return 'not answered';
    return state.observations['consent-gmail'] !== undefined && state.observations['consent-drive'] !== undefined ? 'answered' : 'partial';
  }
  const status = state.steps[stepId]?.status;
  if (status === 'done') return 'answered';
  if (status === 'failed') return 'failed';
  if (status === 'skipped') return 'not answered';
  if (status === 'in_progress') return 'partial';
  return 'not answered';
};

export const renderReport = (state: LiveState): string => {
  const lines = [
    '# Live-account test results', '',
    `Started: ${state.startedAt}`, 'Kit schema: 1',
    `Bridge version: ${safeValue(state.bridgeVersion) ?? 'unknown'}`,
    `Bridge sha: ${safeValue(state.bridgeSha) ?? 'unknown'}`,
    `Publishing status: ${state.publishingStatus ?? 'unknown'}`,
    `Flags: ${Object.entries(state.flags).filter(([, enabled]) => enabled).map(([name]) => name).join(', ') || 'default'}`,
    '',
  ];
  for (const [number, title, stepId, feeds] of questions) {
    lines.push(`## ${number}: ${title}`, '', `Status: ${statusFor(state, stepId)}`, '', '| Step | Field | Observation |', '|---|---|---|');
    let rows = 0;
    for (const [id, step] of Object.entries(state.steps)) {
      if (!id.startsWith(stepId.slice(0, 1))) continue;
      for (const [key, value] of Object.entries(step.observations)) {
        if (!safeEvidenceKeys.has(key)) continue;
        const safe = safeValue(value);
        if (safe === null) continue;
        lines.push(`| ${id} | ${key} | ${safe} |`);
        rows += 1;
      }
    }
    if (number === 'Q12') {
      for (const provider of ['gmail', 'drive']) {
        const consent = consentSchema.safeParse(state.observations[`consent-${provider}`]);
        if (!consent.success) continue;
        lines.push(`| ${provider} | unverified interstitial | ${yesNo(consent.data.interstitial)} |`);
        lines.push(`| ${provider} | restricted wording | ${yesNo(consent.data.restricted)} |`);
        for (const scope of ['gmail', 'drive', 'readonly', 'file']) {
          lines.push(`| ${provider} | ${scope} wording | ${consent.data.descriptions.toLowerCase().includes(scope) ? 'seen' : 'not reported'} |`);
        }
        rows += 6;
      }
    }
    if (number === 'Q1') {
      const probes = probeSchema.safeParse(state.observations.probes);
      if (probes.success) {
        for (const probe of probes.data) {
          lines.push(`| ${probe.operationId} | outcome | ${probe.outcome} (${probe.status === null ? '—' : String(probe.status)}) |`);
          rows += 1;
        }
      }
      for (const operation of ['gmail.drafts.create', 'gmail.labels.create', 'drive.files.create', 'drive.files.copy']) {
        const response = state.observations[`probe-${operation}`];
        if (typeof response !== 'string') continue;
        lines.push(`| ${operation} | side effect seen | ${yesNo(response)} |`);
        rows += 1;
      }
    }
    if (number === 'Q10') {
      if (state.publishingStatus === 'production') {
        lines.push('| E1 | applicability | not applicable in production |');
        rows += 1;
      } else {
        const expiry = expirySchema.safeParse(state.observations.expiry);
        if (expiry.success) {
          const bracket = expiryBracket(expiry.data.map((item) => ({ at: item.at, expired: item.observations.some((probe) => probe.outcome === 'reauth_required') })));
          if (bracket !== null) {
            lines.push(`| E1 | last live probe | ${bracket.after} |`, `| E1 | first expired probe | ${bracket.by} |`);
            rows += 2;
          }
        }
      }
    }
    if (number === 'Q2') {
      const snapshots = z.object({ before: z.unknown(), labelled: z.unknown(), archived: z.unknown() }).safeParse(state.observations.gmailG4);
      if (snapshots.success) {
        lines.push(`| G4 | id stability | ${idStable([snapshots.data.before, snapshots.data.labelled, snapshots.data.archived])} |`);
        rows += 1;
      }
    }
    if (number === 'Q3') {
      const snapshots = z.object({ readBefore: z.unknown(), readAfter: z.unknown(), noopAfter: z.unknown(), draftAfter: z.unknown() }).safeParse(state.observations.gmailHistory);
      if (snapshots.success) {
        lines.push(`| G6 | read history changed | ${historyChanged(snapshots.data.readBefore, snapshots.data.readAfter)} |`);
        lines.push(`| G6 | draft history changed | ${historyChanged(snapshots.data.noopAfter, snapshots.data.draftAfter)} |`);
        rows += 2;
      }
    }
    if (number === 'Q8') {
      const shared = z.union([z.boolean(), z.null()]).array().safeParse(state.observations.sharing);
      if (shared.success) {
        lines.push(`| D7b | sharing inherited | ${sharingInherited(shared.data)} |`);
        rows += 1;
      }
    }
    if (rows === 0) lines.push('| — | — | No observation yet |');
    lines.push('', `Feeds into: ${feeds}`, '');
  }
  lines.push('## Restoration checks', '', state.observations.restorationFailed === true ? 'Failed. Manual remedy required.' : 'No failure recorded.', '');
  lines.push('## Audit containment', '', state.observations.auditContainmentFailed === true ? 'Failed. Out-of-set write or foreign connection.' : 'No failure recorded.', '');
  return `${redactDiagnostic(lines.join('\n'))}\n`;
};
