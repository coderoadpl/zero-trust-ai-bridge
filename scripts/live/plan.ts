import { z } from 'zod';

export const flagsSchema = z.object({
  withDocReplace: z.boolean().default(false),
  withSharing: z.boolean().default(false),
  withDriveFile: z.boolean().default(false),
  withRevocation: z.boolean().default(false),
  keepWorkspace: z.boolean().default(false),
  draftOnly: z.boolean().default(false),
}).strict();

export type Flags = z.output<typeof flagsSchema>;

export interface Step {
  id: string;
  phase: string;
  command: string;
  effect: string;
  compensation: string;
}

const step = (id: string, phase: string, command: string, effect: string, compensation: string): Step => ({
  id, phase, command, effect, compensation,
});

export const plan = (flags: Flags): Step[] => [
  step('P0', 'preflight', 'ztab health; ztab doctor; ztab ops catalog; ztab backup create', 'Backup the bridge ledger', 'Keep backup manifest'),
  step('C1', 'connect', 'ztab google connect --label ztab-live-gmail', 'Grant Gmail consent if needed', 'Keep connection for expiry watch'),
  step('C2', 'connect', 'ztab google connect --label ztab-live-drive --provider drive', 'Grant Drive consent if needed', 'Keep connection for expiry watch'),
  step('P1', 'probes', 'ztab google probe --operation <catalog id> --connection <id>', 'Probe every catalog operation', 'Verify unexpected probe side effects manually'),
  step('G1', 'gmail', 'ztab op propose gmail.labels.create; ztab project submit/preview/approve', 'Create ztab-live-test label', 'ztab op undo'),
  step('G2', 'gmail', `ztab op propose gmail.${flags.draftOnly ? 'drafts.create' : 'messages.send'}; ztab project submit/preview/approve`, flags.draftOnly ? 'Create owner-addressed draft' : 'Send fixed message to owner address', flags.draftOnly ? 'ztab op undo' : 'Trash kit message'),
  step('G3', 'gmail', 'ztab read gmail.threads.get', 'Read self-send shape', 'None'),
  step('G4', 'gmail', 'ztab op propose gmail.messages.modify; ztab project submit/preview/approve', 'Label and archive kit message', 'ztab op undo in reverse order'),
  step('G5', 'gmail', 'ztab op propose gmail.messages.trash/untrash and gmail.threads.modify', 'Observe trash and thread effects', 'ztab op undo in reverse order'),
  step('G6', 'gmail', 'ztab read gmail.messages.get; ztab op propose gmail.messages.modify and gmail.drafts.create', 'Measure historyId on read, no-op and reply draft', 'ztab op undo'),
  step('G7', 'gmail', 'ztab project preview A; approve B; approve A', 'Measure stale-target refusal', 'ztab op undo A if executed, then B'),
  step('G8', 'gmail', 'ztab op undo; ztab cred revoke', 'Trash kit message and remove label', 'None'),
  step('D0', 'drive', 'ztab op propose drive.files.create without parentId', 'Create ztab-live-test workspace', 'Trash workspace at teardown'),
  step('D1', 'drive', 'ztab op propose drive.files.create', 'Create A, B, f.txt and g.txt', 'Workspace trash'),
  step('D2', 'drive', 'ztab op propose drive.files.rename/move/trash/untrash', 'Observe file id stability', 'ztab op undo in reverse order'),
  step('D3', 'drive', 'ztab op propose drive.files.trash on A', 'Observe implicit trash of g.txt', 'ztab op undo'),
  step('D4', 'drive', 'ztab op propose drive.files.updateContent', 'Observe pinned revision and readback', 'ztab op undo'),
  step('D5', 'drive', 'ztab op propose drive.files.create convertTo document; ztab read drive.files.readContent', 'Observe markdown conversion/export', 'Workspace trash'),
  ...(flags.withDocReplace ? [step('D6', 'drive', 'ztab op propose drive.files.replaceDocContent', 'Replace kit Doc after typed confirmation', 'Workspace trash')] : []),
  ...(flags.withSharing ? [
    step('D7a', 'sharing', 'ztab op propose drive.files.create; owner Drive UI share', 'Share only S', 'Owner removes share'),
    step('D7b', 'sharing', 'ztab read drive.files.get', 'Observe inherited shared values', 'None'),
    step('D7c', 'sharing', 'ztab cred create; ztab project preview/reject', 'Observe warning below shared folder', 'Reject project'),
    step('D7d', 'sharing', 'ztab cred create --mode auto; ztab op propose', 'Observe shared destination refusal', 'ztab op undo if executed'),
    step('D7e', 'sharing', 'owner Drive UI unshare; ztab read drive.files.get', 'Remove sharing and verify', 'None'),
  ] : []),
  ...(flags.withDriveFile ? [step('F1-F4', 'drive.file', 'local PKCE consent; Google Drive/Docs/Sheets REST calls', 'Observe drive.file scope', 'Workspace trash')] : []),
  step('T1', 'teardown', 'ztab op undo; ztab cred revoke; ztab audit list/verify', flags.keepWorkspace ? 'Leave workspace for later run' : 'Trash workspace', 'Manual remedy on mismatch'),
  ...(flags.withRevocation ? [step('R1', 'revocation', 'ztab google connect/disconnect/probe', 'Measure refresh-token coupling', 'Reconnect surviving connections if needed')] : []),
];

export const remaining = (steps: readonly Step[], statuses: Readonly<Record<string, string>>): Step[] =>
  steps.filter((item) => statuses[item.id] !== 'done' && statuses[item.id] !== 'skipped');

export const dryRun = (steps: readonly Step[], statuses: Readonly<Record<string, string>> = {}): string =>
  remaining(steps, statuses).map((item) => [
    `${item.id} ${item.phase}`,
    `  command: ${item.command}`,
    `  effect: ${item.effect}`,
    `  compensation: ${item.compensation}`,
  ].join('\n')).join('\n');
