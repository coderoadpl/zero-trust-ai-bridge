import { createInterface } from 'node:readline/promises';

import type { createApiClient } from '#core/client/index.js';
import type { ReleaseDetailOutput } from '#core/contract/index.js';
import { approvalInvalid, err, validation, type AppError, type Result } from '#core/domain/index.js';

import { table } from './output.js';
import { releaseBindingMoved, releaseDetailRows } from './release-input.js';

type ApiClient = ReturnType<typeof createApiClient>;

export interface ReleaseApprovalIo {
  interactive: boolean;
  ask: (question: string) => Promise<string>;
  show: (text: string) => void;
}

export const terminalApprovalIo = (): ReleaseApprovalIo => ({
  interactive: process.stdin.isTTY && process.stdout.isTTY,
  ask: async (question) => {
    const prompt = createInterface({ input: process.stdin, output: process.stderr });
    try {
      return await prompt.question(question);
    } finally {
      prompt.close();
    }
  },
  show: (text) => {
    console.log(text);
  },
});

const releaseApprovalBanner = 'Approving gives this device the value. It cannot be taken back.';

export const releaseApprovalText = (detail: ReleaseDetailOutput): string => [releaseApprovalBanner, table(releaseDetailRows(detail))].join('\n');

const BINDING_HASH = /^[0-9a-f]{64}$/u;

const confirmed = (answer: string): boolean => /^y(es)?$/iu.test(answer.trim());

export const approveReleaseFromCli = async (
  api: ApiClient,
  input: { releaseId: string; hash: string | undefined; noLease: boolean; json: boolean },
  io: ReleaseApprovalIo,
): Promise<Result<ReleaseDetailOutput, AppError>> => {
  const lease = input.noLease ? { openLease: false } : {};
  if (input.hash !== undefined) {
    return BINDING_HASH.test(input.hash)
      ? api.releaseApprove(input.releaseId, { expectedReleaseHash: input.hash, ...lease })
      : err(validation('--hash must be the 64 hex characters of the bindingHash', { reason: 'hash_invalid' }));
  }
  if (input.json || !io.interactive) {
    return err(
      validation('Pass --hash <bindingHash> as ztab release pending or ztab release status <id> --as-owner shows it, or approve on a terminal that renders the binding first', {
        reason: 'hash_required',
      }),
    );
  }
  const shown = await api.releaseGet(input.releaseId);
  if (!shown.ok) return shown;
  io.show(releaseApprovalText(shown.value));
  if (releaseBindingMoved(shown.value)) {
    return err(approvalInvalid('The release changed after it was requested; the device has to request again', { reason: 'release_binding_changed' }));
  }
  const hash = shown.value.release.bindingHash;
  if (!confirmed(await io.ask(`Approve release ${input.releaseId} with bindingHash ${hash}? [y/N] `))) {
    return err(validation('The release was not approved', { reason: 'approval_declined' }));
  }
  return api.releaseApprove(input.releaseId, { expectedReleaseHash: hash, ...lease });
};
