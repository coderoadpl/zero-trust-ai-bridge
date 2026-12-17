import { z } from 'zod';

import { v7MaxWireBytes } from '#core/contract/v7-wire.ts';
import { approvalInvalid } from '#core/domain/errors.ts';
import { err, ok } from '#core/domain/result.ts';

import { createV7DrivePreview } from './v7-drive-preview.ts';

const wire = z.instanceof(Uint8Array).refine((value) => value.byteLength <= v7MaxWireBytes);
const readRequest = z.strictObject({ selection: wire, grant: wire, review: wire });
const refusal = () => err(approvalInvalid('Drive metadata read refused'));

export const createV7DriveRead = (raw: unknown, ports: Parameters<typeof createV7DrivePreview>[1]) => {
  const guard = createV7DrivePreview(raw, ports);
  if (!guard.ok) return refusal();
  const read = async (input: unknown) => {
    const request = readRequest.safeParse(input);
    if (!request.success) return refusal();
    const result = await guard.value.run({ ...request.data, mode: 'validate' });
    return result.ok && result.value.kind === 'validated' ? ok({ status: 'validated' } as const) : refusal();
  };
  return ok(Object.freeze({ read }));
};
