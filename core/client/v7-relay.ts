import { parseV7StoredVersion } from '../contract/v7-record.ts';
import { readV7ObjectBody, v7HttpsOriginSchema, v7ObjectIdSchema, v7RelayErrorSchema,
  v7RelayMediaType, v7RelayPaths, v7RelayTokenSchema, v7StoredStatusSchema } from '../contract/v7-relay.ts';
import { HTTP_STATUS_BY_ERROR_CODE } from '../contract/http-status.ts';
import { appError, internal, validation, type AppError } from '../domain/errors.ts';
import { err, ok, type Result } from '../domain/result.ts';

type RelayOperation = { method: 'PUT'; wire: Uint8Array } | { method: 'GET' };

export const transferV7Object = async (input: { origin: string; token: string; id: string }, operation: RelayOperation,
  request: typeof fetch = fetch): Promise<Result<Uint8Array | undefined, AppError>> => {
  const origin = v7HttpsOriginSchema.safeParse(input.origin);
  const id = v7ObjectIdSchema.safeParse(input.id);
  const token = v7RelayTokenSchema.safeParse(input.token);
  if (!origin.success || !id.success || !token.success) return err(validation('Invalid v7 transfer configuration'));
  const headers = new Headers({ Authorization: `Bearer ${token.data}` });
  if (operation.method === 'PUT') {
    if (!parseV7StoredVersion(operation.wire).ok) return err(validation('Invalid v7 upload'));
    headers.set('Content-Type', v7RelayMediaType);
  }
  const failure = () => err(internal('Invalid v7 relay response'));
  try {
    const response = await request(`${origin.data}${v7RelayPaths.object.replace(':id', id.data)}`, {
      method: operation.method, headers, redirect: 'error', signal: AbortSignal.timeout(10_000),
      ...(operation.method === 'PUT' ? { body: Uint8Array.from(operation.wire) } : {}),
    });
    const bytes = await readV7ObjectBody(response.body);
    if (!bytes) return failure();
    if (response.status === 200 && operation.method === 'GET') {
      return response.headers.get('Content-Type') === v7RelayMediaType && parseV7StoredVersion(bytes).ok ? ok(bytes) : failure();
    }
    const value: unknown = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
    if (response.status === 200) {
      const receipt = v7StoredStatusSchema.safeParse(value);
      return receipt.success && receipt.data.id === id.data ? ok(undefined) : failure();
    }
    const rejected = v7RelayErrorSchema.safeParse(value);
    return rejected.success && HTTP_STATUS_BY_ERROR_CODE[rejected.data.error] === response.status
      ? err(appError(rejected.data.error, 'V7 relay refused the transfer')) : failure();
  } catch {
    return failure();
  }
};
