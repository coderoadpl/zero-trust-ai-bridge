import { parseV7StoredVersion, type V7StoredVersion } from '../contract/v7-record.ts';
import { forbidden, notFound, rateLimited, validation, type AppError } from '../domain/errors.ts';
import { err, ok, type Result } from '../domain/result.ts';

export interface V7ObjectStore {
  put(id: string, wire: Uint8Array): Promise<boolean>;
  get(id: string): Promise<Uint8Array | undefined>;
}

export interface V7ObjectAuthority {
  accepts(id: string, record: V7StoredVersion): boolean;
}

export const putV7Object = async (store: V7ObjectStore, authority: V7ObjectAuthority, id: string,
  wire: Uint8Array | undefined): Promise<Result<void, AppError>> => {
  if (!wire) return err(validation('Invalid v7 object size'));
  const parsed = parseV7StoredVersion(wire);
  if (!parsed.ok) return parsed;
  if (!authority.accepts(id, parsed.value)) return err(forbidden('Invalid v7 object authority'));
  return await store.put(id, wire) ? ok(undefined) : err(rateLimited('V7 object store is full'));
};

export const getV7Object = async (store: V7ObjectStore, id: string): Promise<Result<Uint8Array, AppError>> => {
  const wire = await store.get(id);
  return wire ? ok(wire) : err(notFound());
};
