import { transferV7Object } from '#core/client/v7-relay.ts';
import { type V7TransferArgs, v7RelayClientConfigSchema } from '#core/contract/v7-relay.ts';
import { parseV7Wire, v7ConsoleStatus, v7MaxWireBytes } from '#core/contract/v7-wire.ts';
import { readV7Bytes, writeV7BytesExclusive } from '#adapters/crypto/v7-local-store.ts';
import { v7WireObjectId } from '#adapters/crypto/v7-object-id.ts';

const readConfig = async (path: string) => {
  const file = await readV7Bytes(path, v7MaxWireBytes, true);
  if (!file.ok) return file;
  try {
    return parseV7Wire(v7RelayClientConfigSchema, file.value);
  } finally {
    file.value.fill(0);
  }
};
const invalid = () => ({ ok: false, error: { code: 'validation', message: 'Invalid v7 transfer' } } as const);

export const executeV7Transfer = async (args: V7TransferArgs) => {
  const config = await readConfig(args[1]);
  if (!config.ok) return config;
  const { origin, token, scope } = config.value;
  if (args[0] === 'put') {
    if (scope !== 'writer') return invalid();
    const wire = await readV7Bytes(args[2], v7MaxWireBytes);
    if (!wire.ok) return wire;
    const id = v7WireObjectId(wire.value);
    if (!id.ok) return id;
    const result = await transferV7Object({ origin, token, id: id.value }, { method: 'PUT', wire: wire.value });
    return result.ok ? v7ConsoleStatus(`object=${id.value}`) : result;
  }
  if (scope !== 'reader') return invalid();
  const result = await transferV7Object({ origin, token, id: args[2] }, { method: 'GET' });
  if (!result.ok) return result;
  if (!result.value) return invalid();
  const id = v7WireObjectId(result.value);
  if (!id.ok || id.value !== args[2]) return invalid();
  await writeV7BytesExclusive(args[3], result.value);
  return v7ConsoleStatus(`object=${args[2]}`);
};
