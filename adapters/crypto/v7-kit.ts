import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';

import { v7RecoveryKeysSchema, type V7Genesis, type V7Kit, type V7KitBackup } from '#core/contract/v7-enrollment.ts';
import { parseV7Wire, v7CanonicalBytes, v7Protocol } from '#core/contract/v7-wire.ts';

import { v7PrivateKey, v7PublicKey, v7SignedDigest, v7Verify } from './v7-credentials.ts';

const binding = ({ tenantId, genesis, root }: Pick<V7Kit, 'tenantId' | 'genesis' | 'root'>) =>
  v7CanonicalBytes([v7Protocol, 'synthetic-recovery-backup', tenantId, genesis, root]);

export const sealV7Kit = (genesis: V7Genesis, keys: { signing: string; recipient: string }) => {
  const { tenantId } = genesis.body;
  const root = v7PublicKey(tenantId, 'root-signing', genesis.body.root);
  if (!root) return undefined;
  const identity = { tenantId, genesis: v7SignedDigest(genesis), root: root.kid };
  const key = randomBytes(32);
  const nonce = randomBytes(12);
  const plain = v7CanonicalBytes(keys);
  try {
    const cipher = createCipheriv('aes-256-gcm', key, nonce, { authTagLength: 16 });
    cipher.setAAD(binding(identity));
    const box = Buffer.concat([cipher.update(plain), cipher.final(), cipher.getAuthTag()]);
    const kit: V7Kit = { format: 7, kind: 'synthetic-recovery-kit', ...identity, wrappingKey: key.toString('base64url') };
    const backup: V7KitBackup = { format: 7, kind: 'synthetic-recovery-backup', ...identity,
      nonce: nonce.toString('base64url'), box: box.toString('base64url') };
    return { kit, backup };
  } finally {
    key.fill(0);
    plain.fill(0);
  }
};

export const openV7Kit = (genesis: V7Genesis, kit: V7Kit, backup: V7KitBackup) => {
  const { tenantId } = genesis.body;
  if (kit.tenantId !== tenantId || kit.genesis !== v7SignedDigest(genesis) ||
    kit.root !== v7PublicKey(tenantId, 'root-signing', genesis.body.root)?.kid ||
    backup.tenantId !== tenantId || backup.genesis !== kit.genesis || backup.root !== kit.root ||
    !v7Verify(genesis, tenantId, 'root-signing', genesis.body.root)) return undefined;
  const key = Buffer.from(kit.wrappingKey, 'base64url');
  const box = Buffer.from(backup.box, 'base64url');
  const decipher = createDecipheriv('aes-256-gcm', key, Buffer.from(backup.nonce, 'base64url'), { authTagLength: 16 });
  decipher.setAAD(binding(backup));
  decipher.setAuthTag(box.subarray(-16));
  const partial = decipher.update(box.subarray(0, -16));
  let final: Buffer | undefined;
  try {
    final = decipher.final();
    const bytes = Buffer.concat([partial, final]);
    try {
      const pairs = parseV7Wire(v7RecoveryKeysSchema, bytes);
      if (pairs.ok && v7PrivateKey(tenantId, 'root-signing', pairs.value.signing, genesis.body.root) &&
        v7PrivateKey(tenantId, 'recovery-recipient', pairs.value.recipient, genesis.body.recovery)) return pairs.value;
      return undefined;
    } finally {
      bytes.fill(0);
    }
  } catch {
    return undefined;
  } finally {
    partial.fill(0);
    final?.fill(0);
    key.fill(0);
  }
};
