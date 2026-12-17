import { createPublicKey, verify } from 'node:crypto';

import { z } from 'zod';

import { parseV7Canonical, v7Base64url, v7CanonicalBytes, v7Protocol } from '#core/contract/v7-wire.ts';
import { err, ok } from '#core/domain/result.ts';

import { prodKitHash, prodKitRecordHash, prodKitSha256 } from '../../v7-release/prod-kit-render.ts';

const domain = 'drive-release-evidence/synthetic/v1';
const maxPacketBytes = 4096;
const maxAgeMs = 60 * 60_000;
const timestamp = z.int().positive();
const one = z.literal(1);
const zero = z.literal(0);
const yes = z.literal(true);
const driveFile = z.literal('https://www.googleapis.com/auth/drive.file');
const scan = z.strictObject({ rawPrivateData: zero, usableCustody: zero, captureSha256: prodKitSha256 });
const reports = {
  consent: z.strictObject({ clientKind: z.literal('desktop'), scopes: z.tuple([driveFile]), generationSha256: prodKitSha256, callback: scan }),
  selection: z.strictObject({ authenticated: yes, setupAndSelectionSha256: prodKitSha256, outsideSelectionGets: zero }),
  'preview-use': z.strictObject({ previewGets: one, useGets: one, resultStatus: z.literal('validated'), wrongPeerGets: zero, result: scan }),
  'replacement-refusals': z.strictObject({ generationUnchanged: yes, beforeRevision: z.int().positive(), afterRevision: z.int().positive(),
    refusals: z.strictObject({ selectionGets: zero, scopeGets: zero, authorityGets: zero, exhaustedGets: zero, replayGets: zero,
      racingExtraGets: zero, restartGets: zero, changedMetadataGets: one, changedMetadataSuccesses: zero }), refresh: scan,
  }).refine(({ beforeRevision, afterRevision }) => afterRevision > beforeRevision),
  'isolated-restore': z.strictObject({ isolated: yes, restoredWithCurrentKit: yes, missingKitRefused: yes, missingCheckpointRefused: yes,
    resumedEffects: zero, restore: scan }),
};
const steps = ['consent', 'selection', 'preview-use', 'replacement-refusals', 'isolated-restore'] as const;
const subject = z.strictObject({ challenge: prodKitSha256, sourceSha: z.string().regex(/^[a-f0-9]{40}$/u), fixtureSha256: prodKitSha256,
  startedAt: timestamp, domain: z.literal(domain) });
const witness = z.strictObject({ packetSha256: prodKitSha256, signer: v7Base64url(44) });
const pins = z.strictObject({ subject, now: timestamp, witnesses: z.record(z.enum(steps), witness) });
const wireBytes = z.instanceof(Uint8Array).refine((value) => value.byteLength <= maxPacketBytes);
const packets = z.tuple([wireBytes, wireBytes, wireBytes, wireBytes, wireBytes]);
const packet = (kind: typeof steps[number]) => z.strictObject({
  body: z.strictObject({ domain: z.literal(domain), kind: z.literal(kind), sequence: z.int().positive(), observedAt: timestamp,
    subjectSha256: prodKitSha256, previousSha256: prodKitSha256, report: reports[kind] }),
  signature: v7Base64url(64),
});
const qualification = Object.freeze({ evidence: 'synthetic', realGoogleOAuthAndNetwork: 'not qualified', actualScopeAndVerification: 'not qualified',
  elapsedTestingExpiry: 'not qualified', existingFileAccess: 'not qualified', ownerRelease: 'not qualified', publicRelease: 'not qualified' } as const);
const invalid = () => err('invalid synthetic Drive evidence' as const);

type ClaimOnce = (subjectSha256: string, lastPacketSha256: string) => boolean;

export const verifyV7SyntheticDriveRehearsal = (input: unknown, expected: unknown, claimOnce: ClaimOnce) => {
  try {
    const { subject: exact, now, witnesses } = pins.parse(expected);
    const [consent, selection, use, replacement, restore] = packets.parse(input);
    const observations = { consent, selection, 'preview-use': use, 'replacement-refusals': replacement, 'isolated-restore': restore };
    if (now < exact.startedAt || now - exact.startedAt > maxAgeMs) return invalid();
    const subjectSha256 = prodKitRecordHash(exact);
    let previousSha256 = subjectSha256;
    let earliest = exact.startedAt;
    const signers = new Set<string>();
    for (const [index, kind] of steps.entries()) {
      const wire = Buffer.from(observations[kind]);
      const pin = witnesses[kind];
      const digest = prodKitHash(wire);
      if (digest !== pin.packetSha256) return invalid();
      const parsed = parseV7Canonical(packet(kind), wire, maxPacketBytes);
      if (!parsed.ok) return invalid();
      const { body, signature } = parsed.value;
      if (body.sequence !== index + 1 || body.subjectSha256 !== subjectSha256 || body.previousSha256 !== previousSha256 ||
        body.observedAt < earliest || body.observedAt > now) return invalid();
      const key = createPublicKey({ key: Buffer.from(pin.signer, 'base64url'), type: 'spki', format: 'der' });
      const identity = key.export({ type: 'spki', format: 'der' }).toString('hex');
      if (key.asymmetricKeyType !== 'ed25519' || signers.has(identity) ||
        !verify(null, v7CanonicalBytes([v7Protocol, domain, body]), key, Buffer.from(signature, 'base64url'))) return invalid();
      signers.add(identity);
      previousSha256 = digest;
      earliest = body.observedAt;
    }
    if (!yes.safeParse(claimOnce(subjectSha256, previousSha256)).success) return invalid();
    return ok(qualification);
  } catch {
    return invalid();
  }
};
