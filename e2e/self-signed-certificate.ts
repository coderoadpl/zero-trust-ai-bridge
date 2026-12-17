import { generateKeyPairSync, randomBytes, sign, type KeyObject } from 'node:crypto';

const derLength = (length: number): Buffer => {
  if (length < 0x80) return Buffer.from([length]);
  const bytes: number[] = [];
  for (let rest = length; rest > 0; rest = Math.floor(rest / 256)) bytes.unshift(rest % 256);
  return Buffer.from([0x80 | bytes.length, ...bytes]);
};
const der = (tag: number, ...content: Buffer[]): Buffer => {
  const body = Buffer.concat(content);
  return Buffer.concat([Buffer.from([tag]), derLength(body.byteLength), body]);
};
const derOid = (text: string): Buffer => {
  const [first = 0, second = 0, ...rest] = text.split('.').map(Number);
  const bytes = [first * 40 + second];
  for (const arc of rest) {
    const encoded = [arc % 128];
    for (let value = Math.floor(arc / 128); value > 0; value = Math.floor(value / 128)) encoded.unshift((value % 128) | 0x80);
    bytes.push(...encoded);
  }
  return der(0x06, Buffer.from(bytes));
};
const derTime = (date: Date): Buffer => der(0x17, Buffer.from(`${date.toISOString().replace(/[-:T]/gu, '').slice(2, 14)}Z`));
const derName = (commonName: string): Buffer => der(0x30, der(0x31, der(0x30, derOid('2.5.4.3'), der(0x0c, Buffer.from(commonName)))));

interface SelfSignedCertificate {
  cert: string;
  key: string;
}

export const selfSignedCertificate = (dnsName: string, extraNames: readonly string[] = []): SelfSignedCertificate => {
  const { privateKey, publicKey }: { privateKey: KeyObject; publicKey: KeyObject } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const ecdsaWithSha256 = der(0x30, derOid('1.2.840.10045.4.3.2'));
  const extensions = der(
    0xa3,
    der(
      0x30,
      der(0x30, derOid('2.5.29.19'), der(0x01, Buffer.from([0xff])), der(0x04, der(0x30, der(0x01, Buffer.from([0xff]))))),
      der(0x30, derOid('2.5.29.17'), der(0x04, der(0x30, ...[dnsName, ...extraNames].map((name) => der(0x82, Buffer.from(name)))))),
    ),
  );
  const tbs = der(
    0x30,
    der(0xa0, der(0x02, Buffer.from([2]))),
    der(0x02, Buffer.concat([Buffer.from([0x01]), randomBytes(8)])),
    ecdsaWithSha256,
    derName(dnsName),
    der(0x30, derTime(new Date(Date.now() - 86_400_000)), derTime(new Date(Date.now() + 86_400_000))),
    derName(dnsName),
    publicKey.export({ type: 'spki', format: 'der' }),
    extensions,
  );
  const certificate = der(0x30, tbs, ecdsaWithSha256, der(0x03, Buffer.from([0]), sign('sha256', tbs, privateKey)));
  const lines = certificate.toString('base64').match(/.{1,64}/gu) ?? [];
  const cert = `-----BEGIN CERTIFICATE-----\n${lines.join('\n')}\n-----END CERTIFICATE-----\n`;
  return { cert, key: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString() };
};
