export interface AddressPolicy {
  allows: (address: string) => boolean;
}

interface Cidr4 {
  base: number;
  bits: number;
}

interface Cidr6 {
  base: bigint;
  bits: number;
}

const ipv4Octet = /^(?:0|[1-9][0-9]{0,2})$/u;
const ipv6Group = /^[0-9a-f]{1,4}$/iu;

const parseIpv4 = (text: string): number | null => {
  const octets = text.split('.');
  if (octets.length !== 4) return null;
  let value = 0;
  for (const octet of octets) {
    if (!ipv4Octet.test(octet) || Number(octet) > 255) return null;
    value = value * 256 + Number(octet);
  }
  return value;
};

const cidr4 = (text: string): Cidr4 => {
  const [address = '', bits = ''] = text.split('/');
  const base = parseIpv4(address);
  if (base === null) throw new Error(`invalid IPv4 range ${text}`);
  return { base, bits: Number(bits) };
};

const ipv6Groups = (part: string, allowTrailingIpv4: boolean): number[] | null => {
  if (part === '') return [];
  const pieces = part.split(':');
  const groups: number[] = [];
  for (const [index, piece] of pieces.entries()) {
    if (allowTrailingIpv4 && index === pieces.length - 1 && piece.includes('.')) {
      const embedded = parseIpv4(piece);
      if (embedded === null) return null;
      groups.push(Math.floor(embedded / 0x1_00_00), embedded % 0x1_00_00);
    } else if (ipv6Group.test(piece)) {
      groups.push(Number.parseInt(piece, 16));
    } else {
      return null;
    }
  }
  return groups;
};

const parseIpv6 = (text: string): bigint | null => {
  const halves = text.split('::');
  if (halves.length > 2) return null;
  const [headText = '', tailText] = halves;
  const head = ipv6Groups(headText, tailText === undefined);
  const tail = tailText === undefined ? [] : ipv6Groups(tailText, true);
  if (head === null || tail === null) return null;
  const missing = 8 - head.length - tail.length;
  if (tailText === undefined ? missing !== 0 : missing < 1) return null;
  return [...head, ...Array.from({ length: missing }, () => 0), ...tail].reduce((value, group) => (value << 16n) | BigInt(group), 0n);
};

const cidr6 = (text: string): Cidr6 => {
  const [address = '', bits = ''] = text.split('/');
  const base = parseIpv6(address);
  if (base === null) throw new Error(`invalid IPv6 range ${text}`);
  return { base, bits: Number(bits) };
};

const BLOCKED_IPV4: readonly Cidr4[] = [
  '0.0.0.0/8',
  '10.0.0.0/8',
  '100.64.0.0/10',
  '127.0.0.0/8',
  '169.254.0.0/16',
  '172.16.0.0/12',
  '192.0.0.0/24',
  '192.0.2.0/24',
  '192.88.99.0/24',
  '192.168.0.0/16',
  '198.18.0.0/15',
  '198.51.100.0/24',
  '203.0.113.0/24',
  '224.0.0.0/4',
  '240.0.0.0/4',
].map(cidr4);

const IPV4_MAPPED = cidr6('::ffff:0:0/96');
const IPV4_COMPATIBLE = cidr6('::/96');
const NAT64 = cidr6('64:ff9b::/96');
const SIX_TO_FOUR = cidr6('2002::/16');
const GLOBAL_UNICAST = cidr6('2000::/3');
const BLOCKED_GLOBAL_IPV6: readonly Cidr6[] = ['2001::/23', '2001:db8::/32', '3fff::/20'].map(cidr6);

const inCidr4 = (address: number, range: Cidr4): boolean => {
  const size = 2 ** (32 - range.bits);
  return Math.floor(address / size) === Math.floor(range.base / size);
};

const inCidr6 = (address: bigint, range: Cidr6): boolean => {
  const shift = BigInt(128 - range.bits);
  return address >> shift === range.base >> shift;
};

const publicIpv4 = (address: number): boolean => !BLOCKED_IPV4.some((range) => inCidr4(address, range));

const embeddedIpv4 = (address: bigint): number | null => {
  if (inCidr6(address, IPV4_MAPPED) || inCidr6(address, IPV4_COMPATIBLE) || inCidr6(address, NAT64)) {
    return Number(address & 0xff_ff_ff_ffn);
  }
  if (inCidr6(address, SIX_TO_FOUR)) return Number((address >> 80n) & 0xff_ff_ff_ffn);
  return null;
};

const publicIpv6 = (address: bigint): boolean => {
  const embedded = embeddedIpv4(address);
  if (embedded !== null) return publicIpv4(embedded);
  return inCidr6(address, GLOBAL_UNICAST) && !BLOCKED_GLOBAL_IPV6.some((range) => inCidr6(address, range));
};

const isPublicAddress = (address: string): boolean => {
  const ipv4 = parseIpv4(address);
  if (ipv4 !== null) return publicIpv4(ipv4);
  const ipv6 = parseIpv6(address);
  return ipv6 !== null && publicIpv6(ipv6);
};

export const publicAddressPolicy: AddressPolicy = { allows: isPublicAddress };
