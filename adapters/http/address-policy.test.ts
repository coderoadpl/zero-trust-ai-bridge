import { describe, expect, it } from 'vitest';

import { publicAddressPolicy } from './address-policy.js';

const blockedIpv4 = [
  ['0.0.0.0/8', '0.1.2.3'],
  ['10.0.0.0/8', '10.255.0.1'],
  ['100.64.0.0/10', '100.64.0.1'],
  ['100.64.0.0/10 (Tailscale)', '100.127.255.254'],
  ['127.0.0.0/8', '127.0.0.1'],
  ['169.254.0.0/16 (cloud metadata)', '169.254.169.254'],
  ['172.16.0.0/12', '172.31.255.255'],
  ['192.0.0.0/24', '192.0.0.8'],
  ['192.0.2.0/24', '192.0.2.10'],
  ['192.88.99.0/24', '192.88.99.1'],
  ['192.168.0.0/16', '192.168.1.1'],
  ['198.18.0.0/15', '198.19.255.255'],
  ['198.51.100.0/24', '198.51.100.7'],
  ['203.0.113.0/24', '203.0.113.10'],
  ['224.0.0.0/4', '239.255.255.250'],
  ['240.0.0.0/4', '255.255.255.255'],
] as const;

const publicIpv4 = ['1.1.1.1', '8.8.8.8', '100.63.255.255', '100.128.0.0', '172.15.255.255', '172.32.0.0', '192.0.1.1', '192.0.43.10', '198.17.255.255', '198.20.0.0', '223.255.255.255'];

const unwrappedIpv6 = [
  ['IPv4-mapped ::ffff:0:0/96 around a private address', '::ffff:10.0.0.1', false],
  ['IPv4-mapped in hex groups', '::ffff:a00:1', false],
  ['IPv4-mapped around a public address', '::ffff:8.8.8.8', true],
  ['IPv4-compatible ::/96 around loopback', '::127.0.0.1', false],
  ['IPv4-compatible around a public address', '::8.8.4.4', true],
  ['NAT64 64:ff9b::/96 around metadata', '64:ff9b::169.254.169.254', false],
  ['NAT64 around a public address', '64:ff9b::808:808', true],
  ['6to4 2002::/16 around a private address', '2002:c0a8:0101::1', false],
  ['6to4 around a public address', '2002:0808:0808::1', true],
] as const;

const refusedIpv6 = [
  ['::/128', '::'],
  ['::1/128', '::1'],
  ['100::/64', '100::1'],
  ['64:ff9b:1::/48 (local-use NAT64)', '64:ff9b:1::a00:1'],
  ['5f00::/16 (SRv6)', '5f00::1'],
  ['fc00::/7 (unique local)', 'fc00::1'],
  ['fd00:ec2::254 (EC2 metadata)', 'fd00:ec2::254'],
  ['fe80::/10 (link local)', 'fe80::1'],
  ['ff00::/8 (multicast)', 'ff02::1'],
  ['outside 2000::/3 below it', '1fff:ffff::1'],
  ['outside 2000::/3 above it', '4000::1'],
  ['2001::/23 (IETF special use)', '2001:1ff::1'],
  ['2001::/32 (Teredo)', '2001:0:4136:e378::1'],
  ['2001:db8::/32 (documentation)', '2001:db8::1'],
  ['3fff::/20 (documentation)', '3fff:fff::1'],
] as const;

const publicIpv6 = ['2001:200::1', '2001:4860:4860::8888', '2606:4700::1111', '2620:0:2d0:200::10', '3ffe::1', '3fff:1000::1', '2a00:1450:4001:80b::200e'];

const malformed = ['', 'localhost', '1.2.3', '1.2.3.4.5', '01.2.3.4', '256.1.1.1', '1.2.3.-1', '::1::', '1:2:3:4:5:6:7:8:9', '1:2:3:4:5:6:7', 'fe80::1%eth0', 'gggg::1', '::ffff:1.2.3.256', '1.2.3.4::', ':1::2', '1:2:3:4:5:6:7::8', '12345::1'];

describe('publicAddressPolicy', () => {
  it.each(blockedIpv4)('refuses the IPv4 range %s (%s)', (_range, address) => {
    expect(publicAddressPolicy.allows(address)).toBe(false);
  });

  it.each(publicIpv4)('allows the public IPv4 address %s', (address) => {
    expect(publicAddressPolicy.allows(address)).toBe(true);
  });

  it.each(unwrappedIpv6)('unwraps the embedded IPv4 address: %s', (_name, address, allowed) => {
    expect(publicAddressPolicy.allows(address)).toBe(allowed);
  });

  it.each(refusedIpv6)('refuses the IPv6 range %s', (_range, address) => {
    expect(publicAddressPolicy.allows(address)).toBe(false);
  });

  it.each(publicIpv6)('allows the global unicast address %s', (address) => {
    expect(publicAddressPolicy.allows(address)).toBe(true);
  });

  it.each(malformed)('refuses the malformed answer %j', (address) => {
    expect(publicAddressPolicy.allows(address)).toBe(false);
  });
});
