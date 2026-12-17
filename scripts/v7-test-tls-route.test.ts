import { readFileSync } from 'node:fs';

import { expect, it } from 'vitest';

it('binds only the executor loopback and forwards unchanged TCP to the protected kubectl tunnel', () => {
  const unit = (suffix: string) => readFileSync(new URL(`../ops/systemd/ztab-v7-test-tls.${suffix}`, import.meta.url), 'utf8');
  expect(unit('socket').match(/^ListenStream=.*$/gmu)).toEqual(['ListenStream=127.0.0.2:443']);
  expect(unit('service').match(/^ExecStart=.*$/gmu)).toEqual(['ExecStart=/usr/lib/systemd/systemd-socket-proxyd 127.0.0.1:9443']);
  expect(unit('service')).toContain('IPAddressDeny=any\nIPAddressAllow=localhost');
});
