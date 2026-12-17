import { randomUUID } from 'node:crypto';
import { lookup, resolveCname } from 'node:dns/promises';
import { readFile } from 'node:fs/promises';
import { isDeepStrictEqual } from 'node:util';

import { z } from 'zod';

import { buildV7TestImage } from './smoke-v7-test-cluster.ts';
import { inventoryV7Origins, renderV7Trial, v7TrialConfig, v7TrialHost, v7TrialHostExcluding } from './v7-trial-manifest.ts';
import { createV7TrialObjects, test1Kubectl, withV7TrialSlot } from './v7-test-cluster.ts';

const legacyHost = () => v7TrialHost.parse(process.env.ZTAB_A1_HOST);
const path = z.string().min(1);
const args = z.union([z.tuple([z.enum(['inventory', 'deploy']), path]), z.tuple([z.literal('render'), path, z.string()])]);
const getInventory = (host: string) => {
  const legacy = legacyHost();
  v7TrialHostExcluding(legacy).parse(host);
  return inventoryV7Origins(JSON.parse(test1Kubectl(['get', 'ingress', '-A', '-o', 'json'])),
    JSON.parse(test1Kubectl(['get', 'middlewares.traefik.io', '-A', '-o', 'json'])), host, legacy);
};
const isExpectedDnsMiss = (error: unknown) => z.object({ code: z.enum(['ENOTFOUND', 'ENODATA']) }).safeParse(error).success;
const dnsQuery = async <T>(query: Promise<T[]>) => query.catch((error: unknown) => {
  if (isExpectedDnsMiss(error)) return [];
  throw new Error('test-1 DNS preflight refused: local address or CNAME lookup failed');
});
const inspect = async (host: string) => {
  const inventory = getInventory(host);
  const customRoutes = z.object({ items: z.array(z.unknown()) }).parse(JSON.parse(test1Kubectl([
    'get', 'ingressroutes.traefik.io,ingressroutetcps.traefik.io', '-A', '-o', 'json',
  ])));
  const [addresses, aliases] = await Promise.all([dnsQuery(lookup(`${host}.`, { all: true })), dnsQuery(resolveCname(`${host}.`))]);
  return { ...inventory, proposed: { ...inventory.proposed, dnsAddresses: addresses.length, dnsAliases: aliases.length },
    unclassifiedTraefikRoutes: customRoutes.items.length };
};

try {
  const input = args.parse(process.argv.slice(2));
  const config = v7TrialConfig.parse(JSON.parse(await readFile(input[1], 'utf8')));
  if (input[0] === 'render') {
    process.stdout.write(`${JSON.stringify(renderV7Trial(config, input[2], legacyHost()), null, 2)}\n`);
  } else {
    const requireFreshHost = async () => {
      const inventory = await inspect(config.host);
      if (!inventory.expectedA1Fallback) throw new Error('test-1 host preflight refused: expected hostless A1 /ztab fallback or StripPrefix is missing or changed');
      if (inventory.proposed.dnsAddresses || inventory.proposed.dnsAliases || inventory.proposed.routes.length || inventory.unclassifiedTraefikRoutes) {
        throw new Error('test-1 host preflight refused: DNS alias, ingress claim, or unclassified Traefik route exists');
      }
      return inventory;
    };
    if (input[0] === 'inventory') {
      process.stdout.write(`${JSON.stringify(await inspect(config.host))}\n`);
    } else {
      await requireFreshHost();
      await withV7TrialSlot(async () => {
        test1Kubectl(['get', 'secret', 'v7-trial-ingress-tls', '-o', 'name']);
        const { source, image } = await buildV7TestImage(`ztab-v7-${randomUUID()}`);
        const before = await requireFreshHost();
        process.stdout.write(`V7_TRIAL_BEFORE=${JSON.stringify(before)}\n`);
        const manifest = renderV7Trial(config, image.split('@').at(-1) ?? '', legacyHost());
        const result = createV7TrialObjects(manifest);
        process.stdout.write(`${result}V7_TRIAL_SOURCE=${source}\nV7_TRIAL_IMAGE=${image}\n`);
        const after = await inspect(config.host);
        process.stdout.write(`V7_TRIAL_AFTER=${JSON.stringify(after)}\n`);
        if (!after.expectedA1Fallback || !isDeepStrictEqual(after.legacy, before.legacy) || after.proposed.routes.length !== 1 ||
          after.proposed.routes[0]?.namespace !== 'ztab-zk' || after.proposed.routes[0].name !== 'v7-trial' ||
          after.unclassifiedTraefikRoutes || after.proposed.dnsAliases || after.proposed.dnsAddresses) {
          throw new Error('test-1 post-deploy inventory diverged; keep trial DNS unpublished and inspect before continuing');
        }
      });
    }
  }
} catch (error) {
  const detail = error instanceof Error && error.message.startsWith('test-1 ') ? error.message : 'invalid input or operation failed; inspect ztab-zk before retrying';
  process.stderr.write(`deploy:v7:test-1: ${detail}\n`);
  process.exitCode = 1;
}
