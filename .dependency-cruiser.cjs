const { anchored, planner: seatPlanner, productionClosure, builtinEdges, networkPackages, packageEdges, packageTargets, roots } = require('./.v7-executor-closure.js');
const planner = anchored([seatPlanner]);
const executorClosure = productionClosure();
const rawRestrictions = executorClosure.map((file) => ({
  name: 'v7-executor-primitive:' + file,
  severity: 'error', from: { path: anchored([file]) },
  to: { dependencyTypes: ['core'], pathNot: anchored((builtinEdges[file] ?? []).flatMap((name) => [name, 'node:' + name])) }
}));
const packageRestrictions = executorClosure.map((file) => ({
  name: 'v7-executor-external:' + file,
  severity: 'error', from: { path: anchored([file]) },
  to: { path: '(^|/)node_modules/', pathNot: packageEdges(file).length === 0 ? '^$' :
    `(^|/)node_modules/${anchored(packageEdges(file).map((name) => packageTargets[name])).slice(1)}` },
}));
const plannerCrypto = 'adapters/crypto/v7-(approval|approval-journal|approval-seal|credentials|enrollment|hpke|keys|policy)[.]ts';
const plannerCore = 'core/(contract/v7-(approval|enrollment|mailbox|record|scoped-read|seat|wire)|domain/(canonical-json|errors|primitives|result|v7-identity))[.]ts';
const permitPath = '^adapters/v7-executor/effect-permit[.]ts$';
const oauthPorts = anchored([
  'apps/owner/src/oauth-v7/generation-store.ts',
  'apps/executor/src/oauth-v7/material-writer.ts',
  'adapters/crypto/v7-oauth-checkpoint.ts',
]);
const oauthProtocols = [
  ['apps/owner/src/oauth-v7/consent.ts', 'apps/owner/src/oauth-v7/generation-store.ts'],
  ['apps/executor/src/oauth-v7/refresh.ts', 'apps/executor/src/oauth-v7/material-writer.ts'],
];
const nativeCustody = anchored([
  'adapters/crypto/v7-key-store/linux/backend.ts',
  'adapters/crypto/v7-key-store/macos/backend.ts',
]);
const keyStorePort = anchored(['adapters/crypto/v7-key-store/port.ts']);
const installedPilotRole = anchored(['adapters/crypto/v7-installed-role.ts']);
const installedConsent = anchored(['apps/owner/src/oauth-v7/installed-consent.ts']);
const installedConsentStore = anchored(['adapters/crypto/v7-installed-consent-store.ts']);
const oauthWriter = anchored(['adapters/crypto/v7-oauth-writer.ts']);
const reusableAutoJournal = anchored(['adapters/crypto/v7-reusable-journal.ts']);
const driveSetupContract = anchored(['core/contract/v7-drive-setup.ts']);
const driveSetup = anchored(['adapters/crypto/v7-drive-setup.ts']);
const liveWriteContract = anchored(['core/contract/v7-live-write.ts']);
const fleetRoster = anchored(['adapters/crypto/v7-fleet-roster.ts']);
const fleetRelayApp = anchored(['apps/control-plane/src/fleet-relay.ts']);
const fleetRelayStore = anchored(['adapters/v7-store/fleet-relay.ts']);
const fleetRelayCore = anchored(['core/server/v7-fleet-relay.ts']);
const wave8Zod = '^node_modules/([.]pnpm/[^/]+/node_modules/|)zod(/|$)';
const wave9Drive = 'adapters/crypto/v7-drive-preview.ts';
const wave9Rest = 'adapters/http/v7-ha-fleet-rest.ts';
const wave9Wss = 'adapters/http/v7-ha-wss.ts';
const wave9Reporter = 'core/client/v7-ha-reporter.ts';
const wave9Roles = 'adapters/crypto/v7-fleet-installed-role.ts';
const wave9Contract = (name) => `core/contract/v7-${name}.ts`;
const wave9Pure = ['core/domain/errors.ts', 'core/domain/primitives.ts', 'core/domain/result.ts'];
const wave9Crypto = ['crypto', 'node:crypto'];
const wave9Edges = [
  [wave9Drive, 'drive-preview', ['adapters/crypto/v7-credentials.ts', 'adapters/crypto/v7-hpke.ts', 'adapters/crypto/v7-local-store.ts', wave9Contract('drive-setup'), wave9Contract('oauth'), ...wave9Crypto, 'path', 'node:path']],
  [wave9Rest, 'ha-fleet-rest', [wave9Contract('auto-read'), wave9Contract('live-write'), wave9Contract('scoped-read'), 'core/domain/canonical-json.ts', ...wave9Crypto]],
  [wave9Wss, 'ha-wss', [wave9Contract('session'), 'core/domain/canonical-json.ts', ...wave9Crypto]],
  [wave9Reporter, 'ha-wss', ['core/client/v7-fleet-relay.ts', wave9Contract('fleet-relay'), wave9Contract('relay'), wave9Contract('session'), 'core/domain/canonical-json.ts']],
  [wave9Roles, 'fleet-installed-role', ['adapters/crypto/v7-credentials.ts', 'adapters/crypto/v7-hpke.ts', 'adapters/crypto/v7-key-store/linux/backend.ts', 'adapters/crypto/v7-key-store/macos/backend.ts', 'adapters/crypto/v7-key-store/port.ts', wave9Contract('fleet-roster'), 'core/domain/v7-identity.ts', ...wave9Crypto]],
];
const w10Drive = 'adapters/crypto/v7-drive-read.ts', w10Gmail = 'adapters/google/v7-gmail/metadata-read.ts';
const w10DriveTest = 'e2e/v7-drive-read.test.ts', w10GmailTest = 'e2e/v7-gmail-read.test.ts';
const w10Joint = 'e2e/v7-fleet-joint.test.ts', w10Cutover = 'e2e/v7-fleet-cutover.test.ts';
const w10Baseline = [
  [wave9Drive, [w10Drive, w10DriveTest]],
  [wave9Rest, [w10Joint]],
  [wave9Wss, [w10Joint]],
  [wave9Reporter, [w10Joint]],
  [wave9Roles, [w10Cutover]],
];
const w10Proof = [wave9Contract('wire'), ...wave9Pure, 'core/domain/canonical-json.ts', 'scripts/v7-release/prod-kit-render.ts', ...wave9Crypto, 'util', 'node:util'];
const w10Edges = [
  [w10Drive, w10DriveTest, [wave9Drive, wave9Contract('drive-preview'), wave9Contract('drive-setup'), wave9Contract('oauth'), wave9Contract('wire'), ...wave9Pure, ...wave9Crypto]],
  [w10Gmail, w10GmailTest, [wave9Contract('oauth'), wave9Contract('wire'), 'core/domain/canonical-json.ts', 'core/domain/v7-identity.ts', ...wave9Pure, ...wave9Crypto]],
  ['scripts/v7-google-evidence/drive/rehearsal.ts', w10DriveTest, w10Proof],
  ['scripts/v7-google-evidence/gmail/rehearsal.ts', w10GmailTest, w10Proof],
  ['scripts/v7-fleet-checks/rc.ts', w10Cutover, w10Proof],
];
const v7PlaneTargets = '^(apps/control-plane/src/(app|authority|config|mailbox)[.]ts|adapters/v7-store/(database|mailbox)[.]ts|adapters/crypto/v7-(object-id|process-lock)[.]ts|core/contract/(http-status|v7-mailbox|v7-record|v7-relay|v7-wire)[.]ts|core/domain/(errors|primitives|result)[.]ts|core/server/v7-(mailbox|objects)[.]ts|(node:)?(crypto|fs|fs/promises|path))$|^node_modules/([.]pnpm/[^/]+/node_modules/(hono|@hono/node-server|@electric-sql/pglite|zod)|hono|@hono/node-server|@electric-sql/pglite|zod)(/|$)';
const v7PlaneWave5 = anchored([
  'apps/control-plane/src/app.ts',
  'apps/control-plane/src/session.ts',
  'core/server/v7-session.ts',
  'adapters/v7-store/off-node-restore.ts',
]);
const oauthContract = '^core/contract/v7-oauth[.]ts$';
const plannerPure = `^(${plannerCrypto}|${plannerCore}|adapters/v7-executor/effect-permit[.]ts|(node:)?(crypto|path))$|^node_modules/([.]pnpm/[^/]+/node_modules/|)(zod|@hpke/core)(/|$)`;

module.exports = {
  forbidden: [
    ...rawRestrictions,
    ...packageRestrictions,
    {
      name: 'v7-executor-no-network-package', severity: 'error', from: { path: anchored(executorClosure) },
      to: { path: `(^|node_modules/)(${networkPackages.join('|')})(/|$)` }
    },
    { name: 'v7-executor-static-closure', severity: 'error', from: { path: anchored(executorClosure) }, to: { dynamic: true } },
    { name: 'no-circular', severity: 'error', from: {}, to: { circular: true } },
    { name: 'core-domain-depends-on-zod-only', severity: 'error', from: { path: '^core/domain', pathNot: '\\.test\\.ts$' }, to: { path: 'node_modules', pathNot: 'node_modules/zod(/|$)' } },
    { name: 'core-stays-pure', severity: 'error', from: { path: '^core' }, to: { path: 'node_modules/(hono|react|react-dom|drizzle-orm|pg|@electric-sql|commander)(/|$)' } },
    { name: 'core-domain-no-inward-core-deps', severity: 'error', from: { path: '^core/domain' }, to: { path: '^(core/(contract|server|client)|adapters|apps)' } },
    { name: 'core-contract-only-domain', severity: 'error', from: { path: '^core/contract' }, to: { path: '^(core/(server|client)|adapters|apps)' } },
    { name: 'core-server-no-edge-deps', severity: 'error', from: { path: '^core/server' }, to: { path: '^(core/client|adapters|apps)' } },
    { name: 'core-server-no-operation-assemblies', severity: 'error', from: { path: '^core/server' }, to: { path: '^(core/domain/operations|adapters/google/operations)' } },
    { name: 'core-client-no-server-deps', severity: 'error', from: { path: '^core/client' }, to: { path: '^(core/server|adapters|apps)' } },
    { name: 'adapters-never-import-apps', severity: 'error', from: { path: '^adapters' }, to: { path: '^apps' } },
    { name: 'drive-client-only', severity: 'error', from: { pathNot: '^adapters/google/drive-client\\.ts$' }, to: { path: 'node_modules/googleapis/build/src/apis/drive' } },
    { name: 'googleapis-root-drive-client-only', severity: 'error', from: { pathNot: '^adapters/google/(client|drive-client)\\.ts$' }, to: { path: 'node_modules/googleapis$' } },
    {
      name: 'egress-client-only',
      severity: 'error',
      comment: 'Only adapters/http/egress-client.ts opens outbound sockets (PRD v3 §3.32); the listed files are tests, dev tooling, adapters/google, the CLI OAuth loopback listener and the v7 executor pinned read and relay transport, which v7-scoped-read-pinned-transport-only and v7-relay-transport-pinned-only hold to node http and tls',
      from: { pathNot: '^(adapters/http/(egress-client|websocket-egress|v7-scoped-read|v7-relay-transport)\\.ts|adapters/google/|apps/cli/src/loopback\\.ts|scripts/|e2e/|e2e-web/)|\\.test\\.ts$' },
      to: { path: '^(node:)?(http|https|http2|net|tls|dns)(/promises)?$|(^|node_modules/)(undici|axios|node-fetch|got|ky|superagent|needle|request|gaxios)(/|$)' }
    },
    {
      name: 'websocket-egress-only',
      severity: 'error',
      from: { path: '^(core|adapters|apps)/', pathNot: '^adapters/http/websocket-egress\\.ts$|^apps/cli/src/websocket-transport\\.ts$|\\.test\\.ts$' },
      to: { path: '(^|node_modules/)ws(/|$)' }
    },
    {
      name: 'server-side-no-process-or-datagram',
      severity: 'error',
      comment: 'Child processes and datagram sockets bypass the egress address policy; adapters/google and tests are the exempt callers',
      from: { path: '^(core/server|adapters|apps/server|apps/executor)/', pathNot: '^adapters/google/|\\.test\\.ts$' },
      to: { path: '^(node:)?(child_process|dgram)$' }
    },
    {
      name: 'server-side-stays-inside',
      severity: 'error',
      comment: 'Server production imports resolve inside production server layers, packages or Node builtins; the only known exception is apps/server/src/version.ts reading root package.json as version data.',
      from: { path: '^(core/server|adapters|apps/server)/', pathNot: '\\.test\\.ts$' },
      to: { pathNot: '^(core/(server|domain|contract)|adapters|apps/server)/(?!.*\\.test\\.ts$)|^node_modules/', dependencyTypesNot: ['core'] }
    },
    {
      name: 'server-side-resolves',
      severity: 'error',
      from: { path: '^(core/server|adapters|apps/server)/', pathNot: '\\.test\\.ts$' },
      to: { couldNotResolve: true }
    },
    {
      name: 'executor-offline-runtime',
      severity: 'error',
      from: { path: '^(apps/(executor|owner)/|adapters/crypto/v7-|adapters/v7-executor/)', pathNot: `^apps/owner/src/transport/|[.]test[.]ts$|${oauthPorts}|${anchored(oauthProtocols.map(([file]) => file))}|${nativeCustody}|${installedPilotRole}|${installedConsent}|${installedConsentStore}|${oauthWriter}|${reusableAutoJournal}|${driveSetup}|${fleetRoster}|${anchored([wave9Drive, wave9Roles, w10Drive])}` },
      to: { pathNot: '^(apps/(executor|owner)/src/(main|command|composition|approval/composition)[.]ts|adapters/crypto/v7-(approval|approval-journal|approval-seal|hpke|keys|record|credentials|enrollment|kit|local-store|object-id|policy|process-lock)[.]ts|adapters/http/(v7-scoped-read|v7-relay-transport)[.]ts|adapters/v7-executor/(effect-runtime|effect-permit|seat-record)[.]ts|core/contract/(v7-approval|v7-mailbox|v7-record|v7-relay|v7-wire|v7-enrollment|v7-scoped-read|v7-seat|http-status)[.]ts|core/domain/(errors|primitives|result|v7-identity)[.]ts|(node:)?(crypto|fs|fs/promises|path))$|^node_modules/([.]pnpm/[^/]+/node_modules/(zod|@hpke/core)|zod|@hpke/core)(/|$)' }
    },
    {
      name: 'v7-native-custody-exact-imports',
      severity: 'error',
      from: { path: nativeCustody },
      to: { pathNot: `${keyStorePort}|${anchored(['core/contract/v7-wire.ts', 'core/domain/primitives.ts', 'core/domain/result.ts', 'core/domain/v7-identity.ts', 'crypto', 'node:crypto'])}|^node_modules/([.]pnpm/[^/]+/node_modules/|)(zod|@hpke/core)(/|$)` }
    },
    {
      name: 'v7-native-custody-port-type-only',
      severity: 'error',
      from: { path: nativeCustody },
      to: { path: keyStorePort, dependencyTypesNot: ['type-only'] }
    },
    {
      name: 'v7-installed-pilot-role-exact-imports',
      severity: 'error',
      from: { path: installedPilotRole },
      to: { pathNot: `${keyStorePort}|${oauthContract}|${driveSetupContract}|${anchored(['adapters/crypto/v7-key-store/macos/backend.ts', 'adapters/crypto/v7-hpke.ts', 'core/contract/v7-approval.ts', 'core/contract/v7-record.ts', 'core/contract/v7-wire.ts', 'core/domain/primitives.ts', 'core/domain/result.ts', 'core/domain/v7-identity.ts', 'crypto', 'node:crypto'])}|^node_modules/([.]pnpm/[^/]+/node_modules/|)zod(/|$)` }
    },
    {
      name: 'v7-installed-pilot-role-port-type-only',
      severity: 'error',
      from: { path: installedPilotRole },
      to: { path: keyStorePort, dependencyTypesNot: ['type-only'] }
    },
    {
      name: 'v7-installed-consent-exact-imports',
      severity: 'error',
      from: { path: installedConsent },
      to: { pathNot: `${oauthContract}|${anchored(['apps/owner/src/oauth-v7/consent.ts', 'apps/owner/src/oauth-v7/generation-store.ts'])}` }
    },
    {
      name: 'v7-installed-consent-store-exact-imports',
      severity: 'error',
      from: { path: installedConsentStore },
      to: { pathNot: `${installedPilotRole}|${oauthContract}|${anchored(['adapters/crypto/v7-hpke.ts', 'adapters/crypto/v7-local-store.ts', 'core/contract/v7-wire.ts', 'core/domain/primitives.ts', 'core/domain/result.ts', 'crypto', 'node:crypto'])}|^node_modules/([.]pnpm/[^/]+/node_modules/|)zod(/|$)` }
    },
    {
      name: 'v7-oauth-writer-exact-imports',
      severity: 'error',
      from: { path: oauthWriter },
      to: { pathNot: `${oauthContract}|${anchored(['adapters/crypto/v7-fence-restore.ts', 'adapters/crypto/v7-hpke.ts', 'adapters/crypto/v7-key-store/macos/backend.ts', 'adapters/crypto/v7-local-store.ts', 'adapters/crypto/v7-oauth-checkpoint.ts', 'core/contract/v7-wire.ts', 'core/domain/primitives.ts', 'core/domain/result.ts', 'crypto', 'node:crypto'])}|^node_modules/([.]pnpm/[^/]+/node_modules/|)zod(/|$)` }
    },
    {
      name: 'v7-reusable-auto-journal-exact-imports',
      severity: 'error',
      from: { path: reusableAutoJournal },
      to: { pathNot: `${liveWriteContract}|${anchored([wave9Contract('ha-fleet-rest'), 'adapters/crypto/v7-approval.ts', 'adapters/crypto/v7-approval-seal.ts', 'adapters/crypto/v7-credentials.ts', 'adapters/crypto/v7-local-store.ts', 'core/contract/v7-approval.ts', 'core/contract/v7-auto-read.ts', 'core/contract/v7-enrollment.ts', 'core/contract/v7-mailbox.ts', 'core/contract/v7-wire.ts', 'core/domain/errors.ts', 'core/domain/primitives.ts', 'core/domain/result.ts'])}|^node_modules/([.]pnpm/[^/]+/node_modules/|)zod(/|$)` }
    },
    {
      name: 'v7-drive-setup-exact-imports',
      severity: 'error',
      from: { path: driveSetup },
      to: { pathNot: `${driveSetupContract}|${anchored(['adapters/crypto/v7-credentials.ts', 'adapters/crypto/v7-hpke.ts', 'adapters/crypto/v7-local-store.ts', 'core/contract/v7-oauth.ts', 'core/contract/v7-wire.ts', 'core/domain/errors.ts', 'core/domain/primitives.ts', 'core/domain/result.ts', 'crypto', 'node:crypto'])}|${wave8Zod}` }
    },
    {
      name: 'v7-fleet-roster-exact-imports',
      severity: 'error',
      from: { path: fleetRoster },
      to: { pathNot: `${reusableAutoJournal}|${anchored(['adapters/crypto/v7-credentials.ts', 'adapters/crypto/v7-local-store.ts', 'core/contract/v7-auto-read.ts', 'core/contract/v7-fleet-roster.ts', 'core/contract/v7-wire.ts', 'core/domain/errors.ts', 'core/domain/primitives.ts', 'core/domain/result.ts', 'crypto', 'node:crypto', 'path', 'node:path'])}|${wave8Zod}` }
    },
    {
      name: 'v7-fleet-relay-app-exact-imports',
      severity: 'error',
      from: { path: fleetRelayApp },
      to: { pathNot: `${fleetRelayCore}|${anchored(['core/contract/v7-fleet-relay.ts', 'core/contract/v7-relay.ts', 'core/contract/v7-session.ts', 'core/contract/v7-wire.ts', 'core/contract/http-status.ts', 'core/domain/errors.ts', 'core/domain/primitives.ts', 'core/domain/result.ts', 'core/server/v7-session.ts', 'crypto', 'node:crypto'])}|^node_modules/([.]pnpm/[^/]+/node_modules/|)(hono|zod)(/|$)` }
    },
    {
      name: 'v7-fleet-relay-store-exact-imports',
      severity: 'error',
      from: { path: fleetRelayStore },
      to: { pathNot: `${fleetRelayCore}|${anchored(['core/contract/v7-fleet-relay.ts', 'core/contract/v7-wire.ts', 'core/domain/errors.ts', 'core/domain/primitives.ts', 'core/domain/result.ts', 'crypto', 'node:crypto'])}|^node_modules/([.]pnpm/[^/]+/node_modules/|)(@electric-sql/pglite|zod)(/|$)` }
    },
    ...wave9Edges.map(([file, contract, edges]) => ({
      name: `wave9-exact-imports:${file}`,
      severity: 'error',
      from: { path: anchored([file]) },
      to: { pathNot: `${anchored([wave9Contract(contract), wave9Contract('wire'), ...wave9Pure, ...edges])}|${wave8Zod}` },
    })),
    {
      name: 'wave9-native-port-type-only',
      severity: 'error',
      from: { path: anchored([wave9Roles]) },
      to: { path: keyStorePort, dependencyTypesNot: ['type-only'] },
    },
    {
      name: 'wave9-unshipped-entrypoints',
      severity: 'error',
      from: { pathNot: anchored(['e2e/v7-drive-preview.test.ts', 'e2e/v7-ha-fleet-rest.test.ts', 'e2e/v7-ha-wss.test.ts', 'e2e/v7-fleet-installed-role.test.ts', w10Drive, w10DriveTest, w10Joint, w10Cutover]) },
      to: { path: anchored(wave9Edges.map(([file]) => file)) },
    },
    ...w10Baseline.map(([target, allowed]) => ({
      name: `wave10-baseline-importers:${target}`,
      severity: 'error',
      from: { path: anchored([w10Drive, w10DriveTest, w10GmailTest, w10Joint, w10Cutover]), pathNot: anchored(allowed) },
      to: { path: anchored([target]) },
    })),
    ...w10Edges.flatMap(([file, test, edges]) => [
      { name: `wave10-exact-imports:${file}`, severity: 'error', from: { path: anchored([file]) }, to: { pathNot: `${anchored(edges)}|${wave8Zod}` } },
      { name: `wave10-fixture-only:${file}`, severity: 'error', from: { pathNot: anchored([test]) }, to: { path: anchored([file]) } },
    ]),
    ...oauthProtocols.map(([file, port]) => ({
      name: `v7-oauth-protocol-exact-imports:${file}`,
      severity: 'error',
      from: { path: anchored([file]) },
      to: { pathNot: `${anchored([port, 'core/contract/v7-oauth.ts', 'core/contract/v7-wire.ts', 'core/domain/primitives.ts', 'core/domain/result.ts', 'crypto', 'node:crypto'])}|^node_modules/([.]pnpm/[^/]+/node_modules/|)zod(/|$)` },
    })),
    {
      name: 'v7-oauth-ports-only-import-contract',
      severity: 'error',
      from: { path: oauthPorts },
      to: { pathNot: oauthContract }
    },
    {
      name: 'v7-oauth-ports-import-contract-type-only',
      severity: 'error',
      from: { path: oauthPorts },
      to: { path: oauthContract, dependencyTypesNot: ['type-only'] }
    },
    {
      name: 'v7-effect-runtime-exact-importers',
      severity: 'error',
      from: { pathNot: '^apps/executor/src/(approval/)?composition[.]ts$|[.]test[.]ts$' },
      to: { path: '^adapters/v7-executor/effect-runtime[.]ts$' }
    },
    {
      name: 'v7-scheduler-reaches-only-the-pass-surface',
      severity: 'error',
      from: { path: '^scripts/v7-executor-step[.]ts$' },
      to: { pathNot: '^apps/executor/src/mailbox-effect[.]ts$' }
    },
    {
      name: 'v7-pass-surface-reaches-only-the-approval-composition',
      severity: 'error',
      from: { path: '^apps/executor/src/mailbox-effect[.]ts$' },
      to: { pathNot: '^apps/executor/src/approval/composition[.]ts$' }
    },
    {
      name: 'v7-effect-permit-issued-by-runtime-only',
      severity: 'error',
      from: { pathNot: '^adapters/v7-executor/effect-runtime[.]ts$|[.]test[.]ts$' },
      to: { path: permitPath, dependencyTypesNot: ['type-only'] }
    },
    {
      name: 'v7-record-validation-exact-importers',
      severity: 'error',
      from: { pathNot: '^adapters/v7-executor/effect-runtime[.]ts$|[.]test[.]ts$' },
      to: { path: '^adapters/v7-executor/seat-record[.]ts$' }
    },
    {
      name: 'v7-seat-planner-direct-pure',
      severity: 'error',
      from: { path: planner },
      to: { pathNot: plannerPure }
    },
    {
      name: 'v7-seat-planner-transitive-pure',
      severity: 'error',
      from: { path: planner },
      to: { reachable: true, pathNot: `${planner}|${plannerPure}` }
    },
    {
      name: 'only-executor-composes-v7-scoped-read',
      severity: 'error',
      from: { pathNot: '^adapters/v7-executor/effect-runtime[.]ts$|[.]test[.]ts$' },
      to: { path: '^adapters/http/v7-scoped-read[.]ts$' }
    },
    {
      name: 'v7-scoped-read-pinned-transport-only',
      severity: 'error',
      from: { path: '^adapters/http/v7-scoped-read[.]ts$' },
      to: { pathNot: '^(core/contract/v7-scoped-read[.]ts|adapters/v7-executor/effect-permit[.]ts|(node:)?(crypto|http|tls))$|^node_modules/([.]pnpm/[^/]+/node_modules/zod|zod)(/|$)' }
    },
    {
      name: 'only-executor-composes-v7-relay-transport',
      severity: 'error',
      from: { pathNot: '^adapters/v7-executor/effect-runtime[.]ts$|[.]test[.]ts$' },
      to: { path: '^adapters/http/v7-relay-transport[.]ts$' }
    },
    {
      name: 'v7-relay-transport-pinned-only',
      severity: 'error',
      from: { path: '^adapters/http/v7-relay-transport[.]ts$' },
      to: { pathNot: '^(core/contract/v7-(mailbox|relay|scoped-read)[.]ts|adapters/v7-executor/effect-permit[.]ts|(node:)?(crypto|http|tls))$|^node_modules/([.]pnpm/[^/]+/node_modules/zod|zod)(/|$)' }
    },
    {
      name: 'v7-executor-never-reaches-shared-egress',
      severity: 'error',
      comment: 'The executor custody graph keeps its own pinned transport; the shared A1 egress edge and its helpers stay outside it',
      from: { path: '^(apps/executor/|adapters/v7-executor/|adapters/http/(v7-scoped-read|v7-relay-transport)[.]ts$)', pathNot: '[.]test[.]ts$' },
      to: { reachable: true, path: '^adapters/http/(egress-client|websocket-egress|placement|scrub|address-policy|sent-url)[.]ts$' }
    },
    {
      name: 'v7-executor-cannot-reach-a1-network', severity: 'error',
      from: { path: anchored(roots) },
      to: { reachable: true, path: '^(adapters/google/|adapters/http/(?!(v7-scoped-read|v7-relay-transport)[.]ts$)|apps/(?:server|owner|control-plane)/|core/server/)' }
    },
    {
      name: 'v7-transfer-has-no-custody-keys',
      severity: 'error',
      from: { path: '^apps/owner/src/transport/', pathNot: '[.]test[.]ts$' },
      to: { pathNot: '^(apps/owner/src/transport/composition[.]ts|core/client/v7-relay[.]ts|core/contract/(v7-relay|v7-mailbox|v7-wire|http-status)[.]ts|adapters/crypto/v7-(local-store|object-id)[.]ts|(node:)?crypto)$' }
    },
    {
      name: 'offline-files-through-local-store',
      severity: 'error',
      from: { path: '^(apps/(executor|owner)/|adapters/crypto/v7-|adapters/v7-executor/)', pathNot: '^(adapters/crypto/v7-(local-store|process-lock)|adapters/v7-executor/effect-runtime)[.]ts$|[.]test[.]ts$' },
      to: { path: '^(node:)?fs(/promises)?$' }
    },
    {
      name: 'executor-no-owner-kit',
      severity: 'error',
      from: { path: '^apps/executor/', pathNot: '[.]test[.]ts$' },
      to: { path: '^apps/owner/|^adapters/crypto/v7-kit[.]ts$' }
    },
    {
      name: 'executor-crypto-composition-only',
      severity: 'error',
      from: { path: '^apps/(executor|owner)/', pathNot: '/composition[.]ts$|[.]test[.]ts$' },
      to: { path: '^adapters/' }
    },
    {
      name: 'process-lock-has-only-local-store-callers',
      severity: 'error',
      from: { pathNot: '^(adapters/crypto/v7-local-store|adapters/v7-store/database)[.]ts$|[.]test[.]ts$' },
      to: { path: '^adapters/crypto/v7-process-lock[.]ts$' }
    },
    {
      name: 'executor-is-not-an-a1-dependency',
      severity: 'error',
      from: { path: '^(apps/(server|cli|web)/|core/(client|server)/|adapters/)', pathNot: '^adapters/crypto/v7-|^adapters/v7-executor/(effect-runtime|seat-record)[.]ts$|^adapters/v7-store/database[.]ts$|[.]test[.]ts$' },
      to: { path: '^apps/(executor|owner)/|^adapters/crypto/v7-' }
    },
    {
      name: 'v7-store-only-imports-storage-crypto-helpers',
      severity: 'error',
      from: { path: '^adapters/v7-store/database[.]ts$' },
      to: { path: '^apps/(executor|owner)/|^adapters/crypto/v7-(?!(object-id|process-lock)[.]ts$)' }
    },
    {
      name: 'control-plane-v7-runtime-only',
      severity: 'error',
      from: { path: '^(apps/control-plane/src/|adapters/v7-store/|adapters/crypto/v7-process-lock[.]ts$|core/server/v7-(mailbox|objects)[.]ts$)', pathNot: `[.]test[.]ts$|${v7PlaneWave5}|${fleetRelayApp}|${fleetRelayStore}` },
      to: { pathNot: v7PlaneTargets }
    },
    {
      name: 'control-plane-v7-app-exact-imports',
      severity: 'error',
      from: { path: anchored(['apps/control-plane/src/app.ts']) },
      to: { pathNot: `${v7PlaneTargets}|${anchored(['apps/control-plane/src/session.ts'])}` }
    },
    {
      name: 'control-plane-v7-session-exact-imports',
      severity: 'error',
      from: { path: anchored(['apps/control-plane/src/session.ts']) },
      to: { pathNot: `${anchored(['apps/control-plane/src/authority.ts', 'apps/control-plane/src/config.ts', 'core/contract/v7-relay.ts', 'core/contract/v7-session.ts', 'core/contract/v7-wire.ts', 'core/server/v7-session.ts', 'crypto', 'node:crypto'])}|^node_modules/([.]pnpm/[^/]+/node_modules/|)hono(/|$)` }
    },
    {
      name: 'core-server-v7-session-exact-imports',
      severity: 'error',
      from: { path: anchored(['core/server/v7-session.ts']) },
      to: { pathNot: anchored(['core/contract/v7-session.ts', 'core/contract/v7-wire.ts', 'core/domain/errors.ts', 'core/domain/primitives.ts', 'core/domain/result.ts']) }
    },
    {
      name: 'v7-off-node-restore-exact-imports',
      severity: 'error',
      from: { path: anchored(['adapters/v7-store/off-node-restore.ts']) },
      to: { pathNot: `${anchored(['adapters/v7-store/ciphertext-backup.ts', 'core/contract/v7-relay.ts', 'core/contract/v7-wire.ts', 'core/domain/primitives.ts', 'core/domain/result.ts', 'crypto', 'node:crypto', 'fs', 'node:fs', 'fs/promises', 'node:fs/promises', 'path', 'node:path'])}|^node_modules/([.]pnpm/[^/]+/node_modules/|)zod(/|$)` }
    },
    {
      name: 'a1-cannot-import-the-v7-plane-or-store',
      severity: 'error',
      from: { path: '^(apps/(server|cli|web)/|adapters/|core/server/)', pathNot: '^adapters/v7-store/|^core/server/v7-(mailbox|objects|fleet-relay)[.]ts$|[.]test[.]ts$' },
      to: { path: '^(apps/control-plane/|adapters/v7-store/|core/server/v7-(mailbox|objects|session|fleet-relay)[.]ts$)' }
    },
    { name: 'web-never-server-side', severity: 'error', from: { path: '^apps/web' }, to: { path: '^(core/server|adapters|apps/(server|cli))' } },
    { name: 'cli-is-api-client-only', severity: 'error', from: { path: '^apps/cli' }, to: { path: '^(core/server|adapters|apps/(server|web))' } }
  ],
  options: {
    doNotFollow: { path: 'node_modules' },
    tsPreCompilationDeps: true,
    tsConfig: { fileName: 'tsconfig.json' },
    enhancedResolveOptions: { exportsFields: ['exports'], conditionNames: ['import', 'require', 'node', 'default'] },
    knownViolations: [{
      type: 'dependency',
      from: 'apps/server/src/version.ts',
      to: 'package.json',
      rule: { name: 'server-side-stays-inside', severity: 'error' }
    }]
  }
};
