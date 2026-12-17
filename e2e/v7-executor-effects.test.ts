import { readdir, readFile } from 'node:fs/promises';
import { join, posix } from 'node:path';

import ts from 'typescript';
import { describe, expect, expectTypeOf, it, vi } from 'vitest';

import type { V7PublishedOutput } from '#adapters/crypto/v7-local-store.ts';
import { runV7TerminalCommand, withSeat, type issueV7PreparedRead, type publishV7SeatBytes, type V7EffectGate, type v7RejectDelivery, type v7SeatStatus,
  type V7Terminal, type writeV7SeatProof } from '#adapters/v7-executor/effect-runtime.ts';
import { EXIT_CODE_BY_ERROR_CODE } from '#core/contract/http-status.ts';
import { ok } from '#core/domain/result.ts';
import { createV7MailboxClient } from '#core/client/v7-mailbox.ts';
import { v7MailRecordSchema, v7ReceiptDispatchSchema } from '#core/contract/v7-mailbox.ts';
import type { V7EffectDeadline } from '#core/contract/v7-approval.ts';
import type { V7AuthorizeSocket, V7EffectPermit } from '#adapters/v7-executor/effect-permit.ts';
import type { sendV7RelayRequest } from '#adapters/http/v7-relay-transport.ts';
import type { sendV7ScopedRead } from '#adapters/http/v7-scoped-read.ts';
import { repoRoot } from '../scripts/v7-fixture.ts';
import { planner, productionClosure, inspectProductionClosure, builtinEdges, forbiddenBuiltin, forbiddenPackage, clockUse, eventTimeRead, implicitBodyParser, scheduler, runtime, terminalLeak, timeSources } from '../.v7-executor-closure.js';
import { implicitMultipart } from '../scripts/v7-clock-fixtures.ts';

const app = 'apps/executor/src';
const approval = `${app}/approval/composition.ts`;
const scoped = 'adapters/http/v7-scoped-read.ts';
const scopedContract = 'core/contract/v7-scoped-read.ts';
const scopedSpecifier = '#core/contract/v7-scoped-read.ts';
const relay = 'adapters/http/v7-relay-transport.ts';
const permitModule = 'adapters/v7-executor/effect-permit.ts';
const snapshotRuntime = runtime;
const executorClosure = productionClosure();
const transport = 'adapters/http/egress-client.ts';
const localStore = 'adapters/crypto/v7-local-store.ts';
const processLock = 'adapters/crypto/v7-process-lock.ts';
const mailboxClient = 'core/client/v7-mailbox.ts';
const knownCalls = new Set([
  'issueV7Effect', 'issueV7PreparedRead', 'openPreparedRead', 'v7EffectDeadline', 'v7ApprovalChallengeDeadline', 'v7EffectGate', 'saveBefore', 'save', 'saveV7ApprovalJournalInSession', 'prepareV7ScopedReadInSession', 'confirmV7AgentReceipt', 'confirmV7SeatStatus', 'sampleV7SeatClock', 'grantDeadline', 'confirmExpiry', 'checkV7EffectTime', 'checkV7ProposalWindow', 'checkV7SeatWindow', 'classifyV7EffectTime', 'resultGate', 'gate', 'runV7SnapshotCommand', 'publishV7SeatBytes', 'writeV7SeatProof', 'v7SeatStatus', 'v7SeatInspection', 'v7ConsoleStatus',
  'v7RejectDelivery', 'confirmV7JournalOccupied', 'isV7RejectedDelivery', 'v7DeliveryRejection', 'sendV7ScopedRead', 'sendV7RelayRequest', 'exchangeV7Pinned', 'stdout', 'stderr', 'process.stdout.write', 'process.stderr.write',
  'invoke', 'pollV7DeliveryInSession', 'settleV7PolledDeliveryInSession', 'concludeV7PolledDeliveryInSession', 'confirmV7OutboxRetryInSession', 'sendV7MailInSession', 'acknowledgeV7DeliveryInSession',
  'readV7PollRotationInSession', 'rotateV7PollPassInSession', 'node:http.request', 'node:tls.connect', 'node:net.connect', 'socket-send', 'socket-open', 'send',
  'publishV7Bytes', 'writeV7BytesExclusive', 'writeV7File', 'writeV7ProofFile', 'readV7Pinned', 'createEgressClient', 'createSocketTransport', 'socketTransport',
]);
const rawModules = /^(?:node:)?(?:fs|net|tls|http2?|https|child_process|dns|dgram)(?:\/|$)/u;
const rawName = /^node:(?:fs|net|tls|http2?|https|child_process|dns|dgram)(?:[/.]|$)/u;
const handleMethods = new Set(['appendFile', 'chmod', 'chown', 'createWriteStream', 'datasync', 'sync', 'truncate', 'utimes', 'write', 'writeFile', 'writev']);
const requestMethods = new Set(['end', 'flushHeaders', 'write']);
const socketMethods = new Set(['end', 'write']);
const socketTypes = ['node:net.Socket', 'node:tls.TLSSocket'] as const;
const rawGlobals = new Set(['Date.now', 'process.kill', 'fetch', 'WebSocket', 'XMLHttpRequest', 'Bun.write', 'Deno.writeFile']);
const localStoreCalls = new Set(['publishV7Bytes', 'writeV7BytesExclusive', 'writeV7File', 'writeV7ProofFile']);
const allowedLocalStore = new Set(['V7UnheldDirectory', 'createV7Directory', 'isV7FileError', 'readV7Bytes', 'requireV7File', 'seatDestination',
  'v7ApprovalStateInvalid', 'v7DirectoryInvalid', 'v7PathExists', 'withV7Lock']);
const passSurface = '../apps/executor/src/mailbox-effect.ts';
const thinScheduler = `import { runV7ScheduledPass } from '${passSurface}';

if (import.meta.main) process.exitCode = await runV7ScheduledPass(process.argv.slice(2));
`;
const relayCalls = new Set(['sendV7MailInSession', 'acknowledgeV7DeliveryInSession']);
const pinnedContinuation = { 'socket-open': 'authorizeConnect', 'socket-send': 'authorizeRequest' } as const;
const scopedImports = new Set(['node:crypto', 'node:http', 'node:tls', 'zod', '#core/contract/v7-scoped-read.ts', '#adapters/v7-executor/effect-permit.ts']);
const scopedConnect = `{ host: loopback, port: peer.connectPort, servername: peer.host, ca: [...options.trustAnchors],
  checkServerIdentity: checkPinnedIdentity(peer.spki), rejectUnauthorized: true, ALPNProtocols: ['http/1.1'] }`;
const scopedPath = `path: options.profileId === 'ha.rest.status.v1' ? v7CompiledHaRead.path
          : options.profileId === 'fixture.status.v1' ? v7CompiledStatusRead.path : v7CompiledRead.path`;
const scopedHost = "profileId === 'ha.rest.status.v1' ? v7HaFixturePeerName : v7FixturePeerName";
const scopedStatus = "(id: V7ReadProfileId) => id === 'fixture.status.v1' || id === 'ha.rest.status.v1'";
const scopedDeclaration = {
  v7FixturePeerName: "'fixture.invalid'", v7HaFixturePeerName: "'ha-z8m.test'",
  v7CompiledRead: ["`https://${v7FixturePeerName}` as const", "'/v7/metric'"],
  v7CompiledStatusRead: ["`https://${v7FixturePeerName}` as const", "'/v7/status'"],
  v7CompiledHaRead: ["`https://${v7HaFixturePeerName}` as const", "'/api/'"],
  v7IsStatusReadProfile: scopedStatus,
} as const;
const scopedRequest = `{ method: v7CompiledRead.method, ${scopedPath}, setHost: false, createConnection: () => secure,
  headers: { host: peer.host, 'user-agent': 'ztab-v7-executor', accept: 'application/json', authorization: options.authorization } }`;
const relayImports = new Set(['node:crypto', 'node:http', 'node:tls', 'zod', '#core/contract/v7-mailbox.ts', '#core/contract/v7-relay.ts',
  '#core/contract/v7-scoped-read.ts', '#adapters/v7-executor/effect-permit.ts']);
const relayConnect = `{ host: peer.address, port: peer.connectPort, servername: peer.host, ca: [...options.trustAnchors], minVersion: 'TLSv1.3',
  checkServerIdentity: checkPinnedIdentity(peer.spki), rejectUnauthorized: true, ALPNProtocols: ['http/1.1'] }`;
const relayRequest = `{ method, path, setHost: false, createConnection: () => secure,
  headers: { host: peer.authority, 'user-agent': 'ztab-v7-executor', accept: 'application/json', authorization: options.authorization,
    ...(body === undefined ? {} : { 'content-type': v7MailboxMediaType, 'content-length': String(body.byteLength) }) } }`;
const relaySecureConnect = `() => { clearTimeout(connectTimer); if (settled || !secure.authorized || secure.getProtocol() !== 'TLSv1.3') { fail(); return; }
  pending.push(peer.authorizeRequest(cancel.signal, (permit) => { return sendRequest({ kind: 'pinned', permit, signal: cancel.signal }); })
    .then(() => { if (!sent) fail(); }, fail)); }`;
const relayExchange = `{ trustAnchors: [peer.data.ca],
  pinnedHttpsPeer: { host: origin.hostname, address: peer.data.address, connectPort: peer.data.port, authority: origin.host,
    spki: peer.data.spki, authorizeConnect: authorize, authorizeRequest: authorize },
  authorization: \`Bearer \${bearer.data}\`, request: exchange.data, connectTimeoutMs: 2000,
  timeoutMs: Math.min(v7MailboxRequestTimeoutMs, deadline - now), maxResponseBytes: v7MailboxLimits.requestBytes, signal, }`;
const relayRequestParser = `z.strictObject({ method: z.enum(['GET', 'POST']), path: z.string().max(256).regex(/^\\/v7\\/[A-Za-z0-9_-]+(?:\\/[A-Za-z0-9_-]+)*$/u),
  body: z.instanceof(Uint8Array).refine((body) => body.byteLength <= v7MailboxLimits.requestBytes).optional(), })`;
const relayParsed: Readonly<Record<string, readonly [string, string, string, number]>> = {
  peer: ['v7RelayPeerSchema.safeParse(relay)', 'v7RelayPeerSchema', 'relay', 0],
  bearer: ['v7RelayTokenSchema.safeParse(token)', 'v7RelayTokenSchema', 'token', 1],
  exchange: ['relayRequestSchema.safeParse(request)', 'relayRequestSchema', 'request', 2],
};
const relaySession = `sendV7RelayRequest(relay, token, request, deadline.at, seat.sample, async (signal, issue) => { await seat.issueScoped(deadline, signal, issue); },
  seat.commandSignal)`;
const declaredRaw: Record<string, readonly string[]> = {
  [scoped]: ['checkPinnedIdentity>node:tls.checkServerIdentity', 'readV7Pinned>node:tls.connect', 'readV7Pinned>node:http.request',
    'readV7Pinned>node:http.ClientRequest.end'],
  [relay]: ['checkPinnedIdentity>node:tls.checkServerIdentity', 'exchangeV7Pinned>node:tls.connect', 'exchangeV7Pinned>node:http.request',
    'exchangeV7Pinned>node:http.ClientRequest.end'],
  [processLock]: ['removeIntent>node:fs/promises.rmdir', 'processStart>node:fs/promises.readFile', 'processStart>process.kill',
    'processScope>node:fs/promises.readFile', 'processScope>node:fs/promises.readlink', 'hasOtherIntent>node:fs/promises.readdir',
    'acquireV7ProcessLock>node:fs/promises.readlink', 'acquireV7ProcessLock>node:fs/promises.mkdir'],
  [snapshotRuntime]: ['confirmSeatName>node:fs.lstatSync', 'readSeat>node:fs/promises.open', 'readSeat>node:fs.FileHandle.stat', 'readSeat>node:fs.FileHandle.read',
    'readSeat>node:fs.FileHandle.sync', 'readSeat>node:fs/promises.lstat', 'readSeat>node:fs.FileHandle.close',
    'publishSnapshot>node:fs/promises.open', 'publishSnapshot>node:fs.FileHandle.writeFile',
    'publishSnapshot>node:fs.FileHandle.sync', 'publishSnapshot>node:fs.FileHandle.close',
    'publishSnapshot>node:fs/promises.link', 'publishSnapshot>node:fs/promises.unlink', 'readRelayConfig>node:fs/promises.open',
    'readRelayConfig>node:fs.FileHandle.stat', 'readRelayConfig>node:fs.FileHandle.read', 'readRelayConfig>node:fs.FileHandle.close'],
  [transport]: ['createSystemResolver>node:dns/promises.Resolver', 'createSocketTransport>node:tls.connect', 'createSocketTransport>node:net.connect', 'createSocketTransport>node:http.request',
    'createSocketTransport>node:http.ClientRequest.end'],
  [localStore]: ['readV7File>node:fs/promises.open', 'inspectV7Bytes>node:fs/promises.open', 'writeV7BytesExclusive>node:fs/promises.open',
    'writeV7BytesExclusive>node:fs.FileHandle.writeFile', 'writeV7BytesExclusive>node:fs.FileHandle.sync',
    'syncV7Directory>node:fs/promises.open', 'syncV7Directory>node:fs.FileHandle.sync', 'PublishedOutput>node:fs.lstatSync', 'publishV7Bytes>node:fs/promises.open',
    'publishV7Bytes>node:fs.FileHandle.writeFile', 'publishV7Bytes>node:fs.FileHandle.sync', 'publishV7Bytes>gate>node:fs/promises.link',
    'publishV7Bytes>node:fs/promises.unlink', 'publishV7Bytes>inspectV7Bytes>node:fs.FileHandle.sync', 'publishV7Bytes>node:fs/promises.unlink',
    'isV7IrregularFile>node:fs/promises.lstat', 'v7PathExists>node:fs/promises.lstat', 'createV7Directory>node:fs/promises.mkdir',
    'replaceV7Record>node:fs/promises.open', 'replaceV7Record>node:fs.FileHandle.writeFile', 'replaceV7Record>node:fs.FileHandle.sync',
    'replaceV7Record>gate>node:fs/promises.rename', 'replaceV7Record>node:fs/promises.unlink', 'withV7Lock>node:fs/promises.lstat',
    'seatDestination>node:fs/promises.realpath', 'seatDestination>node:fs/promises.realpath', 'seatDestination>node:fs/promises.lstat',
    'seatDestination>node:fs/promises.lstat'],
};

const sourceProgram = (paths: readonly string[], synthetic?: { path: string; text: string }) => {
  const host = ts.createCompilerHost({});
  const original = host.getSourceFile.bind(host);
  host.getSourceFile = (name, version, ...rest) => synthetic && name === join(repoRoot, synthetic.path)
    ? ts.createSourceFile(name, synthetic.text, version, true) : original(name, version, ...rest);
  return ts.createProgram(paths.map((path) => join(repoRoot, path)), { noResolve: true, noLib: true, types: [] }, host);
};

const tokens = (source: string) => {
  const scanner = ts.createScanner(ts.ScriptTarget.Latest, true, ts.LanguageVariant.Standard, source);
  const result: string[] = [];
  const templates: number[] = [];
  let depth = 0;
  for (let kind = scanner.scan(); kind !== ts.SyntaxKind.EndOfFileToken; kind = scanner.scan()) {
    if (kind === ts.SyntaxKind.OpenBraceToken) depth += 1;
    else if (kind === ts.SyntaxKind.CloseBraceToken && templates.at(-1) === depth) {
      templates.pop();
      kind = scanner.reScanTemplateToken(false);
    } else if (kind === ts.SyntaxKind.CloseBraceToken) depth -= 1;
    if (kind === ts.SyntaxKind.TemplateHead || kind === ts.SyntaxKind.TemplateMiddle) templates.push(depth);
    result.push(scanner.getTokenText());
  }
  return JSON.stringify(result);
};

const inspect = (path: string, program: ts.Program) => {
  const tree = program.getSourceFile(join(repoRoot, path));
  if (!tree) throw new Error(`Missing inventory source: ${path}`);
  const checker = program.getTypeChecker();
  const declared = [...declaredRaw[path] ?? []];
  const calls: string[] = [];
  const raw: string[] = [];
  const bypass: string[] = [];
  const rotation = new Set<string>();
  const moduleName = (module: ts.Expression) => {
    if (!ts.isStringLiteral(module)) return '';
    return rawModules.test(module.text) && !module.text.startsWith('node:') ? `node:${module.text}` : module.text;
  };
  const snapshotReads = new Set(['stat', 'read', 'close']);
  const sessionOpeners = new Set(['withSeat', 'withV7PassSeat', 'withV7Lock', 'afterV7ForecastHorizon', 'startCommand', 'acquireV7ProcessLock']);
  const symbolName = (node: ts.Expression, seen = new Set<ts.Node>()): string => {
    if (seen.has(node)) return '';
    seen.add(node);
    if (ts.isParenthesizedExpression(node)) return symbolName(node.expression, seen);
    if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.QuestionQuestionToken) {
      const left = symbolName(node.left, seen);
      return left === symbolName(node.right, seen) ? left : '';
    }
    if (ts.isPropertyAccessExpression(node) || ts.isElementAccessExpression(node)) {
      const member = ts.isPropertyAccessExpression(node) ? node.name.text
        : ts.isStringLiteral(node.argumentExpression) ? node.argumentExpression.text : '';
      const owner = symbolName(node.expression, seen);
      if (owner === 'FileHandle' && (handleMethods.has(member) || path === snapshotRuntime && snapshotReads.has(member))) return `node:fs.FileHandle.${member}`;
      if (owner === 'ClientRequest' && requestMethods.has(member)) return `node:http.ClientRequest.${member}`;
      if (socketTypes.some((type) => type === owner)) return socketMethods.has(member) ? `${owner}.${member}` : member;
      if (['Date', 'Math', 'performance', 'process', 'process.stdout', 'process.stderr', 'Bun', 'Deno'].includes(owner) || owner.startsWith('node:')) {
        return `${owner}.${member}`;
      }
      return member;
    }
    if (!ts.isIdentifier(node)) return '';
    const declaration = checker.getSymbolAtLocation(node)?.declarations?.[0];
    if (declaration && ts.isImportSpecifier(declaration)) {
      const module = moduleName(declaration.parent.parent.parent.moduleSpecifier);
      const imported = (declaration.propertyName ?? declaration.name).text;
      return module.startsWith('node:') ? `${module}.${imported}` : imported;
    }
    if (declaration && (ts.isNamespaceImport(declaration) || ts.isImportClause(declaration))) {
      const clause = ts.isImportClause(declaration) ? declaration : declaration.parent;
      const module = moduleName(clause.parent.moduleSpecifier);
      if (module) return module;
    }
    if (declaration && (ts.isVariableDeclaration(declaration) || ts.isParameter(declaration))) {
      const type = declaration.type;
      const members = type && ts.isUnionTypeNode(type) ? type.types : type ? [type] : [];
      for (const member of members) {
        if (!ts.isTypeReferenceNode(member) || !ts.isIdentifier(member.typeName)) continue;
        const imported = symbolName(member.typeName, seen);
        if (imported === 'node:fs/promises.FileHandle') return 'FileHandle';
        if (imported === 'node:http.ClientRequest') return 'ClientRequest';
        if (socketTypes.some((type) => type === imported)) return imported;
      }
    }
    if (declaration && ts.isVariableDeclaration(declaration) && declaration.initializer) {
      const initializer = declaration.initializer;
      const awaited = ts.isAwaitExpression(initializer) ? initializer.expression : initializer;
      const opened = ts.isCallExpression(awaited) && ts.isPropertyAccessExpression(awaited.expression) && awaited.expression.name.text === 'catch'
        ? awaited.expression.expression : awaited;
      if (ts.isCallExpression(opened)) {
        const construct = symbolName(opened.expression, new Set(seen));
        if (construct === 'node:fs/promises.open') return 'FileHandle';
        if (construct === 'node:http.request') return 'ClientRequest';
        if (construct === 'node:net.connect' || construct === 'node:tls.connect') return construct === 'node:net.connect' ? socketTypes[0] : socketTypes[1];
      }
      if (ts.isArrowFunction(initializer) && initializer.parameters[0]?.type?.getText(tree) === 'SocketAuthorization') {
        const effects = new Set<string>();
        const visitSocket = (child: ts.Node) => {
          if (ts.isFunctionLike(child)) return;
          if (ts.isCallExpression(child)) effects.add(symbolName(child.expression, seen));
          ts.forEachChild(child, visitSocket);
        };
        visitSocket(initializer.body);
        if (effects.has('node:http.request')) return 'socket-send';
        if (effects.has('node:tls.connect') || effects.has('node:net.connect')) return 'socket-open';
      }
      return ts.isArrowFunction(initializer) || ts.isFunctionExpression(initializer) ? node.text : symbolName(initializer, seen);
    }
    return node.text;
  };
  const site = (node: ts.Node) => {
    const continuations: string[] = [];
    let owner = '';
    for (let child = node, parent = node.parent; parent !== tree; child = parent, parent = parent.parent) {
      if (ts.isFunctionLike(child) && ts.isCallExpression(parent) && parent.arguments.some((argument) => argument === child)) {
        continuations.unshift(symbolName(parent.expression) || parent.expression.getText(tree));
      }
      if (parent.parent === tree) owner = ts.isVariableStatement(parent) ? parent.declarationList.declarations[0]?.name.getText(tree) ?? ''
        : ts.isFunctionDeclaration(parent) || ts.isClassDeclaration(parent) ? parent.name?.text ?? '' : '';
    }
    return [owner, ...continuations].join('>');
  };
  const functionAt = (node: ts.Node) => {
    for (let ancestor = node.parent; ancestor !== tree; ancestor = ancestor.parent) {
      if (ts.isFunctionLike(ancestor)) return ancestor;
    }
    return undefined;
  };
  const synchronous = (boundary: ts.SignatureDeclaration | undefined) => {
    if (!boundary || (ts.canHaveModifiers(boundary) && ts.getModifiers(boundary)?.some(({ kind }) => kind === ts.SyntaxKind.AsyncKeyword))) return false;
    const suspends = (node: ts.Node): boolean => {
      if (node !== boundary && ts.isFunctionLike(node)) return false;
      return ts.isAwaitExpression(node) || ts.isYieldExpression(node) || (ts.forEachChild(node, (child) => suspends(child) || undefined) ?? false);
    };
    return !suspends(boundary);
  };
  const callbackCallee = (boundary: ts.SignatureDeclaration | undefined) => {
    const call = boundary?.parent;
    return boundary && call && ts.isCallExpression(call) && call.arguments.some((argument) => argument === boundary)
      ? symbolName(ts.isCallExpression(call.expression) ? call.expression.expression : call.expression) : undefined;
  };
  const permitParameter = (member: ts.ObjectLiteralElementLike | undefined) => {
    const symbol = member && ts.isShorthandPropertyAssignment(member) ? checker.getShorthandAssignmentValueSymbol(member)
      : member && ts.isPropertyAssignment(member) && ts.isIdentifier(member.initializer) ? checker.getSymbolAtLocation(member.initializer) : undefined;
    const parameter = symbol?.declarations?.[0];
    if (!parameter || !ts.isParameter(parameter) || !ts.isArrowFunction(parameter.parent)) return undefined;
    const continuation = parameter.parent.parent;
    return ts.isCallExpression(continuation) && continuation.arguments[1] === parameter.parent ? parameter.parent : undefined;
  };
  const socketCall = (name: 'socket-open' | 'socket-send', node: ts.CallExpression) => {
    const first = node.arguments[0];
    const member = (key: string) => first && ts.isObjectLiteralExpression(first) ? first.properties.find((property) =>
      property.name?.getText(tree) === key) : undefined;
    const kind = member('kind');
    const label = kind && ts.isPropertyAssignment(kind) && ts.isStringLiteral(kind.initializer) ? kind.initializer.text : '?';
    if (label === 'unpinned') return `${name}:unpinned`;
    const guard = label === 'pinned' ? permitParameter(member('permit')) : undefined;
    const origin = callbackCallee(guard) ?? '?';
    const site = `${name}:${label}@${origin}`;
    if (origin !== pinnedContinuation[name]) bypass.push(site);
    else if (functionAt(node) !== guard || !synchronous(guard)) bypass.push(`${site}:deferred`);
    return site;
  };
  const precedingStatements = (node: ts.Node) => {
    const statement = ts.findAncestor(node, (ancestor): ancestor is ts.Statement => ts.isStatement(ancestor) && ts.isBlock(ancestor.parent));
    const block = statement?.parent;
    return statement && block && ts.isBlock(block) ? block.statements.slice(0, block.statements.indexOf(statement)).reverse() : [];
  };
  const admittedRelayCall = (node: ts.Node) => {
    for (const statement of precedingStatements(node)) {
      if (ts.isIfStatement(statement) && tokens(statement.expression.getText(tree)) === tokens('!admit(v7MailboxRequestTimeoutMs)') &&
        ts.isReturnStatement(statement.thenStatement)) return true;
      const relays = (child: ts.Node): boolean => (ts.isCallExpression(child) && relayCalls.has(symbolName(child.expression))) ||
        (ts.forEachChild(child, (next) => relays(next) || undefined) ?? false);
      if (relays(statement)) return false;
    }
    return false;
  };
  const settledRelaySend = (node: ts.CallExpression) => precedingStatements(ts.findAncestor(node, (ancestor) => ts.isIfStatement(ancestor) &&
    tokens(ancestor.expression.getText(tree)) === tokens('reply && lane.reply !== null')) ?? node).some((statement) => tokens(statement.getText(tree)) ===
    tokens("if (!settled.ok || settled.value.kind === 'occupied') return settled.ok ? passed(0) : settled;")) &&
    node.arguments[4]?.getText(tree) === 'deadline';
  const inspectIssue = (node: ts.Node, name: string, label: string) => {
    const boundary = functionAt(node);
    if (name === 'node:fs/promises.rename' || name === 'node:fs/promises.link' && path !== snapshotRuntime) {
      if (callbackCallee(boundary) !== 'gate' || !synchronous(boundary)) bypass.push(`${label}:deferred`);
    }
    const expected = name === 'node:http.request' || name === 'node:http.ClientRequest.end' ? 'socket-send'
      : name === 'node:tls.connect' || name === 'node:net.connect' ? 'socket-open' : undefined;
    if (expected !== undefined) {
      const declaration = boundary?.parent;
      if (!declaration || !ts.isVariableDeclaration(declaration) || !ts.isIdentifier(declaration.name) ||
        symbolName(declaration.name) !== expected || !synchronous(boundary)) bypass.push(`${label}:deferred`);
    }
  };
  const written = new Set<ts.Symbol>();
  const targetRoot = (node: ts.Expression): ts.Expression => ts.isPropertyAccessExpression(node) || ts.isElementAccessExpression(node) ||
    ts.isParenthesizedExpression(node) || ts.isNonNullExpression(node) ? targetRoot(node.expression) : node;
  const markWritten = (target: ts.Node) => {
    if (ts.isIdentifier(target)) {
      const symbol = ts.isShorthandPropertyAssignment(target.parent) ? checker.getShorthandAssignmentValueSymbol(target.parent)
        : checker.getSymbolAtLocation(target);
      if (symbol) written.add(symbol);
    } else if (ts.isPropertyAccessExpression(target) || ts.isElementAccessExpression(target) || ts.isParenthesizedExpression(target) ||
      ts.isNonNullExpression(target)) {
      markWritten(targetRoot(target));
    } else if (ts.isPropertyAssignment(target)) {
      markWritten(target.initializer);
    } else {
      ts.forEachChild(target, markWritten);
    }
  };
  const findWrites = (node: ts.Node) => {
    if (ts.isBinaryExpression(node) && node.operatorToken.kind >= ts.SyntaxKind.FirstAssignment &&
      node.operatorToken.kind <= ts.SyntaxKind.LastAssignment) markWritten(node.left);
    if ((ts.isPrefixUnaryExpression(node) || ts.isPostfixUnaryExpression(node)) &&
      (node.operator === ts.SyntaxKind.PlusPlusToken || node.operator === ts.SyntaxKind.MinusMinusToken)) markWritten(node.operand);
    if (ts.isDeleteExpression(node)) markWritten(node.expression);
    if ((ts.isForOfStatement(node) || ts.isForInStatement(node)) && !ts.isVariableDeclarationList(node.initializer)) markWritten(node.initializer);
    ts.forEachChild(node, findWrites);
  };
  findWrites(tree);
  const unwritten = (symbol: ts.Symbol | undefined) => !!symbol && !written.has(symbol);
  const fromParameter = (value: ts.Expression | undefined, boundary: ts.SignatureDeclaration | undefined, index: number) => {
    const symbol = value && ts.isIdentifier(value) ? checker.getSymbolAtLocation(value) : undefined;
    return symbol?.declarations?.[0] === boundary?.parameters[index] && unwritten(symbol);
  };
  const parameterProperty = (value: ts.Expression | undefined, name: string, boundary: ts.SignatureDeclaration | undefined, index: number) =>
    value && ts.isPropertyAccessExpression(value) && value.name.text === name && fromParameter(value.expression, boundary, index);
  const staticName = (name: ts.PropertyName | undefined): string | undefined => {
    if (!name) return undefined;
    if (ts.isIdentifier(name) || ts.isStringLiteral(name) || ts.isNumericLiteral(name)) return name.text;
    if (ts.isComputedPropertyName(name) && (ts.isStringLiteral(name.expression) || ts.isNumericLiteral(name.expression))) return name.expression.text;
    return undefined;
  };
  const finalBinding = (object: ts.Expression | undefined, key: string) => {
    if (!object || !ts.isObjectLiteralExpression(object)) return undefined;
    let binding: ts.ObjectLiteralElementLike | undefined;
    for (const member of object.properties) {
      const name = staticName(member.name);
      if (name === undefined || name === key) binding = member;
    }
    return binding;
  };
  const option = (object: ts.Expression | undefined, key: string) => {
    const binding = finalBinding(object, key);
    return binding && staticName(binding.name) === key ? binding : undefined;
  };
  const propertyValue = (object: ts.Expression | undefined, key: string) => {
    const member = option(object, key);
    return member && ts.isPropertyAssignment(member) ? member.initializer : undefined;
  };
  const bindingAt = (name: ts.Identifier) => ts.isShorthandPropertyAssignment(name.parent)
    ? checker.getShorthandAssignmentValueSymbol(name.parent)?.valueDeclaration : checker.getSymbolAtLocation(name)?.valueDeclaration;
  const constInitializer = (name: ts.Identifier) => {
    const binding = bindingAt(name);
    if (binding && ts.isVariableDeclaration(binding) && ts.isVariableDeclarationList(binding.parent) &&
      (binding.parent.flags & ts.NodeFlags.Const) !== 0) return binding.initializer;
    return undefined;
  };
  const importedFrom = (node: ts.Expression | undefined, name: string, from: string) => {
    const declaration = node && ts.isIdentifier(node) ? checker.getSymbolAtLocation(node)?.declarations?.[0] : undefined;
    return Boolean(declaration && ts.isImportSpecifier(declaration) && (declaration.propertyName ?? declaration.name).text === name &&
      moduleName(declaration.parent.parent.parent.moduleSpecifier) === from);
  };
  const fixtureConstant = (node: ts.Identifier, name: string) =>
    importedFrom(constInitializer(node), name, '#core/contract/v7-scoped-read.ts');
  const allReferences = (body: ts.Node, name: string, valid: (node: ts.Identifier) => boolean) => {
    const reference = { found: false };
    const inspectReference = (node: ts.Node): boolean => {
      if (ts.isIdentifier(node) && node.text === name) {
        reference.found = true;
        return valid(node);
      }
      return !ts.forEachChild(node, (child) => !inspectReference(child) || undefined);
    };
    return inspectReference(body) && reference.found;
  };
  const scalarParameterReads = (boundary: ts.FunctionLikeDeclaration | undefined, index: number, fields: readonly string[]) => {
    const parameter = boundary?.parameters[index];
    if (!parameter || !ts.isIdentifier(parameter.name) || !boundary.body) return false;
    return allReferences(boundary.body, parameter.name.text, (reference) => {
      const binding = bindingAt(reference);
      if (binding !== parameter) return true;
      const parent = reference.parent;
      return ts.isPropertyAccessExpression(parent) && parent.expression === reference && fields.includes(parent.name.text);
    });
  };
  const exactReferences = (body: ts.Node, name: string, value: (reference: ts.Identifier) => boolean) =>
    allReferences(body, name, (reference) => unwritten(checker.getSymbolAtLocation(reference)) && value(reference));
  const exactParameters = (body: ts.Node, boundary: ts.SignatureDeclaration | undefined, bindings: readonly (readonly [string, number])[]) =>
    bindings.every(([name, index]) => exactReferences(body, name, (reference) => fromParameter(reference, boundary, index)));
  const pinnedOwner = path === relay ? 'exchangeV7Pinned' : 'readV7Pinned';
  const pinnedBoundary = (node: ts.Node) =>
    ts.findAncestor(node, (ancestor): ancestor is ts.ArrowFunction => ts.isArrowFunction(ancestor) && owner(ancestor, pinnedOwner));
  const singlePeerRead = (boundary: ts.ArrowFunction) => {
    const [parameter] = boundary.parameters;
    if (!parameter || !ts.isIdentifier(parameter.name)) return false;
    const reads: ts.PropertyAccessExpression[] = [];
    allReferences(boundary.body, parameter.name.text, (reference) => {
      if (bindingAt(reference) === parameter && ts.isPropertyAccessExpression(reference.parent) && reference.parent.name.text === 'pinnedHttpsPeer') {
        reads.push(reference.parent);
      }
      return true;
    });
    const declaration = reads[0]?.parent;
    return reads.length === 1 && !!declaration && ts.isVariableDeclaration(declaration) && declaration.initializer === reads[0] &&
      ts.isIdentifier(declaration.name) && declaration.name.text === 'peer';
  };
  const usesVerifiedPeer = (node: ts.Node, fields: readonly string[]) => {
    const boundary = pinnedBoundary(node);
    if (!boundary || !singlePeerRead(boundary) ||
      !scalarParameterReads(boundary, 0, ['pinnedHttpsPeer', 'trustAnchors', 'authorization', 'timeoutMs', 'connectTimeoutMs', 'maxResponseBytes', 'signal',
        ...(path === relay ? ['request'] : ['profileId'])])) return false;
    return allReferences(node, 'peer', (reference) => {
      const peer = constInitializer(reference);
      if (!parameterProperty(peer, 'pinnedHttpsPeer', boundary, 0) || !unwritten(checker.getSymbolAtLocation(reference))) return false;
      if (!fields.includes(ts.isPropertyAccessExpression(reference.parent) ? reference.parent.name.text : '')) return false;
      const binding = bindingAt(reference);
      return allReferences(boundary.body, 'peer', (use) => bindingAt(use) !== binding || ts.isVariableDeclaration(use.parent) && use.parent === binding ||
        ts.isPropertyAccessExpression(use.parent) && use.parent.expression === use &&
          ['host', 'connectPort', 'spki', 'authorizeConnect', 'authorizeRequest', ...(path === relay ? ['address', 'authority'] : [])].includes(use.parent.name.text));
    });
  };
  const checkSecureConnect = (authorization: ts.CallExpression | undefined) => {
    const handler = authorization && functionAt(authorization);
    const listener = handler?.parent;
    const [event] = listener && ts.isCallExpression(listener) ? listener.arguments : [];
    const target = listener && ts.isCallExpression(listener) && ts.isPropertyAccessExpression(listener.expression) ? listener.expression : undefined;
    const opened = target && ts.isIdentifier(target.expression) ? constInitializer(target.expression) : undefined;
    if (!handler || !ts.isArrowFunction(handler) || !target || target.name.text !== 'once' || !event || !ts.isStringLiteral(event) ||
      event.text !== 'secureConnect' || !opened || !ts.isCallExpression(opened) || symbolName(opened.expression) !== 'node:tls.connect' ||
      tokens(handler.getText(tree)) !== tokens(relaySecureConnect)) bypass.push('exchangeV7Pinned>secureConnect:unverified');
  };
  const checkRelayExchange = (node: ts.CallExpression) => {
    const boundary = functionAt(node);
    const [options] = node.arguments;
    const parsed = (body: ts.Node | undefined, name: string, expected: (initializer: ts.Expression) => boolean) => !!body &&
      allReferences(body, name, (reference) => {
        const initializer = constInitializer(reference);
        return !!initializer && unwritten(checker.getSymbolAtLocation(reference)) && expected(initializer);
      });
    const schema = (initializer: ts.Expression, [text, parser, input, index]: readonly [string, string, string, number]) =>
      tokens(initializer.getText(tree)) === tokens(text) && ts.isCallExpression(initializer) && ts.isPropertyAccessExpression(initializer.expression) &&
      ts.isIdentifier(initializer.expression.expression) && exactParameters(initializer, boundary, [[input, index]]) &&
      (parser === 'relayRequestSchema' ? tokens(constInitializer(initializer.expression.expression)?.getText(tree) ?? '') === tokens(relayRequestParser)
        : importedFrom(initializer.expression.expression, parser, '#core/contract/v7-relay.ts'));
    const parsedFrom = (body: ts.Node | undefined, name: string) => {
      const expected = relayParsed[name];
      return !!expected && parsed(body, name, (initializer) => schema(initializer, expected));
    };
    const signal = option(options, 'signal');
    const valid = owner(boundary, 'sendV7RelayRequest') && !!options && tokens(options.getText(tree)) === tokens(relayExchange) &&
      ['peer', 'bearer', 'exchange'].every((name) => parsedFrom(options, name)) &&
      parsed(options, 'origin', (initializer) => tokens(initializer.getText(tree)) === tokens('new URL(peer.data.origin)') && parsedFrom(initializer, 'peer')) &&
      parsed(options, 'now', (initializer) => tokens(initializer.getText(tree)) === tokens('clock()') && exactParameters(initializer, boundary, [['clock', 4]])) &&
      exactParameters(options, boundary, [['authorize', 5], ['deadline', 3]]) &&
      !!signal && ts.isShorthandPropertyAssignment(signal) && bindingAt(signal.name) === boundary?.parameters[6] &&
      [['v7MailboxRequestTimeoutMs', '#core/contract/v7-mailbox.ts'], ['v7MailboxLimits', '#core/contract/v7-mailbox.ts']].every(([name = '', from = '']) =>
        allReferences(options, name, (reference) => importedFrom(reference, name, from)));
    if (!valid) bypass.push('sendV7RelayRequest>exchangeV7Pinned:substituted');
  };
  const durableCalls = new Set(['commitObservation', 'commitResultObservation', 'saveBefore', 'save', 'replaceV7Bytes',
    'publishV7SeatBytes', 'writeV7SeatProof', 'handoffMailboxClock', 'syncV7Directory']);
  const laterWrites = (block: ts.Node) => {
    const find = (node: ts.Node) => {
      if (ts.isFunctionLike(node)) return;
      if (ts.isCallExpression(node)) {
        const name = symbolName(node.expression);
        if (durableCalls.has(name) || rawName.test(name)) bypass.push(`${site(node)}>${name}:after-confirmation`);
      }
      ts.forEachChild(node, find);
    };
    find(block);
  };
  const checkFinalResult = (call: ts.CallExpression) => {
    const statement = ts.findAncestor(call, ts.isStatement);
    if (statement && !ts.isReturnStatement(statement) && ts.isBlock(statement.parent)) {
      for (const next of statement.parent.statements) if (next.pos > statement.pos) laterWrites(next);
    }
    let parent: ts.Node = call;
    const boundary = functionAt(call);
    while (parent !== tree && parent.parent !== boundary) {
      if (ts.isTryStatement(parent.parent) && parent.parent.finallyBlock && parent !== parent.parent.finallyBlock) {
        laterWrites(parent.parent.finallyBlock);
      }
      parent = parent.parent;
    }
  };
  const temporalSample = (node: ts.Expression) => ts.isIdentifier(node) && /^(?:now|checkedAt|reviewTime|issuedAt|acceptedAt|preparedAt|reservedAt|completedAt)$/u.test(node.text);
  const temporalDeadline = (node: ts.Expression) => ts.isIdentifier(node) && /(?:deadline|cutoff)$/iu.test(node.text) ||
    ts.isPropertyAccessExpression(node) && (node.name.text === 'expiresAt' || node.name.text === 'deadline' || node.name.text === 'at');
  const localClockComparison = (node: ts.BinaryExpression) => {
    const op = node.operatorToken.kind;
    return ((op === ts.SyntaxKind.GreaterThanEqualsToken || op === ts.SyntaxKind.GreaterThanToken) && temporalSample(node.left) && temporalDeadline(node.right)) ||
      ((op === ts.SyntaxKind.LessThanToken || op === ts.SyntaxKind.LessThanEqualsToken) && temporalSample(node.left) && temporalDeadline(node.right));
  };
  const owner = (boundary: ts.SignatureDeclaration | undefined, name: string) => {
    const declaration = boundary?.parent;
    return !!boundary && !!declaration && ts.isVariableDeclaration(declaration) && ts.isIdentifier(declaration.name) &&
      declaration.name.text === name && declaration.initializer === boundary;
  };
  const mailboxMethod = (node: ts.Node) => {
    const member = ts.findAncestor(node, (ancestor) => {
      if ((!ts.isPropertyAssignment(ancestor) && !ts.isMethodDeclaration(ancestor)) || !ts.isObjectLiteralExpression(ancestor.parent)) return false;
      const object = ancestor.parent;
      return ts.isReturnStatement(object.parent) && owner(functionAt(object), 'createV7MailboxClient');
    });
    if (member && ts.isMethodDeclaration(member)) return { name: staticName(member.name), boundary: member };
    if (member && ts.isPropertyAssignment(member) && (ts.isArrowFunction(member.initializer) || ts.isFunctionExpression(member.initializer))) {
      return { name: staticName(member.name), boundary: member.initializer };
    }
    return undefined;
  };
  const guardedOutputIssue = (node: ts.CallExpression) => {
    const issued = ts.findAncestor(node, ts.isReturnStatement);
    if (!issued || !ts.isBlock(issued.parent) || !ts.isIfStatement(issued.parent.parent)) return false;
    const guarded = issued.parent.parent;
    const block = guarded.parent;
    if (!ts.isBlock(block)) return false;
    const previous = block.statements.slice(Math.max(0, block.statements.indexOf(guarded) - 6), block.statements.indexOf(guarded));
    const declaration = previous[0];
    const init = declaration && ts.isVariableStatement(declaration) ? declaration.declarationList.declarations[0]?.initializer : undefined;
    const check = init && ts.isBinaryExpression(init) && ts.isCallExpression(init.right) ? init.right : undefined;
    return !!check && importedFrom(check.expression, 'confirmV7PublishedOutput', '#adapters/crypto/v7-local-store.ts') &&
      tokens(previous.map((statement) => statement.getText(tree)).join(' ')) === tokens(
        "const present = output && confirmV7PublishedOutput(output); const checked = confirmPermitSeat(permit); if (!checked.ok) return checked; const latest = sample(); if (signal?.aborted) return ok({ kind: 'canceled' }); const status = classifyV7EffectTime(latest, limit, permit.clockFloor, valid);") &&
      tokens(guarded.getText(tree)) === tokens("if (status === 'covered' && latest !== undefined) { if (present && !present.ok) return present; if (control?.active() === false) return commandInterrupted(); return ok({ kind: 'issued', permit, issued: issue(permit, latest) }); }");
  };
  const visit = (node: ts.Node) => {
    if ((path.startsWith(`${app}/`) || path === scoped || path === relay) && ts.isBinaryExpression(node) && localClockComparison(node)) bypass.push(`${site(node)}>clock:local`);
    if ((path === approval || path === snapshotRuntime) && ts.isIdentifier(node) && sessionOpeners.has(symbolName(node) || node.text)) {
      const holder = site(node).split('>')[0];
      const held = ts.findAncestor(node.parent, (ancestor) => ts.isFunctionLike(ancestor) &&
        ancestor.parameters.some((parameter) => parameter.type?.getText(tree) === 'V7SeatSession'));
      if (holder?.endsWith('InSession') || held) bypass.push(`${holder}>opener:nested`);
    }
    if ((ts.isPropertyAccessExpression(node) || ts.isElementAccessExpression(node)) && symbolName(node) === 'Date.now' &&
      !((path === transport && node.parent.getText(tree) === 'options.elapsed ?? Date.now') ||
        (path === snapshotRuntime && site(node) === 'sessionClock' && node.parent.getText(tree) === 'clock ?? Date.now' &&
          ts.isArrowFunction(node.parent.parent) && node.parent.parent.body === node.parent))) {
      bypass.push(`${site(node)}>wall-clock`);
    }
    if (path === `${app}/command.ts` && ts.isVariableDeclaration(node) && node.name.getText(tree) === 'runExecutorCommand' &&
      node.initializer && ts.isArrowFunction(node.initializer)) {
      const entry = node.initializer;
      for (const parameter of entry.parameters) {
        if (parameter.name.getText(tree) !== 'args') bypass.push(`runExecutorCommand>parameter:${parameter.name.getText(tree)}`);
      }
      const executions: ts.CallExpression[] = [];
      const calls: ts.CallExpression[] = [];
      const collect = (child: ts.Node) => {
        if (ts.isCallExpression(child)) (symbolName(child.expression) === 'executeV7Participant' ? executions : calls).push(child);
        ts.forEachChild(child, collect);
      };
      collect(entry.body);
      for (const execution of executions) {
        if (!ts.isReturnStatement(execution.parent) || execution.arguments.length !== 1) bypass.push('runExecutorCommand>execute:not-returned');
        if (calls.some((call) => call.getStart(tree) >= execution.getEnd())) bypass.push('runExecutorCommand>output:after-execute');
      }
    }
    if (path === `${app}/mailbox-effect.ts` && ts.isExportDeclaration(node)) {
      const bindings = node.exportClause;
      if (node.moduleSpecifier?.getText(tree) !== "'./approval/composition.ts'" || !bindings || !ts.isNamedExports(bindings) ||
        bindings.elements.map((member) => member.getText(tree)).join(',') !== 'runV7AgentReceiptPass,runV7PollPass,runV7ScheduledPass') {
        bypass.push('mailbox-effect>custody-export');
      }
    }
    if (ts.isImportDeclaration(node) && ts.isStringLiteral(node.moduleSpecifier)) {
      const specifier = node.moduleSpecifier.text;
      if (path.startsWith(`${app}/`) && rawModules.test(specifier)) bypass.push(specifier);
      if (path.startsWith(`${app}/`) && specifier.endsWith('/v7-local-store.ts')) {
        const bindings = node.importClause?.namedBindings;
        if (!bindings || !ts.isNamedImports(bindings)) bypass.push(specifier);
        else for (const binding of bindings.elements) if (!allowedLocalStore.has((binding.propertyName ?? binding.name).text)) bypass.push(binding.getText(tree));
      }
      if (path === scheduler) {
        const bindings = node.importClause?.namedBindings;
        if (specifier !== passSurface || !bindings || !ts.isNamedImports(bindings) ||
          bindings.elements.map((member) => member.getText(tree)).join(',') !== 'runV7ScheduledPass') {
          bypass.push(specifier);
        }
      }
      if (path === scoped && !scopedImports.has(specifier)) bypass.push(`sendV7ScopedRead>import:${specifier}`);
      if (path === relay && !relayImports.has(specifier)) bypass.push(`sendV7RelayRequest>import:${specifier}`);
    }
    if ((ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) && node.moduleSpecifier && ts.isStringLiteral(node.moduleSpecifier)) {
      const specifier = node.moduleSpecifier.text;
      if (executorClosure.includes(path) && forbiddenBuiltin(path, specifier)) {
        bypass.push('production-closure>primitive:' + specifier);
      } else if (executorClosure.includes(path) && forbiddenPackage(path, specifier)) {
        bypass.push('production-closure>package:' + specifier);
      }
    }
    if (ts.isCallExpression(node) && node.expression.kind === ts.SyntaxKind.ImportKeyword) {
      if (executorClosure.includes(path)) bypass.push('production-closure>dynamic-import');
      const [module] = node.arguments;
      if (module && rawModules.test(module.getText(tree).slice(1, -1))) bypass.push(`${site(node)}>import(${module.getText(tree)})`);
    }
    if (ts.isCallExpression(node) || ts.isNewExpression(node)) {
      const name = symbolName(node.expression);
      if (path === snapshotRuntime && name === 'issue' && site(node) === 'issueV7Effect' && ts.isCallExpression(node) && !guardedOutputIssue(node)) {
        bypass.push('issueV7Effect>published-output:unverified');
      }
      if (path === localStore && name === 'node:fs.lstatSync' && site(node) === 'PublishedOutput') {
        const method = functionAt(node);
        if (!method || !ts.isArrowFunction(method) || !ts.isBlock(method.body) || tokens(method.body.getText(tree)) !== tokens(
          ' { if (!(#file in output)) return outputChanged(); const file = output.#file; const checked = output.#checked; try { const current = lstatSync(file, { bigint: true }); return sameOutputData(checked, current) && checked.ctimeNs === current.ctimeNs ? ok(true) : outputChanged(); } catch (failure) { if (removedOutput(failure)) return outputChanged(); throw failure; } }')) {
          bypass.push('PublishedOutput>confirm:unverified-identity');
        }
      }
      if (ts.isCallExpression(node) && (name === 'confirmV7SeatStatus' ||
        (ts.isCallExpression(node.expression) && symbolName(node.expression.expression) === 'resultGate'))) checkFinalResult(node);
      if (ts.isCallExpression(node) && (name === 'socket-open' || name === 'socket-send')) calls.push(socketCall(name, node));
      else if (knownCalls.has(name) || (path === mailboxClient && name === 'request')) calls.push(name);
      if (rawGlobals.has(name) || rawName.test(name)) {
        const label = `${site(node)}>${name}`;
        raw.push(label);
        const expected = declared.indexOf(label);
        if (expected === -1) bypass.push(label);
        else {
          declared.splice(expected, 1);
          inspectIssue(node, name, label);
        }
      }
      if (path === snapshotRuntime && name === 'node:fs/promises.link') {
        const statement = ts.findAncestor(node, ts.isStatement);
        const block = statement?.parent;
        const index = statement && block && ts.isBlock(block) ? block.statements.indexOf(statement) : -1;
        const previous = block && ts.isBlock(block) ? block.statements.slice(Math.max(index - 2, 0), index) : [];
        if (site(node) !== 'publishSnapshot' || tokens(node.getText(tree)) !== tokens('link(staged, destination)') ||
          tokens(previous.map((entry) => entry.getText(tree)).join(' ')) !==
            tokens('const confirmed = await confirmV7Seat(source, original); if (!confirmed.ok) return confirmed;')) {
          bypass.push('publishSnapshot>link:unconfirmed-or-deferred');
        }
      }
      if (path === approval && ts.isCallExpression(node) && relayCalls.has(name) && !admittedRelayCall(node)) bypass.push(`${site(node)}>${name}:ungated`);
      if (path === approval && ts.isCallExpression(node) && name === 'sendV7MailInSession' && site(node) === 'passLane' && !settledRelaySend(node)) {
        bypass.push('passLane>send:unconfirmed');
      }
      if (path === mailboxClient && name === 'request') {
        const boundary = functionAt(node);
        const holder = boundary?.parent;
        const start = node.getStart(tree);
        const suspends = (child: ts.Node): boolean => {
          if (child !== boundary && ts.isFunctionLike(child)) return false;
          if ((ts.isAwaitExpression(child) || ts.isYieldExpression(child)) &&
            (child.getEnd() <= start || (child.getStart(tree) > start && child.getEnd() <= node.getEnd()))) return true;
          return ts.forEachChild(child, (next) => suspends(next) || undefined) ?? false;
        };
        if (!boundary || !holder || !ts.isVariableDeclaration(holder) || holder.name.getText(tree) !== 'send' ||
          site(node) !== 'createV7MailboxClient' || suspends(boundary)) bypass.push('createV7MailboxClient>request:deferred');
      }
      if (path === mailboxClient && name === 'send') {
        const method = mailboxMethod(node);
        if (!method || (method.name !== 'poll' && method.name !== 'send' && method.name !== 'ack')) {
          bypass.push('createV7MailboxClient>send:unowned');
        } else if (method.name !== 'poll' && (functionAt(node) !== method.boundary || !synchronous(method.boundary))) {
          bypass.push(`createV7MailboxClient>${method.name}:deferred`);
        }
      }
      if (path === approval && (name === 'readV7PollRotationInSession' || name === 'rotateV7PollPassInSession') && site(node) === 'pollInSession') rotation.add(name);
      if (path.startsWith(`${app}/`) && name === 'Math.min') bypass.push(`${site(node)}>deadline:local`);
      if (name === 'Date' && !node.arguments?.length) bypass.push(`${site(node)}>wall-clock`);
      if (name === 'process.kill' && node.arguments?.[1]?.getText(tree) !== '0') bypass.push(`${site(node)}>process-signal`);
      if (path === scoped && name === 'readV7Pinned') {
        const boundary = functionAt(node);
        const owner = boundary && ts.isArrowFunction(boundary) ? boundary : undefined;
        const options = node.arguments?.[0];
        if (site(node) !== 'sendV7ScopedRead' || !scalarParameterReads(owner, 0, ['ca', 'address', 'spki', 'port'])) bypass.push('sendV7ScopedRead>escaped-peer');
        if (!options || !ts.isObjectLiteralExpression(options) || options.properties.length !== 8) bypass.push('sendV7ScopedRead>substituted-options');
        for (const [key, expected] of [['connectTimeoutMs', 'v7IsStatusReadProfile(profileId) ? Math.min(3000, deadline - now) : 2000'],
          ['timeoutMs', 'Math.min(5000, deadline - now)'], ['maxResponseBytes', 'v7IsStatusReadProfile(profileId) ? 1024 : 8192'],
          ['authorization', '`Bearer ${token.data}`']] as const) {
          const value = propertyValue(options, key);
          if (value?.getText(tree) !== expected || expected.startsWith('v7IsStatusReadProfile(') &&
            !exactReferences(value, 'v7IsStatusReadProfile', (reference) => importedFrom(reference, 'v7IsStatusReadProfile', scopedSpecifier))) {
            bypass.push(`sendV7ScopedRead>substituted-${key}`);
          }
        }
        const profile = option(options, 'profileId');
        const guard = owner && ts.isBlock(owner.body) ? owner.body.statements[0] : undefined;
        if (!guard || tokens(guard.getText(tree)) !== tokens('if (!v7ReadProfileIdSchema.safeParse(profileId).success) return Promise.resolve(failed);') ||
          !exactParameters(guard, boundary, [['profileId', 6]]) ||
          !exactReferences(guard, 'v7ReadProfileIdSchema', (reference) => importedFrom(reference, 'v7ReadProfileIdSchema', scopedSpecifier))) {
          bypass.push('sendV7ScopedRead>unchecked-profile');
        }
        if (!profile || !ts.isShorthandPropertyAssignment(profile) || !options || !allReferences(options, 'profileId', (reference) => {
          const shorthand = ts.isShorthandPropertyAssignment(reference.parent);
          const symbol = shorthand ? checker.getShorthandAssignmentValueSymbol(reference.parent) : checker.getSymbolAtLocation(reference);
          return symbol?.valueDeclaration === boundary?.parameters[6] && unwritten(symbol);
        })) bypass.push('sendV7ScopedRead>substituted-profile');
        const token = (name: ts.Identifier) => {
          const source = constInitializer(name);
          if (!source || functionAt(source) !== boundary || !ts.isCallExpression(source) || !ts.isPropertyAccessExpression(source.expression) ||
            source.expression.name.text !== 'safeParse' || !ts.isIdentifier(source.expression.expression) ||
            tokens(constInitializer(source.expression.expression)?.getText(tree) ?? '') !== tokens('z.string().regex(/^synthetic-v7-[0-9a-f]{48}$/u)')) return false;
          const bytes = source.arguments[0];
          const plaintext = owner?.parameters[1];
          return source.arguments.length === 1 && !!bytes && !!owner && tokens(bytes.getText(tree)) ===
            tokens("Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString('latin1')") &&
            exactParameters(bytes, boundary, [['bytes', 1]]) &&
            allReferences(owner.body, 'bytes', (use) => bindingAt(use) !== plaintext || ts.findAncestor(use, (ancestor) => ancestor === bytes) !== undefined);
        };
        const authorization = propertyValue(options, 'authorization');
        if (!authorization || !exactReferences(authorization, 'token', token)) bypass.push('sendV7ScopedRead>substituted-authorization');
        const signal = option(options, 'signal');
        if (!signal || !ts.isShorthandPropertyAssignment(signal) || bindingAt(signal.name) !== boundary?.parameters[5]) {
          bypass.push('sendV7ScopedRead>substituted-cancellation');
        }
        const peer = propertyValue(options, 'pinnedHttpsPeer');
        const host = option(peer, 'host');
        const selection = host && ts.isShorthandPropertyAssignment(host) ? constInitializer(host.name) : undefined;
        const selectionBound = selection && tokens(selection.getText(tree)) === tokens(scopedHost) && functionAt(selection) === boundary &&
          exactParameters(selection, boundary, [['profileId', 6]]) && ['v7FixturePeerName', 'v7HaFixturePeerName'].every((name) =>
            exactReferences(selection, name, (reference) => importedFrom(reference, name, scopedSpecifier)));
        const anchors = propertyValue(options, 'trustAnchors');
        if (!anchors || !ts.isArrayLiteralExpression(anchors) || anchors.elements.length !== 1 ||
          !parameterProperty(anchors.elements[0], 'ca', boundary, 0)) bypass.push('sendV7ScopedRead>substituted-trust-anchor');
        if (!peer || !ts.isObjectLiteralExpression(peer) || peer.properties.length !== 5 || !selectionBound ||
          !parameterProperty(propertyValue(peer, 'spki'), 'spki', boundary, 0) ||
          !parameterProperty(propertyValue(peer, 'connectPort'), 'port', boundary, 0) ||
          !['authorizeConnect', 'authorizeRequest'].every((key) => fromParameter(propertyValue(peer, key), boundary, 4))) {
          bypass.push('sendV7ScopedRead>missing-pinned-authorization');
        }
      }
      if (path === snapshotRuntime && name === 'openPreparedRead') {
        const issue = functionAt(node);
        const gate = issue?.parent;
        if (!issue || !gate || !ts.isCallExpression(gate) || !ts.isPropertyAccessExpression(gate.expression) ||
          gate.expression.getText(tree) !== 'seat.issueEffect' || gate.arguments[0]?.getText(tree) !== 'deadline' ||
          gate.arguments[1] !== issue || !synchronous(issue)) bypass.push('openPreparedRead>session:ungated');
        const authorize = node.arguments?.[4];
        const socket = authorize && ts.isIdentifier(authorize) && authorize.text === 'authorize' ? constInitializer(authorize) : undefined;
        const lambda = socket && ts.isArrowFunction(socket) && socket.parameters.length === 2 ? socket : undefined;
        const [signal, proceed] = lambda?.parameters ?? [];
        const reads = (body: ts.Node, symbol: ts.Symbol | undefined): ts.Identifier[] => {
          const found: ts.Identifier[] = [];
          const visit = (child: ts.Node) => {
            if (ts.isIdentifier(child) && child.parent !== proceed && checker.getSymbolAtLocation(child) === symbol) found.push(child);
            ts.forEachChild(child, visit);
          };
          visit(body);
          return found;
        };
        const proceedReads = lambda && proceed ? reads(lambda.body, checker.getSymbolAtLocation(proceed.name)) : [];
        const scopedCall = proceedReads.length === 1 ? proceedReads[0]?.parent : undefined;
        if (!lambda || !signal || !proceed || !owner(functionAt(lambda), 'issueV7PreparedRead') || functionAt(lambda) !== functionAt(issue ?? node) ||
          !scopedCall || !ts.isCallExpression(scopedCall) || !ts.isAwaitExpression(scopedCall.parent) ||
          tokens(scopedCall.getText(tree)) !== tokens('seat.issueScoped(deadline, signal, issue)') ||
          !fromParameter(scopedCall.arguments[1], lambda, 0) || !fromParameter(scopedCall.arguments[2], lambda, 1)) {
          bypass.push('openPreparedRead>authorize:stale');
        }
      }
      if (path === approval && ts.isCallExpression(node) && name === 'acknowledgeV7DeliveryInSession') {
        const outcome = node.arguments[3];
        const binding = outcome && ts.isIdentifier(outcome) && outcome.text === 'outcome' ? bindingAt(outcome) : undefined;
        const pattern = binding && ts.isBindingElement(binding) ? binding.parent : undefined;
        const declaration = pattern && ts.isObjectBindingPattern(pattern) ? pattern.parent : undefined;
        if (node.arguments.length !== 4 || !binding || !ts.isBindingElement(binding) || binding.propertyName || !declaration ||
          !ts.isVariableDeclaration(declaration) || !ts.isVariableDeclarationList(declaration.parent) ||
          (declaration.parent.flags & ts.NodeFlags.Const) === 0 || tokens(declaration.initializer?.getText(tree) ?? '') !== tokens('settled.value') ||
          functionAt(declaration) !== functionAt(node)) {
          bypass.push(`${site(node)}>acknowledgeV7DeliveryInSession:without-outcome`);
        }
      }
      if (path === approval && ts.isCallExpression(node) && name === 'runApproval' && site(node) === 'approveInSession' &&
        tokens(node.arguments[3]?.getText(tree) ?? '') !== tokens('{ ...(exchange ? { exchange } : {}), seat }')) {
        bypass.push('approveInSession>runApproval:effect-port');
      }
      if (path === snapshotRuntime && name === 'sendV7ScopedRead') {
        const boundary = functionAt(node);
        const [peer, bytes, deadline, current, authorize, signal, profileId] = node.arguments ?? [];
        if (node.arguments?.length !== 7 || !parameterProperty(profileId, 'profileId', boundary, 0)) {
          bypass.push('openPreparedRead>sendV7ScopedRead:substituted-profile');
        }
        const opened = bytes && ts.isPropertyAccessExpression(bytes) && bytes.name.text === 'value' && ts.isIdentifier(bytes.expression) &&
          unwritten(checker.getSymbolAtLocation(bytes.expression)) ? constInitializer(bytes.expression) : undefined;
        const opening = opened && ts.isAwaitExpression(opened) && ts.isCallExpression(opened.expression) ? opened.expression : undefined;
        const [wire, context, object] = opening?.arguments ?? [];
        const plaintext = opened && bytes && ts.isPropertyAccessExpression(bytes) && ts.isIdentifier(bytes.expression) ? bindingAt(bytes.expression) : undefined;
        const awaited = ts.isAwaitExpression(node.parent) ? node.parent : undefined;
        const returned = awaited && ts.isReturnStatement(awaited.parent) ? awaited.parent : undefined;
        const block = returned && ts.isBlock(returned.parent) ? returned.parent : undefined;
        const consumption = block && ts.isTryStatement(block.parent) && block.parent.tryBlock === block &&
          block.statements.length === 1 ? block.parent : undefined;
        const cleanup = consumption?.finallyBlock;
        const releasedAfterUse = (use: ts.Identifier) => {
          const fill = use.parent.parent;
          const call = fill.parent;
          const statement = call.parent;
          return ts.isPropertyAccessExpression(use.parent) && use.parent.name.text === 'value' && ts.isPropertyAccessExpression(fill) &&
            fill.name.text === 'fill' && ts.isCallExpression(call) && call.expression === fill && call.arguments.length === 1 &&
            call.arguments[0]?.getText(tree) === '0' && ts.isExpressionStatement(statement) && statement.expression === call &&
            statement.parent === cleanup && cleanup.statements.length === 1;
        };
        const zeroed = cleanup && plaintext && allReferences(cleanup, 'opened', (use) => bindingAt(use) !== plaintext || releasedAfterUse(use));
        const cleanupStatement = cleanup?.statements[0];
        const acquired = opening && ts.findAncestor(opening, ts.isVariableStatement);
        const siblings = consumption && ts.isBlock(consumption.parent) ? consumption.parent.statements : undefined;
        const index = acquired && siblings ? siblings.indexOf(acquired) : -1;
        const guard = index >= 0 ? siblings?.[index + 1] : undefined;
        const enterProtectedScope = !!guard && tokens(guard.getText(tree)) === tokens('if (!opened.ok) return failed;') &&
          siblings?.[index + 2] === consumption && acquired?.declarationList.declarations.length === 1;
        if (!enterProtectedScope || !zeroed || !cleanupStatement || tokens(cleanupStatement.getText(tree)) !== tokens('opened.value.fill(0);')) {
          bypass.push('openPreparedRead>sendV7ScopedRead:plaintext-cleanup');
        }
        const openedOnlyParsed = !!boundary && 'body' in boundary && !!boundary.body && allReferences(boundary.body, 'opened', (use) =>
          bindingAt(use) !== plaintext || ts.isVariableDeclaration(use.parent) || use.parent === bytes || releasedAfterUse(use) ||
          ts.isPropertyAccessExpression(use.parent) && use.parent.name.text === 'ok' && ts.isPrefixUnaryExpression(use.parent.parent) &&
            ts.isIfStatement(use.parent.parent.parent));
        if (!owner(boundary, 'openPreparedRead') || !parameterProperty(peer, 'peer', boundary, 0) || !opening ||
          opening.arguments.length !== 3 || !importedFrom(opening.expression, 'openV7StaticObject', '#adapters/crypto/v7-record.ts') ||
          !parameterProperty(wire, 'wire', boundary, 0) || !parameterProperty(propertyValue(context, 'expectedHeader'), 'header', boundary, 0) ||
          !parameterProperty(object, 'object', boundary, 0) || !openedOnlyParsed ||
          !fromParameter(deadline, boundary, 2) || !fromParameter(current, boundary, 3) || !fromParameter(authorize, boundary, 4) || !fromParameter(signal, boundary, 5)) {
          bypass.push('openPreparedRead>sendV7ScopedRead:substituted-material');
        }
      }
      if ((path === scoped || path === relay) && (name === 'socket-open' || name === 'socket-send')) {
        const boundary = functionAt(node);
        const authorization = boundary?.parent;
        const call = authorization && ts.isCallExpression(authorization) ? authorization : undefined;
        const method = name === 'socket-open' ? 'authorizeConnect' : 'authorizeRequest';
        if (call && ts.isPropertyAccessExpression(call.expression) && call.expression.name.text === method && !usesVerifiedPeer(call.expression, [method])) {
          bypass.push(`${pinnedOwner}>${name}:substituted-authorization`);
        }
        if (path === relay && name === 'socket-send') checkSecureConnect(call);
      }
      if (path === relay && (name === 'node:tls.connect' || name === 'node:http.request')) {
        const [options] = node.arguments ?? [];
        const connect = name === 'node:tls.connect';
        const boundary = pinnedBoundary(node);
        const requestParts = connect || !!options && ['method', 'path', 'body'].every((part) => allReferences(options, part, (reference) => {
          const binding = bindingAt(reference);
          const declaration = binding && ts.isBindingElement(binding) ? binding.parent.parent : undefined;
          return !!declaration && ts.isVariableDeclaration(declaration) && ts.isVariableDeclarationList(declaration.parent) &&
            (declaration.parent.flags & ts.NodeFlags.Const) !== 0 && !!parameterProperty(declaration.initializer, 'request', boundary, 0) &&
            unwritten(checker.getSymbolAtLocation(reference));
        }));
        const constants = connect || !!options && allReferences(options, 'v7MailboxMediaType', (reference) =>
          importedFrom(reference, 'v7MailboxMediaType', '#core/contract/v7-mailbox.ts')) &&
          allReferences(options, 'secure', (reference) => {
            const opened = constInitializer(reference);
            return !!opened && ts.isCallExpression(opened) && symbolName(opened.expression) === 'node:tls.connect';
          });
        if (!options || tokens(options.getText(tree)) !== tokens(connect ? relayConnect : relayRequest) || !requestParts || !constants ||
          !usesVerifiedPeer(options, connect ? ['address', 'connectPort', 'host', 'spki'] : ['authority']) ||
          !exactParameters(options, boundary, [['options', 0]])) bypass.push(`exchangeV7Pinned>${name}:substituted`);
      }
      if (path === relay && name === 'exchangeV7Pinned') {
        if (ts.isCallExpression(node)) checkRelayExchange(node);
        else bypass.push('sendV7RelayRequest>exchangeV7Pinned:substituted');
      }
      if (path === snapshotRuntime && name === 'sendV7RelayRequest') {
        const boundary = functionAt(node);
        if (!owner(boundary, 'exchangeV7RelayInSession') || tokens(node.getText(tree)) !== tokens(relaySession) ||
          !exactParameters(node, boundary, [['seat', 0], ['relay', 1], ['token', 2], ['request', 3], ['deadline', 4]])) {
          bypass.push('exchangeV7RelayInSession>sendV7RelayRequest:substituted');
        }
      }
      if (path === scoped && (name === 'node:tls.connect' || name === 'node:http.request')) {
        const [options] = node.arguments ?? [];
        const pinned = name === 'node:tls.connect' ? scopedConnect : scopedRequest;
        const constants = name === 'node:tls.connect' ? allReferences(node, 'loopback', (reference) => fixtureConstant(reference, 'v7FixtureAddress'))
          : ['v7CompiledRead', 'v7CompiledStatusRead', 'v7CompiledHaRead'].every((name) =>
            exactReferences(node, name, (reference) => importedFrom(reference, name, scopedSpecifier)));
        const peerFields = name === 'node:tls.connect' ? ['connectPort', 'host', 'spki'] : ['host'];
        if (!options || tokens(options.getText(tree)) !== tokens(pinned) || !constants || !usesVerifiedPeer(options, peerFields) ||
          !exactParameters(options, pinnedBoundary(node), [['options', 0]])) bypass.push(`readV7Pinned>${name}:substituted`);
      }
      if ((name === 'v7RejectDelivery' || name === 'confirmV7JournalOccupied') && (callbackCallee(functionAt(node)) !== 'resultGate' || !synchronous(functionAt(node)))) {
        bypass.push(`${site(node)}>${name}:deferred`);
      }
      if (path.startsWith(`${app}/`) && localStoreCalls.has(name)) bypass.push(name);
    }
    ts.forEachChild(node, visit);
  };
  visit(tree);
  if (path === scoped) {
    const live = (function find(node: ts.Node): ts.Expression | undefined {
      if (ts.isVariableDeclaration(node) && node.name.getText(tree) === 'live' && site(node) === 'readV7Pinned' &&
        ts.findAncestor(node, (ancestor) => ts.isVariableDeclaration(ancestor) && ancestor.name.getText(tree) === 'receive')) return node.initializer;
      return ts.forEachChild(node, find);
    })(tree);
    if (!live || tokens(live.getText(tree)) !== tokens('v7IsStatusReadProfile(options.profileId)') ||
      !exactParameters(live, pinnedBoundary(live), [['options', 0]]) ||
      !exactReferences(live, 'v7IsStatusReadProfile', (reference) => importedFrom(reference, 'v7IsStatusReadProfile', scopedSpecifier))) {
      bypass.push('readV7Pinned>receive:substituted-status-profile');
    }
  }
  if (path === scopedContract) {
    const declarations = tree.statements.flatMap((statement) => ts.isVariableStatement(statement) ? [...statement.declarationList.declarations] : []);
    for (const [name, expected] of Object.entries(scopedDeclaration)) {
      const initializer = declarations.find((declaration) => declaration.name.getText(tree) === name)?.initializer;
      const descriptor = initializer && ts.isCallExpression(initializer) ? initializer.arguments[0] : undefined;
      const actual = typeof expected === 'string' ? [initializer] : descriptor && ts.isAsExpression(descriptor)
        ? ['origin', 'path'].map((field) => propertyValue(descriptor.expression, field)) : [];
      const wanted = typeof expected === 'string' ? [expected] : expected;
      if (actual.length !== wanted.length || !wanted.every((value, i) => tokens(actual[i]?.getText(tree) ?? '') === tokens(value))) {
        bypass.push(`${name}:substituted-read-contract`);
      }
    }
  }
  if (path === approval && rotation.size !== 2) bypass.push('pollInSession>rotation:missing');
  if (path === scheduler && tokens(tree.getFullText()) !== tokens(thinScheduler)) bypass.push('v7-executor-step>entry:not-thin');
  if (path === scoped && !calls.includes('readV7Pinned')) bypass.push('sendV7ScopedRead>unpinned-egress');
  if (path === relay && !calls.includes('exchangeV7Pinned')) bypass.push('sendV7RelayRequest>unpinned-egress');
  return { calls, raw, bypass };
};

const clockRoots = [['adapters/crypto/v7-enrollment.ts', 'prepareV7Proof'], ['adapters/crypto/v7-policy.ts', 'authenticateV7Head'],
  [snapshotRuntime, 'checkV7SeatWindow']] as const;
const ambientClocks = new Set(['performance', 'process', 'globalThis', 'Temporal', 'self', 'window', 'setTimeout', 'setInterval', 'setImmediate']);
const clockModules = /^(?:node:)?(?:perf_hooks|process|timers|timers\/promises|worker_threads)$/u;

const repoModule = (from: string, specifier: string) => {
  if (specifier.startsWith('#adapters/')) return `adapters/${specifier.slice('#adapters/'.length)}`;
  if (specifier.startsWith('#core/')) return `core/${specifier.slice('#core/'.length)}`;
  return specifier.startsWith('.') ? posix.join(posix.dirname(from), specifier) : undefined;
};

const inspectClockClosure = (program: ts.Program) => {
  const checker = program.getTypeChecker();
  const bypass: string[] = [];
  const missing = new Set<string>();
  const reached: string[] = [];
  const visited = new Set<ts.Node>();
  const exported = (path: string, name: string, seen = new Set<string>()): { path: string; node: ts.Node } | undefined => {
    const coordinate = `${path}:${name}`;
    if (seen.has(coordinate)) return undefined;
    seen.add(coordinate);
    const file = program.getSourceFile(join(repoRoot, path));
    if (!file) {
      missing.add(path);
      return undefined;
    }
    for (const statement of file.statements) {
      const visible = ts.canHaveModifiers(statement) && ts.getModifiers(statement)?.some(({ kind }) => kind === ts.SyntaxKind.ExportKeyword);
      if (visible && ts.isFunctionDeclaration(statement) && statement.name?.text === name) return { path, node: statement };
      if (visible && ts.isVariableStatement(statement)) {
        const declaration = statement.declarationList.declarations.find((entry) => ts.isIdentifier(entry.name) && entry.name.text === name);
        if (declaration) return { path, node: declaration };
      }
      if (ts.isExportDeclaration(statement) && statement.exportClause && ts.isNamedExports(statement.exportClause)) {
        const member = statement.exportClause.elements.find((entry) => entry.name.text === name && !entry.isTypeOnly);
        if (!member) continue;
        if (statement.moduleSpecifier && ts.isStringLiteral(statement.moduleSpecifier)) {
          const target = repoModule(path, statement.moduleSpecifier.text);
          return target ? exported(target, (member.propertyName ?? member.name).text, seen) : undefined;
        }
        const local = checker.getExportSpecifierLocalTargetSymbol(member)?.declarations?.[0];
        if (local && ts.isImportSpecifier(local)) {
          const from = local.parent.parent.parent.moduleSpecifier;
          const target = ts.isStringLiteral(from) ? repoModule(path, from.text) : undefined;
          return target ? exported(target, (local.propertyName ?? local.name).text, seen) : undefined;
        }
        if (local && (ts.isVariableDeclaration(local) || ts.isFunctionDeclaration(local))) return { path, node: local };
      }
    }
    return undefined;
  };
  const typePosition = (node: ts.Node) => ts.findAncestor(node.parent, (ancestor) =>
    ts.isTypeNode(ancestor) || ts.isTypeAliasDeclaration(ancestor) || ts.isInterfaceDeclaration(ancestor) ? true
      : ts.isStatement(ancestor) || ts.isExpression(ancestor) && !ts.isIdentifier(ancestor) ? 'quit' : false) !== undefined;
  const memberName = (node: ts.Identifier) => (ts.isPropertyAccessExpression(node.parent) && node.parent.name === node) ||
    ((ts.isPropertyAssignment(node.parent) || ts.isMethodDeclaration(node.parent) || ts.isPropertySignature(node.parent)) && node.parent.name === node) ||
    (ts.isBindingElement(node.parent) && node.parent.propertyName === node);
  const permittedDate = (node: ts.Identifier) => (ts.isNewExpression(node.parent) && node.parent.expression === node &&
    node.parent.arguments?.length === 1 && node.parent.arguments[0] && !ts.isSpreadElement(node.parent.arguments[0])) ||
    (ts.isPropertyAccessExpression(node.parent) && node.parent.expression === node && ['parse', 'UTC'].includes(node.parent.name.text));
  const follow = (root: string, path: string, target: ts.Node) => {
    if (visited.has(target)) return;
    visited.add(target);
    const file = target.getSourceFile();
    const visit = (node: ts.Node) => {
      if (ts.isCallExpression(node) && (node.expression.kind === ts.SyntaxKind.ImportKeyword ||
        ts.isIdentifier(node.expression) && ['require', 'eval', 'Function'].includes(node.expression.text))) bypass.push(`${root}>unresolved-call`);
      if (ts.isIdentifier(node) && !memberName(node) && !typePosition(node)) {
        const symbol = ts.isShorthandPropertyAssignment(node.parent) ? checker.getShorthandAssignmentValueSymbol(node.parent) : checker.getSymbolAtLocation(node);
        const declaration = symbol?.declarations?.[0];
        if (!declaration) {
          if ((node.text === 'Date' && !permittedDate(node)) || ambientClocks.has(node.text)) bypass.push(`${root}>wall-clock:${node.text}`);
        } else if (ts.isImportSpecifier(declaration) || ts.isNamespaceImport(declaration) || ts.isImportClause(declaration)) {
          const clause = ts.isImportSpecifier(declaration) ? declaration.parent.parent : ts.isNamespaceImport(declaration) ? declaration.parent : declaration;
          const specifier = clause.parent.moduleSpecifier;
          const module = ts.isStringLiteral(specifier) ? specifier.text : '';
          const resolved = repoModule(path, module);
          if (clockModules.test(module)) bypass.push(`${root}>wall-clock:${module}`);
          else if (resolved && clause.phaseModifier !== ts.SyntaxKind.TypeKeyword && !(ts.isImportSpecifier(declaration) && declaration.isTypeOnly)) {
            if (!ts.isImportSpecifier(declaration)) bypass.push(`${root}>unresolved-import:${module}`);
            else {
              const next = exported(resolved, (declaration.propertyName ?? declaration.name).text);
              if (next) follow(root, next.path, next.node);
              else bypass.push(`${root}>unresolved-export:${(declaration.propertyName ?? declaration.name).text}`);
            }
          } else if (!resolved && !/^(?:node:)?(?:crypto|path)$|^(?:zod|@hpke\/core)$/u.test(module) &&
            clause.phaseModifier !== ts.SyntaxKind.TypeKeyword && !(ts.isImportSpecifier(declaration) && declaration.isTypeOnly)) {
            bypass.push(`${root}>unresolved-import:${module}`);
          }
        } else if (declaration.getSourceFile() === file && (ts.isFunctionDeclaration(declaration) ||
          ts.isVariableDeclaration(declaration) && ts.isVariableStatement(declaration.parent.parent) && declaration.parent.parent.parent === file)) {
          follow(root, path, declaration);
        }
      }
      ts.forEachChild(node, visit);
    };
    reached.push(`${root}>${path}:${ts.isFunctionDeclaration(target) || ts.isVariableDeclaration(target) ? target.name?.getText(file) : ''}`);
    visit(target);
  };
  for (const [path, name] of clockRoots) {
    const root = exported(path, name);
    if (!root) {
      bypass.push(`${name}>unresolved-export:${name}`);
      continue;
    }
    const boundary = ts.isVariableDeclaration(root.node) ? root.node.initializer : root.node;
    if (name === 'checkV7SeatWindow' && boundary && ts.isArrowFunction(boundary) && ts.isBlock(boundary.body)) {
      const [sample, classified] = boundary.body.statements;
      if (!sample || !classified || tokens(sample.getText()) !== tokens('const actual = seat.sample();') ||
        tokens(classified.getText()) !== tokens('const status = classifyV7EffectTime(actual, window.deadline);') ||
        !boundary.body.statements.slice(2).some((statement) => tokens(statement.getText()) ===
          tokens("return actual >= window.issuedAt ? ok(actual) : seat.refuseClock(() => v7ApprovalConflict('Local v7 enrollment is not yet current'));"))) bypass.push(`${name}>clock:wrong-source`);
    } else if (!boundary || !ts.isFunctionLike(boundary) || boundary.parameters.some((parameter) => /clock|sample/iu.test(parameter.name.getText()))) {
      bypass.push(`${name}>clock:unexpected-source`);
    }
    visited.clear();
    follow(name, root.path, root.node);
  }
  return { bypass, missing, reached };
};

const clockClosure = (synthetic?: { path: string; text: string }) => {
  const paths = new Set<string>(clockRoots.map(([path]) => path));
  for (;;) {
    const result = inspectClockClosure(sourceProgram([...paths], synthetic));
    if (!result.missing.size) return result;
    if ([...result.missing].every((path) => paths.has(path))) return result;
    for (const path of result.missing) paths.add(path);
  }
};

const mutated = async (path: string, from: string, to: string) => {
  const text = await readFile(join(repoRoot, path), 'utf8');
  expect(text).toContain(from);
  return inspect(path, sourceProgram([path], { path, text: text.replace(from, to) })).bypass;
};

const entryModule = `${app}/composition.ts`;
const entryReexports: Readonly<Record<string, readonly [string, string]>> = {};
const entryFunctions: Readonly<Record<string, readonly (readonly [string, string, boolean?])[]>> = {
  runExecutorSelfTest: [],
  runV7Participant: [['args', 'V7ExecutorArgs'], ['clock', '() => number'], ['commandDeadline', 'number', true]],
  executeV7Participant: [['args', 'V7ExecutorArgs'], ['commandDeadline', 'number', true]],
};
const isExported = (node: ts.Node) => ts.canHaveModifiers(node) && (ts.getModifiers(node) ?? []).some(({ kind }) => kind === ts.SyntaxKind.ExportKeyword);
type EntryFunction = { name: string; declaration: ts.SignatureDeclaration };
const exportedFunctions = (statement: ts.Statement): EntryFunction[] | undefined => {
  if (ts.isFunctionDeclaration(statement)) return [{ name: statement.name?.text ?? '', declaration: statement }];
  if (!ts.isVariableStatement(statement)) return undefined;
  const functions = statement.declarationList.declarations.flatMap(({ name, initializer }) =>
    initializer && ts.isIdentifier(name) && (ts.isArrowFunction(initializer) || ts.isFunctionExpression(initializer)) ? [{ name: name.text, declaration: initializer }] : []);
  return functions.length === statement.declarationList.declarations.length ? functions : undefined;
};
const contractBreaks = ({ name, declaration }: EntryFunction, source: ts.SourceFile, contract = entryFunctions) => {
  const expected = contract[name];
  const found = expected ? [] : [`export:${name}`];
  declaration.parameters.forEach((parameter, index) => {
    const [expectedName, expectedType, optional = false] = expected?.[index] ?? [];
    if (parameter.name.getText(source) !== expectedName || parameter.type?.getText(source) !== expectedType || parameter.initializer ||
      Boolean(parameter.questionToken) !== optional || parameter.dotDotDotToken) found.push(`parameter:${parameter.name.getText(source)}`);
  });
  if (expected && declaration.parameters.length < expected.length) found.push(`parameter:missing-${expected[declaration.parameters.length]?.[0] ?? ''}`);
  return found;
};
const injectedCallbacks = (text: string) => {
  const source = ts.createSourceFile(entryModule, text, ts.ScriptTarget.Latest, true);
  const found: string[] = [];
  for (const statement of source.statements) {
    if (ts.isExportDeclaration(statement)) {
      const clause = statement.exportClause;
      const from = statement.moduleSpecifier && ts.isStringLiteral(statement.moduleSpecifier) ? statement.moduleSpecifier.text : '';
      if (!clause || !ts.isNamedExports(clause)) found.push('re-export:*');
      for (const element of clause && ts.isNamedExports(clause) ? clause.elements : []) {
        const [module, symbol] = entryReexports[element.name.text] ?? [];
        if (statement.isTypeOnly || element.isTypeOnly || module !== from || (element.propertyName ?? element.name).text !== symbol) {
          found.push(`re-export:${element.name.text}`);
        }
      }
    } else if (ts.isExportAssignment(statement)) found.push('export:default');
    else if (isExported(statement) && !ts.isTypeAliasDeclaration(statement) && !ts.isInterfaceDeclaration(statement)) {
      const functions = exportedFunctions(statement);
      if (!functions) found.push('export:value');
      for (const entry of functions ?? []) found.push(...contractBreaks(entry, source));
    }
  }
  return found;
};

const passEntry: Readonly<Record<string, readonly (readonly [string, string, boolean?])[]>> = {
  runV7PollPass: [['directory', 'V7UnheldDirectory<D>'], ['link', 'RelayLink']],
  runV7AgentReceiptPass: [['directory', 'V7UnheldDirectory<D>'], ['link', 'RelayLink'], ['delivery', 'AgentDelivery']],
};
const passLinkTypes: Readonly<Record<string, string>> = {
  [approval]: 'Parameters<typeof pollV7DeliveryInSession>[1]',
  [runtime]: 'Readonly<{ relay: unknown; token: unknown }>',
};
const passEntryBreaks = (texts: Readonly<Record<string, string>>) => {
  const found: string[] = [];
  for (const [path, expected] of Object.entries(passLinkTypes)) {
    const source = ts.createSourceFile(path, texts[path] ?? '', ts.ScriptTarget.Latest, true);
    const alias = source.statements.find((statement): statement is ts.TypeAliasDeclaration => ts.isTypeAliasDeclaration(statement) && statement.name.text === 'RelayLink');
    if (alias?.type.getText(source) !== expected) found.push(`${path}>type:RelayLink`);
  }
  const source = ts.createSourceFile(approval, texts[approval] ?? '', ts.ScriptTarget.Latest, true);
  const entries = source.statements.flatMap((statement) => isExported(statement) ? exportedFunctions(statement) ?? [] : [])
    .filter(({ name }) => name in passEntry);
  if (entries.length !== Object.keys(passEntry).length) found.push('export:missing-runV7PollPass');
  for (const entry of entries) found.push(...contractBreaks(entry, source, passEntry));
  return found;
};
const passEntryTexts = async () => Object.fromEntries(await Promise.all(Object.keys(passLinkTypes).map(async (path) =>
  [path, await readFile(join(repoRoot, path), 'utf8')] as const)));

const closureTimeReads = (synthetic?: { path: string; text: string }) => {
  const program = sourceProgram(executorClosure, synthetic);
  const checker = program.getTypeChecker();
  const reads: string[] = [];
  const holderOf = (node: ts.Node) => {
    const holder = ts.findAncestor(node, (ancestor) => ts.isVariableDeclaration(ancestor) || ts.isFunctionDeclaration(ancestor));
    return holder?.name?.getText() ?? '';
  };
  for (const path of executorClosure) {
    const file = program.getSourceFile(join(repoRoot, path));
    if (!file) throw new Error(`Missing closure source: ${path}`);
    const visit = (node: ts.Node) => {
      const parser: unknown = implicitBodyParser(node);
      if (typeof parser === 'string') reads.push(`${path}>${holderOf(node)}:wall-clock:${parser}`);
      const event: unknown = path === runtime ? undefined : eventTimeRead(node);
      if (typeof event === 'string') reads.push(`${path}>${holderOf(node)}:${event}`);
      if (ts.isIdentifier(node) && !(ts.isPropertyAccessExpression(node.parent) && node.parent.name === node) &&
        !ts.findAncestor(node, ts.isTypeNode) && !checker.getSymbolAtLocation(node)?.declarations?.length) {
        const source: unknown = clockUse(node);
        if (typeof source === 'string') reads.push(`${path}>${holderOf(node)}:${source}`);
      }
      ts.forEachChild(node, visit);
    };
    visit(file);
  }
  return reads;
};
const terminalLeaks = (synthetic?: { path: string; text: string }) => {
  const leaks: string[] = [];
  for (const path of executorClosure) {
    const text = path === synthetic?.path ? synthetic.text : ts.sys.readFile(join(repoRoot, path));
    if (text === undefined) throw new Error(`Missing closure source: ${path}`);
    const visit = (node: ts.Node) => {
      const leak: unknown = path === runtime ? undefined : terminalLeak(node);
      if (typeof leak === 'string') leaks.push(`${path}>${node.getText()}:${leak}`);
      ts.forEachChild(node, visit);
    };
    visit(ts.createSourceFile(path, text, ts.ScriptTarget.Latest, true));
  }
  return leaks;
};
const namedTimeReads = Object.entries(timeSources).flatMap(([path, sources]) => sources.map((source) => [path, source] as const));
const closurePrimitives = (synthetic: { path: string; text: string }) => {
  const { files, refusedPackages } = inspectProductionClosure(repoRoot,
    (name: string) => name === join(repoRoot, synthetic.path) ? synthetic.text : ts.sys.readFile(name));
  const builtins = files.flatMap((path: string) => {
    const text = path === synthetic.path ? synthetic.text : ts.sys.readFile(join(repoRoot, path)) ?? '';
    return ts.preProcessFile(text, true, true).importedFiles.flatMap(({ fileName }) => {
      const name = forbiddenBuiltin(path, fileName);
      return name ? [`${path}>${name}`] : [];
    });
  });
  return [...builtins, ...refusedPackages.map(({ file, specifier }: { file: string; specifier: string }) => `${file}>${specifier}`)];
};

const sessionPrimitives = new Set(['createV7SeatSession', 'issueV7Effect', 'v7EffectGate']);
const namesRuntime = (path: string, specifier: string) => specifier === `#${snapshotRuntime}` ||
  (specifier.startsWith('.') && posix.join(posix.dirname(path), specifier).replace(/\.[cm]?[jt]s$/u, '') === snapshotRuntime.replace(/\.ts$/u, ''));
const sessionPrimitiveImports = (path: string, text: string) => {
  const file = ts.createSourceFile(path, text, ts.ScriptTarget.Latest, true);
  const found: string[] = [];
  const visit = (node: ts.Node) => {
    if (ts.isCallExpression(node) && node.expression.kind === ts.SyntaxKind.ImportKeyword) {
      const [specifier] = node.arguments;
      if (!specifier || !ts.isStringLiteralLike(specifier) || namesRuntime(path, specifier.text)) found.push(`${path}>dynamic-import`);
    }
    ts.forEachChild(node, visit);
  };
  for (const statement of file.statements) {
    if (ts.isImportEqualsDeclaration(statement) && !statement.isTypeOnly) found.push(`${path}>import-equals`);
    const declaration = ts.isImportDeclaration(statement) ? statement : ts.isExportDeclaration(statement) ? statement : undefined;
    const specifier = declaration?.moduleSpecifier;
    if (!declaration || !specifier || !ts.isStringLiteral(specifier) || !namesRuntime(path, specifier.text)) continue;
    if (ts.isImportDeclaration(declaration)) {
      const clause = declaration.importClause;
      if (!clause || clause.phaseModifier === ts.SyntaxKind.TypeKeyword) continue;
      if (clause.name) found.push(`${path}>default`);
      const bindings = clause.namedBindings;
      if (bindings && ts.isNamespaceImport(bindings)) found.push(`${path}>namespace`);
      if (bindings && ts.isNamedImports(bindings)) bindings.elements.forEach((element) => {
        const name = (element.propertyName ?? element.name).text;
        if (!element.isTypeOnly && sessionPrimitives.has(name)) found.push(`${path}>${name}`);
      });
    } else if (!declaration.isTypeOnly) {
      const clause = declaration.exportClause;
      if (!clause || ts.isNamespaceExport(clause)) found.push(`${path}>namespace`);
      else clause.elements.forEach((element) => {
        const name = (element.propertyName ?? element.name).text;
        if (!element.isTypeOnly && sessionPrimitives.has(name)) found.push(`${path}>${name}`);
      });
    }
  }
  visit(file);
  return found;
};
const productionSources = async () => (await Promise.all(['adapters', 'apps', 'core', 'scripts'].map(async (root) =>
  (await readdir(join(repoRoot, root), { recursive: true })).filter((name) => /(?<!\.test)\.[cm]?tsx?$/u.test(name)).map((name) => `${root}/${name}`)))).flat();

describe('executor effect inventory', () => {
  it('does not expose durable permit authority from the core contract', async () => {
    const contract = await import('#core/contract/v7-scoped-read.ts');
    expect(contract).not.toHaveProperty('v7DurableObservation');
  });

  it.each([scheduler, planner, 'adapters/crypto/v7-credentials.ts'])('audits a primitive re-export in the deployed closure at %s', (path) => {
    const program = sourceProgram(executorClosure, { path, text: "export { connect } from 'node:net';" });
    expect(inspect(path, program).bypass).toContain('production-closure>primitive:node:net');
  });

  it.each([scheduler, 'apps/executor/src/composition.ts', 'adapters/crypto/v7-local-store.ts'].flatMap((path) =>
    ['node:tls', 'node:net', 'node:http', 'node:https', 'undici'].map((specifier) => [path, specifier] as const)))(
    'audits a network primitive outside the runtime-owned transport at %s importing %s', (path, specifier) => {
      const program = sourceProgram(executorClosure, { path, text: `import * as network from '${specifier}'; export const reach = network;` });
      expect(inspect(path, program).bypass).toContain(`production-closure>primitive:${specifier}`);
    });

  it('keeps the seat session primitives out of every production value import', async () => {
    const sources = (await productionSources()).filter((path) => path !== snapshotRuntime);
    const imports = await Promise.all(sources.map(async (path) => sessionPrimitiveImports(path, await readFile(join(repoRoot, path), 'utf8'))));
    expect(imports.flat()).toEqual([]);
  });

  it.each([
    ["import { issueV7Effect } from '#adapters/v7-executor/effect-runtime.ts';", 'issueV7Effect'],
    ["import { createV7SeatSession as open } from '../../../../adapters/v7-executor/effect-runtime.js';", 'createV7SeatSession'],
    ["import { type V7SeatSession, v7EffectGate } from '#adapters/v7-executor/effect-runtime.ts';", 'v7EffectGate'],
    ["import * as runtime from '#adapters/v7-executor/effect-runtime.ts';", 'namespace'],
    ["export { issueV7Effect } from '#adapters/v7-executor/effect-runtime.ts';", 'issueV7Effect'],
    ["export * from '#adapters/v7-executor/effect-runtime.ts';", 'namespace'],
    ["const runtime = await import('#adapters/v7-executor/effect-runtime.ts');", 'dynamic-import'],
  ])('rejects a planted session primitive import: %s', (text, kind) => {
    expect(sessionPrimitiveImports(`${app}/approval/composition.ts`, text)).toEqual([`${app}/approval/composition.ts>${kind}`]);
  });

  it('allows a type-only reference to the effect gate', () => {
    expect(sessionPrimitiveImports(`${app}/approval/composition.ts`,
      "import { type v7EffectGate } from '#adapters/v7-executor/effect-runtime.ts'; import type { issueV7Effect } from '#adapters/v7-executor/effect-runtime.ts';")).toEqual([]);
  });

  it('reserves the permit issuer to the runtime-internal module and session', async () => {
    const users = await Promise.all((await productionSources()).map(async (file) =>
      /\bsealV7EffectPermit\b/u.test(await readFile(join(repoRoot, file), 'utf8')) ? [file] : []));
    expect(users.flat().sort()).toEqual([permitModule, snapshotRuntime]);
  });

  it('routes every executor publication, protocol success and authorized send through the seat capability', async () => {
    const source = await readdir(join(repoRoot, app), { recursive: true });
    const paths = [...source.filter((entry) => entry.endsWith('.ts') && !entry.endsWith('.test.ts')).map((entry) => `${app}/${entry}`),
      scoped, relay, snapshotRuntime, transport, localStore, processLock, scheduler, mailboxClient];
    const sources = [...new Set([...paths, ...executorClosure])];
    const program = sourceProgram(sources);
    const inventory = Object.fromEntries(sources.map((path) => [path, inspect(path, program)]));
    expect(Object.fromEntries(sources.map((path) => [path, inventory[path]?.bypass]))).toEqual(Object.fromEntries(sources.map((path) => [path, []])));
    expect(Object.fromEntries(sources.map((path) => [path, inventory[path]?.raw]))).toEqual(
      Object.fromEntries(sources.map((path) => [path, declaredRaw[path] ?? []])));
    expect(Object.fromEntries(paths.map((path) => [path, inventory[path]?.calls]))).toEqual({
      [approval]: [
        'checkV7EffectTime', 'confirmExpiry', 'v7EffectDeadline', 'checkV7EffectTime', 'v7EffectDeadline', 'gate', 'v7EffectDeadline',
        'confirmV7SeatStatus', 'resultGate', 'publishV7SeatBytes', 'confirmV7SeatStatus', 'resultGate', 'confirmExpiry', 'v7EffectDeadline',
        'resultGate', 'v7EffectDeadline', 'v7RejectDelivery', 'confirmV7SeatStatus', 'resultGate', 'publishV7SeatBytes', 'confirmV7SeatStatus',
        'resultGate', 'v7EffectDeadline', 'confirmV7SeatStatus', 'resultGate', 'publishV7SeatBytes', 'confirmV7SeatStatus', 'resultGate',
        'confirmExpiry', 'v7EffectDeadline', 'v7EffectDeadline', 'resultGate', 'confirmV7JournalOccupied', 'saveV7ApprovalJournalInSession',
        'resultGate', 'v7SeatStatus', 'prepareV7ScopedReadInSession', 'v7ApprovalChallengeDeadline', 'classifyV7EffectTime', 'v7EffectDeadline',
        'saveV7ApprovalJournalInSession', 'checkV7EffectTime', 'v7EffectDeadline', 'confirmExpiry', 'v7EffectDeadline',
        'prepareV7ScopedReadInSession', 'v7EffectDeadline', 'resultGate', 'saveV7ApprovalJournalInSession', 'issueV7PreparedRead',
        'checkV7EffectTime', 'saveV7ApprovalJournalInSession', 'publishV7SeatBytes', 'gate', 'v7EffectDeadline', 'save', 'saveBefore',
        'v7EffectDeadline', 'confirmV7SeatStatus', 'gate', 'v7EffectDeadline', 'save', 'v7EffectDeadline', 'v7EffectDeadline', 'checkV7EffectTime',
        'saveBefore', 'gate', 'v7EffectDeadline', 'v7SeatStatus', 'v7EffectDeadline', 'checkV7EffectTime', 'checkV7EffectTime', 'saveBefore', 'gate',
        'v7EffectDeadline', 'v7SeatStatus', 'v7SeatInspection', 'checkV7EffectTime', 'v7EffectDeadline', 'classifyV7EffectTime', 'v7EffectDeadline',
        'checkV7EffectTime', 'v7EffectDeadline', 'save', 'checkV7EffectTime', 'v7EffectDeadline', 'v7EffectDeadline', 'confirmExpiry',
        'grantDeadline', 'v7DeliveryRejection', 'concludeV7PolledDeliveryInSession', 'concludeV7PolledDeliveryInSession', 'pollV7DeliveryInSession',
        'settleV7PolledDeliveryInSession', 'sendV7MailInSession', 'acknowledgeV7DeliveryInSession', 'confirmV7OutboxRetryInSession',
        'sendV7MailInSession', 'readV7PollRotationInSession', 'rotateV7PollPassInSession', 'confirmV7AgentReceipt'
      ],
      [`${app}/mailbox-effect.ts`]: [],
      [`${app}/command.ts`]: ['process.stderr.write', 'process.stderr.write', 'process.stdout.write'],
      [`${app}/composition.ts`]: ['gate', 'v7EffectDeadline', 'publishV7SeatBytes', 'confirmV7SeatStatus', 'checkV7ProposalWindow',
        'checkV7SeatWindow', 'gate', 'writeV7SeatProof', 'confirmV7SeatStatus', 'v7EffectDeadline', 'gate', 'grantDeadline',
        'v7SeatStatus', 'grantDeadline', 'checkV7SeatWindow',
        'saveBefore', 'sampleV7SeatClock', 'confirmExpiry', 'grantDeadline', 'grantDeadline',
        'saveBefore', 'publishV7SeatBytes', 'confirmV7SeatStatus', 'runV7SnapshotCommand'],
      [`${app}/main.ts`]: [],
      [`${app}/oauth-v7/material-writer.ts`]: [],
      [`${app}/oauth-v7/refresh.ts`]: [],
      [scoped]: ['node:tls.connect', 'node:http.request', 'socket-send:pinned@authorizeRequest', 'socket-open:pinned@authorizeConnect',
        'classifyV7EffectTime', 'v7EffectDeadline', 'readV7Pinned'],
      [relay]: ['node:tls.connect', 'node:http.request', 'socket-send:pinned@authorizeRequest', 'socket-open:pinned@authorizeConnect',
        'classifyV7EffectTime', 'v7EffectDeadline', 'exchangeV7Pinned'],
      [processLock]: [],
      [snapshotRuntime]: [
        'v7ConsoleStatus', 'v7ConsoleStatus', 'v7ConsoleStatus', 'classifyV7EffectTime', 'classifyV7EffectTime', 'classifyV7EffectTime',
        'issueV7Effect', 'isV7RejectedDelivery', 'isV7RejectedDelivery', 'v7DeliveryRejection', 'process.stdout.write', 'process.stderr.write',
        'gate', 'publishV7Bytes', 'writeV7ProofFile', 'v7ConsoleStatus', 'gate', 'v7SeatStatus',
        'sampleV7SeatClock', 'classifyV7EffectTime', 'classifyV7EffectTime', 'v7EffectGate', 'gate', 'v7EffectGate', 'saveBefore',
        'v7EffectDeadline', 'issueV7Effect', 'v7EffectDeadline', 'resultGate', 'classifyV7EffectTime', 'confirmExpiry',
        'checkV7EffectTime', 'sampleV7SeatClock', 'v7EffectDeadline', 'sampleV7SeatClock', 'checkV7EffectTime', 'v7EffectDeadline', 'save',
        'resultGate', 'v7EffectDeadline', 'sendV7ScopedRead', 'sendV7RelayRequest', 'process.stderr.write', 'gate', 'v7EffectDeadline',
        'v7EffectDeadline', 'v7EffectDeadline', 'v7ApprovalChallengeDeadline', 'v7DeliveryRejection', 'v7EffectDeadline', 'gate', 'saveBefore',
        'v7EffectDeadline', 'openPreparedRead', 'v7EffectDeadline', 'gate'
      ],
      [transport]: ['node:tls.connect', 'node:net.connect', 'node:http.request', 'socket-send:unpinned', 'socket-open:unpinned',
        'createSocketTransport', 'send'],
      [localStore]: ['gate', 'gate'],
      [scheduler]: [],
      [mailboxClient]: ['request', 'send', 'send', 'send'],
    });
    expectTypeOf<number>().not.toExtend<V7EffectDeadline>();
    expectTypeOf<{ at: number }>().not.toExtend<V7EffectDeadline>();
    expectTypeOf<Parameters<typeof v7SeatStatus>[0]>().toEqualTypeOf<V7EffectPermit>();
    expectTypeOf<Parameters<typeof writeV7SeatProof>[0]>().toEqualTypeOf<V7EffectGate>();
    expectTypeOf<Parameters<typeof publishV7SeatBytes>[2]>().toEqualTypeOf<V7EffectGate>();
    expectTypeOf<Parameters<Parameters<V7EffectGate>[0]>[0]>().toEqualTypeOf<V7EffectPermit>();
    expectTypeOf<Parameters<typeof v7RejectDelivery>[0]>().toEqualTypeOf<V7EffectPermit>();
    expectTypeOf<Awaited<ReturnType<typeof publishV7SeatBytes>>>().extract<{ ok: true }>()
      .toEqualTypeOf<{ ok: true; value: V7PublishedOutput }>();
    expectTypeOf<Parameters<typeof issueV7PreparedRead>['length']>().toEqualTypeOf<4>();
    expectTypeOf<Parameters<typeof sendV7ScopedRead>[4]>().toEqualTypeOf<V7AuthorizeSocket>();
    expectTypeOf<Parameters<typeof sendV7RelayRequest>[5]>().toEqualTypeOf<V7AuthorizeSocket>();
    expectTypeOf<Parameters<Parameters<V7AuthorizeSocket>[1]>[0]>().toEqualTypeOf<V7EffectPermit>();
    expectTypeOf<() => Promise<{ ok: true; value: { clockFloor: number } }>>().not.toExtend<Parameters<typeof sendV7ScopedRead>[4]>();
    expectTypeOf<(signal: AbortSignal, proceed: (permit: { clockFloor: number }) => void) => Promise<void>>()
      .not.toExtend<Parameters<typeof sendV7ScopedRead>[4]>();
    expectTypeOf<{ pin: string; generation: number; clockFloor: number }>().not.toExtend<V7EffectPermit>();
    expectTypeOf<Pick<V7EffectPermit, keyof V7EffectPermit>>().not.toExtend<V7EffectPermit>();
  });

  it('keeps proof and head authentication clock-free and binds the actual seat sample to the runtime classifier', async () => {
    const composition = await readFile(join(repoRoot, `${app}/composition.ts`), 'utf8');
    expect(composition).toContain('await prepareV7Proof(identity, challenge.value)');
    expect(composition).toContain('await authenticateV7Head(body.identity, roster.value, grant.value, authority)');
    expect(composition).toContain('await checkV7SeatWindow(seat, prepared.value)');
    expect(composition).toContain('await checkV7SeatWindow(seat, { issuedAt, deadline }, v7GrantExpired)');
    const closure = clockClosure();
    expect(closure.bypass).toEqual([]);
    expect(closure.missing.size).toBe(0);
    expect(closure.reached).toEqual(expect.arrayContaining([
      'prepareV7Proof>adapters/crypto/v7-enrollment.ts:prepareV7Proof', 'prepareV7Proof>adapters/crypto/v7-hpke.ts:openV7DataKey',
      'authenticateV7Head>adapters/crypto/v7-policy.ts:verifyContinuation', 'authenticateV7Head>adapters/crypto/v7-policy.ts:verifyGrantRecord',
      'checkV7SeatWindow>core/contract/v7-scoped-read.ts:classifyV7EffectTime',
    ]));
  });

  it.each([
    ['adapters/crypto/v7-enrollment.ts', '    const digest = v7SignedDigest(challenge);', '    void Date.now();\n    const digest = v7SignedDigest(challenge);', 'prepareV7Proof>wall-clock:Date'],
    ['adapters/crypto/v7-policy.ts', '  const { epoch, previous } = grant.body.header;', '  void performance.now();\n  const { epoch, previous } = grant.body.header;', 'authenticateV7Head>wall-clock:performance'],
    ['adapters/crypto/v7-enrollment.ts', 'Number.isSafeInteger(now) && interval.issuedAt <= now', 'Number.isSafeInteger(now) && interval.issuedAt <= performance.now()', 'prepareV7Proof>wall-clock:performance'],
  ] as const)('detects an ambient clock introduced in %s without changing imports', async (path, from, to, refusal) => {
    const source = await readFile(join(repoRoot, path), 'utf8');
    expect(source.split(from)).toHaveLength(2);
    expect(clockClosure({ path, text: source.replace(from, to) }).bypass).toContain(refusal);
  });

  it.each([
    ['diagnostics alone', 'const actual = seat.sample();\n  const status', 'void seat.sample();\n  const actual = window.issuedAt;\n  const status'],
    ['comparison source substitution', 'const status = classifyV7EffectTime(actual, window.deadline);', 'const status = classifyV7EffectTime(window.issuedAt, window.deadline);'],
  ] as const)('refuses %s at the runtime clock decision', async (_, from, to) => {
    const source = await readFile(join(repoRoot, snapshotRuntime), 'utf8');
    const text = source.replace(from, to);
    expect(text).not.toBe(source);
    expect(clockClosure({ path: snapshotRuntime, text }).bypass).toContain('checkV7SeatWindow>clock:wrong-source');
  });

  it('refuses an unresolved re-export in the clock decision graph', async () => {
    const path = 'core/contract/v7-scoped-read.ts';
    const source = await readFile(join(repoRoot, path), 'utf8');
    const text = source.replace('export const classifyV7EffectTime', "export { missing as classifyV7EffectTime } from './v7-wire.ts';\nconst otherClockDecision");
    expect(text).not.toBe(source);
    expect(clockClosure({ path, text }).bypass).toContain('checkV7SeatWindow>unresolved-export:classifyV7EffectTime');
  });

  it('refuses unproved Date spreads but accepts an explicit authenticated timestamp', async () => {
    const path = 'adapters/crypto/v7-enrollment.ts';
    const source = await readFile(join(repoRoot, path), 'utf8');
    const at = '    const digest = v7SignedDigest(challenge);';
    const text = source.replace(at, `    void new Date(...unproved);\n${at}`);
    expect(text).not.toBe(source);
    expect(clockClosure({ path, text }).bypass).toContain('prepareV7Proof>wall-clock:Date');
    const checkedTimestamp = source.replace(at, `    void new Date(context.issuedAt);\n${at}`);
    expect(clockClosure({ path, text: checkedTimestamp }).bypass).toEqual([]);
  });

  it('rejects an asynchronous hop after the original snapshot is confirmed', async () => {
    expect(await mutated(snapshotRuntime, '    linked = await link(staged, destination)', '    await Promise.resolve();\n    linked = await link(staged, destination)'))
      .toEqual(['publishSnapshot>link:unconfirmed-or-deferred']);
  });

  it('rejects an undeclared raw network or file call in a composed adapter', async () => {
    const call = 'return readV7Pinned({';
    expect(await mutated(scoped, call, `void fetch('https://fixture.invalid/');\n  ${call}`)).toEqual(['sendV7ScopedRead>fetch']);
    expect(await mutated(scoped, "import { z } from 'zod';", "import { writeFile } from 'fs/promises';\nimport { z } from 'zod';\nawait writeFile('x', '');"))
      .toEqual(['sendV7ScopedRead>import:fs/promises', 'production-closure>primitive:fs/promises', '>node:fs/promises.writeFile']);
    expect(await mutated(localStore, 'export const writeV7File', 'export const leak = (from: string, to: string) => link(from, to);\nexport const writeV7File'))
      .toEqual(['leak>node:fs/promises.link']);
    const entry = "import { runV7ScheduledPass } from '../apps/executor/src/mailbox-effect.ts';";
    expect(await mutated(scheduler, entry, `${entry}\nimport { v7SeatStatus } from '#adapters/v7-executor/effect-runtime.ts';`))
      .toEqual(['#adapters/v7-executor/effect-runtime.ts', 'v7-executor-step>entry:not-thin']);
  });

  it('does not let process lock plumbing take on application writes or wall-clock authority', async () => {
    const issue = 'await mkdir(marker, { mode: 0o700 });';
    expect(await mutated(processLock, issue, `${issue}\n  ${issue}`)).toEqual(['acquireV7ProcessLock>node:fs/promises.mkdir']);
    expect(await mutated(processLock, issue, `Date.now();\n  ${issue}`)).toEqual(['acquireV7ProcessLock>Date.now', 'acquireV7ProcessLock>wall-clock']);
  });

  it('detects an extra write through an opened file handle', async () => {
    const write = 'await handle.writeFile(bytes);';
    expect(await mutated(localStore, write, `${write}\n    ${write}`)).toEqual(['writeV7BytesExclusive>node:fs.FileHandle.writeFile']);
  });

  it.each(['extra end', 'deferred end', 'await before send'] as const)('rejects %s even with the original permit origin', async (mutation) => {
    const end = 'outgoing.end();';
    const send = "(permit) => { return sendRequest({ kind: 'pinned', permit, signal: cancel.signal }); }";
    const [from, to] = mutation === 'extra end' ? [end, `${end}\n            ${end}`]
      : mutation === 'deferred end' ? [end, `queueMicrotask(() => { ${end} });`]
        : [send, `async (permit) => { await Promise.resolve(); sendRequest({ kind: 'pinned', permit, signal: cancel.signal }); }`];
    const expected = mutation === 'extra end' ? 'readV7Pinned>node:http.ClientRequest.end'
      : mutation === 'deferred end' ? 'readV7Pinned>queueMicrotask>node:http.ClientRequest.end'
        : 'socket-send:pinned@authorizeRequest:deferred';
    expect(await mutated(scoped, from, to)).toEqual([expected]);
  });

  it.each(['write', 'end'] as const)('rejects a direct socket %s and a TLS socket alias outside the gate', async (method) => {
    const line = 'const socket: Socket = secure ?? netConnect({ host: request.address.address, port: request.port });';
    expect(await mutated(transport, line, `${line}\n          socket.${method}('inventory');`))
      .toEqual([`createSocketTransport>node:net.Socket.${method}`]);
    expect(await mutated(transport, line, `${line}\n          const alias = secure;\n          alias?.${method}('inventory');`))
      .toEqual([`createSocketTransport>node:tls.TLSSocket.${method}`]);
    expect(await mutated(scoped, 'sockets.push(secure);', `sockets.push(secure);\n    secure.${method}('inventory');`))
      .toEqual([`readV7Pinned>node:tls.TLSSocket.${method}`]);
  });

  it('rejects a shared or replaced transport in the scoped read', async () => {
    expect(await mutated(scoped, 'return readV7Pinned({', 'return readV7Unpinned({')).toContain('sendV7ScopedRead>unpinned-egress');
    expect(await mutated(scoped, "import { z } from 'zod';", "import { z } from 'zod';\nimport { createEgressClient } from './egress-client.ts';"))
      .toEqual(['sendV7ScopedRead>import:./egress-client.ts']);
  });

  it.each([
    ['connect address', 'host: loopback, port: peer.connectPort', 'host: peer.host, port: peer.connectPort', 'node:tls.connect'],
    ['certificate check', 'rejectUnauthorized: true', 'rejectUnauthorized: false', 'node:tls.connect'],
    ['identity pin', 'checkServerIdentity: checkPinnedIdentity(peer.spki)', 'checkServerIdentity: () => undefined', 'node:tls.connect'],
    ['request path', scopedPath, "path: '/private'", 'node:http.request'],
    ['status path', scopedPath, scopedPath.replace('v7CompiledStatusRead.path', "'/private'"), 'node:http.request'],
    ['HA path', scopedPath, scopedPath.replace('v7CompiledHaRead.path', "'/private'"), 'node:http.request'],
    ['HA dispatch profile', scopedPath, scopedPath.replace('ha.rest.status.v1', 'fixture.read.v1'), 'node:http.request'],
    ['request header', "accept: 'application/json'", "accept: 'application/json', cookie: options.authorization", 'node:http.request'],
  ] as const)('rejects a substituted %s in the private pinned transport', async (_label, from, to, call) => {
    expect(await mutated(scoped, from, to)).toEqual([`readV7Pinned>${call}:substituted`]);
  });

  it('rejects a caller-supplied path in the private pinned transport', async () => {
    expect(await mutated(scoped, scopedPath, 'path: options.path')).toContain('readV7Pinned>node:http.request:substituted');
  });

  it.each([['spki: peer.spki', 'spki: unrelatedPeer.spki'], ['authorizeRequest: authorize', 'authorizeRequest: alternate']] as const)(
    'rejects substituting %s even when every property is present', async (from, to) => {
      expect(await mutated(scoped, from, to)).toContain('sendV7ScopedRead>missing-pinned-authorization');
    });

  it.each([
    ["Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString('latin1')", "'synthetic-v7-' + '0'.repeat(48)", 'sendV7ScopedRead>substituted-authorization'],
    ['const peer = options.pinnedHttpsPeer;', 'const peer = { ...options.pinnedHttpsPeer, connectPort: 49399 };', 'readV7Pinned>node:tls.connect:substituted'],
  ] as const)('rejects a synthetic data substitution at the use site without changing effect calls', async (from, to, refusal) => {
    const source = await readFile(join(repoRoot, scoped), 'utf8');
    expect(source).toContain(from);
    const original = inspect(scoped, sourceProgram([scoped]));
    const program = sourceProgram([scoped], { path: scoped, text: source.replace(from, to) });
    expect(program.getSyntacticDiagnostics()).toEqual([]);
    const changed = inspect(scoped, program);
    expect(changed.calls).toEqual(original.calls);
    expect(changed.bypass).toContain(refusal);
  });

  it.each([
    [snapshotRuntime, 'return await sendV7ScopedRead', 'opened.value[0] = 0; return await sendV7ScopedRead', 'openPreparedRead>sendV7ScopedRead:substituted-material'],
    [snapshotRuntime, 'return await sendV7ScopedRead', 'const alias = opened.value; replaceBytes(alias); return await sendV7ScopedRead', 'openPreparedRead>sendV7ScopedRead:substituted-material'],
    [scoped, 'const token = syntheticBearer.safeParse(', 'bytes.fill(0); const token = syntheticBearer.safeParse(', 'sendV7ScopedRead>substituted-authorization'],
    [scoped, 'const token = syntheticBearer.safeParse(', 'const alias = bytes.subarray(); replaceBytes(alias); const token = syntheticBearer.safeParse(', 'sendV7ScopedRead>substituted-authorization'],
  ] as const)('rejects mutable plaintext before the scoped parser without changing the inventoried effects: %s %s %s', async (path, from, to, refusal) => {
    const source = await readFile(join(repoRoot, path), 'utf8');
    expect(source).toContain(from);
    const original = inspect(path, sourceProgram([path]));
    const program = sourceProgram([path], { path, text: source.replace(from, to) });
    expect(program.getSyntacticDiagnostics()).toEqual([]);
    const changed = inspect(path, program);
    expect(changed.calls).toEqual(original.calls);
    expect(changed.bypass).toContain(refusal);
  });

  it.each([
    ['missing', 'opened.value.fill(0);', ''],
    ['nonzero', 'opened.value.fill(0);', 'opened.value.fill(1);'],
    ['partial', 'opened.value.fill(0);', 'opened.value.fill(0, 1);'],
    ['duplicate', 'opened.value.fill(0);', 'opened.value.fill(0); opened.value.fill(0);'],
    ['non-awaited', 'return await sendV7ScopedRead', 'return sendV7ScopedRead'],
    ['early return', 'if (!opened.ok) return failed;\n  try {', 'if (!opened.ok) return failed;\n  if (deadline > 0) return failed;\n  try {'],
    ['early throw', 'if (!opened.ok) return failed;\n  try {', 'if (!opened.ok) return failed;\n  if (deadline > 0) throw new Error();\n  try {'],
    ['early finally', 'try {\n    return await sendV7ScopedRead(snapshot.peer, opened.value, deadline, current, authorize, signal, snapshot.profileId);\n  } finally {\n    opened.value.fill(0);\n  }',
      'try { void 0; } finally { opened.value.fill(0); }\n  return await sendV7ScopedRead(snapshot.peer, opened.value, deadline, current, authorize, signal, snapshot.profileId);'],
  ] as const)('rejects %s plaintext cleanup', async (_label, from, to) => {
    expect(await mutated(snapshotRuntime, from, to)).toContain('openPreparedRead>sendV7ScopedRead:plaintext-cleanup');
  });

  it.each([
    "const alias = options.pinnedHttpsPeer; alias.connectPort = 49399;",
    "const configure = (target: PinnedHttpsPeer) => { target.spki = 'other'; }; configure(options.pinnedHttpsPeer);",
  ])('refuses another mutable use of the nested verified peer: %s', async (mutation) => {
    const source = await readFile(join(repoRoot, scoped), 'utf8');
    const point = 'const peer = options.pinnedHttpsPeer;';
    expect(source).toContain(point);
    const original = inspect(scoped, sourceProgram([scoped]));
    const program = sourceProgram([scoped], { path: scoped, text: source.replace(point, `${point} ${mutation}`) });
    expect(program.getSyntacticDiagnostics()).toEqual([]);
    const changed = inspect(scoped, program);
    expect(changed.calls).toEqual(original.calls);
    expect(changed.bypass).toContain('readV7Pinned>node:tls.connect:substituted');
  });

  it('rejects a profile substituted after opening the approved object', async () => {
    expect(await mutated(snapshotRuntime, 'signal, snapshot.profileId);', "signal, 'fixture.read.v1');"))
      .toContain('openPreparedRead>sendV7ScopedRead:substituted-profile');
  });

  it('rejects a synthetic material source substituted after opening the approved object', async () => {
    const source = await readFile(join(repoRoot, snapshotRuntime), 'utf8');
    const original = inspect(snapshotRuntime, sourceProgram([snapshotRuntime]));
    expect(original.bypass).toEqual([]);
    const expected = 'sendV7ScopedRead(snapshot.peer, opened.value,';
    expect(source).toContain(expected);
    const program = sourceProgram([snapshotRuntime], { path: snapshotRuntime,
      text: source.replace(expected, "sendV7ScopedRead(snapshot.peer, Buffer.from('synthetic-v7-' + '0'.repeat(48)),") });
    expect(program.getSyntacticDiagnostics()).toEqual([]);
    const changed = inspect(snapshotRuntime, program);
    expect(changed.calls).toEqual(original.calls);
    expect(changed.bypass).toContain('openPreparedRead>sendV7ScopedRead:substituted-material');
  });

  it.each([
    ['authorization template', '`Bearer ${token.data}`', '`Bearer ${token.data} `', 'substituted-authorization'],
    ['authorization source', "const token = syntheticBearer.safeParse(", "const token = z.string().safeParse(", 'substituted-authorization'],
    ['response cap', "maxResponseBytes: v7IsStatusReadProfile(profileId) ? 1024 : 8192", 'maxResponseBytes: 81920', 'substituted-maxResponseBytes'],
    ['profile option', 'signal, profileId,', "signal, profileId: 'fixture.read.v1',", 'substituted-profile'],
    ['pinned host', 'pinnedHttpsPeer: { host,', "pinnedHttpsPeer: { host: 'other.invalid',", 'missing-pinned-authorization'],
    ['peer parameter before the transport is built', 'return readV7Pinned({', 'peer = unrelatedPeer;\n  return readV7Pinned({', 'missing-pinned-authorization'],
  ] as const)('rejects a substituted %s without changing effect calls', async (_label, from, to, refusal) => {
    const source = await readFile(join(repoRoot, scoped), 'utf8');
    expect(source).toContain(from);
    const original = inspect(scoped, sourceProgram([scoped]));
    expect(original.bypass).toEqual([]);
    const program = sourceProgram([scoped], { path: scoped, text: source.replace(from, to) });
    expect(program.getSyntacticDiagnostics()).toEqual([]);
    const changed = inspect(scoped, program);
    expect(changed.calls).toEqual(original.calls);
    expect(changed.bypass).toContain(`sendV7ScopedRead>${refusal}`);
  });

  it.each([
    ['alias', "const alias = peer; alias.spki = 'other';"],
    ['helper', "const configure = (target: V7FixturePeer) => { target.spki = 'other'; }; configure(peer);"],
  ] as const)('rejects a mutable %s before the scoped constructor without changing effect counts', async (_, mutation) => {
    const source = await readFile(join(repoRoot, scoped), 'utf8');
    const factory = '  return readV7Pinned({';
    expect(source).toContain(factory);
    const original = inspect(scoped, sourceProgram([scoped]));
    expect(original.bypass).toEqual([]);
    const program = sourceProgram([scoped], { path: scoped, text: source.replace(factory, `  ${mutation}\n${factory}`) });
    expect(program.getSyntacticDiagnostics()).toEqual([]);
    const changed = inspect(scoped, program);
    expect(changed.calls).toEqual(original.calls);
    expect(changed.bypass).toContain('sendV7ScopedRead>escaped-peer');
  });

  it('rejects replacing the source of the shorthand pinned host', async () => {
    expect(await mutated(scoped, scopedHost, "'other.invalid'"))
      .toEqual(['sendV7ScopedRead>missing-pinned-authorization']);
    expect(await mutated(scoped, scopedHost, scopedHost.replace('v7HaFixturePeerName', 'v7FixturePeerName')))
      .toEqual(['sendV7ScopedRead>missing-pinned-authorization']);
  });

  it('pins the exact read contract origins, paths, names and status profiles', async () => {
    expect(inspect(scopedContract, sourceProgram([scopedContract])).bypass).toEqual([]);
    expect(await mutated(scopedContract, "'ha-z8m.test'", "'other.invalid'"))
      .toContain('v7HaFixturePeerName:substituted-read-contract');
    expect(await mutated(scopedContract, "'ha.rest.status', operationVersion: 1, method: 'GET', origin: `https://${v7HaFixturePeerName}` as const, path: '/api/'",
      "'ha.rest.status', operationVersion: 1, method: 'GET', origin: `https://${v7HaFixturePeerName}` as const, path: '/private'"))
      .toContain('v7CompiledHaRead:substituted-read-contract');
    expect(await mutated(scopedContract, scopedStatus, scopedStatus.replace('ha.rest.status.v1', 'fixture.read.v1')))
      .toContain('v7IsStatusReadProfile:substituted-read-contract');
  });

  it('rejects a scoped trust anchor from anything but the pinned peer', async () => {
    expect(await mutated(scoped, 'trustAnchors: [peer.ca]', 'trustAnchors: [unrelatedPeer.ca]'))
      .toContain('sendV7ScopedRead>substituted-trust-anchor');
  });

  it.each(['...options', 'trustAnchors: [unrelatedPeer.ca]', '[anchorOption]: alternateAnchors'])('rejects a later scoped option that could overwrite the peer CA: %s', async (later) => {
    expect(await mutated(scoped, 'trustAnchors: [peer.ca],', `trustAnchors: [peer.ca], ${later},`))
      .toContain('sendV7ScopedRead>substituted-trust-anchor');
  });

  it('rejects a later unresolved peer binding even with the original final CA', async () => {
    expect(await mutated(scoped, 'trustAnchors: [peer.ca],\n    pinnedHttpsPeer: { host, connectPort: peer.port, spki: peer.spki, authorizeConnect: authorize, authorizeRequest: authorize },',
      'pinnedHttpsPeer: { host, connectPort: peer.port, spki: peer.spki, authorizeConnect: authorize, authorizeRequest: authorize },\n    ...options, trustAnchors: [peer.ca],'))
      .toContain('sendV7ScopedRead>missing-pinned-authorization');
  });

  it.each([
    ['extra end', 'outgoing.end(body', 'outgoing.end();\n      outgoing.end(body', ['exchangeV7Pinned>node:http.ClientRequest.end']],
    ['deferred end', 'outgoing.end(body === undefined ? undefined : Buffer.from(body.buffer, body.byteOffset, body.byteLength));',
      'queueMicrotask(() => { outgoing.end(); });', ['exchangeV7Pinned>queueMicrotask>node:http.ClientRequest.end']],
    ['await before send', "(permit) => { return sendRequest({ kind: 'pinned', permit, signal: cancel.signal }); }",
      "async (permit) => { await Promise.resolve(); sendRequest({ kind: 'pinned', permit, signal: cancel.signal }); }",
      ['socket-send:pinned@authorizeRequest:deferred', 'exchangeV7Pinned>secureConnect:unverified']],
  ] as const)('rejects %s in the relay transport even with the original permit origin', async (_label, from, to, expected) => {
    expect(await mutated(relay, from, to)).toEqual(expected);
  });

  it.each([
    ['connect address', 'host: peer.address, port: peer.connectPort', 'host: peer.host, port: peer.connectPort', 'node:tls.connect'],
    ['TLS floor', "minVersion: 'TLSv1.3',", '', 'node:tls.connect'],
    ['certificate check', 'rejectUnauthorized: true', 'rejectUnauthorized: false', 'node:tls.connect'],
    ['identity pin', 'checkServerIdentity: checkPinnedIdentity(peer.spki)', 'checkServerIdentity: () => undefined', 'node:tls.connect'],
    ['trust anchor', 'ca: [...options.trustAnchors]', 'ca: [...rootCertificates]', 'node:tls.connect'],
    ['host header', 'host: peer.authority', 'host: peer.host', 'node:http.request'],
    ['request header', "accept: 'application/json'", "accept: 'application/json', cookie: options.authorization", 'node:http.request'],
    ['request path', 'const { method, path, body } = options.request;', "const { method, body } = options.request;\n      const path = '/v7/private';", 'node:http.request'],
    ['request connection', 'createConnection: () => secure', 'createConnection: () => tlsConnect(443)', 'node:http.request'],
  ] as const)('rejects a substituted relay %s in the pinned exchange', async (_label, from, to, call) => {
    expect(await mutated(relay, from, to)).toContain(`exchangeV7Pinned>${call}:substituted`);
  });

  it.each([
    ['protocol check', "secure.getProtocol() !== 'TLSv1.3'", "secure.getProtocol() === 'SSLv3'"],
    ['authorization check', 'settled || !secure.authorized || ', 'settled || '],
    ['early request', '      clearTimeout(connectTimer);\n      if (settled', '      clearTimeout(connectTimer);\n      void sent;\n      if (settled'],
  ] as const)('rejects a relay request issued without the verified %s', async (_label, from, to) => {
    expect(await mutated(relay, from, to)).toEqual(['exchangeV7Pinned>secureConnect:unverified']);
  });

  it.each([
    ['trust anchor', 'trustAnchors: [peer.data.ca]', 'trustAnchors: [rootCertificates[0] ?? peer.data.ca]'],
    ['request authorization', 'authorizeRequest: authorize', 'authorizeRequest: async (_signal, issue) => { issue(alternatePermit); }'],
    ['connect timeout', 'connectTimeoutMs: 2000', 'connectTimeoutMs: 20000'],
    ['response cap', 'maxResponseBytes: v7MailboxLimits.requestBytes', 'maxResponseBytes: 1e9'],
    ['cancellation', 'maxResponseBytes: v7MailboxLimits.requestBytes, signal,', 'maxResponseBytes: v7MailboxLimits.requestBytes, signal: undefined,'],
    ['peer source', 'const peer = v7RelayPeerSchema.safeParse(relay);', 'const peer = v7RelayPeerSchema.safeParse(alternateRelay);'],
    ['peer parser', 'const peer = v7RelayPeerSchema.safeParse(relay);', 'const peer = z.any().safeParse(relay);'],
    ['bearer source', 'const bearer = v7RelayTokenSchema.safeParse(token);', 'const bearer = z.string().safeParse(token);'],
    ['request source', 'const exchange = relayRequestSchema.safeParse(request);', 'const exchange = relayRequestSchema.safeParse(alternateRequest);'],
    ['request parser', '  method: z.enum([\'GET\', \'POST\']),', "  method: z.enum(['GET', 'POST', 'DELETE']),"],
    ['peer mutation', 'const origin = new URL(peer.data.origin);', "const origin = new URL(peer.data.origin); peer.data.ca = '';"],
  ] as const)('rejects a substituted relay %s before the pinned exchange', async (_label, from, to) => {
    expect(await mutated(relay, from, to)).toContain('sendV7RelayRequest>exchangeV7Pinned:substituted');
  });

  it('rejects a shared, replaced or unbudgeted relay transport', async () => {
    expect(await mutated(relay, 'return exchangeV7Pinned({', 'return exchangeV7Unpinned({')).toContain('sendV7RelayRequest>unpinned-egress');
    expect(await mutated(relay, "import { z } from 'zod';", "import { z } from 'zod';\nimport { createEgressClient } from './egress-client.ts';"))
      .toEqual(['sendV7RelayRequest>import:./egress-client.ts']);
    expect(await mutated(relay, "classifyV7EffectTime(now, v7EffectDeadline(deadline)) !== 'covered'", 'now >= deadline'))
      .toContain('sendV7RelayRequest>clock:local');
  });

  it('rejects a private open that bypasses the command control on the runtime gate', async () => {
    expect(await mutated(snapshotRuntime, 'await seat.issueEffect(deadline, (permit) => {',
      'await issueV7Effect(seat.sample, seat.commitObservation, deadline, (permit) => {')).toContain('openPreparedRead>session:ungated');
  });

  it.each([
    ['command signal', 'seat.commandSignal);', 'undefined);'],
    ['clock', 'deadline.at, seat.sample,', 'deadline.at, () => Date.now(),'],
    ['deadline', 'request, deadline.at,', 'request, deadline.at + 1,'],
    ['issuer', 'await seat.issueScoped(deadline, signal, issue);', 'issue(alternatePermit);'],
  ] as const)('rejects a relay exchange whose %s is not the seat session', async (_label, from, to) => {
    expect(await mutated(snapshotRuntime, from, to)).toContain('exchangeV7RelayInSession>sendV7RelayRequest:substituted');
  });

  it('checks published-file identity through the runtime gate, not a preflight callback', () => {
    expectTypeOf<NonNullable<Parameters<V7EffectGate>[1]>>().toEqualTypeOf<V7PublishedOutput>();
    expectTypeOf<() => Promise<void>>().not.toExtend<NonNullable<Parameters<V7EffectGate>[1]>>();
  });

  it.each([
    ['no check', 'const present = output && confirmV7PublishedOutput(output);', 'const present = undefined;'],
    ['unchecked asynchronous check', 'const present = output && confirmV7PublishedOutput(output);',
      'void Promise.resolve().then(() => output && confirmV7PublishedOutput(output)); const present = undefined;'],
    ['sample before check', 'const present = output && confirmV7PublishedOutput(output);\n    const checked = confirmPermitSeat(permit);\n    if (!checked.ok) return checked;\n    const latest = sample();',
      'const latest = sample(); const present = output && confirmV7PublishedOutput(output); const checked = confirmPermitSeat(permit); if (!checked.ok) return checked;'],
    ['missing seat check', 'const checked = confirmPermitSeat(permit);', 'const checked = ok(true);'],
    ['refused check ignored', 'if (present && !present.ok) return present;', 'void present;'],
  ] as const)('rejects a result gate with %s', async (_label, from, to) => {
    expect(await mutated(snapshotRuntime, from, to)).toContain('issueV7Effect>published-output:unverified');
  });

  it('rejects changing the file-identity port behavior without changing its signature or imports', async () => {
    const from = 'return sameOutputData(checked, current) && checked.ctimeNs === current.ctimeNs ? ok(true) : outputChanged();';
    const to = 'return ok(current.isFile());';
    expect(await mutated(localStore, from, to)).toContain('PublishedOutput>confirm:unverified-identity');
  });

  it('rejects a durable write after result confirmation', async () => {
    const composition = `${app}/composition.ts`;
    const confirmation = "return confirmV7SeatStatus(gate, () => 'static=pinned', published.value);";
    expect(await mutated(composition, confirmation,
      "const confirmed = await confirmV7SeatStatus(gate, () => 'static=pinned', published.value);\n  await seat.commitObservation();\n  return confirmed;"))
      .toContain('pinStatic>withSeat>commitObservation:after-confirmation');
  });

  it('rejects classifying expiry at the effect site', async () => {
    const start = 'const completedAt = completion.value;';
    expect(await mutated(approval, start,
      `${start}\n  if (completedAt >= approvalDeadline.at) return v7ApprovalExpired();`))
      .toContain('runApproval>clock:local');
  });

  it.each(['send', 'ack', 'receipt dispatch'] as const)('issues the injected mailbox request before public %s yields', async (method) => {
    const origin = 'https://inventory.invalid';
    const id = Buffer.alloc(32, 1).toString('base64url');
    const delivery = Buffer.alloc(32, 2).toString('base64url');
    const record = v7MailRecordSchema.parse({ format: 7, id, kind: 'challenge', payload: 'AA' });
    const receipt = v7ReceiptDispatchSchema.parse({ format: 7, receipt: { ...record, kind: 'receipt' }, deadline: 2_000 });
    const status = method === 'ack' ? 'acked' : 'queued';
    const response: { resolve?: (value: Response) => void } = {};
    const request = vi.fn<typeof fetch>(() => new Promise((resolve) => { response.resolve = resolve; }));
    const mailbox = createV7MailboxClient({ origin, token: Buffer.alloc(32, 3).toString('base64url') }, request);
    const pending = method === 'send' ? mailbox.send('challenges', record) : method === 'receipt dispatch'
      ? mailbox.send('receipts', receipt) : mailbox.ack('challenges', id, delivery);
    try {
      const path = method === 'send' ? '/v7/inbox/challenges' : method === 'receipt dispatch' ? '/v7/inbox/receipts' : '/v7/inbox/challenges/ack';
      expect(request).toHaveBeenCalledExactlyOnceWith(`${origin}${path}`, expect.objectContaining({ method: 'POST' }));
    } finally { response.resolve?.(Response.json({ format: 7, id, status })); }
    await expect(pending).resolves.toEqual({ ok: true, value: { format: 7, id, status } });
  });

  it.each([
    ['a suspension before the injected request', 'const response = await request(', 'await Promise.resolve();\n      const response = await request(', 'request'],
    ['a suspension inside the request arguments', "method: body === undefined ? 'GET' : 'POST',", "method: await Promise.resolve(body === undefined ? 'GET' : 'POST'),", 'request'],
    ['a deferred public send', ': send(inbox, v7MailboxPath, status(record.id, false), message);',
      ': Promise.resolve().then(() => send(inbox, v7MailboxPath, status(record.id, false), message));', 'send'],
    ['a suspended public ack', 'ack: (inbox: V7Inbox, id: string, delivery: string) => {',
      'ack: async (inbox: V7Inbox, id: string, delivery: string) => {\n      await Promise.resolve();', 'ack'],
  ] as const)('rejects %s in the mailbox client', async (_mutation, from, to, label) => {
    expect(await mutated(mailboxClient, from, to)).toEqual([`createV7MailboxClient>${label}:deferred`]);
  });

  it('rejects a public send method deferring only the receipt dispatch', async () => {
    const content = await readFile(join(repoRoot, mailboxClient), 'utf8');
    const method = content.replace('send: (inbox: V7Inbox, candidate: V7MailSend) => {', 'send(inbox: V7Inbox, candidate: V7MailSend) {');
    const synthetic = method.replace('return dispatch !==', 'if (dispatch) return Promise.resolve().then(() => send(inbox, v7MailboxPath, status(record.id, false), message));\n      return dispatch !==');
    expect(synthetic).not.toBe(method);
    expect(inspect(mailboxClient, sourceProgram([mailboxClient], { path: mailboxClient, text: method })).bypass).toEqual([]);
    expect(inspect(mailboxClient, sourceProgram([mailboxClient], { path: mailboxClient, text: synthetic })).bypass)
      .toContain('createV7MailboxClient>send:deferred');
  });

  it.each([
    [approval, 'approveInSession', 'const body = seat.current().record.body;',
      "const body = seat.current().record.body;\n  await withSeat(args[1], undefined, () => Promise.resolve(ok(undefined)));"],
    [approval, 'settleV7PolledDeliveryInSession', 'const evaluated = await evaluatePassCommand(laneArgs(lane, seat.directory), seat, exchange);',
      'await afterV7ForecastHorizon();\n  const evaluated = await evaluatePassCommand(laneArgs(lane, seat.directory), seat, exchange);'],
    [approval, 'pollInSession', 'const rotation = readV7PollRotationInSession(seat);',
      'await withSeat(seat.directory, undefined, () => Promise.resolve(passed(undefined)));\n  const rotation = readV7PollRotationInSession(seat);'],
    [approval, 'passLane', 'const acknowledged = await acknowledgeV7DeliveryInSession(seat, link, handle, outcome);',
      'const acknowledged = await withV7PassSeat(seat.directory, (held) => acknowledgeV7DeliveryInSession(held, link, handle, outcome));'],
    [snapshotRuntime, 'readV7PollRotationInSession', '(seat: V7SeatSession) => pollRotation(seat.current().record.body)',
      '(seat: V7SeatSession) => withV7Lock(seat.directory.slice(), () => Promise.resolve(pollRotation(seat.current().record.body)))'],
  ] as const)('rejects a held session in %s that opens its own session in %s', async (path, name, from, to) => {
    expect(await mutated(path, from, to)).toContain(`${name}>opener:nested`);
  });

  it.each([
    ['two relay requests behind one admission', 'const acknowledged = await acknowledgeV7DeliveryInSession(seat, link, handle, outcome);',
      'await sendV7MailInSession(seat, link, lane.inbox, handle, outcome);\n  const acknowledged = await acknowledgeV7DeliveryInSession(seat, link, handle, outcome);',
      'passLane>acknowledgeV7DeliveryInSession:ungated'],
    ['an acknowledgement without a budget admission', 'if (!admit(v7MailboxRequestTimeoutMs)) return budgetRefusal();\n  const acknowledged',
      'const acknowledged', 'passLane>acknowledgeV7DeliveryInSession:ungated'],
    ['a retry send without a budget admission', 'if (!admit(v7MailboxRequestTimeoutMs)) return deferred ? refused(deferred) : budgetRefusal();', '',
      'passRetries>sendV7MailInSession:ungated'],
  ] as const)('rejects %s in the held pass', async (_label, from, to, refusal) => {
    expect(await mutated(approval, from, to)).toContain(refusal);
  });

  it.each([
    ['a stale permit substituted for the fresh scoped authorization', snapshotRuntime,
      'const checked = await seat.issueScoped(deadline, signal, issue);', 'const checked = await seat.issueScoped(deadline, signal, () => issue(reservedPermit));',
      'openPreparedRead>authorize:stale'],
    ['an inline socket that never asks the session', snapshotRuntime, 'seat.sample, authorize, seat.commandSignal',
      'seat.sample, async (_signal, issue) => { issue(reservedPermit); }, seat.commandSignal', 'openPreparedRead>authorize:stale'],
    ['a relay socket that skips the scoped authorization', snapshotRuntime,
      'async (signal, issue) => { await seat.issueScoped(deadline, signal, issue); }', 'async (_signal, issue) => { issue(reservedPermit); }',
      'exchangeV7RelayInSession>sendV7RelayRequest:substituted'],
    ['an ACK requested without its outcome', approval, 'acknowledgeV7DeliveryInSession(seat, link, handle, outcome);',
      'acknowledgeV7DeliveryInSession(seat, link, handle);', 'passLane>acknowledgeV7DeliveryInSession:without-outcome'],
    ['an ACK outcome taken from outside the settlement', approval, 'const { outcome, reply, deadline } = settled.value;',
      'const { reply, deadline } = settled.value;\n  const outcome = retainedOutcome;', 'passLane>acknowledgeV7DeliveryInSession:without-outcome'],
    ['a caller-supplied save port', approval, '{ ...(exchange ? { exchange } : {}), seat }',
      '{ ...(exchange ? { exchange } : {}), seat, save: seat.saveBefore }', 'approveInSession>runApproval:effect-port'],
  ] as const)('rejects %s', async (_label, path, from, to, refusal) => {
    expect(await mutated(path, from, to)).toContain(refusal);
  });

  it('rejects choosing an effect deadline with a local minimum', async () => {
    const path = `${app}/approval/composition.ts`;
    expect(await mutated(path, 'v7EffectDeadline(expiresAt, trust.deadline)', '{ at: Math.min(trust.deadline, expiresAt) }'))
      .toContain('runApproval>deadline:local');
  });

  it.each([
    ['ignores the starved unit', 'const rotation = readV7PollRotationInSession(seat);', 'const rotation = passed(0);'],
    ['forgets the starved unit', 'const rotated = await rotateV7PollPassInSession(seat, starved);', 'const rotated = passed(starved);'],
  ] as const)('rejects a poll pass that %s', async (_label, from, to) => {
    expect(await mutated(approval, from, to)).toContain('pollInSession>rotation:missing');
  });

  it.each([
    ['without the occupied guard', "if (!settled.ok || settled.value.kind === 'occupied') return settled.ok ? passed(0) : settled;", 'if (!settled.ok) return settled;'],
    ['with a substituted deadline', 'reply, deadline);', 'reply, handle.record.deadline);'],
  ] as const)('rejects a pass reply send %s', async (_label, from, to) => {
    expect(await mutated(approval, from, to)).toEqual(['passLane>send:unconfirmed']);
  });

  it('rejects a connection permit substituted for the HTTP send continuation argument', async () => {
    expect(await mutated(scoped, 'peer.authorizeRequest(cancel.signal,', 'peer.authorizeConnect(cancel.signal,'))
      .toEqual(['socket-send:pinned@authorizeConnect']);
    expect(await mutated(scoped, "(permit) => { return sendRequest({ kind: 'pinned', permit, signal: cancel.signal }); }", '() => { return sendRequest(authorization); }'))
      .toEqual(['socket-send:?@?']);
    expect(await mutated(scoped, "openSocket({ kind: 'pinned', permit, signal: cancel.signal });", "openSocket({ kind: 'pinned', permit: cancel.signal, signal: cancel.signal });"))
      .toEqual(['socket-open:pinned@?']);
  });

  it('reads time across the production closure only through the named session clock and monotonic budget', () => {
    const reads = closureTimeReads();
    expect(reads.map((read) => [read.split('>')[0], read.split(':').at(-1)])).toEqual(expect.arrayContaining(namedTimeReads));
    expect(reads.every((read) => namedTimeReads.some(([path, source]) => read.startsWith(`${path}>`) && read.endsWith(`:${source}`)))).toBe(true);
    expect(reads).toEqual(['adapters/v7-executor/effect-runtime.ts>readCommandTime:monotonic-budget', 'adapters/v7-executor/effect-runtime.ts>sessionClock:session-clock']);
  });

  it('names a session clock only inside the effect runtime', () => {
    expect(Object.keys(timeSources)).toEqual([runtime]);
  });

  it.each([
    ['output after the participant run', "const code = await executeV7Participant(args);\n  process.stderr.write('done\\n');\n  return code;",
      '(args: readonly string[])', ['runExecutorCommand>output:after-execute', 'runExecutorCommand>execute:not-returned']],
    ['sinks fed after the participant run', 'const result = await executeV7Participant(args, clock);\n  if (result.ok) out(`${result.value}\\n`);\n  else err(`executor: ${result.error.code}\\n`);\n  return 0;',
      '(args: readonly string[], out: (line: string) => void, err: (line: string) => void, clock: () => number)',
      ['runExecutorCommand>parameter:out', 'runExecutorCommand>parameter:err', 'runExecutorCommand>parameter:clock',
        'runExecutorCommand>output:after-execute', 'runExecutorCommand>execute:not-returned']],
    ['a defaulted wall clock', 'return executeV7Participant(args, clock);', '(args: readonly string[], clock = Date.now)',
      ['runExecutorCommand>parameter:clock', 'runExecutorCommand>wall-clock']],
  ] as const)('rejects caller-visible output outside the runtime through %s in the executor command', (_label, body, parameters, findings) => {
    const path = `${app}/command.ts`;
    const text = `import { executeV7Participant } from './composition.ts';\n\nexport const runExecutorCommand = async ${parameters} => {\n  ${body}\n};\n`;
    expect(inspect(path, sourceProgram([path], { path, text })).bypass).toEqual(expect.arrayContaining([...findings]));
  });

  it.each([
    ["export const implicitView = () => new Intl.DateTimeFormat('en').format();", 'core/contract/v7-wire.ts>implicitView:wall-clock:Intl'],
    ['const stamp = Date;\nexport const aliasView = () => stamp.now();', 'core/contract/v7-wire.ts>stamp:wall-clock:Date'],
    ['const { now } = performance;\nexport const aliasRead = () => now();', 'core/contract/v7-wire.ts>{ now }:wall-clock:performance'],
    ['export const sessionCopy = (clock = Date.now) => clock;', 'core/contract/v7-wire.ts>sessionCopy:session-clock'],
    ["export const implicitFile = () => new File([], 'row');", 'core/contract/v7-wire.ts>implicitFile:wall-clock:File'],
    [implicitMultipart, 'core/contract/v7-wire.ts>parse:wall-clock:formData'],
    ['export const destructured = (r: { formData: () => unknown }) => { const { formData } = r; return formData; };', 'core/contract/v7-wire.ts>{ formData }:wall-clock:formData'],
    ["export const reflected = (r: object) => Reflect.get(r, 'formData');", 'core/contract/v7-wire.ts>reflected:wall-clock:formData'],
    ['export const responded = (b: string) => new Response(b);', 'core/contract/v7-wire.ts>responded:wall-clock:Response'],
    ['export const fetched = (u: string) => fetch(u);', 'core/contract/v7-wire.ts>fetched:wall-clock:fetch'],
    ["export const implicitForm = () => { const form = new FormData(); form.append('row', new Blob(['row'])); return form; };",
      'core/contract/v7-wire.ts>form:wall-clock:FormData'],
    ['export const ambientDate = () => new Date().toISOString();', 'core/contract/v7-wire.ts>ambientDate:wall-clock:Date'],
    ["export const undatedFile = () => new File([], 'r', { lastModified: undefined });", 'core/contract/v7-wire.ts>undatedFile:wall-clock:File'],
    ["export const optionalFile = (at?: number) => new File([], 'r', { lastModified: at });", 'core/contract/v7-wire.ts>optionalFile:wall-clock:File'],
    ["export const eventTime = () => new Event('x').timeStamp;", 'core/contract/v7-wire.ts>eventTime:wall-clock:Event'],
    ["export const customTime = () => new CustomEvent('x').timeStamp;", 'core/contract/v7-wire.ts>customTime:wall-clock:CustomEvent'],
    ["export const messageTime = () => new MessageEvent('x').timeStamp;", 'core/contract/v7-wire.ts>messageTime:wall-clock:MessageEvent'],
    ["export const markTime = () => new PerformanceMark('m').startTime;", 'core/contract/v7-wire.ts>markTime:wall-clock:PerformanceMark'],
    ['export const measured = (e: unknown) => e instanceof PerformanceMeasure;', 'core/contract/v7-wire.ts>measured:wall-clock:PerformanceMeasure'],
    ['export const entryTime = (e: unknown) => e instanceof PerformanceEntry;', 'core/contract/v7-wire.ts>entryTime:wall-clock:PerformanceEntry'],
    ['export const templated = (r: { formData: () => unknown }) => r[`formData`]();', 'core/contract/v7-wire.ts>templated:wall-clock:formData'],
    ['export const assigned = (r: { formData: () => unknown }) => { let f; ({ formData: f } = r); return f; };', 'core/contract/v7-wire.ts>assigned:wall-clock:formData'],
    ["export const joined = (r: { formData: () => unknown }) => r['form' + 'Data']();", 'core/contract/v7-wire.ts>joined:wall-clock:formData'],
    ["const parserKey = 'formData';\nexport const named = (r: { formData: () => unknown }) => r[parserKey]();", 'core/contract/v7-wire.ts>named:wall-clock:formData'],
    ['export const keyed = (r: object, key: string) => Reflect.get(r, key);', 'core/contract/v7-wire.ts>keyed:wall-clock:Reflect.get'],
    ["export const described = (r: object) => Object.getOwnPropertyDescriptor(r, 'formData');", 'core/contract/v7-wire.ts>described:wall-clock:formData'],
    ["export const asserted = (r: { formData: () => unknown }) => r['formData' as const]();", 'core/contract/v7-wire.ts>asserted:wall-clock:formData'],
    ["export const chosen = (r: { formData: () => unknown; body: () => unknown }, c: boolean) => r[c ? 'formData' : 'body']();", 'core/contract/v7-wire.ts>chosen:wall-clock:formData'],
    ["const shadowKey = 'body';\nexport const shadowed = (r: { formData: () => unknown }) => { const shadowKey = 'formData'; return r[shadowKey](); };",
      'core/contract/v7-wire.ts>shadowed:wall-clock:formData'],
    ['export const applied = (r: object, key: string) => Reflect.apply(Reflect.get, Reflect, [r, key]);', 'core/contract/v7-wire.ts>applied:wall-clock:Reflect.apply'],
    ['export const processParts = () => { const { hrtime } = process; return hrtime; };', 'core/contract/v7-wire.ts>{ hrtime }:wall-clock:process'],
    ["export const processUptime = () => Reflect.get(process, 'uptime');", 'core/contract/v7-wire.ts>processUptime:wall-clock:process'],
    ["export const abortTime = (signal: AbortSignal) => { let aborted = 0; signal.addEventListener('abort', (event) => { aborted = event.timeStamp; }); return () => aborted; };",
      'core/contract/v7-wire.ts>abortTime:wall-clock:event-time'],
    ['export const observed = () => { let last: number | undefined; const observer = new PerformanceObserver((list) => { last = list.getEntries()[0]?.startTime; }); return [observer, () => last]; };',
      'core/contract/v7-wire.ts>observer:wall-clock:event-time'],
    ['export const observing = () => new PerformanceObserver(() => undefined);', 'core/contract/v7-wire.ts>observing:wall-clock:PerformanceObserver'],
    ['export const stamped = ({ timeStamp }: { timeStamp: number }) => timeStamp;', 'core/contract/v7-wire.ts>stamped:wall-clock:event-time'],
  ])('rejects an unnamed time read anywhere in the closure: %s', async (addition, read) => {
    const path = 'core/contract/v7-wire.ts';
    const text = `${await readFile(join(repoRoot, path), 'utf8')}\n${addition}\n`;
    expect(closureTimeReads({ path, text })).toContain(read);
  });

  it('allows an operation on an explicitly passed date anywhere in the closure', async () => {
    const path = 'core/contract/v7-wire.ts';
    const text = `${await readFile(join(repoRoot, path), 'utf8')}\nexport const explicitView = (at: number) => new Date(at).toISOString();\nexport const explicitFile = (at: number) => new File([], 'row', { lastModified: at });\n`;
    expect(closureTimeReads({ path, text })).toEqual(closureTimeReads());
  });

  it('keeps the terminal handle opaque outside the effect runtime', () => {
    expect(terminalLeaks()).toEqual([]);
    expectTypeOf<V7Terminal>().not.toHaveProperty('exit');
    expectTypeOf<{ exit: number | undefined }>().not.toExtend<V7Terminal>();
    expectTypeOf<Record<string, never>>().not.toExtend<V7Terminal>();
  });

  it('reaches no runtime writer or reader through the terminal handle constructor', async () => {
    const reachable: unknown[] = [];
    const forge = (terminal: object) => {
      const owner: unknown = Reflect.get(terminal, 'constructor');
      if (typeof owner !== 'function') return;
      for (const name of ['conclude', 'exitOf']) {
        const found: unknown = Reflect.get(owner, name);
        reachable.push(found);
        if (typeof found === 'function') Reflect.apply(found, owner, name === 'conclude' ? [terminal, 0] : [terminal]);
      }
    };
    const missing = join(repoRoot, '.v7-missing-terminal-seat');
    const out = vi.spyOn(process.stdout, 'write').mockImplementation(() => true);
    const error = vi.spyOn(process.stderr, 'write').mockImplementation(() => true);
    try {
      const code = await runV7TerminalCommand(async (clock, terminal) => {
        const failed = await withSeat(missing, clock, () => Promise.resolve(ok('unreached')), undefined, undefined, terminal);
        forge(terminal);
        return failed;
      });
      expect(code).toBe(EXIT_CODE_BY_ERROR_CODE.approval_invalid);
      expect(reachable.filter((found) => typeof found === 'function')).toEqual([]);
      expect(out).not.toHaveBeenCalled();
    } finally { out.mockRestore(); error.mockRestore(); }
  });

  it.each([
    ['const conclude = (terminal?: V7Terminal) => { terminal.exit = 0; };', 'terminal:terminal-use'],
    ['const conclude = (terminal: V7Terminal) => Object.assign(terminal, { exit: 0 });', 'terminal:terminal-use'],
    ['const forge = (): V7Terminal => ({ exit: 0 });', 'V7Terminal:terminal-type'],
    ['const forged: V7Terminal = { exit: 0 };', 'V7Terminal:terminal-type'],
    ['const read = ({ exit }: V7Terminal) => exit;', 'V7Terminal:terminal-type'],
    ['const leak = (terminal: V7Terminal) => terminal;', 'terminal:terminal-use'],
  ])('rejects a terminal handle written, built or leaked outside the runtime: %s', async (addition, leak) => {
    const path = `${app}/composition.ts`;
    const text = `${await readFile(join(repoRoot, path), 'utf8')}\n${addition}\n`;
    expect(terminalLeaks({ path, text })).toEqual([`${path}>${leak}`]);
  });

  it('accepts only data and the clock at the executor composition entry', async () => {
    expect(injectedCallbacks(await readFile(join(repoRoot, entryModule), 'utf8'))).toEqual([]);
  });

  it.each([
    ['(args: V7ExecutorArgs, clock: () => number, commandDeadline?: number)', '(args: V7ExecutorArgs, clock: () => number, commandDeadline?: number, effect?: () => number)', 'parameter:effect'],
    ['(args: V7ExecutorArgs, clock: () => number, commandDeadline?: number)', '(clock: () => number, args: V7ExecutorArgs, commandDeadline?: number)', 'parameter:clock'],
    ['(args: V7ExecutorArgs, clock: () => number, commandDeadline?: number)', '(args: V7ExecutorArgs, clock?: () => number, commandDeadline?: number)', 'parameter:clock'],
    ['(args: V7ExecutorArgs, commandDeadline?: number)', '(args: V7ExecutorArgs, commandDeadline?: number, clock?: () => number)', 'parameter:clock'],
    ['(args: V7ExecutorArgs, commandDeadline?: number)', '(args: V7ExecutorArgs, clock: () => number, commandDeadline?: number)', 'parameter:clock'],
  ] as const)('rejects changing the exact named entry contract: %s to %s', async (from, to, refusal) => {
    const text = await readFile(join(repoRoot, entryModule), 'utf8');
    expect(text).toContain(from);
    expect(injectedCallbacks(text.replace(from, to))).toContain(refusal);
  });

  it.each([
    ['an optional hook', 'export const extra = (args: V7ExecutorArgs, clock: () => number, hook?: () => void) => hook;', 'parameter:hook'],
    ['a hook bag', 'type Hooks = { invoke?: () => void };\nexport function extra(args: V7ExecutorArgs, hooks: Hooks) { return [args, hooks]; }', 'parameter:hooks'],
    ['a defaulted clock', 'export const extra = (args: V7ExecutorArgs, clock: () => number = Date.now) => clock;', 'parameter:clock'],
    ['a re-exported callback entry', "export { runV7Approval } from './approval/composition.ts';", 're-export:runV7Approval'],
    ['a wildcard re-export', "export * from './approval/composition.ts';", 're-export:*'],
    ['a re-exported rejection reader', "export { v7DeliveryRejection } from '#adapters/v7-executor/effect-runtime.ts';", 're-export:v7DeliveryRejection'],
    ['a wrapped entry value', 'export const extra = wrap(executeV7Participant);', 'export:value'],
  ])('rejects an injected callback through %s at the executor composition entry', async (_label, addition, finding) => {
    const text = await readFile(join(repoRoot, entryModule), 'utf8');
    expect(injectedCallbacks(`${text}\n${addition}\n`)).toContain(finding);
  });

  it('takes only data at the runtime poll pass entry', async () => {
    expect(passEntryBreaks(await passEntryTexts())).toEqual([]);
  });

  it.each([
    [approval, 'export const runV7PollPass = <D extends string>(directory: V7UnheldDirectory<D>, link: RelayLink) =>',
      'export const runV7PollPass = <D extends string>(directory: V7UnheldDirectory<D>, link: RelayLink, send?: (request: unknown) => Promise<unknown>) =>', 'parameter:send'],
    [approval, 'export const runV7PollPass = <D extends string>(directory: V7UnheldDirectory<D>, link: RelayLink) =>',
      'export const runV7PollPass = <D extends string>(directory: V7UnheldDirectory<D>, link: RelayLink, clock?: () => number) =>', 'parameter:clock'],
    [approval, 'export const runV7AgentReceiptPass = <D extends string>(directory: V7UnheldDirectory<D>, link: RelayLink, delivery: AgentDelivery) =>',
      'export const runV7AgentReceiptPass = <D extends string>(directory: V7UnheldDirectory<D>, link: RelayLink, delivery: AgentDelivery, clock?: () => number) =>', 'parameter:clock'],
    [approval, 'type RelayLink = Parameters<typeof pollV7DeliveryInSession>[1];',
      'type RelayLink = Parameters<typeof pollV7DeliveryInSession>[1] & { exchange: (request: unknown) => Promise<unknown> };', `${approval}>type:RelayLink`],
    [runtime, 'type RelayLink = Readonly<{ relay: unknown; token: unknown }>;',
      'type RelayLink = Readonly<{ relay: unknown; token: unknown; send?: (request: unknown) => Promise<unknown> }>;', `${runtime}>type:RelayLink`],
    [approval, 'export const runV7PollPass = <D extends string>(directory: V7UnheldDirectory<D>, link: RelayLink) =>',
      'const runV7PollPass = <D extends string>(directory: V7UnheldDirectory<D>, link: RelayLink) =>', 'export:missing-runV7PollPass'],
  ] as const)('rejects a callback or I/O port at the runtime poll pass entry: %s %s', async (path, from, to, refusal) => {
    const texts = await passEntryTexts();
    expect(texts[path]).toContain(from);
    expect(passEntryBreaks({ ...texts, [path]: (texts[path] ?? '').replace(from, to) })).toContain(refusal);
  });

  it.each([
    ['cluster', "import cluster from 'node:cluster'; export const schedulerPort = cluster;"],
    ['perf_hooks', "import { performance as localClock } from 'node:perf_hooks'; export const schedulerClock = () => localClock.now();"],
    ['fs/promises', "import { readFile } from 'node:fs/promises'; export const schedulerConfig = readFile;"],
    ['fs', "import { readFileSync } from 'node:fs'; export const schedulerConfig = readFileSync;"],
  ] as const)('rejects undeclared scheduler builtin %s in the inventory', async (name, addition) => {
    const text = await readFile(join(repoRoot, scheduler), 'utf8');
    expect(closurePrimitives({ path: scheduler, text: text + '\n' + addition })).toContain(scheduler + '>' + name);
    expect(inspect(scheduler, sourceProgram([scheduler], { path: scheduler, text: text + '\n' + addition })).bypass).toEqual(expect.arrayContaining([
      `production-closure>primitive:node:${name}`, `node:${name}`, 'v7-executor-step>entry:not-thin']));
  });

  it.each([
    ['a callback', 'runV7ScheduledPass(process.argv.slice(2))', 'runV7ScheduledPass(process.argv.slice(2), () => 0)', 'v7-executor-step>entry:not-thin'],
    ['its own failure line', 'process.exitCode = await runV7ScheduledPass(process.argv.slice(2));',
      "process.exitCode = await runV7ScheduledPass(process.argv.slice(2)).catch(() => { process.stderr.write('failed'); return 1; });", 'v7-executor-step>entry:not-thin'],
    ['the composition instead of the pass surface', "from '../apps/executor/src/mailbox-effect.ts'", "from '../apps/executor/src/approval/composition.ts'",
      '../apps/executor/src/approval/composition.ts'],
    ['a second pass entry', 'import { runV7ScheduledPass }', 'import { runV7PollPass, runV7ScheduledPass }', passSurface],
  ] as const)('rejects a scheduler entry with %s', async (_label, from, to, refusal) => {
    expect(await mutated(scheduler, from, to)).toContain(refusal);
  });

  it('keeps every process-spawning primitive outside the deployed scheduler closure', () => {
    expect(Object.values(builtinEdges).flat()).not.toContain('child_process');
    expect(executorClosure).not.toContain('scripts/v7-device-process.ts');
  });

  it.each(['hono', 'zod/v4'])('rejects a resolved undeclared external edge from the scheduled closure: %s', async (name) => {
    const path = 'core/contract/v7-wire.ts';
    const source = await readFile(join(repoRoot, path), 'utf8');
    expect(productionClosure()).toContain(path);
    expect(closurePrimitives({ path, text: `${source}\nexport * from '${name}';\n` })).toContain(`${path}>${name}`);
    expect(closurePrimitives({ path, text: source })).toEqual([]);
  });

  it.each([
    ['an import', "import { v7DeviceTool } from './v7-device-process.ts';\nexport const device = v7DeviceTool;"],
    ['a re-export', "export { v7DeviceTool } from './v7-device-process.ts';"],
    ['a re-export through the fixture', "export { v7DeviceTool } from './v7-fixture.ts';"],
  ])('rejects a process-spawning wrapper reached from the scheduler through %s', async (_label, addition) => {
    const text = await readFile(join(repoRoot, scheduler), 'utf8');
    expect(closurePrimitives({ path: scheduler, text: `${text}\n${addition}\n` })).toContain('scripts/v7-device-process.ts>child_process');
  });
});
