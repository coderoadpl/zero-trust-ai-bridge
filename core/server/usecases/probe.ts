import type { ConnectionProbeInput, ConnectionProbeOutput } from '#core/contract/index.js';
import { conflict, err, forbidden, notFound, ok, reauthRequired, type AppError, type Result } from '#core/domain/index.js';

import { authorize, type UseCaseContext } from '../authorize.js';
import { stopsOwnerUndo, type KillSwitch } from '../kill-switch.js';
import { createProviderContext, custodyMismatch, isSecretsCustody, unmeteredQuota } from '../provider-context.js';
import type {
  Clock,
  ConnectionRepository,
  IdGenerator,
  LedgerRepositories,
  OperationRegistryPort,
  ProviderProbePort,
  TokenSupplierPort,
} from '../ports.js';

type StoredConnection = NonNullable<Awaited<ReturnType<ConnectionRepository['findById']>>>;

interface ProbeDeps {
  auditEvents: Pick<LedgerRepositories['auditEvents'], 'append'>;
  clock: Clock;
  connections: ConnectionRepository;
  ids: IdGenerator;
  killSwitch: KillSwitch;
  providerProbe: ProviderProbePort;
  registry: OperationRegistryPort;
  tokenSupplier: TokenSupplierPort;
}

const resolveConnection = async (
  deps: ProbeDeps,
  connectionId: string | undefined,
): Promise<Result<StoredConnection, AppError>> => {
  if (connectionId !== undefined) {
    const found = await deps.connections.findById(connectionId);
    return found === null ? err(notFound('Connection not found')) : ok(found);
  }
  const active = (await deps.connections.list()).filter((candidate) => candidate.status === 'active');
  const [only] = active;
  if (only === undefined) return err(notFound('No active connection to probe'));
  if (active.length > 1) return err(conflict('Several connections are active; name the one to probe'));
  return ok(only);
};

export const probeOperation = async (
  deps: ProbeDeps,
  ctx: UseCaseContext,
  input: ConnectionProbeInput,
): Promise<Result<ConnectionProbeOutput, AppError>> => {
  const allowed = authorize(ctx, 'connection:manage');
  if (!allowed.ok) return allowed;
  if (stopsOwnerUndo(deps.killSwitch)) return err(forbidden('Probes are disabled by ZTAB_KILL_SWITCH'));
  const descriptor = deps.registry.get(input.operationId);
  if (descriptor === null) return err(notFound('Operation not found'));
  if (isSecretsCustody(descriptor)) return err(custodyMismatch());
  const connection = await resolveConnection(deps, input.connectionId);
  if (!connection.ok) return connection;
  if (connection.value.status !== 'active') return err(reauthRequired('Connection requires reauthentication'));
  const providerCtx = createProviderContext({
    auditEvents: deps.auditEvents,
    clock: deps.clock,
    connection: connection.value,
    ids: deps.ids,
    operationRecordId: null,
    quota: unmeteredQuota,
    tokenSupplier: deps.tokenSupplier,
  });
  const probed = await deps.providerProbe.probe(providerCtx, input.operationId);
  if (!probed.ok) return probed;
  return ok({
    connectionId: connection.value.id,
    accountEmail: connection.value.accountEmail,
    operationId: input.operationId,
    scopes: [...descriptor.meta.scopes],
    outcome: probed.value.outcome,
    status: probed.value.status,
    errorCode: probed.value.errorCode,
  });
};
