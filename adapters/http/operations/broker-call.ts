import { appError, err, jsonObjectSchema, ok, validation } from '#core/domain/index.js';
import { brokerCallMeta } from '#core/domain/operations/broker/index.js';
import { secretsCustodyHandlers, type BrokerPort, type SecretsOperationDescriptor } from '#core/server/index.js';

export const createBrokerOperation = (broker: BrokerPort): SecretsOperationDescriptor => ({
  meta: brokerCallMeta,
  handlers: secretsCustodyHandlers({
    resourceSelector: (raw) => [`broker:${brokerCallMeta.input.parse(raw).operation}`],
    preview: (_ctx, raw) => {
      const input = brokerCallMeta.input.parse(raw);
      return Promise.resolve(ok({
        block: { kind: 'text', label: 'Broker operation', value: input.operation },
        untrusted: [{ label: 'Parameters', value: JSON.stringify(input.parameters).slice(0, 16 * 1024) }],
      }));
    },
    execute: async (ctx, raw) => {
      const parsed = brokerCallMeta.input.safeParse(raw);
      if (!parsed.success) return err(validation('Invalid broker operation', { requestSent: false }));
      const quota = await ctx.quota.consumeOutboundCall();
      if (!quota.ok) {
        const details = jsonObjectSchema.safeParse(quota.error.details);
        return err(appError(quota.error.code, quota.error.message, { ...(details.success ? details.data : {}), requestSent: false }));
      }
      return broker.call(parsed.data);
    },
  }),
});
