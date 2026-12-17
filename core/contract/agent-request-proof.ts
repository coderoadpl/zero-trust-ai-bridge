import { canonicalize, type JsonValue } from '#core/domain/index.js';

interface AgentRequestFacts {
  method: string;
  path: string;
  parameters: Readonly<Record<string, JsonValue | undefined>>;
}

export const canonicalAgentRequest = (facts: AgentRequestFacts): string => canonicalize({
  method: facts.method,
  path: facts.path,
  parameters: Object.fromEntries(Object.entries(facts.parameters).flatMap(([name, value]) => value === undefined ? [] : [[name, value] as const])),
});
