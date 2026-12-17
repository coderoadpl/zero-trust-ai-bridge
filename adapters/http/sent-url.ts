import { schemeDefaultPort, type SecretHostRule } from '#core/domain/secret.ts';

export const sentUrlMatches = (url: URL | null, rule: SecretHostRule, port: number, path: string): boolean =>
  url !== null &&
  url.protocol === `${rule.scheme}:` &&
  url.hostname === rule.host &&
  Number(url.port || schemeDefaultPort(rule.scheme)) === port &&
  url.pathname === path;
