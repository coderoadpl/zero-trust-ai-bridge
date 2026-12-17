import type { V7OAuthGenerationAuthority, V7OAuthHeadRef, V7OAuthResult } from '#core/contract/v7-oauth.ts';

export interface V7OAuthGenerationStore {
  issue(approved: V7OAuthGenerationAuthority, refresh: Uint8Array): Promise<V7OAuthResult<V7OAuthHeadRef>>;
}
