import type { V7OAuthHeadRef, V7OAuthRefreshLease, V7OAuthRefreshOutcome, V7OAuthResult } from '#core/contract/v7-oauth.ts';

export interface V7OAuthMaterialWriter {
  begin(expected: V7OAuthHeadRef): Promise<V7OAuthResult<V7OAuthRefreshLease>>;
  finish(lease: V7OAuthRefreshLease, outcome: V7OAuthRefreshOutcome): Promise<V7OAuthResult<V7OAuthHeadRef>>;
}
