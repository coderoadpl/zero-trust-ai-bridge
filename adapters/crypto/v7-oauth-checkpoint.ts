import type { V7OAuthCheckpoint, V7OAuthFamilyRef, V7OAuthResult } from '#core/contract/v7-oauth.ts';

export interface V7OAuthCheckpointStore {
  readCurrent(family: V7OAuthFamilyRef): Promise<V7OAuthResult<V7OAuthCheckpoint>>;
  compareAndSwap(expected: V7OAuthCheckpoint | null, next: V7OAuthCheckpoint): Promise<V7OAuthResult<void>>;
}
