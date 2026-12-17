# Cross-wave audit of Z1-Z4 (v7, at 3bf6176)

Scope: the zero-knowledge changes on zero-knowledge-design at 3bf6176 against main, read for defects a per-wave review misses. Static review only; no tests ran.

Status: both lenses judged. Correctness: finder gpt-6.2-sol, judge gpt-6.2-astra. Security: finder gpt-6-astra, judge gpt-6.2-astra (the gpt-6.2-astra security finder was refused by the provider's content filter). Fixes run as a fix wave on zero-knowledge-design after Z6.

## Summary

Accepted: 6 (critical 0, high 0, medium 5, low 1). Rejected: 0. Duplicates: 0. The first four findings can all result in a missing receipt, but the failures occur at distinct boundaries: scheduling, transport, local intent selection, and policy succession. Fixing any one leaves the other three possible. None of the six establishes that the plane can read a guarded token or sign an approval. That is a limit of these findings, not certification of a deployment.

## ZK-XW-01 — Medium — An expired grant blocks polling of an already-reserved decision

scripts/v7-executor-poll.ts:16–20,45–49. Correction to the proposed evidence: for a grant already expired when polling begins, apps/executor/src/composition.ts:217–221,99–105 returns an unclassified grant expiry for receive-intent before the inner approval handler runs. The poller exits before the decisions lane. If an unrelated intent arrived after the original decision, it can remain queued until the decision's TTL has elapsed. The cached receipt path at apps/executor/src/approval/composition.ts:237–244 would otherwise work. Fix: retain the unconfirmed delivery without ACK, continue independent lanes, and report any deferred failure after the pass. Do not classify a local failure or uncertain clock as terminal. Regression: reserve A, interrupt before posting, queue a later intent, then poll after grant expiry but before A's relay deadline. The agent must verify the exact cached uncertain_outcome; no invocation occurs. e2e/v7-approval.test.ts:266–273 calls custody directly and misses this ordering.

## ZK-XW-02 — Medium — A clean relay restart strands a receipt whose source decision was ACKed

scripts/v7-executor-poll.ts:51–58; core/server/v7-mailbox.ts:51–55,83–87,100–105. The executor posts the receipt, then ACKs the decision. After restart the queued receipt has metadata but no envelope to poll. Resending the identical decision before TTL returns acked, not a delivery to the executor. The executor still has the receipt; the ordinary poll path does not republish it. Fix: keep a bounded executor-side outbox of exact sealed receipts and retry independently of decision delivery, under an explicit local recovery deadline. Do not mistake a relay status for cryptographic proof that the agent accepted the receipt; do not extend authority or rerun the effect. Regression: restart the persistent relay cleanly after source ACK but before receipt poll. Without manually resending either record, the agent must receive and verify the original bytes with unchanged invocation count. e2e/v7-mailbox.test.ts:154–163 rehydrates by explicitly resending the queued record.

## ZK-XW-03 — Medium — A second successful export replaces the agent's pin for unfinished job A

apps/executor/src/approval/composition.ts:41–46,119–142,152–161. Exporting B to a fresh destination before receipt A arrives replaces A's ID and digest. The executor can still finish A, but the enrolled agent rejects its authentic receipt. Fix: for the single-job trial, keep A's unresolved pin and sealed export; permit exact re-export of A, not silent replacement with B. Define explicit expiry/retirement behavior so the slot cannot remain stuck indefinitely; do not treat expiry as evidence that no effect occurred. Regression: extend e2e/v7-approval.test.ts:179–203 beyond checking the relay record kind. Attempt B before receipt A, verify the documented refusal, accept A via receive-receipt, and assert receipt-status identifies A and its signed outcome.

## ZK-XW-04 — Medium — Grant renewal erases executor recovery state and rejects late historical receipts

adapters/crypto/v7-policy.ts:149–150 carries the static object but not the approval journal into the new head. apps/executor/src/approval/composition.ts:87,149–158 checks receipts against current request coordinates, which include grant digest and epoch (adapters/crypto/v7-approval.ts:28–34). Once both participants accept N+1, an exact reserved or completed N decision cannot recover its cached receipt through the live journal; even an already queued authentic N receipt fails current-coordinate verification. Fix: before advancing, checkpoint a bounded receipt-only history, with exact decision and intent identities, original authority and recipient, and cached sealed outcome. Historical verification is not authorization: it may return the recorded outcome but must have no path to reserve, decrypt a guarded value, or invoke. Regression: advance both participants after reservation and separately after completion, with no agent receipt yet. Verify the respective original uncertain or completed receipt, no additional invocation, and refusal of an unconsumed N approval and a mismatched historical receipt.

## ZK-XW-05 — Medium — An unclean relay stop prevents ordinary restart on its own volume

adapters/v7-store/database.ts:120–125,152–159. After healthy startup, process death can leave the exclusive running file behind. Reopening fails before validating the existing database or restoring mailbox state. The refusal is correct when ownership is ambiguous; the defect is lack of a safe recovery path after the prior writer is demonstrably gone, not failure to ignore a lock. apps/control-plane/README.md:30–35 explicitly requires refusal on ambiguity. Fix: use an exclusive lock with verified process-death semantics on the supported volume, retaining identity, schema, and single-writer checks. If those semantics cannot be guaranteed, require an independently fenced recovery procedure rather than automatic stale-file deletion. Regression: terminate a disposable healthy relay without cleanup, restart against the same volume and verify stored ciphertext and still-valid terminal deduplication. Separately prove that a concurrent writer and ambiguous ownership are refused. adapters/v7-store/database.test.ts:95–106 only restores a stopped snapshot.

## ZK-XW-06 — Low — Failed review-open publication destroys the owner's displayed challenge pin

apps/owner/src/approval/composition.ts:38–47,58–59,79. With challenge A displayed, retrying review-open to an occupied destination writes a new review ID and clears shown before exclusive publication fails. The executor still holds A, but the owner now rejects it; the replacement never reached the relay. Fix: stage the exact sealed review-open and retain the prior active pin. Commit the new pin only on successful publication; distinguish a matching interrupted export from a conflicting file. Preserve the observed clock floor on failure. Regression: with A displayed and current, force a path collision and verify A remains decidable. Separately interrupt after publication but before pin commit and verify retry restores the same review ID and bytes, not a new challenge request.

## Decided for you

1. Keep the one-job trial bounded instead of introducing concurrent agent jobs for ZK-XW-03.
2. Keep receipt retransmission and historical verification on customer devices. Neither relay ACK nor historical authority permits execution.
3. Keep ambiguous relay ownership fail-closed; test proven-dead and live writers separately.

## Security lens (finder gpt-6-astra, judge gpt-6.2-astra)

At `3bf6176`, two distinct findings are supported: **0 critical, 0 high, 1 medium, 1 low**. Neither duplicates ZK-XW-01..06. In the inspected paths, **P1** holds for guarded values: the plane handles ciphertext and public metadata, not customer decryption keys. **P2** authenticates the pinned owner signing key and locally pinned challenge; it does not establish that a software key cannot be cloned. **P3** holds for the inspected record types: purpose-specific signatures, recipient-bound encryption and local checks bind the relevant participants, grant, epoch, effect and deadlines. **P4** holds for execution authority: obsolete formats, stale or forked heads and expired approvals do not authorize a new invocation; an exact consumed decision may return its cached receipt. **P5** holds for the inspected construction: role keys are separated, with fresh data keys and nonces per static write and fresh encapsulation per recipient. **P6** fails at enrollment despite constant-time plane bearer authentication. **P7** fails for one local plaintext export; this review does not certify process, dump or swap isolation. **P8** is partial: existing tests cover substantial P1–P5 behavior, but the smoke requires the P7 violation and the enrollment test checks refusal, not the comparison primitive. Static review only; no tests were run.

### SEC-XW-01 — Medium — The delivered executor writes guarded plaintext to disk

**Property and evidence.** P7 (memory-only custody) and P8 (regression coverage). PRD §3.123, step 6, prohibits persisted plaintext. `apps/executor/src/composition.ts:188–195,230–231` distinguishes the exporting `open-static` command from non-exporting `pin-static`. `scripts/smoke-v7.ts:72–73` requires the exported bytes to equal the plaintext fixture before the approval smoke at line 127.

**Scenario.** With an enrolled executor, a current grant and an authentic object, the static-open path checks the grant and object pin, but does not require an approval-journal reservation. It writes the decrypted bytes to `opened-static`, then clears its memory buffer. The file remains readable by the custody account after the executor exits; subsequent grant expiry does not remove it. Mode `0600` limits who can read the file, not how long the plaintext exists. The smoke removes its temporary root during cleanup (`scripts/smoke-v7.ts:136`); the executor command itself does not. This is a local retention defect, not evidence of cross-UID access, an unauthorized upstream invocation or a relay disclosure.

**Post-Z6 fix.** Remove `open-static` from the delivered command schema, dispatch and usage text. Keep `pin-static` non-exporting. Demonstrate the decryption round trip in an isolated in-process test that compares the bytes, clears its mutable buffer and emits only a pass/fail result. The shipping smoke must not need a plaintext file.

**Regression.** Assert that the delivered entrypoint rejects the retired command. Exercise pinning and the approval flow with a synthetic sentinel; check executor-owned state and captured output before approval, after denial, after completion and after restart past expiry. No newly created file or output may contain the sentinel. Inspect state before harness cleanup and exclude the owner's deliberate fixture input from the scan.

### SEC-XW-02 — Low — Enrollment compares the possession digest with ordinary string equality

**Property and evidence.** P6 (constant-time secret comparison) and P8. `adapters/crypto/v7-enrollment.ts:80–87,100–108` derives the expected and returned possession digests from the encrypted enrollment challenge secret. At `adapters/crypto/v7-enrollment.ts:119–122`, certification checks these digests with string inequality before it verifies the candidate's proof signature. Both digest fields have a 32-byte wire schema (`core/contract/v7-enrollment.ts:41,86`; `core/contract/v7-wire.ts:22`).

**Scenario.** A proof with matching public context and challenge identity reaches the ordinary string comparison. JavaScript gives no constant-time guarantee for that operation. A wrong response is still refused: the evidence establishes a comparison defect, not remote timing recovery, forged enrollment or disclosure of the challenge. The plane's separate bearer check correctly uses `timingSafeEqual` (`apps/control-plane/src/authority.ts:15`).

**Post-Z6 fix.** Validate public context and the candidate signature first. Require canonical, fixed-size encodings for both digests, decode to 32 bytes and compare with `node:crypto`'s `timingSafeEqual`. Reject malformed lengths before the comparison and retain the same public refusal classification.

**Regression.** Extend the signed wrong-response test at `adapters/crypto/v7-enrollment.test.ts:100–101`. Correctly signed responses differing in the first, middle or last byte must get the same refusal; the correct response must pass. Add a deterministic guard at the certification boundary showing that all well-formed authenticated cases go through the fixed-size constant-time comparison. The guard must fail if ordinary equality is substituted; do not use elapsed-time thresholds.

### Rejected

None. Both findings are supported within the limits stated above.
