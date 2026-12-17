# V7 synthetic approval trial

Use the [control-plane service](../apps/control-plane/README.md) with the independently installed [owner and executor clients](../tasks/prd-zero-trust-ai-bridge-v7.md). This trial permits only synthetic fixtures, separate origins and separately held custody keys; it does not qualify a live deployment.

The V7 relay is a separate HTTPS origin, with no owner UI or provider access. Enable
its mailbox by setting all three distinct `ZTAB_V7_MAIL_{AGENT,OWNER,EXECUTOR}_SHA256`
values. Each is the unpadded base64url SHA-256 digest of a different 32-byte transport
token. The relay sees opaque envelopes, mailbox kinds, IDs, timings and transport
credentials. Its in-memory queue is not an authority or a durable delivery service.

Use the already independently enrolled and pinned software fixtures. The custody
commands are `node apps/owner/src/main.ts` and `node apps/executor/src/main.ts`, on
the machines holding the corresponding keys. Do not copy their directories to
the relay and do not supply secrets as command arguments. The executor's
`pin-static <directory> <ciphertext-file> <object-id>` validates and pins the
synthetic static version without exporting its plaintext.

1. On the agent, run custody command `intent <agent-directory> <input-file> <mail-file>`.
   The input is canonical JSON with `format: 7` and a printable `purpose` string.
   Send the resulting mail file to `intents` and save its opaque ID for review.
   Do not submit a second job before accepting the first signed receipt. While
   the intent is live, repeating the same input and destination re-exports its
   original bytes. The local slot retires 15 minutes after the intent expires;
   retirement does not say whether the effect occurred. While the intent is
   live, `resume-intent <agent-directory> <original-mail-file>` restores the
   saved envelope at its original path without needing the input file. Both
   commands refuse to overwrite a file with different bytes. If another intent
   is awaiting a receipt within its recovery window, the staged export stays pending.
2. On the owner device, `review-open <owner-directory> <intent-id> <mail-file>`
   produces a signed opening for `review-opens`. A notification only conveys the
   opaque ID; it cannot start the timer or approve anything. A conflicting
   output keeps the previously displayed challenge valid. After an interrupted
   export, retry the same intent and destination while the export is live.
3. Poll `challenges` on the owner device and pass the sealed file to
   `review <owner-directory> <challenge-file>`. Verify the displayed agent,
   agent-supplied purpose, canonical effect, reply audience and deadlines. Run
   `review-decide <owner-directory> <challenge-file> <displayed-challenge-id> approve|deny <mail-file>`
   locally and send that file to `decisions`. After a challenge expires, review
   again while the intent is live. An expired intent needs a fresh submission.
4. On the agent, poll `receipts` and run `receive-receipt <agent-directory> <receipt-file>`
   before ACK. `receipt-status <agent-directory>` reports the last authenticated
   timestamp and outcome separately from executor connectivity, which is unknown.
   If local approval state or mailbox metadata is unsupported or invalid,
   preserve it separately and re-enroll with fresh state. Do not copy any of
   that state into the new directories.

The transport CLI is `node apps/cli/src/v7-mail/main.ts <config-file> ...`.
Commands are `send <inbox> <mail-file>`, `poll <inbox> <new-mail-file>` and
`ack <inbox> <record-id> <delivery-nonce>`. `poll` creates a private file only
when it receives an envelope. The config must be mode 0600 and contain canonical
JSON with `format: 7`, the exact HTTPS `origin`, and the corresponding `token`.

The executor runs `node scripts/v7-executor-step.ts <config-file> <executor-directory>`
for an outbound polling cycle. Its config differs from the transport CLI config:
canonical JSON with `format: 7`, the executor `token` and a `relay` peer
(`format: 7`, a non-IP HTTPS `origin`, its `port`, the IPv4 `address` to
dial, the `spki` pin and the issuing `ca` PEM as the only trust anchor). The
older `origin`/`token` executor config is refused; write a new one. It uses only the relay client, hands opaque mail to
the local custody command and ACKs a successful delivery only after the local
command and (where applicable) the reply submission have succeeded or the relay
has confirmed that the receipt is past its recovery cutoff. An unconfirmed
local delivery is left unacknowledged without stopping other lanes. The transport
cycle has no provider path; only a newly reserved and current approval in the
executor can run the compiled read. A reservation followed by an interruption
returns the cached signed `uncertain_outcome`, never another invocation.

The executor retries at most four exact sealed receipts independently of decision
redelivery until their recovery deadlines. The relay enforces each deadline at
POST admission and expiry, without extending queue TTL. Manual receipt sends use
the dispatch file produced by `receive-decision <executor-directory> <decision-file> <output-file> dispatch`;
polling returns just the sealed receipt. A transport ACK does not prove that an
agent validated the receipt. After grant renewal, an already-reserved decision can
return its historical receipt only. The agent checks it against its original pin;
a prior grant never authorizes a new read.
