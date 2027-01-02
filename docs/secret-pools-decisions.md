# Secret pools: implementation decisions

PRD v3 (`tasks/prd-zero-trust-ai-bridge-v3.md`, US-063 to US-072) was implemented without the owner in the loop.
Where the PRD left a choice open, the implementer was told to take the reading that gives the agent side less
power, implement it and record it. This file lists those choices per story, in the order they were taken. An entry
that a later commit changed is rewritten in place: it states what the code does now and names the first choice as
the alternative, with the commit that replaced it. The last section holds the choices of the Phase 10 audit fixes.
Every entry is open to the owner's review, like the answers in PRD §12.

## Outside the stories

1. Every test of `e2e/live-kit.test.ts` has a 600 s budget (commit `76f9400`). The guided run takes 259 to 265 s on
   node-exec and the 300 s budget cut it in three of ten `check` runs under outside load.
   - Alternative: keep 300 s and rerun `check` after each timeout.
   - Where: `e2e/live-kit.test.ts`
2. PRD §3.45 gains row E28 and `core/server/usecases/undo.ts` leaves the "Untouched" list. The descriptor union of
   US-064 does not type-check against the unnarrowed undo use case, so `UndoDescriptor` narrows to the
   connection-custody descriptor, a secrets-custody descriptor is refused as `not_reversible` and a project without a
   connection skips the connection lookup. Undo of Google operations is unchanged.
   - Alternative: a structural union that leaves `undo.ts` alone; it does not compile.
   - Where: `tasks/prd-zero-trust-ai-bridge-v3.md` §3.45, `core/server/usecases/undo.ts`
3. PRD §3.45 gains rows E29 to E37, and rows E16 and E21 are corrected (commit `6d29a13`, Phase 10 audit J-11). The
   stories changed shared files that no E row named: `core/domain/operation.ts`, `errors.ts`, `secret.ts` and
   `index.ts`, `core/server/index.ts`, `core/contract/notifications.ts`, `apps/server/src/notifier.ts`,
   `core/server/usecases/read.ts` and `probe.ts`, `adapters/db/client.ts`, `secret-repository.ts`, `secret-values.ts`,
   `rate-limit.ts` and `seed.ts`. The new rows describe what the code does; no code changed. E21 no longer names
   `retention.ts` and E16 no longer claims a change to the retention sweep, because neither was made. E22 and the
   `core/contract/index.ts` entry of E19 stay, and `docs/phase9-g4-record.md` says why no story had to change those
   files. `e2e/g4-record.test.ts` now checks the record against the rows.
   - Alternative: take the changes out of the shared files, or reword mutant M25 so that it tolerates files outside
     the E rows.
   - Where: `tasks/prd-zero-trust-ai-bridge-v3.md` §3.45, `docs/phase9-g4-record.md`
4. `x-original-url`, `x-rewrite-url` and `x-override-url` can never be admitted as an agent request header (commit
   `1f1d53a`, Phase 10 audit J-18). PRD §3.31 lists the method-override names but no path-override name, so an owner
   could admit one with `--allow-header` and an agent could then name a path outside its `path` constraint on a host
   that honours such a header. Binding validation refuses the three names, and the egress refuses them even for a
   binding stored earlier. They are not added to the placement header list. Which hosts honour these headers was not
   verified.
   - Alternative: keep only the PRD §3.31 list, or also forbid the three names as placement header names.
   - Where: `core/domain/secret.ts` `neverAdmittedExtraHeaderNames`, PRD §3.31

## US-063: Secret domain model, tables and encryption at rest

Accepted at `a290ddc` after 1 fix round.

1. secret_pools / secrets / secret_versions are linked by foreign keys, so the database itself refuses to delete a non-empty pool
   - Alternative: no foreign keys, matching the existing tables
   - Where: drizzle/0017_secret_pools.sql, adapters/db/schema.ts
2. SecretRepository.create never creates a pool implicitly; a missing pool is not_found
   - Alternative: read §8 'create(pool?, …)' as optional implicit pool creation
   - Where: core/server/ports.ts, PRD §8
3. updateConfig, rotate, rollback, revoke and destroyExpiredVersions take an audit-event factory (facts) => AuditAppendInput. The transaction works out the facts (new or superseded version, usableUntil, destroyed versions, configVersion) and the caller builds the event from them
   - Alternative: a ready-made event that the repository patches
   - Where: core/server/ports.ts, adapters/db/secret-repository.ts
4. repository methods return Result\<T, AppError> with taxonomy codes, and the repository enforces the §3.30 value rules itself on create, rotate and placement change
   - Alternative: plain reason results, with validation only in the US-065 use case
   - Where: adapters/db/secret-repository.ts
5. the port has no method that returns a plaintext value yet. Values are decrypted only inside the repository (rollback, placement check) through decryptSecretValue, which answers internal on any id/version mismatch or unreadable blob. The egress value reader is left to US-066
   - Alternative: a readValue method on the port now
   - Where: adapters/db/secret-values.ts
6. rotate and rollback with grace 0 destroy the superseded cipher in the same transaction and report it as destroyedVersions in the secret.rotated / secret.rolled_back payload. secret.version_destroyed is emitted only by the sweeper
   - Alternative: an extra version_destroyed event inside rotate
   - Where: adapters/db/secret-repository.ts
7. rollback restores only version current-1, and only while it is undestroyed and usableUntil > now; otherwise (including when there is no previous version) it is conflict/grace_expired. The version that rollback supersedes gets now + secret.graceSeconds
   - Alternative: search further back, or always destroy the version rolled back from
   - Where: adapters/db/secret-repository.ts, PRD §3.30
8. rotate takes an optional graceSeconds that applies to that rotation only, falls back to the secret's graceSeconds and is not persisted
   - Alternative: the override also updates the secret
   - Where: core/server/ports.ts (route semantics are settled in US-065)
9. an updateConfig that changes nothing writes no row and no audit event. configVersion is bumped only when a binding field actually changes; description and graceSeconds change without a bump
   - Alternative: audit every call
   - Where: adapters/db/secret-repository.ts
10. a placement change is refused with value_not_encodable when the current value cannot be carried by the new placement
   - Alternative: check values only at create and rotate
   - Where: adapters/db/secret-repository.ts
11. secrets.lastUsedAt is nullable (null until first use)
   - Alternative: NOT NULL, set to createdAt as credentials do
   - Where: core/domain/secret.ts, migration
12. a value over 8192 bytes is validation/secret_too_long. Non-printable characters or whitespace, a value kind that does not match the placement, and a basic username that is empty, longer than 256, non-ASCII or contains ':' are all value_not_encodable
   - Alternative: the PRD names only secret_too_short and value_not_encodable
   - Where: core/domain/secret.ts
13. valueLength is the byte length of the secret part only (token value or basic password)
   - Alternative: the length of username:password
   - Where: core/domain/secret.ts
14. a host name needs at least two LDH labels, at most 253 characters in total, a last label that is not all digits, and '--' at positions 3-4 only in xn-- A-labels
   - Alternative: also accept single-label names such as localhost
   - Where: core/domain/secret.ts
15. query placement names use RFC 3986 unreserved characters (1..128); json_body keys are 1..128 characters and never __proto__, constructor or prototype; header and cookie names are RFC 9110 tokens (1..128)
   - Alternative: the PRD gives no grammar for these
   - Where: core/domain/secret.ts
16. an http.call audit event must carry callKind execute or probe, and subject.secretId is included in the audit row hash when present (existing hashes are unchanged)
   - Alternative: accept every Google call kind
   - Where: core/domain/audit.ts, adapters/db/repositories.ts
17. AppDeps gains secrets: db.repositories.secrets
   - Alternative: reach the repository only through createDb until US-065
   - Where: apps/server/src/composition.ts
18. the secret repository suite is appended to adapters/db/repository-suite.ts as an export (secretRepositorySuite), which is already excluded from coverage, so no coverage configuration changes
   - Alternative: a new suite file plus a coverage exclusion
   - Where: adapters/db/repository-suite.ts
19. when updateConfig changes the placement, every version whose cipher is not yet destroyed (the current one and any grace version) must fit the new placement. A grace version that does not fit blocks the change until it expires or is destroyed
   - Alternative: check only the current version and re-check grace versions at use time in the egress executor
   - Where: adapters/db/secret-repository.ts (liveValuesFit), PRD §3.30
20. key rotation locks secret_versions rows with SELECT ... WHERE value_cipher IS NOT NULL FOR UPDATE and also guards each UPDATE with value_cipher IS NOT NULL. The KeyRotationCounts.secretValues count now covers only the rows actually rotated
   - Alternative: only the UPDATE guard without the row lock
   - Where: adapters/db/repositories.ts rotateEncryptedBlobsWithin

## US-064: Connection-less credentials and the secrets custody

Accepted at `7a25fbb` after 1 fix round.

1. the descriptor union is a base OperationDescriptor plus a SecretsOperationDescriptor subtype (meta custody 'secrets', handlers typed for OperationCtx). It is picked at run time when meta.custody === 'secrets' and the handlers carry a brand that only secretsCustodyHandlers sets. Secrets handlers refuse a connection context with custody_mismatch
   - Alternative: a structural union discriminated by meta.custody, which does not type-check in core/server/usecases/undo.ts, a file §3.45 requires to stay untouched
   - Where: core/server/ports.ts, core/server/provider-context.ts
2. validateRegistry requires a known custody on every descriptor and one custody per provider. Secrets custody must have empty scopes and no containment, and the handler brand must be present exactly for secrets custody. resourceAutoPolicy is accepted only as true, and only on an irreversible, non-read-only, secrets-custody descriptor that has autoAllowed. autoAllowed without that flag is refused
   - Alternative: treat a missing custody as connection custody at boot
   - Where: core/server/registry.ts
3. at run time a descriptor without custody counts as connection custody. This only affects test fixtures that skip validateRegistry; production descriptors get custody from their provider folder index
   - Alternative: refuse such descriptors in the use cases
   - Where: core/server/provider-context.ts isSecretsCustody
4. two issuance cases return validation with reason custody_mismatch: a connectionId given with only secrets-custody grants, and connection grants with no connectionId
   - Alternative: a new reason such as connection_required
   - Where: core/server/usecases/credentials.ts
5. an auto credential may grant the irreversible secrets operation only with allowHighRiskAuto. Issuance without the flag is refused as validation, and mode routing sends the call to the secret's approval policy (autoAllowed) only with the flag; without it the answer is approval_required. Every other irreversible auto grant stays not_reversible
   - Alternative: refuse every auto credential that grants the secrets operation (not_reversible at issuance, approval_required at mode routing) and leave the X2 routing to US-069. This was the first choice here; US-069 replaced it in `b46d3d0` (US-069 choices 3 and 4)
   - Where: core/server/usecases/credentials.ts validateGrant, core/server/usecases/projects.ts modeRouting
6. the custody_mismatch check also runs in the executor and in /api/read, and /api/read refuses every secrets-custody descriptor
   - Alternative: check at proposal only
   - Where: core/server/usecases/executor.ts, core/server/usecases/read.ts
7. GoogleConnectionRepository.findById keeps the strict (id: string) property signature, and the callers check connectionId === null before the lookup
   - Alternative: take string | null with method syntax, so that undo.ts compiles unchanged. This was the first choice here; a fix round of this story replaced it (choice 13), and undo.ts narrows its descriptor instead (PRD §3.45 row E28)
   - Where: core/server/ports.ts, adapters/db/repositories.ts
8. webhook payloads for a connection-less project carry connectionId: null, and the audit subject leaves connectionId out
   - Alternative: drop the field from the payload
   - Where: core/contract/notifications.ts, apps/server/src/notifier.ts
9. the audit sink of the secrets context appends http.call with subject.operationRecordId and refuses any call kind other than execute and probe without appending. auditedEgress with secretId comes in US-066
   - Alternative: reuse the google.call sink
   - Where: core/server/provider-context.ts
10. secretsCustodyHandlers never passes an undo handler through, so a secrets descriptor can never carry undo
   - Alternative: pass it through
   - Where: core/server/provider-context.ts
11. ztab cred list and the web UI show an em dash for a credential without a connection. The nullable type forced the clients to handle null now; the rest of the CLI issuance work stays in US-069
   - Alternative: leave the clients to US-069
   - Where: apps/cli/src/cli.ts, apps/web/src/App.tsx
12. I implemented the descriptor union (§3.29, AC 3) even though it means a small change to core/server/usecases/undo.ts: UndoDescriptor is now typed on ConnectionOperationDescriptor, a secrets descriptor is refused as not_reversible, and a project with no connection is refused before any lookup. A standalone compile test showed the union and an untouched undo.ts cannot both type-check: descriptorForUndo spreads a meta whose type covers both custodies and calls captureState/undo with a ProviderCtx. Behaviour does not change (X1: a secrets operation is not_reversible).
   - Alternative: leave undo.ts untouched as the §3.45 list says, and keep the run-time-only guard the acceptance check rejected
   - Where: PRD §3.29 vs §3.45, core/server/usecases/undo.ts
13. GoogleConnectionRepository.findById keeps a strict (id: string) property signature; the callers (custodyConnection, previewProject, undoOperation, executeRead) check connectionId === null before the lookup, and the DB adapter's null check is gone because it would now be a type error
   - Alternative: property form (id: string | null), with every implementation and fake handling null
   - Where: core/server/ports.ts, adapters/db/repositories.ts; replaces the earlier method-syntax decision
14. custody is required on OperationMetaBase. Per-operation meta files satisfy the new OperationMetaWithoutCustody type, and the provider index.ts adds custody once per folder through withCustody, as §3.29 asks
   - Alternative: require custody only on the descriptor types
   - Where: core/domain/operation.ts, core/domain/operations/{gmail,drive}/*.meta.ts
15. the secretsCustodyHandlers WeakSet guard stays as defence in depth, and providerContextFor and validateRegistry still check it
   - Alternative: drop it now that the compiler enforces custody
   - Where: core/server/provider-context.ts, core/server/registry.ts
16. probeOperation refuses a secrets-custody descriptor with custody_mismatch, because the secrets probe goes through SecretProbePort (§3.38)
   - Alternative: let the Google probe port answer not_found
   - Where: core/server/usecases/probe.ts

## US-065: Owner secret management: routes, CLI and grace sweeper

Accepted at `882ba7a` after 2 fix rounds.

1. auto_policy warning whenever approvalPolicy is auto
   - Alternative: only when an auto credential with allowHighRiskAuto can use it
   - Where: core/domain/secret.ts secretBindingWarnings, PRD §3.38
2. extraRequestHeaders entries already on the fixed agent allowlist are refused with forbidden_header, repeated names with duplicate_header
   - Alternative: accept as no-ops
   - Where: core/domain/secret.ts validateSecretBinding, §3.31
3. repeated host rules (same host and effective port) refused with duplicate_host
   - Alternative: accept duplicates
   - Where: core/domain/secret.ts, §3.32
4. grace above ZTAB_SECRET_MAX_GRACE_HOURS*3600 is validation/grace_too_long on create, PATCH and rotate
   - Alternative: clamp silently
   - Where: core/server/usecases/secrets.ts, §3.30
5. ZTAB_SECRET_DEFAULT_CALLS_PER_MINUTE/_PER_DAY (listed under US-069) land now because create must fill rateLimit
   - Alternative: hard-code 60/2000
   - Where: core/server/config.ts, .env.example
6. pool list returns {...pool, secretCount}[]; pool delete returns {pool}; rotate/rollback/revoke return {secret}
   - Alternative: other shapes
   - Where: core/contract/routes.ts
7. usage route lists http.call audit events with subject.secretId (seq cursor), the credentials whose secrets-custody grant admits pool/secret/host/port on some host rule (closed world), and the shared bucket counts through a new optional RateLimitPort.secretBucketUsage
   - Alternative: list operation records
   - Where: core/server/usecases/secrets.ts, adapters/db/rate-limit.ts
8. secret.created and secret.config_changed audit payloads already record the credentials that gain or lose the secret; the matching response warnings follow in US-069
   - Alternative: record nothing until US-069
   - Where: core/server/usecases/secrets.ts, §3.36
9. create and rotate routes replace any thrown error with a fixed message before app.onError logs it
   - Alternative: rely on the pattern logger
   - Where: apps/server/src/app.ts withoutThrownDetail
10. --value-file refuses symlinks and non-regular files (lstat), any group/other mode bit and a foreign owner; strips one trailing newline; basic values are JSON {username,password}
   - Alternative: follow symlinks
   - Where: apps/cli/src/secret-input.ts
11. --grace grammar \<n>[s|m|h|d], bare number = seconds
   - Alternative: ISO 8601
   - Where: apps/cli/src/secret-input.ts
12. secret set takes exactly the §3.39 flags (no --description, no --allow-http)
   - Alternative: add them
   - Where: apps/cli/src/cli.ts
13. secret create needs --calls-per-minute and --calls-per-day together; secret set fills the missing one from the current binding
   - Alternative: server-side partial merge
   - Where: apps/cli/src/cli.ts
14. ztab secret revoke prints a stderr warning that the token stays valid at the provider
   - Alternative: silent
   - Where: apps/cli/src/cli.ts, §2.2/§3.43
15. the sweeper always starts (the interval is always defined now) and destroys expired versions once at start
   - Alternative: a separate boot call in entry.node.ts
   - Where: apps/server/src/sweeper.ts
16. for commander.unknownOption the CLI keeps only the flag name. Anything after '=' on a long option, or after the first two characters on a short option such as -vVALUE, becomes [redacted]. For commander.unknownCommand the name is always [redacted]. Commander's 'Did you mean' suggestion is kept so a caller can still correct itself.
   - Alternative: the finding's suggestion, which only cut text after '=' on options (it would still have echoed -vVALUE and a bare positional the command parser reads as an unknown command name), or dropping the message entirely (loses the existing self-correction details that cli.test.ts checks)
   - Where: apps/cli/src/cli.ts commanderMessage / unknownOptionMessage
17. the value file is opened with O_RDONLY|O_NOFOLLOW|O_NONBLOCK and checked with fstat on the same handle. A symlink returns ELOOP, which maps to the existing reason not_regular_file, so the CLI contract does not change. O_NONBLOCK lets a FIFO fail the regular-file check instead of hanging.
   - Alternative: O_NOFOLLOW only (a FIFO at the path would block the CLI on open)
   - Where: apps/cli/src/secret-input.ts readPrivateFile
18. every rejected sweeper call logs 'sweep.failed', a 'sweep' field naming which sweep failed (secret_versions, projects, ledger_retention, releases or backup) and code 'internal', never the exception name or message. A scheduled backup that returns an application error keeps that error's code. The interval calls for projects and ledger retention are covered too, not only secret-version destruction.
   - Alternative: log only the secret-version sweep, as the finding's literal scope said
   - Where: apps/server/src/sweeper.ts
19. there is no automated FIFO test, because calling mkfifo from a test made knip report an unlisted binary (the knip config must not be loosened). I checked FIFO refusal once by hand with tsx instead.
   - Alternative: add mkfifo to the knip ignore list (forbidden: it weakens the gate)
   - Where: apps/cli/src/secret-input.test.ts
20. an unknown long option is printed by name only when commander gave a suggestion, the name is a declared long flag anywhere in the program, or the name is the deliberately refused --value. Otherwise it prints '--[redacted]', so an unrelated typo like --bogus-flag now also prints as --[redacted]
   - Alternative: match against a generic option-name shape regex, which would still print a base64url secret that starts with '--'
   - Where: apps/cli/src/cli.ts unknownOptionMessage/echoableLongFlags
21. when the value file fails to open, the error details hold only { reason } with no path field, not even a '[redacted]' one. The ELOOP (symlink) refusal still names the path because it goes through the same refusal helper as before
   - Alternative: keep a path: '[redacted]' field
   - Where: apps/cli/src/secret-input.ts readPrivateFile
22. a rotate with a missing --value-file may send its read-only GET /api/secrets lookup before the file read fails (the placement has to be known before the value is read). The test asserts that this run sends no non-GET request, and that every other refused run sends nothing at all
   - Alternative: reorder rotate to read the file before the lookup, which needs the placement first
   - Where: apps/cli/src/secret-commands.test.ts 'accepts no value from argv'

## US-066: Egress adapter with SSRF protection and a fake

Accepted at `5c4376b` after 1 fix round.

1. the adapter reads plaintext through an adapter-only SecretMaterialReader on DbHandle.secretMaterial
   - Alternative: a method on a core port that returns values
   - Where: adapters/db/secret-repository.ts, adapters/db/client.ts
2. EgressPort.send returns { outcome: Result, record }, and the record holds only redacted or scrubbed evidence, so failed calls can be audited too
   - Alternative: put the evidence in AppError.details
   - Where: core/server/ports.ts
3. the egress target is { secretId, versionAsOf? }. Without versionAsOf, send uses the current secret version; that is what the owner probe and a retry do. For a first attempt the executor passes versionAsOf { approvedAt, nowIso } (the approval decision, or the submit time of an auto credential), and the material reader picks the newest version that existed at that time and whose grace has not ended, falling back to the current version
   - Alternative: always use the current version with the target { secretId } and leave the choice by approval time to US-069. This was the first choice here; US-069 added the version selection in `b46d3d0`
   - Where: core/server/ports.ts EgressTarget, core/server/provider-context.ts pinnedVersion, core/server/usecases/executor.ts versionAsOf, adapters/db/secret-repository.ts createSecretMaterialReader
4. before resolving, the adapter re-checks configVersion (stale_target, secret_config_changed), the host rule (host_not_allowed), the header allowlist, duplicate headers and CR/LF/NUL, placement collisions, GET/HEAD with a body, the json_body shape, and the path by re-parsing it and requiring exactly one leading slash
   - Alternative: rely only on prepareRequest from US-068
   - Where: adapters/http/egress-client.ts, core/domain/secret.ts isAdmittedAgentHeader
5. in the recorded request the whole placement header value becomes the marker; for query placement the URL carries the raw marker; the record holds no request body
   - Alternative: keep the scheme prefix
   - Where: adapters/http/egress-client.ts
6. tests trust the stub certificate through socketTransport({ trustAnchors }), which defaults to tls.rootCertificates; composition never passes it, no env key reaches it, and rejectUnauthorized is always true
   - Alternative: a plain-HTTP stub
   - Where: adapters/http/egress-client.ts
7. the stub certificate is generated fresh in each test run instead of committing a PEM key
   - Alternative: a recorded PEM fixture
   - Where: adapters/http/egress-client.test.ts
8. the transport can be swapped in createEgressClient, so the fake runs exactly the production pipeline over a scripted resolver and transport
   - Alternative: a separate fake EgressPort
   - Where: adapters/http/egress-client.ts, adapters/http/fake.ts
9. failure reasons are connect_failed, tls_failed and dns_failed (a deadline that passes before resolution also counts as dns_failed), all with requestSent false; after the request is sent the result is uncertain_outcome with reason timeout or connection_lost
   - Alternative: a new reason for each case
   - Where: adapters/http/egress-client.ts
10. bodyOmitted.bytesRead counts raw bytes from the wire; decompression is synchronous with maxOutputLength set to ZTAB_HTTP_MAX_RESPONSE_BYTES. Content-Encoding tokens are collected across every header line and empty tokens are dropped; no token means identity; exactly one token from the closed set identity, gzip, deflate, br is decoded. A corrupt body and every other value, including 'identity, identity', two header lines and a name outside the set, is unsupported_encoding
   - Alternative: count decompressed bytes; let a doubled or added identity token collapse into the other coding. The first choice here refused only a corrupt or stacked encoding and looked the coding up in a plain object, so `constructor` passed as identity; `234b5d6` replaced the lookup after the Phase 10 audit (J-7, J-25)
   - Where: adapters/http/egress-client.ts decodeBody
11. the response header allowlist, dropping set-cookie, and the content-type, charset and byte-order-mark rules of §3.33 land now (US-067 lists them in its criteria), so nothing unscreened is returned in the meantime (SR-36)
   - Alternative: return raw headers and bodies until US-067
   - Where: adapters/http/egress-client.ts
12. literal scrubbing also runs over every JSON string value and key after parsing, so a \u-escaped reflection never comes back as the literal value
   - Alternative: leave this to US-067 row 8
   - Where: adapters/http/egress-client.ts scrubJson
13. a Location header that does not parse counts as cross_host_redirect with locationHost null, and locationHost is scrubbed
   - Alternative: treat it as same-origin
   - Where: adapters/http/egress-client.ts
14. a blocked_address error does not include the resolved addresses
   - Alternative: list them
   - Where: adapters/http/egress-client.ts
15. the real resolver asks for A and AAAA records with dns.promises.Resolver (timeout ZTAB_HTTP_CONNECT_TIMEOUT_MS, one try) and connects to the first validated answer
   - Alternative: dns.lookup with all:true
   - Where: adapters/http/egress-client.ts
16. each call uses a socket the adapter opens itself (createConnection, no Agent, Connection: close), and proxy env vars are never read
   - Alternative: an https.Agent
   - Where: adapters/http/egress-client.ts
17. auditedEgress takes { auditEvents, clock, ids, operationRecordId, callKind, executionMode }; when the inner send rejects it still appends one http.call with requestSent true and error internal, then rethrows
   - Alternative: write no audit event on a rejection
   - Where: core/server/provider-context.ts
18. providerContextFor now requires egress (EgressPort or null) and executionMode; proposal and preview pass null, which gives an egress that refuses every call but is still audited; the executor passes deps.egress and the credential's execution mode
   - Alternative: wire the real egress into preview and proposal too
   - Where: core/server/provider-context.ts, core/server/usecases/projects.ts, core/server/usecases/executor.ts
19. egress-client-only exempts adapters/google, test files, scripts, e2e, e2e-web and apps/cli/src/loopback.ts; it also covers http2 and HTTP client libraries, whether or not they resolve
   - Alternative: no exemptions, which existing files would fail
   - Where: .dependency-cruiser.cjs, eslint.config.js
20. health providerAdapters gains an http entry set by composition, and composition logs a warning when the fake adapter is on
   - Alternative: leave health unchanged for now
   - Where: apps/server/src/composition.ts
21. ZTAB_HTTP_USER_AGENT is optional (printable ASCII, at most 256 chars); composition defaults it to zero-trust-ai-bridge/\<APP_VERSION>
   - Alternative: a literal default in config.ts
   - Where: core/server/config.ts, apps/server/src/composition.ts
22. the fake's scripted hosts use public addresses it never contacts; unknown hosts fail with dns_failed; the state file holds hosts with addresses, a behaviour and a queue that is consumed and written back
   - Alternative: a scripts/ helper, which would be unused now and fail knip
   - Where: adapters/http/fake.ts
23. a fake call-log entry holds secretId, method, host, port, the redacted URL, address, requestSent, status and error {code, reason}
   - Alternative: log the raw request
   - Where: adapters/http/fake.ts
24. agent header values and the text-body contentType may contain only HTAB, SP and visible ASCII (/^[\t\x20-\x7e]*$/); bytes 0x80-0xFF are refused as validation/forbidden_header before the host is resolved
   - Alternative: accept everything Node's HTTP client accepts (HTAB, 0x20-0x7E, 0x80-0xFF)
   - Where: adapters/http/egress-client.ts HEADER_VALUE, agentHeaders, serializedBody
25. when the HTTP client throws while building the request, this is a new transport stage 'request', mapped to provider_error with reason 'request_rejected' and requestSent false; stage 'sent' is set only after the request object exists
   - Alternative: report it under the existing connect_failed / tls_failed reasons
   - Where: adapters/http/egress-client.ts socketTransport, transportError
26. the module that uses the secret-material reader (adapters/http) now defines its interface; adapters/db/secret-repository.ts keeps a structurally identical type that is no longer exported, tsc checks that composition.ts still passes db.secretMaterial, and no new dependency-cruiser rule was added
   - Alternative: a dependency-cruiser rule listing the allowed adapter-to-adapter imports
   - Where: adapters/http/egress-client.ts, adapters/http/fake.ts, adapters/db/secret-repository.ts
27. ExecutorDeps.egress is required (EgressPort | null) and passed on without a fallback
   - Alternative: keep it optional
   - Where: core/server/usecases/executor.ts

## US-067: Response scrubbing

Accepted at `be71d3f` after 1 fix round.

1. every scrubbed string (body, kept headers, Location, error messages and details, stored request) is searched through every decoded view: identity, JSON escapes, percent, percent with + as space, and HTML entities
   - Alternative: use the entity view only for text/html, text/xml, application/xml and application/*+xml bodies, as row 9 lists
   - Where: adapters/http/scrub.ts, PRD §3.33 row 9
2. rows 5 and 6 (percent forms) are a percent-decoded view, plus a second view that reads + as a space. Each match is mapped back to its place in the original text, so any mix of escaped and plain characters in either escape case is caught
   - Alternative: match only the listed spellings
   - Where: adapters/http/scrub.ts, §3.33 rows 5-6
3. row 7 (JSON escapes) is a view that decodes JSON escapes in every string, so \uXXXX escaping is caught even when a body is not parsed as JSON
   - Alternative: match only the JSON.stringify spelling and its \/ variant
   - Where: adapters/http/scrub.ts, §3.33 row 7
4. hex is matched in any case, mixed case included
   - Alternative: lowercase and uppercase only
   - Where: adapters/http/scrub.ts, §3.33 row 4
5. the alignment-stable base64 cores are scrubbed in both the standard and the base64url alphabet
   - Alternative: standard alphabet only, as row 3 literally says
   - Where: adapters/http/scrub.ts, §3.33 row 3
6. a base64 core leaves out the whole final partial group
   - Alternative: keep the first character of a one-byte final group
   - Where: adapters/http/scrub.ts base64Core
7. all views are matched against the original text and overlapping matches are merged into one marker, so a longer encoded form is never left half-replaced
   - Alternative: run the passes one after another, each on the previous result. The property test caught that this leaves %3D padding or robot+account%3A behind
   - Where: adapters/http/scrub.ts mergedSpans
8. the entity view decodes the five XML entities plus the HTML5 named references of printable ASCII characters. Numeric references accept leading zeros and an optional semicolon. Unknown names, code point 0 and code points above U+10FFFF stay as written
   - Alternative: the five XML entities only, semicolon required
   - Where: adapters/http/scrub.ts, §3.33 row 9
9. every failure the egress adapter returns after reading the secret goes through the scrubber, message and details including keys. A failure to read the secret has no values to scrub and keeps its fixed message
   - Alternative: scrub only the TLS and socket branches
   - Where: adapters/http/egress-client.ts send/failed
10. a transport that throws becomes uncertain_outcome with reason connection_lost and requestSent true, because nothing shows how far the request got. Its error message never leaves the adapter
   - Alternative: provider_error with requestSent false, which would let the call be retried without confirmedOutcome
   - Where: adapters/http/egress-client.ts exchange
11. a URL the WHATWG parser rejects while the request is built becomes validation/path_invalid, instead of a thrown TypeError whose input holds the wire URL (the value, under a query placement)
   - Alternative: let it throw to the app edge
   - Where: adapters/http/egress-client.ts parsedUrl
12. the JSON body handling (parse, scrub decoded strings and keys, re-serialise) moves from egress-client.ts into scrub.ts as scrubBody(text, mediaType), so scrub.ts owns all nine rows
   - Alternative: keep row 8 in the egress client
   - Where: adapters/http/scrub.ts, adapters/http/egress-client.ts
13. the test oracle e2e/scrub-oracle.ts is written independently of scrub.ts and is imported by the tests and by scripts/smoke.ts, one copy for all of them. It sits outside the coverage scope
   - Alternative: keep it in adapters/http/scrub-oracle.ts, where it counted toward coverage, and give smoke its own copy. That was the first choice here; `0888735` moved the file after the Phase 10 audit (J-8), because scripts may not import adapters and the smoke leak check needs the same oracle
   - Where: e2e/scrub-oracle.ts
14. the type-level test is core/server/egress-port.test.ts with vitest expectTypeOf, enforced by tsc in pnpm run typecheck because vitest typecheck mode is not enabled here. AppError.details is typed unknown by the error taxonomy, so the type walk skips it; the error-path tests cover what it holds at runtime
   - Alternative: enable vitest typecheck mode, a config change outside this story
   - Where: core/server/egress-port.test.ts
15. on a cross-origin redirect, details.locationHost is read from the scrubbed Location text. When the secret appears in the host part in any form the scrubber recognises, the marker's '[', ':' and '/' make the URL parse fail, so locationHost is null; when the secret is only in the path or query, the real host is kept
   - Alternative: show '\<marker>.evil.example' by extracting the host text without the URL parser (more detail, but a hand-written parser that is easier to get wrong)
   - Where: adapters/http/egress-client.ts:566-567, PRD v3 §3.32 (cross_host_redirect details)

## US-068: Placement, request builder and the owner probe

Accepted at `032f804` after 0 fix rounds.

1. PreparedRequest carries no placement field. Both prepareRequest (for collision checks and the redacted URL) and the egress adapter (on the binding it reads at send time, to apply the value) build the plan with the same pure function, placementPlan; the configVersion check ties them to the same binding
   - Alternative: carry the plan inside PreparedRequest and have the egress compare it with its own
   - Where: adapters/http/placement.ts, adapters/http/egress-client.ts, core/server/ports.ts
2. the egress adapter puts the value into a fixed slot (header slot, appended query pair, JSON field at the path) and never replaces the marker string in text
   - Alternative: replace the marker in text
   - Where: adapters/http/egress-client.ts
3. the §3.32 path rules are part of the input schema: httpPathSchema refines with isRequestPath, which lives in core/domain. prepareRequest and the egress check the path again, and prepareRequest reports a schema failure on path alone as path_invalid
   - Alternative: limit only the length in the schema and run the path rules in prepareRequest. This was the first choice here; `e64250e` replaced it after the acceptance check of US-068 (US-069 choice 18)
   - Where: core/domain/operations/http/request.meta.ts, adapters/http/operations/prepare-request.ts
4. prepareRequest takes unknown input and parses it with httpRequestMeta.input (refusal validation/input_invalid), and takes a third argument { maxRequestBytes }
   - Alternative: typed input and two arguments
   - Where: adapters/http/operations/prepare-request.ts
5. an absent port matches only a rule on its scheme's default port (443 or 80); when a host has both an https and an http rule, https wins
   - Alternative: an absent port matches any rule for the host
   - Where: adapters/http/operations/prepare-request.ts matchingRule
6. header names collide with a header placement case-insensitively. Every other agent name meets a placement name through one function, readableAsPlacementName: a query pair or form field and a top-level JSON key beside a query placement, a query pair beside the first segment of a json_body path of any length, and a sibling key beside each segment of that path. Both names are folded (NFKC, upper case, lower case, NFKC) and percent-decoded until they stop changing, also cut at their first control character, and every prefix ending at '[', ']' or '.' plus the whole name, stripped of everything but letters and digits, is compared, an empty reduction included; any shared reduction is a collision, so look-alikes such as apikey, api-key and apiKey beside api_key are refused. prepareRequest and the egress client both call placementNameCollision, which holds these checks. Under a query placement a text body travels only as text/plain, optionally with charset utf-8 or us-ascii, and an agent Content-Type header must pass the same test; every other text body is refused as body_not_allowed, in prepareRequest and again in the egress (requestSent false)
   - Alternative: exact-case match, checked only where the placement itself sits; parse a text body for field names instead of refusing it. `82ff8a2` first refused the form, multipart and JSON media types after the Phase 10 audit (J-23). The delta review replaced that list with the text/plain rule (`a0bb102`, K-2) and added the name reductions of sameQueryParameter, which imitated PHP and Rack one rewrite at a time (`e6b368a`, K-3), with JSON keys compared case-insensitively and a query pair checked only against a one-key json_body path; `70bde1a` (K-11) replaced both with the canonical reduction rule after names with brackets, a NUL or a longer path still passed; `2b96c66` (K-19, K-20) kept the empty reduction, which K-11 dropped so that a placement name of symbols alone matched nothing, itself included, and added the upper-case fold
   - Where: adapters/http/placement.ts readableAsPlacementName, placementNameCollision and withField, adapters/http/operations/prepare-request.ts, adapters/http/egress-client.ts buildRequest (K-11, `70bde1a`; K-19, K-20, `2b96c66`)
7. new validation reasons headers_too_large, content_type_mismatch, request_too_large, input_invalid and secret_mismatch; a content-type without a body and a non-ASCII header value are forbidden_header
   - Alternative: fold them into forbidden_header or plain validation
   - Where: adapters/http/operations/prepare-request.ts
8. the body size cap is applied twice: prepareRequest counts a json_body placement with the marker in place of the value, and the egress applies ZTAB_HTTP_MAX_REQUEST_BYTES again to the bytes it sends, with the value placed (request_too_large, requestSent false)
   - Alternative: count only with the marker, which let a body leave up to the value length above the cap. This was the first choice here; `e64250e` replaced it after the acceptance check of US-068 (US-069 choice 17)
   - Where: adapters/http/operations/prepare-request.ts, adapters/http/egress-client.ts buildRequest
9. header values must be tab or visible ASCII in prepareRequest; the schema refuses CR, LF and NUL
   - Alternative: accept any value without CR, LF or NUL
   - Where: request.meta.ts, prepare-request.ts
10. port is constrainable with absenceWidens: true. path is constrainable and carries an advisory text: endpoints that carry the operation in the body (GraphQL, JSON-RPC, batch endpoints) are not bounded by a path constraint, the enforceable limit is the token scope at the provider. Every grant that constrains path gets an advisory_constraint warning at issuance and the catalog labels the entry
   - Alternative: no advisory flag on path. This was the first choice here; `5fb8c6e` replaced it after the Phase 10 audit (J-5)
   - Where: core/domain/operations/http/request.meta.ts
11. without --host the probe uses the first host rule; with a host it prefers that host's https rule, always on the rule's own port. An unlisted probe host is constraint_violation/host_not_allowed, the same as the agent path
   - Alternative: validation for an unlisted probe host
   - Where: adapters/http/probe.ts, core/contract/routes.ts
12. a revoked secret is refused in probeSecret with forbidden/secret_revoked before any outbound attempt, so no http.call event is written
   - Alternative: let the egress material reader refuse it and audit the attempt
   - Where: core/server/usecases/secrets.ts
13. the probe kill switch reuses stopsOwnerUndo (refused only under all)
   - Alternative: a new helper
   - Where: core/server/usecases/secrets.ts
14. the probe output has no executionMode; the http.call payload records executionMode: null
   - Alternative: add executionMode: null to the response
   - Where: core/contract/routes.ts secretProbeOutputSchema
15. method is required in the probe contract; the CLI defaults --method to GET
   - Alternative: default it in the contract
   - Where: core/contract/routes.ts, apps/cli/src/cli.ts
16. the egress now refuses a basic placement holding a token value, and the reverse, with internal/value_not_encodable and requestSent false
   - Alternative: send without the placement header, as before
   - Where: adapters/http/egress-client.ts
17. the egress defensive path check now uses the full §3.32 rule (isRequestPath)
   - Alternative: keep only the leading-slash check
   - Where: adapters/http/egress-client.ts
18. the smoke server harness always boots with ZTAB_HTTP_ADAPTER=fake
   - Alternative: a flag per boot
   - Where: scripts/server-harness.ts

## US-069: http.request authorisation, approval policy, execution and ledger

Accepted at `b46d3d0` after 0 fix rounds.

1. at proposal, step 6a runs the descriptor's captureState (the anchor read) for secrets-custody descriptors only, picked by meta.custody
   - Alternative: a new admit handler on OperationHandlers
   - Where: core/server/usecases/projects.ts resourceAdmission, PRD §3.35
2. resourceSelector names an absent port 'host:\<host>:default'
   - Alternative: assume 443
   - Where: adapters/http/operations/request.ts
3. an auto credential reaches a resourceAutoPolicy descriptor only when it has allowHighRiskAuto and autoAllowed returns true; without the flag or without the handler the result is approval_required with no reason, and a batch secret gives approval_required/secret_policy_batch
   - Alternative: forbidden when the flag is missing
   - Where: core/server/usecases/projects.ts modeRouting
4. issuing an auto credential that grants http.request without allowHighRiskAuto is refused as validation; any other irreversible auto grant stays not_reversible
   - Alternative: not_reversible for both
   - Where: core/server/usecases/credentials.ts validateGrant
5. version selection also requires usableUntil to be null or later than now, so a superseded version is not used after its window even if the sweeper has not destroyed it yet
   - Alternative: only check that the cipher is not destroyed
   - Where: adapters/db/secret-repository.ts selectedVersion, PRD §3.30
6. the version is pinned to approval.decidedAt for approval credentials and to project.submittedAt for auto credentials; an executor run of a failed record (a retry) is never pinned
   - Alternative: a separate retry flag
   - Where: core/server/usecases/executor.ts versionAsOf, core/server/provider-context.ts pinnedVersion
7. every executor failure recorded before execute for a secrets-custody item carries details.requestSent false, so it can be retried without confirmedOutcome; Google items are unchanged
   - Alternative: only refusals raised by the handler or the egress carry the flag
   - Where: core/server/usecases/executor.ts beforeSendError, PRD §3.34
8. execute re-checks the anchor, then the policy for auto items, then makes one charge that covers the credential outbound buckets and the per-secret buckets; every refusal before send carries requestSent false
   - Alternative: consume the credential outbound bucket and then the per-secret bucket as two charges. This was the first choice here; `fde2cf2` replaced it after the acceptance check of US-069, because a refused secret bucket still spent a credential unit (US-070 choice 18)
   - Where: adapters/http/operations/request.ts execute, adapters/db/rate-limit.ts consumeAll
9. a failed send keeps the scrubbed response status and headers in the error details as evidence, and always takes requestSent from the egress record
   - Alternative: keep the evidence only in the http.call audit event
   - Where: adapters/http/operations/request.ts failedCall
10. RateLimitPort.consumeSecretCall is optional, like secretBucketUsage; when it is missing, or outside the executor, the call is refused with internal
   - Alternative: make it required
   - Where: core/server/ports.ts, core/server/provider-context.ts secretCallQuota
11. SecretsProviderCtx gains executionMode, and its quota is SecretsQuota with the single method consumeSecretCall
   - Alternative: carry the mode through the egress record. SecretsQuota first also had consumeOutboundCall; `fde2cf2` removed it (US-070 choice 18)
   - Where: core/server/ports.ts, PRD §3.29 E10
12. OPERATION_PROVIDER_IDS includes http so validateRegistry accepts it, but the connection provider set accepts only connection-custody providers
   - Alternative: one shared set
   - Where: core/domain/operations/index.ts
13. secret_cross_product fires when every mustConstrain argument lists two or more values (exact or one_of) and lists the full product of those values, with path pool/secret
   - Alternative: list only pairs that exist, or also warn on patterns
   - Where: core/server/usecases/credentials.ts crossProductWarnings, PRD §3.34
14. the credential.issued audit payload records secretPairs: the existing, unrevoked pool/name pairs that each secrets-custody grant admits, sorted
   - Alternative: record only the product of the listed values
   - Where: core/server/usecases/credentials.ts, core/server/usecases/secrets.ts admittedSecretPairs, PRD §3.36
15. an update warns credential_gains_secret or credential_loses_secret whenever the set of credentials that can use the secret changes, and credential_gains_host lists every credential whose grant admits an added host rule; the audit records credentialsGainingHost
   - Alternative: gain/lose warnings only on a pool move
   - Where: core/server/usecases/secrets.ts updateSecret, PRD §3.29
16. the preview caps every agent-written part (path, query, headers, body) with the truncation marker; the result preview shows status and scrub count as trusted, and headers and the capped body as untrusted
   - Alternative: cap only the body
   - Where: adapters/http/operations/request.ts, PRD §3.37
17. carried finding 2 is fixed by the second variant: the egress re-checks ZTAB_HTTP_MAX_REQUEST_BYTES on the real bytes (validation/request_too_large, requestSent false)
   - Alternative: reserve the worst-case value length in prepareRequest
   - Where: adapters/http/egress-client.ts buildRequest; replaces choice 8 of US-068
18. carried finding 1: when the schema fails only on path, prepareRequest reports path_invalid; every other schema failure stays input_invalid
   - Alternative: input_invalid for everything
   - Where: adapters/http/operations/prepare-request.ts parsedInput; replaces choice 3 of US-068
19. the agent view of GET /api/operations/:id returns the whole result of a secrets-custody item, which is the redacted request and the scrubbed response of §3.36; every other operation keeps the field allowlist
   - Alternative: keep the Gmail/Drive id allowlist for every operation, so an agent cannot read the http.request response. This was the choice of US-069; `515db3a` replaced it in US-070 (US-070 choice 3)
   - Where: core/server/usecases/projects.ts agentResultView
20. AC 12 is proven at the HTTP routes that ztab op undo and ztab project undo call, not through the CLI binary
   - Alternative: a CLI e2e test
   - Where: apps/server/src/http-request.test.ts:245

## US-070: Agent discovery and ztab call

Accepted at `515db3a` after 0 fix rounds.

1. discovery reuses the US-065 grant check (pool, secret, host and port only, closed world) and lists a secret exactly where a proposal through one of its host rules is admitted. A rule on its scheme's default port is checked with the port both left out and named; a rule on any other port is listed only when the grant's port constraint admits that port
   - Alternative: pass a rule's port to the check whenever the rule names one. This was the first choice here; `9be298f` replaced it after the acceptance check of US-070, because it hid a secret whose rule names the default port although the same grant admits the call (US-071 choice 14)
   - Where: core/server/usecases/secrets.ts grantAdmits and proposablePorts, core/domain/secret.ts schemeDefaultPort, PRD §3.38
2. the discovery route uses resolveActor plus authorizeAgent, so the owner gets 403 forbidden
   - Alternative: agent bearer middleware only (owner gets 401)
   - Where: apps/server/src/app.ts
3. the agent view of an operation record passes the whole result through for a secrets-custody descriptor (the §3.36 redacted request and scrubbed response) and keeps the field allowlist for every other operation. projects.ts still names no provider
   - Alternative: an allowlist of §3.36 keys
   - Where: core/server/usecases/projects.ts agentResultView, PRD §3.36
4. ztab call drops the URL scheme, which comes from the secret's host rule (http.request has no scheme field). An explicit default port is dropped, and the port is sent only when the URL names a non-default one, because the closed world refuses an unconstrained port. Before it proposes, ztab call reads discovery (GET /api/registry/secrets) and refuses locally with validation/scheme_mismatch when the secret is listed with rules for the host but none of them has the URL scheme on the effective port. A host without a rule and a secret discovery does not list still go to the server, so host_not_allowed and not_found stay server answers; a discovery failure stops the call. An http URL on a host that has both an http and an https rule on the default ports is still proposed without a port, and the server picks https
   - Alternative: always send the port; drop the scheme without checking it, which was the first choice here until `7e6e6cb` (Phase 10 audit, J-12: an http URL was silently sent over the rule's https and the reverse); refuse locally every URL without a matching rule, unknown hosts included; refuse also when the server would pick another scheme than the URL names
   - Where: apps/cli/src/call-input.ts parseCallUrl, apps/cli/src/call-command.ts schemeAllowed
5. the URL is split by hand, not with the WHATWG parser. The path is kept exactly as written and checked with isRequestPath, the authority must be host[:port] with no @, backslash, brackets or empty port, the host is lowercased, and the query is decoded with URLSearchParams. WHATWG reads https:///v1 as host v1
   - Alternative: new URL()
   - Where: apps/cli/src/call-input.ts
6. the CLI uses its own local validation reasons (url_invalid, scheme_not_allowed, userinfo_not_allowed, fragment_not_allowed, path_invalid, method_invalid, header_invalid, duplicate_header, form_field_invalid, body_invalid, body_conflict, content_type_required, content_type_without_text_body, options_conflict, input_invalid, body_not_allowed) and checks the whole input against httpRequestMeta.input before any request
   - Alternative: let the server refuse
   - Where: apps/cli/src/call-input.ts, apps/cli/src/cli.ts
7. the method is upper-cased
   - Alternative: case-sensitive
   - Where: apps/cli/src/call-input.ts
8. when the proposal or the submission of a one-item call is refused, the CLI cancels the draft project (best effort) and exits with the refusal
   - Alternative: leave the draft
   - Where: apps/cli/src/call-command.ts
9. the pending output adds operationId to the §3.39 shape: {status, awaiting, projectId, operationId}. The executed output is {status:'executed', projectId, operationId, result}. With --project the output is the propose output
   - Alternative: the PRD shape without operationId
   - Where: apps/cli/src/call-command.ts
10. --wait on an approval credential polls until terminal. On timeout while awaiting the owner it exits 0 with the pending shape, as §3.39 says, not 6 like project submit --wait
   - Alternative: exit 6
   - Where: apps/cli/src/call-command.ts awaited
11. --fail-http produces provider_error with details {reason:'upstream_status', status, projectId, operationId, result}
   - Alternative: no result in the error
   - Where: apps/cli/src/call-command.ts
12. a failed item is reported with its stored error plus projectId and operationId. A rejected, cancelled or missing item is conflict/not_executed
   - Alternative: exit 0 with the record
   - Where: apps/cli/src/call-command.ts
13. --wait or --fail-http together with --project is refused with options_conflict
   - Alternative: ignore the flags
   - Where: apps/cli/src/cli.ts
14. the draft project is named 'ztab call \<pool>/\<name>', cut to 120 characters
   - Alternative: include the method and URL
   - Where: apps/cli/src/call-command.ts
15. the e2e harness always boots with ZTAB_HTTP_ADAPTER=fake and takes an optional fakeHttpStateFile
   - Alternative: a per-test flag
   - Where: e2e/harness.ts
16. guide examples under a '## Secret calls' heading run with a connection-less auto credential (worked example 3, api.example.com scripted in the fake). All other examples keep the Google credential because issuance refuses mixed custody
   - Alternative: separate guide files
   - Where: e2e/agent-guide-examples.ts, e2e/agent-guide.test.ts
17. the guides show no exit-20 secret example, because the cancelled draft would break the guide test's 'every project executed' assertion. Exit codes 20, 25 and 34 are explained in prose, and a local exit-2 refusal is the runnable error example
   - Alternative: relax that assertion
   - Where: docs/agents/README.md
18. US-069 fix: one transactional charge of four buckets (credential minute and day, then secret minute and day). A refusal rolls back every unit and names the first refusing bucket; checkOutboundCall uses the same helper, and SecretsQuota no longer exposes consumeOutboundCall
   - Alternative: peek every bucket, then consume
   - Where: adapters/db/rate-limit.ts, core/server/ports.ts, adapters/http/operations/request.ts

## US-071: Secrets in the web UI

Accepted at `660cb63` after 0 fix rounds.

1. the warnings before the confirm step come from a dry run of the real update. secretUpdateInputSchema gains an optional `dryRun: true`; updateSecret runs every check and warning, the repository checks inside the transaction included (SecretSchema parse, movedPoolAccepts, liveValuesFit), stops before the write and the audit append, and returns the unchanged secret with the warnings the change would raise
   - Alternative: compute only query_placement, insecure_transport and auto_policy in the browser and show the credential gain/lose/host warnings only after saving, or add a separate preview route. The first choice here returned before the repository, so a dry run answered ok for a change the confirmed PATCH refuses; `77e41bc` replaced that after the Phase 10 audit (J-13)
   - Where: core/contract/routes.ts secretUpdateInputSchema, core/server/usecases/secrets.ts updateSecret, adapters/db/secret-repository.ts updateConfig, PRD §3.41/§3.38
2. the operations catalog now carries a required `custody`, `resourceAutoPolicy: true` when set, and `mustConstrain: true` on constrainable entries. The issuance form uses them to recognise secrets-custody operations without naming a provider, to allow `auto` only for the X2 descriptor, and to refuse an unconstrained pool or secret
   - Alternative: hard-code the http.request id or the http provider in the web app
   - Where: core/server/registry.ts catalogItem, core/contract/routes.ts operationCatalogItemSchema
3. the value field (token, or basic username and password) is cleared on every submit of the create and rotate forms, including submits refused locally or by the server
   - Alternative: keep the value after a refused submit
   - Where: apps/web/src/secrets-page.tsx SecretCreateForm.submit, RotatePanel.rotate
4. rotate, rollback and revoke each need a second click (Confirm ...). The revoke confirmation says the token stays valid at the provider
   - Alternative: browser confirm() dialogs
   - Where: apps/web/src/secrets-page.tsx
5. rollback is offered only while version current-1 is undestroyed and its usableUntil is in the future, and the deadline is shown, consistent with US-063 choice 7
   - Alternative: offer it whenever an older version exists
   - Where: apps/web/src/secret-form.ts openRollbackDeadline
6. the binding editor covers placement, hosts, extra request headers, policy, rate limit, grace and pool, the list in §3.41. The description is not editable in the UI
   - Alternative: also edit the description
   - Where: apps/web/src/secrets-page.tsx BindingEditor
7. hosts are entered one per line or comma-separated as host, host:port, https://host[:port] or http://host[:port]. http:// is the explicit opt-in for plain HTTP; hosts are lowercased and an explicit port is kept
   - Alternative: a separate allow-http checkbox per host
   - Where: apps/web/src/secret-form.ts hostRulesFromText
8. the Secrets page can also create pools; deleting a pool stays CLI-only
   - Alternative: no pool management in the UI, or delete as well
   - Where: apps/web/src/secrets-page.tsx PoolSection
9. the pool and secret pickers fill an exact constraint (one pick) or one_of (several picks) with Required set. The secret picker lists unrevoked names, narrowed to the picked pools. The generic constraint editor stays available for patterns such as .+
   - Alternative: exact-only pickers
   - Where: apps/web/src/App.tsx pickerChoices/withPick
10. when only secrets-custody operations are selected, the connection picker is disabled and connectionId is left out of the request. Mixing custodies is blocked in the form
   - Alternative: leave the refusal to the server (mixed_custody)
   - Where: apps/web/src/App.tsx formBlockingReason/buildCredentialInput
11. the http.request auto acknowledgement reuses the allowHighRiskAuto checkbox with its own sentence; when a high-risk Google grant is also selected, both sentences go on that one checkbox
   - Alternative: a second checkbox
   - Where: apps/web/src/App.tsx highRiskAcknowledgement
12. the approval screen needed no new rendering code: the existing renderer already shows the §3.37 trusted blocks and the untrusted lane. Trusted text blocks (Method, Warning) keep the fenced style that every text block has
   - Alternative: a separate style for trusted text blocks, which would change the shared renderer for Gmail and Drive
   - Where: apps/web/src/App.tsx PreviewBlockView
13. shared view helpers move from App.tsx to apps/web/src/shared.tsx so the Secrets page can use them without a circular import
   - Alternative: duplicate them
   - Where: apps/web/src/shared.tsx
14. the carried US-070 finding is fixed in discovery (first variant): a rule on its scheme's default port is evaluated with the port both left out and named, matching matchingRule. The default port comes from a new core/domain/secret.ts schemeDefaultPort, so use cases still name no scheme
   - Alternative: drop an explicit default port when a rule is created or updated
   - Where: core/server/usecases/secrets.ts grantAdmits, core/domain/secret.ts

## US-072: Doctor, restore warning, threat model and end-to-end smoke

Accepted at `41a45d5` after 0 fix rounds.

1. doctor gets two injected inputs: secretHealth: () => Promise\<SecretHealthFacts> and tlsEnvironment flags, both wired in composition. The scheme and placement counts live in core/domain/secret.ts secretHealthCounts; the auto check lives in core/server/usecases/secrets.ts secretHealthFacts
   - Alternative: a new method on SecretMetadataPort, which secrets provider handlers also receive and every test fake would have to implement
   - Where: core/server/usecases/doctor.ts, apps/server/src/composition.ts, PRD v3 §3.43
2. composition reads the TLS flags from process.env (tlsEnvironmentFlags). Only the exact value NODE_TLS_REJECT_UNAUTHORIZED=0 fails, a non-empty NODE_EXTRA_CA_CERTS warns, and fail wins over warn
   - Alternative: add both keys to the server env schema and .env.example
   - Where: apps/server/src/composition.ts
3. secrets.transport and secrets.query_placement count only unrevoked secrets, because a revoked secret holds no value
   - Alternative: count revoked secrets too
   - Where: core/domain/secret.ts secretHealthCounts
4. secrets.grace_overdue warns as soon as a superseded version with usableUntil \<= now still holds ciphertext (the same comparison the sweeper uses), as the §3.43 table says
   - Alternative: warn only one sweep interval after usableUntil, as the §3.43 sweeper paragraph could be read
   - Where: core/domain/secret.ts
5. secrets.auto lists pool/name of every unrevoked auto secret that some unrevoked, unexpired credential with executionMode auto can use under the existing grant check (pool, secret, host, port). It does not require allowHighRiskAuto, because issuance already refuses an auto http.request grant without it. Credential names and ids are not listed
   - Alternative: also require allowHighRiskAuto, or list the credentials
   - Where: core/server/usecases/secrets.ts secretHealthFacts
6. the restore warning is printed on every successful run, including verify-only. An applied restore prints the §3.43 text ('are live again'); a verify-only run says 'would be live again'. The list shows pool/name v\<currentVersion> for every restored secret, marks revoked ones '(revoked)', and says 'none' when the backup holds no secret. Both lines go to stderr
   - Alternative: print only on --apply, or list only unrevoked secrets
   - Where: apps/server/src/restore.ts
7. RestoreOutput gains backupCreatedAt and restoredSecrets (metadata only, read through the secret repository after verification)
   - Alternative: compute them only in the entry point
   - Where: apps/server/src/restore.ts
8. the threat model section is '## 12. Secret pools (PRD v3)', placed before 'Out of scope', with an empty 'token scope per secret' list for OA-13
   - Alternative: a separate document
   - Where: docs/threat-model.md
9. the G4/M25 check is kept as a lasting record, docs/phase9-g4-record.md (following docs/phase6-g4-record.md), as well as in the story log
   - Alternative: story log only
   - Where: docs/phase9-g4-record.md
10. smoke gains a G16 query (secretCallsWithoutTwoKeys), an http.call count checked against the fake egress call log, and a decrypted ledger and audit dump (seed.ts smoke-decrypted-dump). The harness now exposes the captured server logs and passes ZTAB_FAKE_HTTP_CALL_LOG
   - Alternative: only the G16 query
   - Where: adapters/db/seed.ts, scripts/server-harness.ts, scripts/smoke.ts
11. the smoke approval call uses --wait --wait-timeout 2, so the waiting path is exercised and the pending shape comes back
   - Alternative: no --wait
   - Where: scripts/smoke.ts
12. the carried-over fix also replaced the identical default-port copies in adapters/http/egress-client.ts and apps/cli/src/secret-input.ts (which now uses hostRulePort), so the structural test can require a single definition
   - Alternative: change only prepare-request.ts, as the finding names
   - Where: commit 9c24766, core/domain/scheme-default-port.test.ts

## Phase 10 audit

The audit of PRD §5 judged 25 findings real (J-1 to J-25; `docs/audits/secret-pools-audit.md` lists them). They were
closed in the commits `3321f2b..32ae043`, one commit per finding, each with a regression test that was seen failing
first. Where a fix changed a choice recorded above, that entry is rewritten in place: US-064 choices 5 and 7, US-066
choices 3 and 10, US-067 choice 13, US-068 choices 6 and 10, US-070 choice 4, US-071 choice 1, and entries 3 and 4 of
"Outside the stories". The entries below are the remaining choices, in the order they were taken.

The remediation was then reviewed as a delta of its own. The first round of that review judged eight more findings
real (K-1 to K-8). K-1 to K-7 were closed in `32ae043..7936ab0` the same way; K-8 asked for this file to be brought
up to date. US-068 choice 6 was rewritten once more for K-2 and K-3; entries 22 to 26 are the other choices of that
round.

The second round judged nine more findings real (K-9 to K-17). K-17 extended K-8 and was closed by `344ddec`, which
brought this file up to `7936ab0`. K-9 to K-16 were closed in `344ddec..73d07bb` the same way, K-9 and K-10 in one
commit. US-068 choice 6 and entries 22 and 26 were rewritten in place for K-9, K-10, K-11 and K-14; entries 27 to 38
are the other choices of that wave.

The third round judged six more findings real (K-18 to K-23). They were closed in `accefa0..4c2d721` the same way,
K-19 and K-20 in one commit. US-068 choice 6 and entries 26, 27 and 32 were rewritten in place for K-19, K-20, K-21
and K-22; entries 39 to 45 are the other choices of that wave.

The cycle-3 fix wave is `fea2cd8..79fb08a`: K-24 to K-27 were closed in `fea2cd8..3d12c41` with
regression proofs seen failing first. K-24 has a second test-only commit completing the continuation-prefix
neighbour lengths. Entries 22, 26, 27, 31, 42 and 44 were rewritten in place; entries 46 to 49 record the
remaining choices, entry 49 being the asynchronous-child gate repair of `79fb08a`.

The final closure wave addresses K-28 to K-34 in `79fb08a..HEAD`, where HEAD denotes the end-of-wave
commit named `📝 Audit: record the choices of this fix wave`. Its first attempt closed K-28, K-31, K-32
and K-33 in `79fb08a..2096a41`; the continuation closes K-29 and K-30 together in `bb3f854` and K-34
in `fdc8b9c` with its entry-range regression. Entries 26, 42, 44 and 46 are rewritten in place; entries 50 to 55
record the other choices of this final wave. Later findings below high severity belong in the audit
report rather than another fix wave; the enclosing workflow runs the full gates on this wave's final HEAD.

After the audit report, the follow-up on the branch `test-cluster` closed two findings the report listed: FR-1 of
the final read with two wiring tests in `deea23c`, and K-35 in the commit named
`🐛 Audit K-35: refuse the CommonJS scope by name and pin the nearest package.json`. Entries 26, 44 and 54 are
rewritten in place for K-35; entry 56 records its remaining choice.

On 2026-11-19 the owner chose to remove the one-byte-per-escape decodings that FR-2 of the final read found
unreachable; the commit named `🐛 Review F-1: remove the Latin-1 decodings of the scrubber` did it. Entries 22, 27,
31, 42, 46, 50 and 51 are rewritten in place for FR-2; entry 57 records the decision.

1. J-20: the scrubber stays on the event loop. The fix stores the decoded-view offsets in typed arrays, which cuts
   the peak heap of the adversarial 2 MiB body from about 96 to 128 MiB to about 24 to 32 MiB, and adds no worker
   thread. The remaining stall of the single server process per call, bounded by ZTAB_HTTP_MAX_RESPONSE_BYTES and
   the per-secret rate buckets, is recorded as a residual risk in `docs/threat-model.md` for the owner to accept.
   - Alternative: scrub bodies above a threshold in a node:worker_threads worker, as the finding proposed.
   - Where: adapters/http/scrub.ts, docs/threat-model.md
2. J-6: an x-ratelimit-* name is kept only when it matches /^x-ratelimit-(?:limit|remaining|reset|used|resource|scope)(?:-[a-z0-9]+)*$/ and is at most 64 characters long. Every kept name, fixed names included, goes through scrubber.scrub; a name that changes is dropped and counted in scrubbed
   - Alternative: scrub only the x-ratelimit-* names, or choose another length cap
   - Where: adapters/http/egress-client.ts keptHeaders (J-6)
3. J-22: the decoded-string pass over literals in a JSON body that does not parse rewrites only the literals whose decoded string changed, using JSON.stringify of the scrubbed string. A literal that JSON.parse refuses is left as the text pass delivered it
   - Alternative: also re-serialise unchanged literals
   - Where: adapters/http/scrub.ts scrubBody (J-22)
4. J-8: smoke and the e2e/server tests check with exposedForms (listed forms in the raw text plus the entity-decoded and JSON-unescaped views), a superset of the listedForms-only check named in the J-8 fix. The CLI-output checks in smoke now cover all three planted values, not only the latest one
   - Alternative: listedForms substring check only
   - Where: scripts/smoke.ts, apps/server/src/http-request.test.ts, e2e/secret-calls.test.ts
5. J-9: in the J-9 property test, mapped, compatible, NAT64 and 6to4 addresses that wrap a public IPv4 are labelled allowed, following the existing address-policy table (::ffff:8.8.8.8, 64:ff9b::808:808, 2002:0808:0808::1 are allowed there). Wrapped private and documentation IPv4 are labelled blocked
   - Alternative: treat every wrapped form as blocked
   - Where: adapters/http/egress-client.test.ts, adapters/http/address-policy.test.ts
6. J-20: the J-20 bound on peak heap is a child process run under --max-old-space-size=64 (the fixed code needs 24 to 32 MiB, the original 96 to 128), so the test is deterministic, not timing-based. No /api/health responsiveness test was added because the ruling excludes the worker thread that would make it pass
   - Alternative: assert on heapUsed or wall time inside the vitest worker
   - Where: adapters/http/scrub.test.ts
7. J-9: moved the seeded randomSource generator from adapters/http/scrub.test.ts to e2e/random-source.ts, shared by the scrub and egress property tests (one implementation)
   - Alternative: copy it into egress-client.test.ts
   - Where: e2e/random-source.ts
8. J-12: an http URL on a host that has both an http and an https rule on the default ports is still proposed without a port, and the server picks https (a silent upgrade to TLS). The finding's rule only refuses when no rule has the URL scheme
   - Alternative: also refuse when the server would pick another scheme
   - Where: apps/cli/src/call-command.ts, adapters/http/operations/prepare-request.ts matchingRule
9. J-3: last use is set by a usageMarkedEgress decorator (core/server/provider-context.ts). The executor applies it with its own clock and the probe adapter with the composition clock, rather than inside auditedEgress. So the unwired-egress audit path of providerContextFor stays untouched and no caller has to pass a no-op
   - Alternative: a secretUse field on EgressAuditInput, threaded through every providerContextFor caller
   - Where: core/server/provider-context.ts, core/server/usecases/executor.ts, adapters/http/probe.ts
10. J-3: a send that rejects (bytes may have gone out) also sets last use, matching the audit, which records it as requestSent true. markUsed never moves last_used_at backwards (update ... where last_used_at is null or \< usedAt) and appends no audit event
   - Alternative: mark only a resolved call with requestSent true, and plain overwrite
   - Where: core/server/provider-context.ts usageMarkedEgress, adapters/db/secret-repository.ts markUsed
11. J-4: itemsThatWillFail is computed before the revoke transaction, from the new OperationRecordRepository.listPending(operationIds) (statuses proposed and approved). The ids are sorted. A revoke of an unknown secret now answers not_found in the use case before the repository is called
   - Alternative: compute inside the revoke transaction through the secret repository
   - Where: core/server/usecases/secrets.ts revokeSecret, adapters/db/repositories.ts listPending
12. J-15: the projects.ts providerContextFor calls, which have no egress, pass the project credential id as well, so an unwired-egress http.call event carries the same subject shape
   - Alternative: pass null there
   - Where: core/server/usecases/projects.ts
13. J-10: the structural test also rejects the hex forms 0x1bb and 0x50 and any bare 443 or 80 token in non-test sources outside core/domain/secret.ts
   - Alternative: decimal literals only
   - Where: core/domain/scheme-default-port.test.ts
14. J-11: E22 (core/server/usecases/keys.ts) and the core/contract/index.ts entry in E19 stay in the PRD. The G4 record lists them under a new section 'E-row files no story changed', each with the reason no change was needed.
   - Alternative: drop them from the E rows; the ruling only named E21 and E16
   - Where: docs/phase9-g4-record.md, tasks/prd-zero-trust-ai-bridge-v3.md §3.45
15. J-19: apps/server/src/notifier.ts is exempt only from the network-globals rules. It still gets the child_process and dgram import ban.
   - Alternative: exempt notifier.ts from both rules, as the finding's wording could be read
   - Where: eslint.config.js (SERVER_SIDE_FILES blocks)
16. J-19: besides no-restricted-globals, globalThis/global/self/window.fetch, .WebSocket, .EventSource and .XMLHttpRequest are banned through no-restricted-properties, so a member access cannot get around the globals rule.
   - Alternative: use only no-restricted-globals as the finding names it
   - Where: eslint.config.js
17. J-17: the J-17 note in docs/agents/README.md sits in the 'Secret calls' section and names the owner grant `path~=/api/v1/.+` on api.todoist.com, because that guide never shows the grant itself.
   - Alternative: put the note only in README.md
   - Where: docs/agents/README.md 'Secret calls'
18. J-11: the G4 record now also lists the shared files the Phase 10 audit fixes touched (apps/cli/src/output.ts, apps/cli/src/project-render.ts, e2e/random-source.ts, e2e/scrub-oracle.ts, e2e/g4-record.test.ts, e2e/secret-docs.test.ts), so M25 holds for the branch as it is now.
   - Alternative: keep the record at the Phase 9 head only
   - Where: docs/phase9-g4-record.md
19. gates: treated the run-1 timeouts as environmental and reran the gates without a code change. The failing tests were repositories 'persists execution, interruption and undo...', composition 'refuses to boot with notifications on...', http-request 'warns at issuance about the pairs...' and two live-kit tests. Reasons: none of these tests was edited by the audit; sar shows the host thrashing from 09:40 to 10:10 (about 200 MB free, 91% system CPU, swap 100% used); each of the three unit tests ran about 1756 s, which is roughly a 29-minute stall plus its normal 3-7 s; the three files pass 93/93 in 130 s when run alone.
   - Alternative: raise the timeouts of those tests
   - Where: apps/server/src/composition.test.ts, apps/server/src/http-request.test.ts, adapters/db/repository-suite.ts, e2e/live-kit.test.ts
20. gates: fixed the two run-2 repository timeouts at the root, by giving the four audit-added DB tests the 60_000 timeout every other DB test in that suite carries, instead of rerunning again.
   - Alternative: count them as host noise and rerun
   - Where: adapters/db/repository-suite.ts
21. gates: did not change apps/server/src/restore.test.ts and reran the wrapper once more after its timeout. The file was not touched by the audit. Its tests carry their own 20_000 limit. The round-trip test took 20.3 s in the full suite but 4.9 s alone, and about 8.5 s in the earlier green runs of the story gates, so the slowdown comes from host memory pressure, not the audit. The final run was green.
   - Alternative: raise the restore tests' 20_000 timeouts
   - Where: apps/server/src/restore.test.ts
22. K-1, K-9, K-10, K-24, FR-2: the text pass searches, for every media type, every view one or two decodings deep from one list of four decodings (JSON escape, percent, form, entity), whatever the value set. Each alone and every ordered pair, the same decoding twice included, are built by one loop. A second view is skipped when the first decoding replaced nothing or the second decoding's trigger is absent. Three or more layers stay residual 3 of the threat model. The J-22 pass over the literals of a JSON body that does not parse stays, which gives those literals the depth of the strings of a parsed body
   - Alternative: a second layer over the JSON-unescaped view only (K-1, `7e974c5`), replaced by `ed8f77d`; the list grew two one-byte-per-escape readings for a value condition in `3c4ace8` (K-22), widened by `6d5aa2f` (K-24), and FR-2 removed them again (entry 57)
   - Where: adapters/http/scrub.ts DECODINGS, triggeredDecodings and matchingSpans (K-9, K-10, `ed8f77d`; FR-2, entry 57)
23. K-4: the string literals of a JSON body that does not parse are found in one forward scan. A final literal that never closes is decoded as if it closed at the end of the body, without a trailing lone backslash, and its replacement stays unterminated. The regression budget is 5 s per 2 MiB shape, because the host is shared (measured 0.35 to 0.47 s; the regular expression it replaces needed about 46 minutes)
   - Alternative: a 2 s budget, or closing the replaced literal
   - Where: adapters/http/scrub.ts stringLiterals, adapters/http/scrub.test.ts (K-4, `36149eb`)
24. K-5: the socket transport passes response header names in the case they were received. The egress client lowercases them where it reads them and scrubs every received spelling of a kept name. A kept x-ratelimit-* header whose lowercased name holds a lowercased value is dropped and counted once (Scrubber.holdsFoldedValue)
   - Alternative: scrub inside the socket transport before lowercasing
   - Where: adapters/http/egress-client.ts, adapters/http/scrub.ts (K-5, `f7cece1`)
25. K-6: usageMarkedEgress swallows a rejected last-use write, so the sent call, or the original send error, passes through unchanged and is audited as it happened. Nothing is logged, because core/server has no logger port
   - Alternative: report the failed write through the audit sink
   - Where: core/server/provider-context.ts (K-6, `15f3204`)
26. K-7, K-14, K-21, K-25, K-27, K-29, K-30, K-35: on the server side (core/server, adapters and apps/server, outside adapters/google/**/*.ts and **/*.test.ts) ESLint refuses .jsx, .cjs, .cts, .mjs and .mts files as a whole; admitted .ts, .tsx and .js ES modules keep the allow-lists. A tree test forbids a package.json in every directory between the repository root and a server-side file, so the nearest package.json of every server-side file is the root's, whose type must be module, and requires every other file to carry the rules or be on the closed data-file list. A Node builtin may be imported statically or by import() of a string literal only when it is crypto, fs, fs/promises, path, readline, url or zlib, or a socket module; ESLint refuses a socket module outside the egress adapter as a static import only, while an import() of one is refused by dependency-cruiser (egress-client-only) alone, and child_process and dgram keep their own refusal. process may appear only as the object of a non-computed member out of argv, env, exit, getuid, kill, once, pid, stderr, stdin and stdout. Every reference to globalThis, global, self and window, and to the CommonJS scope objects module and exports, is refused by scope-aware no-restricted-globals; properties and strings named self or module and local bindings named module or exports stay legal. Nonliteral import(), require, createRequire, getBuiltinModule, eval, implied eval and new Function stay refused. The egress client and owner webhook have these restrictions; the webhook retains its separate network-global exemption. dependency-cruiser confines non-test imports from every server-side directory, Google adapters included, to resolved non-test server-side/domain/contract files, node_modules or Node builtins; unresolved targets are errors. The sole named exception is apps/server/src/version.ts reading root package.json as version data. ESLint boundaries/no-unknown also refuses unknown targets outside Google adapters and tests. These rules are a review tripwire, not a sandbox: objects reached from admitted values (process.stdout.constructor), third-party packages and code built at run time remain outside them
   - Alternative: string-literal selectors (7936ab0), loader deny-lists (a62c512), builtin/process allow-lists without a global-object ban (7f94e95), then the ed7144e/f0e9315 rules without a resolved-target boundary, jsx refusal or nested-package inventory; bb3f854 replaces that choice with a package.json inventory of the three server-side directories alone, which left core/ and apps/ unread and module in scope; K-35 replaces that last choice (entry 56)
   - Where: .dependency-cruiser.cjs server-side-stays-inside, server-side-resolves and exact knownViolations edge; eslint.config.js; adapters/http/egress-boundary.test.ts; docs/threat-model.md A3 (K-29, K-30, `bb3f854`; K-35, entry 56)

27. K-9, K-10, K-22, K-24, FR-2: percent and form decoding read a well-formed UTF-8 run as UTF-8, and any other escape one byte per character, so a run that is not well-formed keeps one character per byte. No value set adds a reading: secret values are printable ASCII, and an ASCII value matches the one-byte reading of a UTF-8-shaped run only where it matches the UTF-8 reading, because both readings leave the ASCII characters around the run alike
   - Alternative: every escape one byte per character before `ed8f77d`, then UTF-8 alone (`ed8f77d`); then a percent and a form decoding reading every escape as one byte, added when the value's own Latin-1 bytes held a well-formed multi-byte UTF-8 sequence (K-22, `3c4ace8`), widened by `6d5aa2f` (K-24) to any value whose code points were all at most U+00FF with at least one from U+0080 to U+00FF, and kept by differsWhen to texts with a UTF-8-shaped run; the commit named `🐛 Review F-1: remove the Latin-1 decodings of the scrubber` removed them (FR-2, entry 57)
   - Where: adapters/http/scrub.ts percentDecoded and DECODINGS; docs/threat-model.md scrubbing control (FR-2, entry 57)
28. K-9, K-10: a decoded view is a plain string; the two offset tables that map a match back to the source are built only for a view that holds a match, and the searches use exec loops instead of matchAll, which clones the expression per call. A text with none of the four trigger characters costs one search
   - Alternative: build the offset tables for every view, as before; with sixteen second views that took about 10.8 s for a 2 MiB JSON body of short literals holding every trigger
   - Where: adapters/http/scrub.ts decodedText, sourceOffsets and decodedSpans (K-9, K-10, `ed8f77d`)
29. K-9, K-10: the generated proof table uses three values (ASCII specials with é, a Cyrillic sentence with specials, and the padded base64 form of key_a>t07aipw3?dl, which holds '+', '/' and '='), eleven encoders and nine delivered media types (text/plain, text/html, text/xml, text/javascript, application/json, application/problem+json, application/xml, application/atom+xml, application/x-www-form-urlencoded), each row delivered as 'start <encoded> end'; 394 rows per type. Its named-entity encoder names only the ASCII characters the scrubber's table knows; a non-ASCII named reference such as &eacute; is not decoded and stays residual
   - Alternative: add the HTML5 named references of non-ASCII characters to the scrubber
   - Where: adapters/http/scrub.test.ts 'scrubbing every one or two layers of encoding' (K-9, K-10, `ed8f77d`)
30. K-10: the test 'scrubs the literals of an unparseable JSON body as deep as the strings of a parsed one' now asserts that a doubly JSON-escaped value is scrubbed as bare text; its three-layer string (JSON escape, JSON escape, percent) stays only to show that a parsed body and the literals of an unparsed one reach the same depth
   - Alternative: keep asserting a count of 0 for the three-layer string as a pin of residual 3
   - Where: adapters/http/scrub.test.ts (K-10, `ed8f77d`)
31. K-16, K-26, FR-2: the six original 2 MiB shapes keep their budgets (short literals parsed 500 ms and unparsed 850 ms, literals holding the four decodings 5 s parsed and unparsed, every decoding at both layers as text 2 s and with the value 4.5 s). The test also holds the shapes and budgets of entry 42. Growth from 1 MiB to 2 MiB (less than 2.3 times in the K-26 wave's measurements) is measured and reported, not asserted
   - Alternative: the six-shape test alone (K-16, `a41333d`, `9cdbcf3`); `2f84ea4` (K-26) also ran those six with a Latin-1 value, which FR-2 removed (entry 57); or assert the growth ratio, which is noisier than an absolute budget on a shared host
   - Where: adapters/http/scrub.test.ts, docs/threat-model.md residual 10 (K-26, `2f84ea4`)
32. K-11, K-20: each round of the canonical form folds the name (NFKC, toUpperCase, toLowerCase, NFKC) and then percent-decodes it, and the name is canonical when a round changes it neither way, because a decoded escape can yield an upper-case or full-width letter and a character such as U+0131 or U+00DF reaches ASCII only through its upper-case image; after eight rounds a name that still changes collides with every placement. A percent run is decoded as UTF-8, invalid bytes becoming replacement characters
   - Alternative: one NFKC and lower-case pass before decoding, as ruling N orders it, which leaves %41PI_KEY as Api_key; unbounded rounds, which cost quadratic time on a long nested name; NFKC and lower case after every round without the upper-case step, the K-11 choice (`70bde1a`), which left ı, 𝚤, ß and ẞ beside i and ss prepared; `2b96c66` (K-20) added the upper-case step
   - Where: adapters/http/placement.ts foldedName and canonicalName (K-11, `70bde1a`; K-20, `2b96c66`)
33. K-11: reduction (a) is every prefix that ends at '[', ']' or '.', not only the first non-empty segment, because the two reductions of the ruling leave api.key[0], api.key[x] and api.key.x (and the same for access_token) prepared, which the proof table requires refused. The agent name is walked only as far as the longest reduction of the placement name, so a long key costs linear time
   - Alternative: the first non-empty segment only, as the ruling words it
   - Where: adapters/http/placement.ts segmentReductions (K-11, `70bde1a`)
34. K-11: look-alike names (apikey, api-key, apiKey beside api_key, api.key[0], [api_key]) are refused on purpose; the agent guide says so and the existing rows that accepted apikey now expect placement_collision
   - Alternative: imitate each host parser exactly, which K-3 tried and which missed names a parser reads differently
   - Where: docs/agents/README.md, adapters/http/operations/prepare-request.test.ts, adapters/http/egress-client.test.ts (K-11, `70bde1a`)
35. K-11: prepareRequest runs the name collision check before the json_body body checks, and the egress client now also refuses a query pair that collides with the first segment of a json_body path, so both refuse the same inputs
   - Alternative: keep the body checks first in prepareRequest and the json_body query check out of the adapter
   - Where: adapters/http/placement.ts placementNameCollision, adapters/http/operations/prepare-request.ts, adapters/http/egress-client.ts (K-11, `70bde1a`)
36. K-13: the whole agent Content-Type rule (it needs a body and must fit the body kind) moved to placement.ts agentContentTypeRefusal, which prepareRequest and the egress client both call; the adapter applies it before the collision checks, so a text/plain body under an agent text/json header beside a query placement is refused there as content_type_mismatch, as in prepareRequest, instead of body_not_allowed
   - Alternative: move only contentTypeFits and keep the missing-body check in prepareRequest
   - Where: adapters/http/placement.ts, adapters/http/operations/prepare-request.ts, adapters/http/egress-client.ts buildRequest (K-13, `84e766b`)
37. K-15: one helper, restrictedSyntax, builds every no-restricted-syntax entry from the assertion ban plus the block's own selectors (Drive, process and loader, web network); the apps/web block moved after the block for all TypeScript files so it is no longer overridden, and adapters/google/drive-client.ts keeps the assertion ban alone. The restored ban reported six assertions, replaced by a headerPair helper (egress-client.ts), a typed empty query (call-input.test.ts) and a Proxy-backed actor (registry.test.ts)
   - Alternative: list the shared selectors by hand in each block
   - Where: eslint.config.js, adapters/http/egress-boundary.test.ts (K-15, `73d07bb`)
38. K-17: verified by reading the file against the code at `344ddec`: US-067 choice 13 names e2e/scrub-oracle.ts, US-068 choice 10 records the advisory flag, and US-068 choice 6 and entries 22 to 26 record K-1 to K-7; nothing needed a change
   - Alternative: rewrite the entries again in this wave
   - Where: docs/secret-pools-decisions.md (K-17, `344ddec`)
39. K-18: an agent Content-Type header passes only when its whole value, compared case-insensitively, is on an allow-list: application/json or application/<subtype>+json (subtype of 1 to 64 letters, digits or !#$&^_.-, not starting with x-www-form-urlencoded) for a json body, application/x-www-form-urlencoded for a form body, each with at most one parameter, charset=utf-8, after one ';' with blanks or tabs around it; for a text body the rule is unchanged (the body's own content type, compared case-insensitively). Everything else, a quoted charset value, a trailing ';' and a leading blank included, is content_type_mismatch, in agentContentTypeRefusal, which prepareRequest and the egress client both call
   - Alternative: the RFC 6838 name characters with no comma, which leaves the prefix reading of a form type open; or a list of what to refuse
   - Where: adapters/http/placement.ts AGENT_JSON_CONTENT_TYPE, AGENT_FORM_CONTENT_TYPE, docs/threat-model.md SR-38 (K-18, `a547b74`)
40. K-19: a prefix or a whole name with no letter or digit reduces to the empty string and stays in the set on both sides, so the rule is reflexive. The accepted cost: beside a placement name made only of symbols (`_`, `-`, `~`, `.`, `__`, a json_body key `$` or `@`), every agent name made only of symbols, every name that starts with a symbol-only segment ending at '[', ']' or '.' (`[x]`, `.x`, `_[x]`, `-.a`, `[api_key]`) and every name whose part before its first control character is symbols alone (`\u0000abc`) is refused as placement_collision; a name with a letter or digit before its first separator (`api`, `x[api_key]`, `a_`) still travels. The schema keeps admitting such names
   - Alternative: narrow the query and json_body key schemas to names with a letter or digit, which changes what an owner may configure
   - Where: adapters/http/placement.ts segmentReductions, docs/threat-model.md SR-38, docs/agents/README.md (K-19, `2b96c66`)
41. K-19, K-20: the generated name table also rewrites `ss` into `ß` and every `i` into a dotless i, and its generator drops a pair whose first rewrite already left an empty name (removing the underscore of `_` or `__`), as well as a row whose final name is empty, and a placement name that the schema refuses for the shape (`$` and `@` as a query placement); every shape asserts its row count (3370 for the three query shapes, 4130 for the two json_body shapes). The reflexivity table runs every one- and two-character name of the query alphabet and every printable ASCII character and € in every shape whose schema admits it, two-character names in the json_body shapes included (22170 rows)
   - Alternative: hand-pick the dropped rows, or run the two-character names in the query shapes only
   - Where: adapters/http/placement.test.ts (K-19, K-20, `2b96c66`)
42. K-22, K-26, K-31, K-32, FR-2: after incremental span merging, separate child processes measured the 12 cells of layout (text, parsed literals, unparsed literals) times value (absent, held once) at 1 MiB and 2 MiB. The maximum is unparsed literals holding a value, 2439.527 ms at 2 MiB and 1211.058 ms at 1 MiB, and the highest resident figure of the cells was 385.734 MiB. The timing test adds only that worst cell at both sizes, budgets 3700/7400 ms, beside the fixed budgets of the other rows: the six shapes of entry 31, a text without triggers 35 ms, every decoding once as text 1700 ms, `\u`-escaped values beside a number past double range 450 ms and the three unclosed literal shapes 450 ms each. The 64 MiB old-space child includes every decoding once and at both layers as text with one value, and the value repeated 80658 times behind a head that triggers every decoding at both layers. The heap test is not a resident-memory ceiling and none of these shapes bounds every possible body
   - Alternative: the K-22 ASCII-only figures (3c4ace8), then the K-26 eighteen-shape list reporting 4517 ms as worst (2f84ea4) and retained spans for every view; 745f8aa replaces the retained-span strategy and 81d8ce9 replaces that incomplete product and its worst figure. Until FR-2 the product also crossed a six-decoding set (24 cells, maximum 6878.285 ms at 2 MiB, budgets 10300/20700 ms), differsWhen kept the extra views to a UTF-8-shaped run under a same-child Latin-1/ASCII ratio cap of 1.5, and the heap row repeated a Latin-1 value 123359 times (506.621 MiB resident); FR-2 removed them (entry 57)
   - Where: adapters/http/scrub.ts matchingSpans and mergedSpans; adapters/http/scrub.test.ts cost and heap tests; docs/threat-model.md residual 10 (K-31, `745f8aa`; K-32, `81d8ce9`; FR-2, entry 57)

43. K-21: the builtin allow-list holds only what the server side imported at `accefa0` (stream, used by an adapter under adapters/google alone, is not on it), and adapters/google and tests keep their exemption from the module, loader and process rules, as they had it. A refused builtin is also refused as import() of a string literal. The process rule refuses the identifier process everywhere it is not the object of a non-computed member, which also refuses an object key, a parameter or a local binding named process and `typeof process`
   - Alternative: the judge's list with stream, or apply the allow-list to adapters/google too
   - Where: eslint.config.js SERVER_SIDE_BUILTINS, SERVER_SIDE_PROCESS_MEMBERS (K-21, `7f94e95`)
44. K-21, K-25, K-30: SERVER_SIDE_FILES and the base files glob cover ts, tsx, mts, cts, js, jsx, mjs and cjs in core/server, adapters and apps/server. A Program selector refuses jsx, cjs, cts, mjs and mts as whole files; type-dependent rules are off for those refused server-side extensions so lint reports rather than throws. The tree test forbids a package.json in every directory between the repository root and a server-side file and requires the root package.json to have type module, and no-restricted-globals refuses module and exports by name, preserving the ES-module scope of admitted ts, tsx and js. The computed-configuration table has 40 rows, with the extra Program selector on refused extensions; 30 CommonJS-form rows cover five directories and 24 full-configuration rows exercise all eight extensions in three server-side roots in a temporary mirror, while real-directory listings stay unchanged
   - Alternative: identical computed options for every extension (7f94e95), then ed7144e's seven-extension coverage and 35/21 computed/full-configuration rows, which omitted jsx and did not forbid nested package.json; bb3f854 replaces that coverage choice, and K-35 extends its package.json inventory from the three server-side directories to their ancestors and the root (entry 56)
   - Where: eslint.config.js SERVER_SIDE_FILES, REFUSED_SERVER_MODULE_FILES and SERVER_MODULE_REFUSAL; adapters/http/egress-boundary.test.ts tree and extension tests (K-30, `bb3f854`; temporary-mirror isolation, K-33, `2096a41`; ancestor package.json and CommonJS scope rows, K-35)

45. K-23: the scrubbing control paragraph names the decimal and hexadecimal character references and the named references of ASCII characters, and residual 3 says that a named reference of a non-ASCII character (&auml;) is not decoded; the scrubber is unchanged, because PRD §3.33 row 9 lists the predefined entities only. A scrub test pins count 0 for p&auml;sswort_0123456789 and 1 for its &#228; form, and e2e/secret-docs.test.ts checks both sentences
   - Alternative: add the HTML5 named reference table to the scrubber
   - Where: docs/threat-model.md, adapters/http/scrub.test.ts, e2e/secret-docs.test.ts (K-23, `4c2d721`)
46. K-24, K-28, FR-2: no Latin-1 edge or UTF-8 grammar table remains, because the one-byte-per-escape readings they proved are gone. Their place is taken by two tests: every value kind and placement refuses each character from U+0080 to U+00FF as value_not_encodable (1152 rows, so a later loosening of the value rule fails a test that names this decision), and the scrubber builds its views from exactly four decodings, for any value set
   - Alternative: the Latin-1 edge table of 495728 rows (K-24, 6d5aa2f, 3d12c41) and twelve UTF-8 grammar tests of 1019136 rows (K-28, a68cca5), removed with FR-2 (entry 57)
   - Where: adapters/http/scrub.test.ts 'the ASCII premise of the four decodings' (FR-2, entry 57)

47. K-25: one restrictedGlobals helper composes every no-restricted-globals entry. The loader/process block gets the four global-object restrictions; the later network block gets both those and the network globals, so flat-config replacement drops neither list. The web block uses the same helper. The generated proof runs 69 process/global rows in the core, egress adapter, app and owner webhook, and keeps a property named self, the string self and a locally bound globalThis legal
   - Alternative: add more selectors for reflective access spellings or repeat independent no-restricted-globals options in overlapping blocks
   - Where: eslint.config.js restrictedGlobals; adapters/http/egress-boundary.test.ts (K-25, `ed7144e`; webhook and exemption rows, `f0e9315`)
48. K-27: A3 names adapters/google/**/*.ts and tests as exempt in the allow-list clause itself, includes the egress adapter and the owner webhook, and retains the webhook's separate network-global exemption. Tests read that clause and pin the existing exemption with every builtin in both spellings and every generated process/global row under the computed configuration of adapters/google/oauth.ts and a *.test.ts path; the configuration is unchanged for this finding
   - Alternative: apply the allow-lists to Google adapters too (already rejected in entry 43), or leave their scope implicit in the preceding child_process sentence
   - Where: docs/threat-model.md A3; e2e/secret-docs.test.ts; adapters/http/egress-boundary.test.ts (K-27, `f0e9315`)
49. Gate repair of the cycle-3 delta: the scrubber cost tests in adapters/http/scrub.test.ts start their child processes with an async spawn instead of spawnSync. The vitest runner does not yield to macrotasks between tests, so the file's 37 s, 7.5 s and 16 s synchronous stretches kept the worker's event loop blocked for 63 s on a loaded host, past vitest's 60 s RPC timeout, which surfaced as the unhandled `Timeout calling "onTaskUpdate"` error. No test timeout, budget or row count changed.
   - Alternative: raise the vitest RPC or test timeouts, or split the cost tests into a separate file, each of which leaves the worker blocked for the length of the child run
   - Where: adapters/http/scrub.test.ts runNode
50. K-31: keep one running merged source-span list and merge each searched view immediately in sorted source order, preserving the replacement count while retained spans follow matches rather than views times matches; the 64 MiB heap regression includes 80658 repeated replacements of the value
   - Alternative: collect and sort every view's spans together, which aborted the repeated-value child with heap out of memory; until FR-2 the repeated row used a Latin-1 value, 123359 replacements (entry 57)
   - Where: adapters/http/scrub.ts matchingSpans and mergedSpans; adapters/http/scrub.test.ts heap rows (K-31, `745f8aa`)
51. K-32, FR-2: measure the full layout/value/size product once in separate children, but add recurring budget rows only for the measured worst cell at each size; residual 10 and entry 42 use the product maximum, not the old absent-value literal shape
   - Alternative: run every product cell on every test invocation, lengthening the suite, or keep the incomplete 4517 ms worst figure; until FR-2 the product also crossed the decoding set and held worstSix rows (entry 57)
   - Where: adapters/http/scrub.test.ts worstFour budget rows; docs/threat-model.md residual 10; e2e/secret-docs.test.ts (K-32, `81d8ce9`; FR-2, entry 57)
52. K-33: full-configuration lint plants live in an os.tmpdir mirror containing copies of the lint config, local plugin and tsconfig and a link to node_modules; ESLint uses the mirror cwd and the test asserts identical real-directory listings while plants exist. The standalone parser assertion also sets tsconfigRootDir explicitly after mirror configs have loaded
   - Alternative: plant then remove files in the real server-side directories, racing concurrent walkers; or rely on an inferred parser root after loading multiple configs
   - Where: adapters/http/egress-boundary.test.ts createLintMirror and full-configuration listing assertion (K-33, `2096a41`; standalone parser-root pin, `bb3f854`)
53. K-29: use boundaries/no-unknown on the existing server-side non-Google/non-test lint block rather than adding e2e elements and broadening test layer permissions. Resolve package exports as Node does. The dependency-cruiser exception is exactly the named server-side-stays-inside edge from apps/server/src/version.ts to package.json, with the reason in that rule's comment field; ESLint ignores only that root data target for that source file. No other unresolved or out-of-bound edge is exempt
   - Alternative: turn off unknown-target checking for the entire version module, exempt package.json for every importer, or admit test/e2e/script modules from production
   - Where: .dependency-cruiser.cjs enhancedResolveOptions and knownViolations; eslint.config.js boundaries/no-unknown and version-file settings; 140 generated import rows plus exact-exception and unresolved controls (K-29, `bb3f854`)
54. K-30: the tree inventory permits only adapters/CLAUDE.md and its adapters/AGENTS.md link as existing data files, not an open-ended extension allow-list. A package.json in every directory between the repository root and a server-side file is refused, even beside an otherwise admitted js file, and the root package.json must have type module; unknown files require an explicit future classification. JSX receives a whole-file refusal instead of new runtime privileges
   - Alternative: allow arbitrary Markdown/data extensions or package metadata, or admit jsx as another server-side module format
   - Where: adapters/http/egress-boundary.test.ts serverTreeViolations and planted nested-package rows; eslint.config.js jsx coverage (K-30, `bb3f854`); ancestor and root package.json rows (K-35)
55. K-34: the opening records every audit wave, extends cycle 3 through its asynchronous-child repair and names this final wave through its end-of-wave choices commit; a regression checks contiguous entries and that the final entry lies in the last opening range. The final range uses HEAD with the exact endpoint commit subject, avoiding a self-referential commit hash in the commit that records it
   - Alternative: stop the opening at entries 46 to 48 and 3d12c41, or omit the final choices commit from the range
   - Where: docs/secret-pools-decisions.md Phase 10 opening; e2e/secret-docs.test.ts entry-range regression (K-34, `fdc8b9c`)
56. K-35: the CommonJS scope is closed at both ends rather than by two more walked paths. module and exports join the global-object names in both server-side no-restricted-globals lists through restrictedGlobals, so the scope is refused by name whatever makes a file CommonJS; the rule is scope-aware, so a local binding or a property named module stays legal, and no server-side file needed an exemption. The tree property is now that the nearest package.json of every server-side file is the repository root's and its type is module: serverTreeViolations also reads every directory between the root and the three server-side roots and parses the root package.json, and the lint mirror copies package.json. 10 generated tree rows (the eight directories on the chain to a file in each root, then a commonjs and an untyped root package.json) and 36 full-configuration rows (module and exports in six access forms, bare, member, computed member, Reflect.get argument, alias and destructuring, in a core, an adapter and the owner webhook file) with local-binding and property controls assert their counts; the core, apps and root rows and every scope row failed before the fix
   - Alternative: add core/package.json and apps/package.json to the walk alone, which leaves the module name in scope wherever another file kind turns a file into CommonJS; refuse every member named module
   - Where: eslint.config.js COMMONJS_SCOPE_RESTRICTIONS; adapters/http/egress-boundary.test.ts serverTreeViolations, ancestor package.json and CommonJS scope rows; docs/threat-model.md A3; e2e/secret-docs.test.ts (K-35)
57. FR-2: the owner chose on 2026-11-19 to remove the two one-byte-per-escape (Latin-1) decodings of the scrubber, because secret values are printable ASCII by rule (core/domain/secret.ts checkSecretMaterial and checkBasicUsername, called on every write path), so no stored value could switch them on. LATIN1_DECODINGS, needsLatin1Reading, the value-dependent choice of decodingsFor and differsWhen are gone; the four decodings, the generated one- and two-layer proof table and the four-decoding budgets are unchanged. The Latin-1 edge and UTF-8 grammar tables, the six-decoding timing and heap rows and the Latin-1/ASCII ratio precondition went with them. The timing rows that ran on the Latin-1 value set without reaching its extra views (no triggers, every decoding once, `\u`-escaped values beside a number past double range, the three unclosed literal shapes) run on the ASCII value set under the same budgets, and the heap row of repeated replacements repeats the ASCII value behind a head that triggers every decoding at both layers, so K-31's many-matches regression stays. Two tests pin the premise (entry 46). Done in the commit named `🐛 Review F-1: remove the Latin-1 decodings of the scrubber`
   - Alternative: keep the decodings as a guard against a later loosening of the value rule, pinned by a test that no admitted value takes the six-decoding list (option b of section 4.14 of the audit report)
   - Where: adapters/http/scrub.ts, adapters/http/scrub.test.ts, e2e/secret-docs.test.ts, docs/threat-model.md scrubbing control and residual 10, docs/audits/secret-pools-audit.md sections 4.13 and 4.14 (FR-2)
