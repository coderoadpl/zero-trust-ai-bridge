# Secret pools audit (Phase 10)

Audited tree: branch `secret-pools` at `3321f2b` (the end of Phase 9, US-063 to US-072).
Remediation and its delta review: `3321f2b..506f50a`, 65 commits, 64 files changed. The
commits after `506f50a` change documents only; one of them, `0717410`, corrected threat model
A3 (section 1, closure). After the audit, the branch `test-cluster` fixed FR-1 in `deea23c` and
K-35 in `8d6cfe6`, with tests (sections 4.12 and 9).
Normative source: `tasks/prd-zero-trust-ai-bridge-v3.md` (§3.28 to §3.45, §5, FR-77 to FR-90,
SR-36 to SR-43, M20 to M25). Layer rules and gates: `CLAUDE.md`. No real secret and no real
third-party host was used: every behaviour was proven against the fake egress, a local TLS
stub, injected resolvers and the scrubber oracle (`e2e/scrub-oracle.ts`).

## 1. Scope and method

**Scope** is PRD v3 §5: value disclosure paths (reflection, error paths, logs, previews,
discovery, CLI output), SSRF and rebinding, URL construction and path normalisation,
redirect handling, placement collisions, the agent-header allowlist, response charsets and
encodings, TLS settings, credential-minting endpoints reachable through the worked
examples' grants (§3.28 residual 2), the X2 relaxation and its re-checks, custody mixing,
backup and restore resurrection, and scrubber completeness, plus the 21 mutation probes of
§5 (section 5).

**Part 1, find and judge (at `3321f2b`).** Four auditor roles, each independent of the
implementing agent and each in its own scratch copy of the tree:

- **Correctness**: the data model, audit shapes, the advisory path, dry runs, the usage
  route, rate buckets on both drivers, the G4 record against the E rows of §3.45.
- **Security**: the §5 focus list, with a re-parse fuzz and scrubber timing probes.
- **Security, second voice**: the same list from another model family (see below).
- **Test quality and mutation probes**: the 21 listed probes as 35 mutants and 42 further
  mutants of the audit's own, one at a time in a mutation worktree, each reverted before
  the next (recorded in the offline audit mutation table).

An arbiter merged duplicates, set the final severity and gave every finding a disposition:
accept, reject with a reason, or needs owner. Part 1 produced 34 raw items; the arbiter
judged 32 (28 auditor findings, 4 surviving mutants) into 21 accepted entries, J-1 to J-21,
and 3 rejections.

**The second model family.** The gpt-6-astra security unit of part 1 stopped early: the
fetch of the Todoist API documentation it needed was refused by the fetch service, and it
returned a partial result of three findings. Its role was redone on claude-opus-5-5 (the
"security second voice" of part 1). To keep both families in the audit, part 1b ran
gpt-6-astra again at the same commit, this time to completion: it reported G-1 to G-5,
which cover the three findings of the partial result, and the arbiter reproduced and judged
all five into J-22 to J-25 and one rejection.

**Remediation (part 2a, `3321f2b..32ae043`).** Five fix groups (request side, response side,
leak proofs and scrubber cost, server/repository/CLI, boundaries and documents), one commit
per finding, each with a regression test seen failing before the fix. The orchestrator added
one document item, DOC-1 (bring the threat model, README and agent guide in line with the
fixes). J-21 (stale decisions entries) was closed by the orchestrator in `344ddec`, together
with K-8 and K-17.

**Delta review (part 2b and four cycles, `32ae043..506f50a`).** The remediation was reviewed
as a delta of its own: a delta check (did each fix close its finding, and does its test fail
with the fix taken out), a security review of the delta, and the arbiter. Two rounds produced
K-1 to K-8 (fixed in `32ae043..7936ab0`) and K-9 to K-17. Because fixes of single inputs kept
revealing the next variant, the orchestrator then gave each fix wave rulings that close a
class of inputs, each with a generated proof table, and the decisions file
(`docs/secret-pools-decisions.md`, "Phase 10 audit") records the resulting choices:

| ruling | class it closes | findings |
|---|---|---|
| S, amended by P, P2 and E | the scrubber searches every view one or two decodings deep from one list, the one-byte-per-escape readings included, under every media type | K-9, K-10, K-12, K-16, K-22, K-24, K-28 |
| N, amended by N2 | one canonical, reflexive rule decides whether a host could read an agent name as a placement name | K-11, K-19, K-20 |
| C | an agent `Content-Type` passes only from an allow-list of whole values for the body kind | K-18 |
| L, amended by L2 and L3, then B | the server-side lint boundary refuses by allow-list, at the global object and the module system, and resolves every import | K-14, K-15, K-21, K-25, K-27, K-29, K-30 |
| T, then W and M | residual 10 is measured over the full product of hostile shapes and its worst cells are held by budgets; spans merge as each view is searched | K-26, K-31, K-32 |
| H | full-configuration lint plants live in a temporary mirror, not in the real tree | K-33 |
| D, D2, D3, D4 | the decisions file is kept current by each fix wave | K-17, K-23, K-34 |

Cycle 1 closed K-9 to K-17 and found K-18 to K-23; cycle 2 closed those and found K-24 to
K-27; cycle 3 (only low findings) closed those and found K-28 to K-34; the last fix wave closed
K-28 to K-34, and a verify-only check of that wave found K-35 and K-36: K-36 became not
applicable when FR-2 removed the six-decoding path (section 4.13), and K-35 was fixed after the
audit (section 4.12). The ruling of the last wave sends every later finding below high to this report.

**Where one model family stood in for another.** In both rounds of part 2b the gpt-6-astra
security delta was refused by the provider and was redone on claude-opus-5-5. In cycle 1
gpt-6-astra was not allowed for the key and claude-opus-5-5 stood in as the cross-family
check; in cycle 2 gpt-6.1-sol was the cross-family check; in cycle 3 the gpt-6.1-sol check
returned no result and claude-opus-5-5 stood in; the verify-only check of the last wave had
a delta check and the arbiter only. The findings of every stand-in unit were judged by the
arbiter like any other (section 4.11).

**Closure (part 2c, at `506f50a`).** The mutation probes were re-run against the final head
(recorded in the offline closure mutation table, every probe
result checked by the orchestrator against the mutation helper's log); no mutant survived,
so no test was added (section 5.1 states what the probe 13 mutants did not cover). This
report was written in `6f9bbc5`. Commit `0717410` then corrected threat model A3, after the
delta review had ended, so no delta cycle reviewed that change: ESLint refuses a socket module
outside the egress adapter only as a static import, and an `import()` of one is refused by
dependency-cruiser (`egress-client-only`) alone; decision 26 of `docs/secret-pools-decisions.md`
now says the same. The final gates ran on `0717410` (section 7), and an independent final
read of the branch followed (section 9).

| part | run | at | units, as served | status |
|---|---|---|---|---|
| 1: find and judge | wf_939a7231-5b3 | `3321f2b` | correctness, security, security second voice (gpt-6-astra redone), test quality and mutation probes: claude-opus-5-5; judge: claude-fable-5-2 | audited |
| 1b: cross-family security auditor and its ruling | wf_8047f0a1-351 | `3321f2b` | security: gpt-6-astra; judge: claude-fable-5-2 | audited |
| 2a: remediation in five groups and the gates | wf_3ec8de2a-562 | `3321f2b..32ae043` | five fix groups and the full gates: claude-opus-5-5 | fixed, gates green |
| 2b: review of the remediation delta, two rounds | wf_af08fe40-556 | `32ae043..7936ab0` | delta check rounds 1 and 2, security delta rounds 1 and 2 (gpt-6-astra redone), fix wave: claude-opus-5-5; judge rounds 1 and 2: claude-fable-5-2 | open after two rounds |
| delta cycle 1 | wf_041b4db9-7d3 (fix wave), wf_605531ed-98a (gates, review, ruling) | `7936ab0..accefa0` | fix wave: launched on claude-opus-5-5, no served read-back (its structured report was lost when the session running it was killed out of memory; the orchestrator rebuilt that report from the commits, and the cycle 1 delta check verified each fix); delta check, cross-family check (stand-in): claude-opus-5-5; gates: grok-4.7; judge: claude-fable-5-2 | open |
| delta cycle 2 | wf_af2cf645-b2f | `accefa0..fea2cd8` | fix wave, delta check: claude-opus-5-5; gates: grok-4.7; cross-family check: gpt-6.1-sol; judge: claude-fable-5-2 | open |
| delta cycle 3 | wf_637d6d66-e2d | `fea2cd8..79fb08a` | fix wave: gpt-6.1-sol; gates 1 and 2: grok-4.7; gate repair, delta check, cross-family check (stand-in): claude-opus-5-5; judge: claude-fable-5-2 | open |
| last fix wave | wf_1db01ee4-f63 (stopped at a ruling) and wf_bd2dd4b4-5ed | `79fb08a..506f50a` | fix wave: gpt-6.1-sol; gates: grok-4.7 | gates green, review deferred |
| verify-only check of the last fix wave | (verify-only run) | `506f50a` | delta check: claude-opus-5-5; judge: claude-fable-5-2 | open (K-35, K-36, low) |
| 2c: closure | (closure runs) | `506f50a..0717410` | mutation probes: gpt-6.1-sol; report and the A3 correction: claude-opus-5-5; final gates: grok-4.7 | closed, gates green at `0717410` |
| final read | (final-read run) | `3b206cd` | reader: claude-fable-5-2 | mergeable; FR-1 to FR-7 (section 9) |

## 2. Findings

Status values: `fixed` means a commit closed the finding and the delta review confirmed it
(section 5.3); `fixed, remainder in K-n` means the delta review found the fix partial and
the named finding carried the rest; `fixed after the audit` means a commit on the branch
`test-cluster` closed it after the audit report; `not applicable (removed with FR-2)` means the
owner's FR-2 decision removed the code it concerned (section 4.14); `open (low, listed for owner
acceptance)` is in section 4. Commits and test files refer to the tree at `506f50a`, except those of K-35.

| id | severity | area | status | fix commit | regression test file |
|---|---|---|---|---|---|
| J-1 | high | URL construction: re-parse path equality (§5 probe) | fixed | `033e2de` | `adapters/http/sent-url.test.ts` |
| J-2 | high | error-path scrubbing: unscrubbed message (§5 probe) | fixed (test only) | `64de257` | `adapters/http/egress-client.test.ts` |
| J-3 | medium | `secrets.lastUsedAt` never written | fixed | `bcec805` | `apps/server/src/http-request.test.ts` |
| J-4 | medium | `secret.revoked` lacks the items that will fail | fixed | `d07c412` | `apps/server/src/http-request.test.ts` |
| J-5 | medium | path constraint not labelled advisory | fixed | `5fb8c6e` | `core/domain/operations/http/request.meta.test.ts`, `adapters/http/operations/request.test.ts` |
| J-6 | medium | `x-ratelimit-*` header names unscrubbed | fixed | `f60b9eb` | `adapters/http/egress-client.test.ts` |
| J-7 | medium | stacked content encoding on separate lines | fixed | `234b5d6` | `adapters/http/egress-client.test.ts` |
| J-8 | medium | G13 checks above the adapter grep only the literal value | fixed (test only) | `0888735` | `apps/server/src/http-request.test.ts`, `e2e/secret-calls.test.ts`, `scripts/smoke.ts` |
| J-9 | medium | no G14 egress property test | fixed (test only) | `9663ec6` | `adapters/http/egress-client.test.ts` |
| J-10 | medium | second default-port definition in the CLI | fixed | `ae3fd58` | `core/domain/scheme-default-port.test.ts` |
| J-11 | medium | shared files outside the E rows of §3.45 | fixed, needs owner (section 4.1) | `6d29a13`, `dcbbbce` | `e2e/g4-record.test.ts` |
| J-12 | low | `ztab call` drops the URL scheme | fixed | `7e6e6cb` | `apps/cli/src/call-commands.test.ts` |
| J-13 | low | secret dry run skips the repository checks | fixed | `77e41bc` | `apps/server/src/secret-routes.test.ts` |
| J-14 | low | empty body with a content encoding reported omitted | fixed | `f0d4243` | `adapters/http/egress-client.test.ts` |
| J-15 | low | usage route never names the credential | fixed | `74aa45d` | `apps/server/src/http-request.test.ts` |
| J-16 | low | per-secret bucket rollback untested on Postgres | fixed (test only) | `6121581` | `adapters/db/repository-suite.ts`, `adapters/db/repositories.postgres.test.ts` |
| J-17 | low | worked example prefix admits the sync and token endpoints | fixed (documentation) | `1be81a9`, `615f1bb` | `e2e/secret-docs.test.ts` |
| J-18 | low | path-override headers admissible by the owner | fixed | `1f1d53a` | `core/domain/secret.test.ts`, `adapters/http/operations/prepare-request.test.ts` |
| J-19 | low | network globals and process modules outside the import rules | fixed, remainder in K-7 | `d0f0729` | `adapters/http/egress-boundary.test.ts` |
| J-20 | low | scrubber memory and time on a hostile body | fixed; the remaining stall is residual 10 (section 4.2) | `c7a4d24` | `adapters/http/scrub.test.ts` |
| J-21 | low | decisions file entries not rewritten in place | fixed (read-back, no test) | `344ddec` | none: read-back of `docs/secret-pools-decisions.md` |
| J-22 | critical | JSON body that does not parse skips the decoded-string pass | fixed, remainder in K-1 | `4f5791c` | `adapters/http/scrub.test.ts`, `adapters/http/egress-client.test.ts` |
| J-23 | high | text body naming fields beside a query placement | fixed, remainder in K-2 | `82ff8a2` | `adapters/http/operations/prepare-request.test.ts`, `adapters/http/egress-client.test.ts` |
| J-24 | high | probe prints untrusted response bytes to the owner's terminal | fixed | `e8ec3f3` | `apps/cli/src/secret-commands.test.ts` |
| J-25 | medium | `Content-Encoding: constructor` read as identity | fixed | `234b5d6` | `adapters/http/egress-client.test.ts` |
| DOC-1 | medium | threat model, README and agent guide behind the fixes | fixed (documentation) | `3f095b0` | none: document-only |
| K-1 | critical | value behind a JSON escape plus one more encoding under non-JSON types | fixed, remainder in K-9, K-10 | `7e974c5` | `adapters/http/scrub.test.ts`, `adapters/http/egress-client.test.ts` |
| K-2 | high | text-body refusal beside a query placement was a denylist | fixed | `a0bb102` | `adapters/http/operations/prepare-request.test.ts`, `adapters/http/egress-client.test.ts` |
| K-3 | high | parameter names a host rewrites to the placement name | fixed, remainder in K-11 | `e6b368a` | `adapters/http/operations/prepare-request.test.ts`, `adapters/http/egress-client.test.ts` |
| K-4 | medium | quadratic literal scan of an unparseable JSON body | fixed | `36149eb` | `adapters/http/scrub.test.ts` |
| K-5 | low | header name scrubbed after lowercasing | fixed | `f7cece1` | `adapters/http/egress-client.test.ts` |
| K-6 | low | failed last-use write changes the call outcome | fixed | `15f3204` | `core/server/provider-context.test.ts` |
| K-7 | low | egress client and dynamic loads outside the process rule | fixed | `7936ab0` | `adapters/http/egress-boundary.test.ts` |
| K-8 | low | decisions file stale after the remediation | fixed (read-back, no test) | `344ddec` | none: read-back of `docs/secret-pools-decisions.md` |
| K-9 | critical | entity layer over a JSON-escaped, percent or form value | fixed | `ed8f77d` | `adapters/http/scrub.test.ts`, `adapters/http/egress-client.test.ts` |
| K-10 | critical | doubly JSON-escaped value outside `application/json` | fixed | `ed8f77d` | `adapters/http/scrub.test.ts` |
| K-11 | high | brackets and NUL in a parameter name bypass the collision check | fixed, remainder in K-19, K-20 | `70bde1a` | `adapters/http/placement.test.ts` |
| K-12 | low | stack overflow on long padded entities | fixed | `51e83bd` | `adapters/http/scrub.test.ts` |
| K-13 | low | adapter does not re-check the content-type fit | fixed | `84e766b` | `adapters/http/egress-client.test.ts` |
| K-14 | low | process and datagram lint matched only string literals | fixed, remainder in K-21 | `a62c512`, `accefa0` | `adapters/http/egress-boundary.test.ts` |
| K-15 | low | assertion ban and web selectors switched off by later blocks | fixed | `73d07bb`, `accefa0` | `adapters/http/egress-boundary.test.ts` |
| K-16 | low | residual 10 understated the stall | fixed | `a41333d`, `9cdbcf3` | `adapters/http/scrub.test.ts` |
| K-17 | low | decisions file stale after the delta | fixed (read-back, no test) | `344ddec` | none: read-back of `docs/secret-pools-decisions.md` |
| K-18 | high | agent `Content-Type` read as a form while checked as JSON | fixed | `a547b74` | `adapters/http/placement.test.ts` |
| K-19 | high | placement name of symbols alone collides with nothing | fixed | `2b96c66` | `adapters/http/placement.test.ts` |
| K-20 | medium | code points that reach ASCII through upper case | fixed | `2b96c66` | `adapters/http/placement.test.ts` |
| K-21 | low | lint loader rules again a deny-list of spellings | fixed, remainder in K-25 | `7f94e95` | `adapters/http/egress-boundary.test.ts` |
| K-22 | low | Latin-1 percent reading lost for well-formed UTF-8 bytes | fixed, remainder in K-24 | `3c4ace8` | `adapters/http/scrub.test.ts` |
| K-23 | low | threat model overstated the decoded named references | fixed | `4c2d721` | `adapters/http/scrub.test.ts`, `e2e/secret-docs.test.ts` |
| K-24 | low | Latin-1 edge character joining a neighbour into a UTF-8 run | fixed | `6d5aa2f`, `3d12c41` | `adapters/http/scrub.test.ts` |
| K-25 | low | `process` reached through the global object, CommonJS files | fixed | `ed7144e` | `adapters/http/egress-boundary.test.ts` |
| K-26 | low | residual 10 worst figure not the worst | fixed | `2f84ea4` | `adapters/http/scrub.test.ts`, `e2e/secret-docs.test.ts` |
| K-27 | low | A3 wording omitted the Google and test exemptions | fixed | `f0e9315` | `e2e/secret-docs.test.ts`, `adapters/http/egress-boundary.test.ts` |
| K-28 | medium | Latin-1 edge proof did not pin three- and four-byte leads | fixed | `a68cca5` | `adapters/http/scrub.test.ts` |
| K-29 | low | server-side imports land in files no rule governs | fixed | `bb3f854` | `adapters/http/egress-boundary.test.ts` |
| K-30 | low | `.jsx` files and nested `package.json` escape the rules | fixed, remainder in K-35 | `bb3f854` | `adapters/http/egress-boundary.test.ts` |
| K-31 | low | span memory grows with views times matches | fixed | `745f8aa` | `adapters/http/scrub.test.ts` |
| K-32 | low | residual 10 worst cell missing from ruling T's list | fixed; the same commit removed four budget rows, which is K-36 | `81d8ce9` | `adapters/http/scrub.test.ts`, `e2e/secret-docs.test.ts` |
| K-33 | low | lint plants in the real tree raced other walkers | fixed | `2096a41` | `adapters/http/egress-boundary.test.ts` |
| K-34 | low | decisions file opening stopped before the last commits | fixed | `fdc8b9c` | `e2e/secret-docs.test.ts` |
| K-35 | low | ancestor `package.json` escapes the tree test | fixed after the audit (section 4.12) | `8d6cfe6` | `adapters/http/egress-boundary.test.ts`, `e2e/secret-docs.test.ts` |
| K-36 | low | four budget rows of ruling T removed without a decision | not applicable (removed with FR-2) | none | none (section 4.13) |

The table has 62 rows: J-1 to J-25, DOC-1 and K-1 to K-36. By severity: 4 critical (J-22,
K-1, K-9, K-10), 9 high, 14 medium and 35 low. No row is open: K-36 became not applicable with
FR-2 (section 4.13), and K-35 was fixed after the audit.

### Critical and high findings

- **J-1 (high).** The re-parse comparison of the sent path ran only after `isRequestPath`
  had accepted the path, so it could never fail and the §5 probe "skip the re-parse path
  equality check" survived. The check now lives once in `adapters/http/sent-url.ts`
  (`sentUrlMatches`: scheme, host, port and byte-equal path), called by `prepareRequest`
  and by the egress client, and is table-tested with the paths `isRequestPath` refuses. After
  the audit, two wiring tests pin both calls (FR-1, `deea23c`, sections 5.1 and 9).
- **J-2 (high).** Every error that reached the scrubbing `failed` path carried a fixed
  message, so the §5 probe "return an unscrubbed error message" survived. A test now makes
  the placement helper return a message that names the value, literally and in base64, and
  asserts that the egress result carries the marker instead.
- **J-22 (critical).** `scrubBody` parsed the already text-scrubbed document; when the
  marker made it invalid JSON (a value reflected as a JSON number) or the schema refused it,
  the decoded-string pass never ran and a two-layer form of the value reached the agent and
  the ledger. A JSON body that does not parse now has the decoded-string pass run over every
  string literal.
- **J-23 (high).** The collision check of a query placement read field names only from
  `form` and `json` bodies, so a `text` body declared as a form, JSON or multipart carried a
  field of the placement name past it. The first fix refused those media types; K-2 replaced
  that list with the text/plain rule.
- **J-24 (high).** `ztab secret probe` printed a text response body verbatim, with raw
  control characters and lines that looked like the trusted table. The body is now printed
  under an `UNTRUSTED RESPONSE BODY, lines start with !` heading, every line escaped and
  prefixed with `! `.
- **K-1 (critical).** For every media type outside JSON the text pass decoded one layer and
  matched each decoded view on its own, so a value behind a JSON escape plus a percent, form
  or entity layer was delivered under `text/plain` and other text types. The fix decoded a
  second layer over the JSON-unescaped view; ruling S (K-9, K-10) generalised it.
- **K-2 (high).** The text-body refusal beside a query placement was a denylist, and other
  JSON and form spellings (`text/json`, `application/jsonrequest`, a parameter, XML) passed.
  Now only `text/plain`, optionally with `charset=utf-8` or `us-ascii`, travels beside a
  query placement, and an agent `Content-Type` header is held to the same rule, at proposal
  and in the adapter.
- **K-3 (high).** Names compared only case-insensitively, so form fields a host rewrites to
  the placement name (`api.key`, `api key`, `api_key[]`) passed. The fix compared reduced
  names; K-11 replaced it.
- **K-9 (critical).** The second layer was built only over the JSON-unescaped view, so a
  value JSON-escaped, percent- or form-encoded and then entity-escaped (JSON inside an HTML
  attribute) was delivered unscrubbed. The scrubber now searches every view one or two
  decodings deep from one list, each decoding alone and every ordered pair, the same one twice
  included, under every media type (`ed8f77d`).
- **K-10 (critical).** The second layer never applied the JSON escape again, so a JSON
  document nested as a string in another was scrubbed under `application/json` only. Closed
  by the same change as K-9.
- **K-11 (high).** The reduced-name rule did not strip leading brackets, stop at `]` or cut
  at NUL, so `[api_key]` or `api_key\u0000x` passed beside the placement `api_key`. One rule,
  `readableAsPlacementName`, now compares canonical forms (NFKC and case folded and
  percent-decoded to a fixed point, cut at a control character, reduced to letters and digits
  per bracket or dot segment) in `prepareRequest` and the egress client.
- **K-18 (high).** An agent `Content-Type` such as `application/x-www-form-urlencoded,+json`
  counted as JSON, while hosts read it as a form, so a form pair inside a JSON string passed
  the collision check. The header now passes only as a whole value from an allow-list per
  body kind (`agentContentTypeRefusal`).
- **K-19 (high).** A regression of K-11: a placement name with no letter or digit had an empty
  set of reductions and collided with nothing, itself included. The empty reduction now stays
  in the set on both sides, so the rule is reflexive.

## 3. Rejected

| id | part | reason |
|---|---|---|
| A-4 | 1 | The code implements the value set PRD §3.33 defines (the injected secret's current and undestroyed previous values); widening it to other secrets is a change of the PRD, listed in section 4.9. |
| C-1 | 1 | A failed record reaches `failRecord` only through `retryOperation`, whose gate already required `confirmedOutcome` for the attempt that was sent, and the failure then recorded truly sent nothing, the condition §3.34 keys the rule on. |
| M18 | 1 | The unlisted mutant (no restore secret warning) sits inside the process entry guard and is asserted by smoke (`scripts/smoke.ts`), which the mutation run did not execute; at `506f50a` smoke kills it (section 5.2). |
| G-1 | 1b | Covered by J-6 with the same severity and fix: both the 200 and the refused 302 path go through the one function `keptHeaders`. |
| D-3/X-3, the `Reflect.get(globalThis, 'fetch')` part | 2b, round 1 | The rule guards against an accidental server-side `fetch` by static member access; a selector for one reflective spelling closes nothing, since any alias of `globalThis` passes the same way (the rest of D-3 and X-3 is K-7). |
| X-1 | cycle 3 | The `check` gate does see a static `data:` URL import: knip's `unlisted` rule fails on it; the reviewer's knip run left that category out. |

## 4. Pending owner acceptance

On 2026-11-19 the owner wrote in the project thread that he accepts every entry of this section
for now, before his own testing; the acceptance lines stay blank until he confirms after
testing.

Only the owner fills the acceptance lines. Subsections 4.1 to 4.15 except 4.12, 4.13 and 4.14
are the 12 items the orchestrator lists for acceptance; 4.12 was closed after the audit, 4.13
became not applicable and the owner decided 4.14, so those three carry no acceptance line; 4.1
is also the one finding the arbiter marked needs owner (J-11). No mutant is unkilled at `506f50a` (section 5), so none is listed here.

### 4.1 PRD §3.45 gains rows E29 to E37; rows E16 and E21 are corrected

- **What was done.** The stories changed shared files that no E row of §3.45 named
  (J-11, the finding the arbiter marked needs owner). The audit fix added rows E29 to E37
  that describe what the code does, removed `retention.ts` from E21 and the retention-sweep
  claim from E16; no code changed. This is an edit of the PRD made without the owner. The
  G4 record lists the files and `e2e/g4-record.test.ts` checks it against the rows.
- **Why.** M25 counts shared files outside the E rows; the record already held the reasons.
- **Alternative.** Take the changes out of the shared files, or reword M25 so that it
  tolerates files outside the E rows.
- **Where.** `tasks/prd-zero-trust-ai-bridge-v3.md` §3.45, `docs/phase9-g4-record.md`,
  `e2e/g4-record.test.ts`; commits `6d29a13`, `dcbbbce`.

Accepted by: ____ on ____

### 4.2 The scrubber stays on the event loop

- **What was left.** The scrubber runs synchronously in the single server process. Its cost
  was cut (typed-array offsets, offset tables only for a view with a match, one forward scan
  of unparsed literals, spans merged as each view is searched) and its worst 2 MiB shapes are
  measured and held by timing and heap tests. While a body is scrubbed the server answers
  nothing else, owner routes and `/api/health` included, and no timer fires, so the call
  deadline cannot end the stall.
- **The size of the cost.** For the values the domain admits (printable ASCII, so the
  scrubber runs its four ordinary decodings), the worst measured cell is unparsed JSON
  literals holding a value: 2.44 s at 2 MiB and 1.21 s at 1 MiB, held by budget rows of
  7.4 s and 3.7 s. The highest resident figure of the measured cells is 386 MiB (2 MiB text
  holding a value); the worst-time cell above peaked at 347 MiB. Residual 10 of
  `docs/threat-model.md` states these figures; the six-decoding figures it led with before
  (6.88 s at 2 MiB, a 507 MiB resident peak) concerned values the domain refuses and went with
  those decodings (FR-2, section 4.14). The 64 MiB old-space heap test is not a
  resident-memory ceiling.
- **Why.** The input is bounded by `ZTAB_HTTP_MAX_RESPONSE_BYTES` (2 MiB by default) and the
  per-secret rate buckets, so the effect is a bounded stall per call, never a disclosure.
- **Alternative.** Scrub bodies above a threshold in a `node:worker_threads` worker, or lower
  the response cap.
- **Where.** `adapters/http/scrub.ts`, `docs/threat-model.md` residual 10; J-20 (`c7a4d24`),
  K-4 (`36149eb`), K-16 (`a41333d`, `9cdbcf3`), K-26 (`2f84ea4`), K-31 (`745f8aa`), K-32
  (`81d8ce9`).

Accepted by: ____ on ____

### 4.3 Three path-override headers can never be admitted

- **What was done.** `x-original-url`, `x-rewrite-url` and `x-override-url` are refused as
  extra request headers by binding validation and by the egress, beyond the list of PRD
  §3.31, which names only method-override headers.
- **Why.** An agent header that names a path outside the `path` constraint defeats the
  constraint on a host that honours such a header. Which hosts honour them was not verified.
- **Alternative.** Keep only the PRD §3.31 list.
- **Where.** `core/domain/secret.ts` `neverAdmittedExtraHeaderNames`; J-18, `1f1d53a`.

Accepted by: ____ on ____

### 4.4 Only a text/plain body travels beside a query placement

- **What was done.** A text body whose media type names fields (form, JSON, multipart and
  their many spellings) could carry a field of the placement name past the collision check.
  The first fix refused a list of media types; the delta review showed other spellings, so
  now only `text/plain` (optionally with `charset=utf-8` or `us-ascii`) may travel beside a
  query placement, and the agent `Content-Type` header is checked the same way.
- **Why.** Hosts read field names out of many text spellings, some by matching the whole
  header value, and the bridge cannot check them. The cost: a secret placed in the query
  cannot be used with a raw JSON, form or multipart text body; the `json` and `form` body
  kinds stay available and their field names are checked.
- **Alternative.** Parse text bodies for field names.
- **Where.** `adapters/http/placement.ts` `queryPlacementBodyCollision`; J-23 (`82ff8a2`),
  K-2 (`a0bb102`).

Accepted by: ____ on ____

### 4.5 Parameter names a host could read as the placement name are refused, look-alikes included

- **What was done.** Hosts rewrite parameter names (PHP turns dots and spaces into underscores
  and cuts at NUL, Rack strips brackets, binders fold case). Instead of imitating each parser,
  one rule compares canonical forms: Unicode NFKC and case folded to a fixed point,
  percent-decoded, cut at a control character, reduced to letters and digits per bracket or
  dot segment. It refuses look-alikes on purpose: beside the placement `api_key` the agent
  cannot send `apikey`, `api-key`, `apiKey`, `[api_key]`, `api.key[0]` or `api_key` followed
  by NUL, and beside a placement name made only of symbols every agent name made only of
  symbols is refused.
- **Why.** Imitating each parser (K-3) missed names a parser reads differently (K-11), and the
  next reduction dropped the reflexive case (K-19) and the upper-case image (K-20).
- **Alternative.** Imitate each host parser exactly.
- **Where.** `adapters/http/placement.ts` `readableAsPlacementName`, `docs/agents/README.md`;
  K-11 (`70bde1a`), K-19 and K-20 (`2b96c66`).

Accepted by: ____ on ____

### 4.6 An agent Content-Type header passes only from an allow-list

- **What was done.** An agent `Content-Type` that a host reads as another body kind than the
  one the bridge checked (`application/x-www-form-urlencoded,+json` read as a form) bypassed
  the collision check. The header is now accepted only as a whole value from an allow-list per
  body kind: `application/json` or `application/<subtype>+json` for a json body,
  `application/x-www-form-urlencoded` for a form body, the body's own type for a text body,
  each with `charset=utf-8` as the only parameter. Agents that send another parameter or a
  vendor type outside that grammar are refused with `content_type_mismatch`.
- **Why.** Hosts read such a value up to a comma, a blank or a `;`, or by its prefix.
- **Alternative.** A grammar of what to refuse.
- **Where.** `adapters/http/placement.ts` `agentContentTypeRefusal`; K-13 (`84e766b`), K-18
  (`a547b74`).

Accepted by: ____ on ____

### 4.7 How deep the scrubber decodes

- **What was done.** The scrubber searches every view one or two decodings deep built from one
  list (JSON escape, percent, form, entity), and the strings of a JSON body. The
  one-byte-per-escape percent and form readings it once added for a value holding a character
  from U+0080 to U+00FF were removed with FR-2 (section 4.14).
- **What was left.** A value behind three or more layers of encoding, and a named HTML
  reference of a non-ASCII character such as `&auml;`, are not decoded and stay residual 3 of
  `docs/threat-model.md`. PRD §3.33 lists only single forms, so this goes beyond it; the oracle
  of G13 measures the listed forms.
- **Alternative.** Decode deeper, at a higher cost per body, or add the HTML5 named-reference
  table.
- **Where.** `adapters/http/scrub.ts`, `docs/threat-model.md` residual 3; K-1 (`7e974c5`),
  K-9 (`ed8f77d`), K-22 (`3c4ace8`), K-23 (`4c2d721`), K-24 (`6d5aa2f`).

Accepted by: ____ on ____

### 4.8 The server-side lint boundary is a review tripwire, not a sandbox

- **What was done.** ESLint and dependency-cruiser refuse, on the server side outside the
  Google adapters and tests, every Node builtin outside an allow-list, every `process` member
  outside an allow-list, the global-object names, module loaders and eval, and whole CommonJS
  and other non-ES-module files, and confine every import to resolved server-side files,
  packages and builtins.
- **What was left.** Four rounds showed that a static rule can always be routed around: an
  object reached from an admitted value (`process.stdout.constructor`), third-party packages
  and code built at run time stay outside it, as threat model A3 says (K-35 was one more such
  route, closed after the audit, section 4.12).
- **Alternative.** Run the egress in a separate process with an OS-level sandbox.
- **Where.** `eslint.config.js`, `.dependency-cruiser.cjs`, `docs/threat-model.md` A3; K-7
  (`7936ab0`), K-14 (`a62c512`), K-15 (`73d07bb`), K-21 (`7f94e95`), K-25 (`ed7144e`), K-29
  and K-30 (`bb3f854`).

Accepted by: ____ on ____

### 4.9 The value set of the scrubber is the injected secret only

- **What was left.** A value of another secret that the same host reflects reaches the agent
  unscrubbed (A-4, rejected by the arbiter).
- **Why.** The code implements the value set PRD §3.33 defines (the injected secret: current
  value and every undestroyed previous version), so this is not a defect of the
  implementation; widening the value set is a change of the PRD. Left as is.
- **Alternative.** Scrub with the values of every secret whose host rules overlap the called
  host.
- **Where.** `tasks/prd-zero-trust-ai-bridge-v3.md` §3.33,
  `adapters/db/secret-repository.ts` `createSecretMaterialReader`.

Accepted by: ____ on ____

### 4.10 The Todoist worked example was not checked against the live documentation

- **What was done.** The fix adds a note to `README.md` and `docs/agents/README.md` that the
  grant `path~=/api/v1/.+` also admits `/api/v1/sync` and any credential-minting endpoint
  under that prefix (PRD §3.28 residual 2).
- **What was left.** The auditors could not fetch https://developer.todoist.com/api/v1/ (the
  fetch service refused), so which endpoints exist under that prefix today is not verified.
- **Alternative.** Narrow the worked example to named paths after reading the documentation.
- **Where.** `README.md`, `docs/agents/README.md`, `e2e/secret-docs.test.ts`; J-17
  (`1be81a9`, `615f1bb`), part 1b auditor note.

Accepted by: ____ on ____

### 4.11 The security review of the fixes had no gpt-6-astra voice

- **What was left.** The fleet rules pair Opus with gpt-6-astra for security audits. Part 1b
  ran gpt-6-astra to completion at `3321f2b`. In the delta review gpt-6-astra was refused
  twice by the provider (HTTP 400, content flagged for possible cybersecurity risk) and once
  not allowed for the current key (HTTP 403); claude-opus-5-5 stood in. gpt-6.1-sol was the
  cross-family voice in cycle 2; in cycle 3 its check returned no result and claude-opus-5-5
  stood in; the verify-only check of the last wave had no cross-family voice.
- **Alternative.** Repeat the delta review with gpt-6-astra once the provider admits it
  (OpenAI "Daybreak access" for the organisation).
- **Where.** The runs table of section 1.

Accepted by: ____ on ____

### 4.12 K-35 was closed after the audit (low)

- **Closed.** Fixed after the audit on the branch `test-cluster` in `8d6cfe6`, as proposed
  below. `module` and `exports` are refused by name in both server-side `no-restricted-globals`
  lists; `serverTreeViolations` also reports a `package.json` in every directory between the
  repository root and a server-side root and requires the root `package.json` to have
  `"type":"module"`; A3 and decisions 26, 44 and 54 are rewritten in place and decision 56
  records the choice. Tests in `adapters/http/egress-boundary.test.ts`: "refuses a
  package.json in every directory between the repository root and a server-side file and
  requires a module root" (10 rows: the 8 directories of the chain and two root
  `package.json` forms; the `core`, `apps` and root rows failed before the fix) and "ESLint
  refuses the CommonJS scope objects by name through the full configuration on the server
  side" (36 rows, `module` and `exports` in six access forms in three server-side files, with
  local-binding and property controls; every row, `Reflect.get` included, failed before the
  fix); the A3 row of `e2e/secret-docs.test.ts` pins the new wording. No existing
  server-side file needed an exemption.
- **What was left.** One more member of the class K-21, K-25 and K-30 tried to close (which
  module system governs an admitted server-side file), and a gap in ruling B (3) itself,
  which the fix follows to the letter ("no package.json below the server-side directories").
  `serverTreeViolations` walks only `core/server`, `adapters` and `apps/server`
  (`adapters/http/egress-boundary.test.ts:63`), so a `package.json` in a directory between the
  repository root and those roots (`core/package.json`, `apps/package.json`) is never looked
  at. Node and tsx take the nearest `package.json`, so `{"type":"commonjs"}` there turns every
  admitted `.ts` file under `core/server` or `apps/server` into a CommonJS module with `module`
  in scope; `adapters` is not affected because `adapters/package.json` lies inside a walked
  root. The arbiter reproduced a lint-clean loader: a type-guarded
  `Reflect.get(module.constructor, '_load')` loads `node:vm`, runs, and passes the full ESLint
  configuration, because the rules refuse the identifiers `require`, `createRequire` and
  `getBuiltinModule` but not `module` (`eslint.config.js:87-89`; `globals.node` admits it at
  `:131`). Decisions 44 and 26 of `docs/secret-pools-decisions.md` state more than the test
  holds; A3's own wording ("no nested `package.json` under those three server-side
  directories") is accurate but leaves the gap.
- **Why it is low.** It needs a committed `package.json` in `core/` or `apps/` plus a committed
  code file, both visible to a reviewer; no value reaches an agent. Not applied because the
  delta review ended with a verify-only check of its final fix wave and sends findings below
  high to the owner.
- **Proposed fix (the alternative).** (1) Add the CommonJS scope objects `module` and
  `exports` to the server-side `no-restricted-globals` lists through `restrictedGlobals` in
  both blocks (`eslint.config.js:277` and `:288`); the rule is scope-aware, so a local binding
  or a property named `module` stays legal. (2) Replace "no package.json below the three
  directories" with "the nearest package.json of every server-side file is the repository
  root's, and its type is module": `serverTreeViolations` also reports a `package.json` in
  every directory between the root and each server-side root, and the test asserts the root
  `package.json` has `"type":"module"`. (3) Rewrite A3 and decisions 26, 44 and 54 in place and
  extend the A3 row of `e2e/secret-docs.test.ts`. Regression tests that must fail at
  `506f50a`: in "governs every server-side file and refuses nested package metadata and
  unclassified data" (`adapters/http/egress-boundary.test.ts:497`), generated rows planting
  `{"type":"commonjs"}` in every directory on the chain from the root to a server-side file of
  each root (8 rows, count asserted; the `core` and `apps` rows fail today); and `module` and
  `exports` in every access form through the full configuration in three server-side files,
  each reporting `no-restricted-globals`, with a local binding and a property named `module`
  staying clean (the `Reflect.get` row fails today).
- **Where.** `adapters/http/egress-boundary.test.ts:63`, `eslint.config.js`,
  `docs/threat-model.md` A3; accepted by the arbiter of the verify-only check at `506f50a`.

### 4.13 K-36 stays open (low)

- **Status.** not applicable (removed with FR-2): the owner chose on 2026-11-19 to remove the
  one-byte-per-escape decodings (section 4.14), so no six-decoding pass and no six-decoding
  budget row remain, and the proposed row below is not added. The text below is kept as it was
  found.
- **What was left.** A fix that does not meet a standing ruling, unrecorded. Commit `81d8ce9`
  (K-32) deleted the four budget rows ruling T required (at `79fb08a`: `allSixText` 6300 ms,
  `allSixTextWithValue` 13200 ms, `allSixLiteralsParsed` 13200 ms, `allSixLiteralsUnparsed`
  13600 ms) and put the four worst-cell rows in their place
  (`adapters/http/scrub.test.ts:552-555`). Ruling W says the timing test gains rows; it does
  not amend T's rows away, and no decision records the removal: decision 42 says the test
  "retains the other fixed budgets", decision 51 speaks only of added rows, and residual 10
  keeps "the short literal and both-layer shapes under their fixed budgets". Both remaining
  six-decoding rows hold the value, so no budget row at `506f50a` covers a body that triggers
  all six decodings and holds no value; regressions in the shared passes are still caught by
  the `worstSix` rows, but with more slack. The six-decoding rows time a path no value the
  domain admits reaches, so section 4.14 decides this item: under either of its options K-36
  becomes not applicable.
- **Why it is low.** The effect is weaker regression detection on an accepted bounded-stall
  residual plus two inexact sentences; no disclosure. Not applied because the delta review
  ended with a verify-only check of its final fix wave and sends findings below high to the
  owner.
- **Proposed fix (the alternative).** Within the rulings (W's time cap stands, T's coverage is
  restored where no remaining row holds it): add one value-free six-decoding text row at 1 MiB
  (unit `everySixTwice`, layout text, Latin-1 set, budget about three times its measured
  figure), which pins the one pass the `worstSix` rows do not exercise. Record as a new
  decision that the other three rows of ruling T were replaced by the worst-cell rows to keep
  W's cap, and rewrite in place the "retains the other fixed budgets" sentence of decision 42
  and the budget sentence of residual 10 so they list exactly the rows that keep a budget.
  Proofs that must fail without the fix: (a) show once that the mutant of this finding (a
  value-free body with all six decodings triggered searched four times) fails the new row
  while `506f50a` passes it; (b) a row in `e2e/secret-docs.test.ts` that reads the names of the
  six-decoding budget rows out of `adapters/http/scrub.test.ts` and asserts residual 10 and
  decision 42 name each of them and do not contain "retains the other fixed budgets". If the
  owner prefers to accept the removal as it is, the minimum is the decision entry, the two
  rewritten sentences and proof (b).
- **Where.** `adapters/http/scrub.test.ts:552`, `docs/secret-pools-decisions.md` decisions 42
  and 51, `docs/threat-model.md` residual 10; accepted by the arbiter of the verify-only check
  at `506f50a`.

### 4.14 The one-byte-per-escape decodings act only on values the domain refuses

- **Decided.** The owner chose removal (option a) on 2026-11-19; it was done in the commit named
  `🐛 Review F-1: remove the Latin-1 decodings of the scrubber`. `LATIN1_DECODINGS`,
  `needsLatin1Reading`, the value-dependent choice of `decodingsFor`, `differsWhen`, their tests
  and the six-decoding budget rows are gone; residual 10 states the four-decoding figures, and
  two tests pin the premise (decisions 46 and 57 of `docs/secret-pools-decisions.md`). The
  text below is kept as it was found.
- **What was found.** The final read (FR-2, section 9) showed that the scrubber's two
  one-byte-per-escape (Latin-1) decodings can never switch on in the product.
  `needsLatin1Reading` (`adapters/http/scrub.ts:205`) asks for a value holding a character from
  U+0080 to U+00FF, while the domain admits only printable ASCII for a token, a basic password
  and a basic username (`core/domain/secret.ts:148-170`, PRD §3.30), and create, rotate,
  rollback and a configuration change all call `validateSecretValue`
  (`adapters/db/secret-repository.ts`). The final read ran every character from U+0080 to
  U+00FF in every placement: all 768 rows were refused as `value_not_encodable`; on its test
  body the Latin-1 reading made no replacement with an admissible value set and one with the
  refused value. The decodings add matches only,
  so nothing leaks either way.
- **What it concerns.** Findings K-22, K-24, K-26, K-28 (medium), K-32 and the open K-36;
  rulings P, P2 and E and the six-decoding half of rulings T and W; the generated Latin-1 edge
  and UTF-8 grammar tables (decision 46); the `worstSix` budget rows of
  `adapters/http/scrub.test.ts:552-555` (10.3 s and 20.7 s); the six-decoding figures of
  residual 10 (6.88 s at 2 MiB, the 507 MiB resident peak); sections 4.2, 4.7 and 4.13 of this
  report; and the `&auml;` remainder of residual 3 (K-23), which a stored value cannot hold
  for the same reason. For admissible values the worst measured stall is the four-decoding
  cell, 2.44 s at 2 MiB (section 4.2).
- **Options.** (a) Remove `LATIN1_DECODINGS`, `needsLatin1Reading` and their tests and
  budgets, and restate residual 10 with the four-decoding figures. (b) Keep them as a guard
  against a later loosening of the value rule, say so in decision 27, residual 10 and sections
  4.2 and 4.7, and pin it with one test that no value `validateSecretValue` admits takes the
  six-decoding list. Under either option K-36 (section 4.13) becomes not applicable and its
  proposed budget row is not added.
- **Where.** `adapters/http/scrub.ts` `LATIN1_DECODINGS`, `needsLatin1Reading`,
  `decodingsFor`; `core/domain/secret.ts` `validateSecretValue`; `adapters/http/scrub.test.ts`;
  `docs/threat-model.md` residuals 3 and 10; `docs/secret-pools-decisions.md` decisions 27,
  42 and 46.

### 4.15 Only six x-ratelimit header stems are kept

- **What was done.** The J-6 fix (`f60b9eb`) keeps an `x-ratelimit-` response header only when
  its name matches `limit`, `remaining`, `reset`, `used`, `resource` or `scope` (optionally
  followed by `-` and letters or digits) and is at most 64 characters long, and scrubs every
  kept name. PRD §3.33 lists `x-ratelimit-*` whole, and the PRD was not changed; the narrowing
  is recorded only in threat model §12 and in entry 2 of the "Phase 10 audit" section of
  `docs/secret-pools-decisions.md` (FR-7, section 9).
- **Why.** The remainder of an `x-ratelimit-` name is chosen by the host and was returned to
  the agent and stored in the ledger unscrubbed (J-6); the arbiter's fix kept only ordinary
  rate-limit names, with a length cap, and scrubbed every kept name as well.
- **What it costs.** An API whose rate headers use another stem (`x-ratelimit-window`,
  `x-ratelimit-bucket`) returns them to no agent.
- **Alternative.** Keep every `x-ratelimit-*` name and rely on scrubbing alone, or amend PRD
  §3.33 to the closed pattern.
- **Where.** `adapters/http/egress-client.ts` `RATE_LIMIT_HEADER` (`:141`),
  `docs/threat-model.md` scrubbing control, `docs/secret-pools-decisions.md` "Phase 10 audit"
  entry 2, `tasks/prd-zero-trust-ai-bridge-v3.md` §3.33; J-6 (`f60b9eb`).

Accepted by: ____ on ____

## 5. Mutation kill matrix

### 5.1 The probes of PRD §5

Results from the offline audit mutation tables at `3321f2b` and at `506f50a`.
The killing test is the first one the final run names.

| # | PRD §5 probe | mutants | at `3321f2b` | at `506f50a` | killing test at `506f50a` |
|---|---|---|---|---|---|
| 1 | skip the post-resolution address check | P1 | killed | killed | `adapters/http/fake.test.ts:175` |
| 2 | re-resolve the host at connect time | P2 | killed | killed | `adapters/http/egress-client.test.ts:467` |
| 3 | follow a cross-origin redirect | P3 | killed | killed | `adapters/http/fake.test.ts:359` |
| 4 | drop the base64url form | P4a whole alphabet, P4b whole forms only | killed | killed | `adapters/http/scrub.test.ts:657`, `:658` |
| 5 | drop the JSON decoded-string pass | P5 | killed | killed | `adapters/http/scrub.test.ts:213` |
| 6 | drop the entity-decoded pass | P6 | killed | killed | `adapters/http/fake.test.ts:158` |
| 7 | return an unscrubbed error message | P7a message, P7b details, P7c `locationHost` | P7a survived | all killed | `adapters/http/egress-client.test.ts:1024` (P7a), `:979`, `:995` |
| 8 | allow an agent `Authorization` header | P8 | killed | killed | `adapters/http/operations/prepare-request.test.ts:248` |
| 9 | admit an agent `range` header | P9 | killed | killed | `adapters/http/operations/prepare-request.test.ts:232` |
| 10 | admit a method-override header | P10 | killed | killed | `adapters/http/operations/prepare-request.test.ts:232` |
| 11 | decode a non-UTF-8 charset as UTF-8 | P11a charset, P11b BOM | killed | killed | `adapters/http/egress-client.test.ts:731` |
| 12 | admit a `..;` path segment | P12a, P12b, P12c | killed | killed | `adapters/http/operations/prepare-request.test.ts:145`, `core/domain/operations/http/request.meta.test.ts:90` |
| 13 | skip the re-parse path equality check | P13a prepareRequest caller, P13b egress caller; at `506f50a` both ids ran one and the same clause mutant, in `adapters/http/sent-url.ts`; at `deea23c` P13a and P13b ran at their call sites | both survived | killed (the clause mutant); the call-site mutants killed at `deea23c` | `adapters/http/sent-url.test.ts:22` (clause); `adapters/http/sent-url.wiring.test.ts:57` (P13a), `:109` (P13b) |
| 14 | drop `rejectUnauthorized: true` | P14 | killed | killed | `adapters/http/egress-client.test.ts:1398` |
| 15 | honour `NODE_TLS_REJECT_UNAUTHORIZED=0` | P15a, P15b (`NODE_EXTRA_CA_CERTS`) | killed | killed | `adapters/http/egress-client.test.ts:1398`, `:1460` |
| 16 | let an `auto` credential use a `batch` secret | P16 | killed | killed | `core/server/usecases/projects.test.ts:2567` |
| 17 | skip the execution-time policy re-check | P17a handler, P17b executor, P17c both | killed | killed | `adapters/http/operations/request.test.ts:249`, `core/server/usecases/executor.test.ts:1308` |
| 18 | omit the `http.call` event on the failure path | P18a, P18b | killed | killed | `core/server/provider-context.test.ts:504`, `:622` |
| 19 | omit it for an attempt refused before connecting | P19a, P19b | killed | killed | `core/server/provider-context.test.ts:504` |
| 20 | accept a swapped cipher | P20a, P20b, P20c | killed | killed | `adapters/db/secret-values.test.ts:28`, `:29` |
| 21 | honour `HTTPS_PROXY` | P21 | killed | killed | `adapters/http/egress-client.test.ts:1483` |

**M24 (Phase 10 mutation probes killed): 100%.** The 21 probes are listed as 35 mutant ids;
at `506f50a` the ids P13a and P13b ran one and the same diff (the pathname comparison of
`sentUrlMatches` in `adapters/http/sent-url.ts` replaced by `true`), so the 35 ids were 34
distinct mutants there, and all 34 are killed. At `3321f2b` three ids survived (P7a, P13a,
P13b), which were J-2 and J-1; there P13a and P13b were two mutants, one at each caller.
After the audit (FR-1) probe 13 has one clause mutant and two call-site mutants, so the 21
probes are 36 distinct mutants, all killed.

What probe 13 did not cover at `506f50a`: the only tests that killed it were four rows of
`adapters/http/sent-url.test.ts:22`, which test the helper alone. No test noticed a skipped
call at either call site: with `sentUrlMatches` forced to return true, the tests of
`adapters/http/operations/prepare-request.test.ts`, `adapters/http/egress-client.test.ts`,
`adapters/http/fake.test.ts` and `adapters/http/operations/request.test.ts` all passed (425
tests), so dropping the call at `adapters/http/operations/prepare-request.ts:133` or at
`adapters/http/egress-client.ts:349` went unnoticed. There was no security effect, because
`isRequestPath` refuses every such path first (FR-1, section 9). After the audit,
`adapters/http/sent-url.wiring.test.ts` (`deea23c`) makes `sentUrlMatches` return false once:
`prepareRequest` must return the validation error `path_invalid`, and the egress client must
refuse with `requestSent` false and no transport request. With the call in `prepareRequest`
removed (P13a) its test fails at `:57` ("expected true to be false"); with the call in the
egress client removed (P13b) its test fails at `:109` ("expected [ … ] to have a length of 1
but got 2").

### 5.2 The audit's own mutants

All 42 are killed at `506f50a`; at `3321f2b` only M18 survived the vitest run.

| id | mutation | at `3321f2b` | killing test at `506f50a` |
|---|---|---|---|
| M01 | custody mixing: `custodies.size > 2` | killed | `core/server/usecases/credentials.test.ts:308` |
| M02 | drop propose step 3a custody check | killed | `core/server/usecases/projects.test.ts:810` |
| M03 | `mustConstrain` check skipped | killed | `core/domain/constraints.test.ts:869` |
| M04 | `mustConstrain` accepts a non-required constraint | killed | `core/domain/constraints.test.ts:869` |
| M05 | staleness anchor without `configVersion` | killed | `adapters/http/operations/request.test.ts:117` |
| M06 | version pinning off for approval items | killed | `apps/server/src/http-request.test.ts:417` |
| M07 | grace window ignored in version selection | killed | `apps/server/src/http-request.test.ts:419` |
| M08 | retries pinned to the approval-time version | killed | `apps/server/src/http-request.test.ts:450` |
| M09 | sweeper skips the boot-time version destruction | killed | `apps/server/src/sweeper.test.ts:57` |
| M10 | revoke destroys only the current version | killed | `adapters/db/repository-suite.ts:3177` |
| M11 | credential and secret buckets charged without a transaction | killed (PGlite only) | `adapters/db/repository-suite.ts:3077` |
| M12 | drop the query placement-name collision guard | killed | `adapters/http/egress-client.test.ts:373` |
| M13 | drop the query placement/body-field collision guard | killed | `adapters/http/operations/prepare-request.test.ts:372` |
| M14 | discovery lists every unrevoked secret | killed | `core/server/usecases/secrets.test.ts:725` |
| M15 | discovery checks a default-port rule only with the port named | killed | `core/server/usecases/secrets.test.ts:348` |
| M16 | `--value-file` accepts a group-readable file | killed | `apps/cli/src/secret-commands.test.ts:288` |
| M17 | `--value-file` accepts a file owned by another uid | killed | `apps/cli/src/secret-commands.test.ts:309` |
| M18 | restore entry point prints no secret warning | survived (vitest; smoke not run) | `scripts/smoke.ts:708` |
| M19 | doctor `secrets.tls_env` warns instead of failing | killed | `core/server/usecases/doctor.test.ts:473` |
| M20 | composition reads `NODE_TLS_REJECT_UNAUTHORIZED` wrongly | killed | `apps/server/src/composition.test.ts:755` |
| M21 | retry without confirmation unless `requestSent` is true | killed | `core/server/usecases/executor.test.ts:897` |
| M22 | failed call always recorded with `requestSent` false | killed | `adapters/http/operations/request.test.ts:294` |
| M23 | PATCH dry run writes and audits | killed | `core/server/usecases/secrets.test.ts:462` |
| M24 | egress layer drops the agent-header allowlist | killed | `adapters/http/egress-client.test.ts:373` |
| M25 | `set-cookie` kept in responses | killed | `adapters/http/fake.test.ts:373` |
| M26 | no `credential_gains_host` warning | killed | `core/server/usecases/secrets.test.ts:465` |
| M27 | auto `http.request` grant issued without `allowHighRiskAuto` | killed | `apps/server/src/http-request.test.ts:342` |
| M28 | egress host-rule re-check ignores the port | killed | `adapters/http/egress-client.test.ts:373` |
| M29 | timeout after send reported with `requestSent` false | killed | `adapters/http/fake.test.ts:182` |
| M30 | throwing transport counted as not sent | killed | `adapters/http/egress-client.test.ts:978` |
| M31 | transport failure record always `requestSent` false | killed | `adapters/http/egress-client.test.ts:619` |
| M32 | rejected send audited as not sent | killed | `core/server/provider-context.test.ts:623` |
| M33 | grace 0 rotation keeps the superseded cipher | killed | `adapters/db/repository-suite.ts:2799` |
| M34 | scrubber gets only the chosen version | killed | `adapters/db/repository-suite.ts:3467` |
| M35 | executor anchor check always holds | killed | `core/server/usecases/executor.test.ts:554` |
| M36 | discovery lists revoked secrets | killed | `core/server/usecases/secrets.test.ts:725` |
| M37 | probe ignores the kill switch | killed | `core/server/usecases/secrets.test.ts:897` |
| M38 | discovery uses its own default-port map | killed | `core/domain/scheme-default-port.test.ts:33` |
| M39 | no `secret_cross_product` warning at issuance | killed | `apps/server/src/http-request.test.ts:639` |
| M40 | `autoAllowed` always true | killed | `adapters/http/operations/request.test.ts:140` |
| M41 | `validateRegistry` accepts `resourceAutoPolicy` on connection custody | killed | `core/server/registry.test.ts:370` |
| M42 | `prepareRequest` accepts a request naming another secret | killed | `adapters/http/operations/prepare-request.test.ts:74` |

In all, 77 mutant ids (35 listed, 42 the audit's own) and 78 distinct mutants, counting the
clause mutant and the two call-site mutants of probe 13; all are killed, the call-site pair at
`deea23c` and the rest at `506f50a`. The case that
kills M11 now sits in the shared repository suite, which both drivers run (J-16); M38 is now
killed by the structural test of J-10, which passed with it at `3321f2b`.

### 5.3 Fix-removal checks of the delta review

Each delta check took the fix out (a revert or a hand mutant) and ran the regression test.
"closed" is the reviewer's verdict on the finding; "fails without fix" says whether the test
failed with the fix taken out. 60 checks in all; a `partly` row names its remainder in
section 2.

| id | checked at | closed | fails without fix |
|---|---|---|---|
| J-1 | `32ae043` | yes | yes |
| J-2 | `32ae043` | yes | yes |
| J-3 | `32ae043` | yes | yes |
| J-4 | `32ae043` | yes | yes |
| J-5 | `32ae043` | yes | yes |
| J-6 | `32ae043` | yes | yes |
| J-7 | `32ae043` | yes | yes |
| J-8 | `32ae043` | yes | not applicable (test only) |
| J-9 | `32ae043` | yes | yes |
| J-10 | `32ae043` | yes | yes |
| J-11 | `32ae043` | yes | yes |
| J-12 | `32ae043` | yes | yes |
| J-13 | `32ae043` | yes | yes |
| J-14 | `32ae043` | yes | yes |
| J-15 | `32ae043` | yes | yes |
| J-16 | `32ae043` | yes | yes (PGlite lane) |
| J-17 | `32ae043` | yes | yes |
| J-18 | `32ae043` | yes | yes |
| J-19 | `32ae043` | partly (K-7) | yes |
| J-20 | `32ae043` | yes | yes |
| J-22 | `32ae043` | partly (K-1) | yes |
| J-23 | `32ae043` | partly (K-2) | yes |
| J-24 | `32ae043` | yes | yes |
| J-25 | `32ae043` | yes | yes |
| DOC-1 | `32ae043` | yes | not applicable (document only) |
| GATES-1 | `32ae043` | yes | not applicable (timeout only) |
| K-1 | `7936ab0` | partly (K-9, K-10) | yes |
| K-2 | `7936ab0` | yes | yes |
| K-3 | `7936ab0` | partly (K-11) | yes |
| K-4 | `7936ab0` | yes | yes |
| K-5 | `7936ab0` | yes | yes |
| K-6 | `7936ab0` | yes | yes |
| K-7 | `7936ab0` | yes | yes |
| K-8 | `7936ab0` | no (closed later by `344ddec`) | not applicable |
| K-9 | `accefa0` | yes | yes |
| K-10 | `accefa0` | yes | yes |
| K-11 | `accefa0` | partly (K-19, K-20) | yes |
| K-12 | `accefa0` | yes | yes |
| K-13 | `accefa0` | yes | yes |
| K-14 | `accefa0` | partly (K-21) | yes |
| K-15 | `accefa0` | yes | yes |
| K-16 | `accefa0` | yes | not applicable (test and docs only) |
| K-17 | `accefa0` | yes | not applicable |
| K-18 | `fea2cd8` | yes | yes |
| K-19 | `fea2cd8` | yes | yes |
| K-20 | `fea2cd8` | yes | yes |
| K-21 | `fea2cd8` | partly (K-25) | yes |
| K-22 | `fea2cd8` | partly (K-24) | yes |
| K-23 | `fea2cd8` | yes | yes |
| K-24 | `79fb08a` | yes | yes |
| K-25 | `79fb08a` | yes | yes |
| K-26 | `79fb08a` | yes | yes |
| K-27 | `79fb08a` | yes | yes |
| K-28 | `506f50a` | yes | yes |
| K-29 | `506f50a` | yes | yes |
| K-30 | `506f50a` | partly (K-35) | yes |
| K-31 | `506f50a` | yes | yes |
| K-32 | `506f50a` | yes; the same commit removed four budget rows, which is K-36 | yes |
| K-33 | `506f50a` | yes | yes |
| K-34 | `506f50a` | yes | yes |

J-21 has no row: `344ddec` closed it after the first check, and its check is the read-back of
the decisions file (as for K-8 and K-17). GATES-1 is not an audit finding: `32ae043` gave four
database test cases the audit added the 60 s timeout of their suite (section 7).

## 6. Residual risks

The residual risks of `docs/threat-model.md` §12 ("Secret pools"); 1 to 9 are the nine of PRD
§3.28, all present.

1. **The agent can still use the secret for anything the host allows**; path constraints are
   advisory for tunnelling APIs, and issuance now warns `advisory_constraint` for every
   `http.request` path constraint (J-5). Threat model §12 residual 1.
2. **Credential minting through the allowed host**; the Todoist worked example names the
   endpoints its prefix admits, not verified against the live documentation (section 4.10).
   Threat model §12 residual 2, `README.md`, `docs/agents/README.md`.
3. **Scrubbing defends against a benign host, not a hostile one**; three or more layers of
   encoding and a named reference of a non-ASCII character are not decoded (section 4.7).
   Threat model §12 residual 3.
4. **API-level slicing** yields slices no scrubbed form matches. Threat model §12 residual 4.
5. **Partial disclosure** (a masked echo) is not scrubbed. Threat model §12 residual 5.
6. **Data exfiltration through the allowed host** is use, bounded by batch approval. Threat
   model §12 residual 6.
7. **Owner-equivalent attackers** can widen an allowlist; no step-up factor in this phase.
   Threat model §12 residual 7.
8. **Resolver trust**: a poisoned public answer is stopped by TLS verification. Threat model
   §12 residual 8.
9. **Third-party response content is untrusted input** to the agent. Threat model §12
   residual 9.
10. **Scrubbing stalls the server on a hostile body** (added by this audit, J-20, and measured
    over the full product of hostile shapes, K-32); accepted pending the owner (section 4.2).
    Threat model §12 residual 10.

Further residuals this audit added:

- **The lint boundary is a tripwire, not a sandbox** (K-25 and later): an object reached from
  an admitted value, third-party packages and code built at run time stay outside it (section
  4.8); the CommonJS-scope route of K-35 was closed after the audit (`8d6cfe6`, section 4.12).
  Threat model §12 A3.
- **Look-alike parameter names are refused, and a host's own rename table stays out of reach**
  (K-11, K-19): agents cannot send names that reduce to the placement name; a host mapping an
  unrelated name onto it is not covered (section 4.5). Threat model §12 SR-38 control.
- **A query-placed secret cannot travel with a raw JSON, form or multipart text body** (K-2,
  section 4.4). Threat model §12 SR-38 control.
- **Another secret reflected by the same host is not scrubbed** (A-4, section 4.9). PRD §3.33.
- **The security review of the fixes had no gpt-6-astra voice** (section 4.11).

## 7. Gate results

`pnpm run check` covers the HTTP API doc check, typecheck, ESLint, lock-lint,
dependency-cruiser, knip, vitest with coverage, the Playwright web e2e and
`pnpm audit --prod --audit-level=high`. Each row is the green run of the three gates on that
head with a clean tree, read from the gate logs; red runs on the same head are listed under
the table.

| head | check | smoke | test:postgres | figures |
|---|---|---|---|---|
| `32ae043` (remediation) | PASS | PASS | PASS | vitest 147 files / 2470 tests; coverage 98.96 statements / 97.16 branches / 99.33 functions / 98.96 lines; Playwright 11 passed; audit: 10 advisories (1 low, 9 moderate), none high; Postgres lane 2 files / 64 tests |
| `7936ab0` (first delta fix wave) | PASS | PASS | PASS | vitest 147 / 2543; coverage 98.96 / 97.17 / 99.33 / 98.96; Playwright 11; audit 1 low, 9 moderate; Postgres 2 / 64 |
| `accefa0` (cycle 1) | PASS | PASS | PASS | vitest 148 / 2590; coverage 98.96 / 97.19 / 99.34 / 98.96; Playwright 11; audit 1 low, 9 moderate; Postgres 2 / 64 |
| `fea2cd8` (cycle 2) | PASS | PASS | PASS | vitest 148 / 2602; coverage 98.96 / 97.2 / 99.34 / 98.96; Playwright 11; audit 1 low, 9 moderate; Postgres 2 / 64 |
| `79fb08a` (cycle 3) | PASS | PASS | PASS | vitest 148 / 2607; coverage 98.96 / 97.2 / 99.34 / 98.96; Playwright 11; audit 1 low, 9 moderate; Postgres 2 / 64 |
| `506f50a` (last fix wave) | PASS | PASS | PASS | vitest 148 / 2622; coverage 98.96 / 97.2 / 99.34 / 98.96; Playwright 11; audit 1 low, 9 moderate; Postgres 2 / 64 |
| `0717410` (audit report, final head) | PASS | PASS | PASS | vitest 148 / 2622; coverage 98.96 / 97.2 / 99.34 / 98.96; Playwright 11; audit 1 low, 9 moderate; Postgres 2 / 64 |

`3b206cd` adds one row of this report to `0717410`; no test reads that file.

Red runs on an unchanged head (FR-4, section 9). In each case `smoke` and `test:postgres`
passed and the code was not changed before the green run:

- `32ae043`: one `check` run failed on one test, `apps/server/src/restore.test.ts` "round-trips
  a backup, moves the current data directory aside, and restores backup rows" ("Test timed
  out in 20000ms"; 146 files and 2469 tests passed).
- `accefa0`: one `check` run stopped during the vitest run with no exit code in its log.
- `0717410`: the first `check` run exited 1 after all 148 files and 2622 tests had passed,
  because none of the 11 Playwright tests could start ("Executable doesn't exist" for the
  Playwright `chromium_headless_shell-1243` browser on the host); the second was terminated
  (exit 143); the third is the row above.

Two test files are sensitive to host load. The tests of `apps/server/src/restore.test.ts`
carry their own 20 s limit against the 60 s default of the suite, and both it and
`e2e/live-kit.test.ts` timed out under memory pressure during the remediation (decisions 19
and 21 of the "Phase 10 audit" section of `docs/secret-pools-decisions.md`) and passed when
rerun unchanged. A red `check` on a loaded host that fails only in these files is not by
itself a regression.

Gate repairs:

- `32ae043` "🐛 Audit gates: give the audit's secret repository cases the suite's 60 s
  timeout" (GATES-1). Four database tests the audit added (J-13 dry-run checks, the two J-16
  bucket cases, J-3 last-use marking, all in `adapters/db/repository-suite.ts`) had no timeout
  and fell back to the 5 s default while every other test of that suite sets 60 s; two of them
  timed out in the full suite. The change is `});` to `}, 60_000);` four times; no assertion
  changed.
- `79fb08a` "✅ Audit: run the scrubber cost children without blocking the vitest worker so
  check passes". At `d8c2149` `check` failed with every test passing (148 files, 2607 tests) on
  one unhandled vitest error, `Timeout calling "onTaskUpdate"`: the scrubber cost tests ran
  their child processes with `spawnSync`, which kept the worker's event loop blocked past
  vitest's RPC timeout. They now use an async spawn; no timeout, budget, row count or assertion
  changed.

No lint rule, gate or coverage threshold was weakened.

## 8. Owner actions

The owner actions of PRD v3 §10, as they stand there. None is performed by an agent.

| # | Action | Command / place | Record in |
|---|---|---|---|
| OA-12 | Review the answers of §12, given on the owner's behalf on 2026-11-13, and reverse any of them | answer in chat | this document, §12 |
| OA-13 | Mint each token at its provider with the narrowest scope (GitHub: fine-grained, selected repositories, minimal permissions) | provider settings | `docs/threat-model.md` secret pools section, token scope per secret, no values |
| OA-14 | Store each value from a password manager through stdin | `… \| ztab secret create <pool>/<name> --value-file - …` | — |
| OA-15 | Probe each secret and record the result | `ztab secret probe <pool>/<name> --path …` | §3.40 notes |
| OA-16 | Change a grace window or an approval policy per secret when wanted; the defaults are grace 0 and `batch` (§12 answers 19 and 20) | `ztab secret set … --grace … --approval …` | — |
| OA-17 | Review the Phase 10 report's pending items and sign or reject them | `docs/audits/secret-pools-audit.md` | that file |

In OA-12 to OA-16, "§12" and "§3.40" refer to sections of the PRD; OA-17 refers to section 4
of this report.

## 9. Final read

One independent read of the whole branch ran on claude-fable-5-2 at `3b206cd`, read-only: it
changed nothing in the branch and checked this report against the result files, the gate and
mutation logs and the code, reproducing two findings in a separate scratch copy.

**Verdict: mergeable.** All four "Done when" lines of PRD §5 hold at `3b206cd`: no critical
or high finding is open (the 13 critical and high rows each have a fix commit and a delta check
that closed it), every listed mutant is killed, the three gates are green on `0717410`, and the
threat model is current with the code. Nothing critical or high is open. It returned seven
findings, one medium and six low:

| id | severity | area | what it says | status |
|---|---|---|---|---|
| FR-1 | medium | tests | The re-parse check of probe 13 is tested only as the helper `sentUrlMatches`; no test notices a skipped call in `prepareRequest` or in the egress client, and P13a and P13b at `506f50a` are one mutant | fixed after the audit (`deea23c`, `adapters/http/sent-url.wiring.test.ts`) |
| FR-2 | low | code | The one-byte-per-escape decodings switch on only for values the domain refuses, so the findings, rulings, tests and budgets about them concern an unreachable path | fixed after the audit (the commit named `🐛 Review F-1: remove the Latin-1 decodings of the scrubber`) |
| FR-3 | low | report | Section 4.2 gave no stall or memory figure and did not say that the call deadline cannot end the stall | corrected in this report |
| FR-4 | low | report | Section 7 did not list the red runs on unchanged heads nor the load-sensitive test files | corrected in this report |
| FR-5 | low | report | The runs table gave a served model for the cycle 1 fix wave that has none, row 2c was incomplete, the A3 correction of `0717410` was not described, K-32 was stated two ways, and decision 26 kept the older A3 wording | corrected in this report |
| FR-6 | low | process | Two fix waves edited `.claude/state.md` on the branch, so the merge conflicts in that file alone | handled at the merge |
| FR-7 | low | report | The closed `x-ratelimit-` name pattern of J-6 departs from PRD §3.33 and was not listed for acceptance | corrected in this report |

FR-1 is fixed after the audit by two wiring tests (`deea23c`, sections 2 and 5.1). FR-2 is
fixed after the audit by the removal the owner chose on 2026-11-19 (section 4.14). FR-3 is
corrected in section 4.2, FR-4 in section 7, FR-5 in sections 1, 2 and 5.3 and in
decision 26 of `docs/secret-pools-decisions.md`, and FR-7 by section 4.15. FR-6 is resolved by
taking main's `.claude/state.md` whole at the merge; main changed nothing outside `.claude/`,
so the green gates still describe the merged code.

**FR-1 in plain words.** The bridge checks, just before sending, that the URL it built still
names the path that was approved. That check lives in one small helper, and the helper has
good tests. But nothing tests that the two places that should call the helper really do: if
someone deleted either call, every test would still pass. Today this changes nothing, because
an earlier rule already refuses every path the check would catch. The follow-up added two wiring
tests, one per call site, in `deea23c`, and re-ran the two call-site mutants: each is killed.

**FR-2 in plain words.** A secret value may contain only printable ASCII characters. The
scrubber nevertheless learned two extra decodings that switch on only for a value holding a
character from U+0080 to U+00FF, which the bridge never stores. So that line of work (K-22,
K-24, K-26, K-28, K-32, K-36 and their tests and budgets) guarded a path no stored secret reaches, and the worst
stall residual 10 then stated, 6.88 s, belonged to that path; for real
values the worst measured stall is 2.44 s. Nothing leaks either way. The owner chose on
2026-11-19 to remove those decodings (section 4.14).
