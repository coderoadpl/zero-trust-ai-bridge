# Automated review gates

The generated workflows complement, but never replace, `pnpm run check`, `pnpm run smoke` and independent security review. A green AI gate is not deployment approval.

## Source hygiene

`oss-hygiene.yml` runs on pushes and `pull_request_target` targeting `main` only. Executable scripts and policy always come from a single protected `main` SHA resolved by the deterministic job, never from a feature branch's previous tip. The independent scan boundary is the previous push tip or the PR merge base. Planning and parts require the deterministic job's exact trusted, scan-base and head pins; missing pins fail closed. The proposed head is read only through Git objects. The deterministic job scans additions, commit messages, PR metadata, changed paths, repository identities, relevant refs and transient additions. Metadata diagnostics use generic source labels rather than raw names. Same-repository events require a nonempty `OSS_HYGIENE_PRIVATE_TERMS` secret; missing or whitespace-only values fail before scanning. Fork events use a separate public-detector step with no secret environment.

Every planning, part and aggregate AI job depends on successful deterministic scanning. Complete input is partitioned into at most eight bounded parts; every part must pass. Seven subscription OAuth slots are tried on infrastructure failure, using Sonnet 5.5 at high effort. A valid block ends the ladder. A push already covered by an open same-repository PR does not duplicate model evaluation. Fork AI evaluation fails with a fixed import-to-repository message.

The push scan on `main` reads the final squash commit message, including lines GitHub adds to it, which no PR check has seen. Before confirming a squash merge, keep only the title and the description in the message box and remove any trailer lines.

## Main-branch code review

`ai-review.yml` runs for PRs targeting `main`. Its diagnostic `workflow_dispatch` defaults to `dry_run: true`; dry runs prepare and validate evidence without model invocation and are not merge verdicts.

The mandatory deterministic job validates the live PR and prepares an inert snapshot from the trusted base. A canonical SHA-256 fingerprint binds its normalized title, body, repository identities, refs, commit SHAs and review state. The internal `ai-review-model` job checks the same SHAs and fingerprint before capacity detection and rejects fork-origin review before accessing OAuth slots. Live metadata must still match before gating and again before posting. Unnecessary refs and repository names are omitted from model context. The required `ai-review` check is an always-running, secret-free aggregate requiring both deterministic and model jobs to succeed; skipped, failed or cancelled dependencies fail it. Dispatch uses the distinct `ai-review-dispatch` check name. Only trusted-base scripts, prompt and doctrine control the review. Head files are never executed: symlinks are represented as text and binary files as metadata. No dependency installation occurs in either AI workflow.

The reviewer has Read, Grep and Glob tools, plus structured verdict output. A trusted pre-tool hook, invoked explicitly through Bash, restricts canonical paths to the input directory and rejects symlinks and disallowed tool inputs. Shell execution, writes, network, MCP, plugins and persistent sessions are disabled. Explicit `--setting-sources user` permits only the trusted action-generated user settings, not repository project/local settings.

The deterministic metadata scan includes the union of the prepared merge-base manifest's source/destination paths and the tip-to-tip and transient paths, with count-only diagnostics. A missing or malformed prepared manifest fails scanning.

Checkouts never persist credentials. Explicit Git fetch commands use an ephemeral GitHub-scoped authorization header with a read-only job token, never Git configuration on disk; the encoded header is masked before use. Only hygiene planning receives `pull-requests: read` for commit-to-PR lookup. Review preparation and models have read-only permissions. PR-write permission belongs solely to a checkout-free publishing job with no contents permission. Publication uses inline workflow logic and data-only model/deterministic outputs: the model base SHA must be present, 40-hex and equal to both the deterministic base SHA and event base SHA before any API request. Head pins and fingerprints must also agree. The publisher revalidates live PR metadata before updating the sticky comment and never invokes Git or models.

All available primary-model slots are attempted before fallback slots. A proven zero-cost, no-model-call startup failure receives one immediate retry; authentication, capacity, timeout and model errors do not. The first valid PASS or FAIL stops further attempts. Empty, inconsistent or malformed verdicts, unprepared inputs, drafts, cancelled attempts and stale targets never count as a PASS. A final live PR revalidation precedes the sticky review comment and gate result.

## Configuration

Repository secret names are `OSS_HYGIENE_PRIVATE_TERMS` and `CLAUDE_CODE_OAUTH_TOKEN_1` through `CLAUDE_CODE_OAUTH_TOKEN_7`. Values must never appear in source, logs or comments. OAuth slots use subscription capacity; these workflows do not request API keys.

Repository variables have these defaults:

| Variable | Default |
| --- | --- |
| `AI_REVIEW_MODEL` | `claude-opus-5-5` |
| `AI_REVIEW_MODEL_FALLBACK` | `claude-sonnet-5-5` |
| `AI_REVIEW_MAX_TURNS` | `80` |
| `AI_REVIEW_TIMEOUT_MINUTES` | `60` |

Regenerate with `pnpm run oss:hygiene:workflow` and `pnpm run ai:review:workflow`. Focused workflow tests assert byte-for-byte generator parity, pinned actions, event/secret separation, deterministic dependencies and shell contracts. The handwritten `ci.yml` runs separate `check` and `smoke` jobs with frozen dependencies and repository Node/pnpm versions; Chromium is installed before `check`.

## Bootstrap and operations

The gates intentionally fail closed until their trusted base contains the scripts, prompts and policy. Land the supporting files before enabling the generated workflows. Workflow files are delivered separately for an identity with workflow-write permission. Configure required check names only after observing their runs; this document does not modify repository rulesets.

A maintainer resolves capacity failures by restoring a configured subscription slot, not by accepting an empty verdict. For fork PRs, import the reviewed change to a repository-owned branch; do not expose secrets to the fork or execute its checkout. CI, hygiene and code review must all evaluate the final candidate again after a change.

See `SECURITY.md` for vulnerability reporting guidelines.
