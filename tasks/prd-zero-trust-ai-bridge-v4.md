# PRD v4: zero-trust-ai-bridge commands run with an injected secret

Status: accepted by the owner on 2026-11-20 with every recommended answer of §12 ("wszystko wg
rekomendacji"); nothing in it is built yet. Addendum to
[`tasks/prd-zero-trust-ai-bridge.md`](prd-zero-trust-ai-bridge.md) (*v1*),
[`tasks/prd-zero-trust-ai-bridge-v2.md`](prd-zero-trust-ai-bridge-v2.md) (*v2*) and
[`tasks/prd-zero-trust-ai-bridge-v3.md`](prd-zero-trust-ai-bridge-v3.md) (*v3*). Security basis
[`docs/threat-model.md`](../docs/threat-model.md) (*TM §n*). Basis of the request: the owner's
words of 2026-11-19 (cited as *Brief*, quoted in §1).

## Introduction: the premise changes

**Until now the bridge has promised that a stored secret's value never leaves it: agents use
a secret through the bridge and never hold it (v3 SR-36). v4 adds a second path, off by
default, on which the bridge hands a value to the `ztab` CLI on a fleet device, which puts it
into one command it starts (`kubectl`, `git`, `gh`, any tool). From then on that value is on the
device, and every agent there can read it: for a secret the owner marks releasable, the bridge
controls who gets the value, when, how often and with whose approval, and records every
release, but it no longer hides the value from the agents it releases to.**

**Recommendation in brief.** Build option A (the command runs on the device) for v4, with
three owner switches that must all be on before any value leaves (the server, the secret, the
grant to a device credential), approval of every release by default, an approval-opened lease
as the counterpart of the owner's Touch ID window, and a ledger row for every release. Do not
run commands on the bridge (option B) now: it contradicts current server-side rules, cannot
reach the owner's own example target, and needs a sandbox per tool (§1.2). The HTTP path
(`http.request`) stays exactly as it is, and stays the better choice whenever a tool only needs
to call a public HTTPS API.

The owner's decisions are collected in §12 (eight questions, each with a recommended answer).

---

## 0. How to read this addendum

v1, v2 and v3 stay normative for everything this document does not change. Numbering
continues v3's: architecture sections from §3.47, goals from G17, requirements from FR-91 and
SR-44, stories from US-073, metrics from M26, owner actions from OA-18, file rows from E38,
exceptions from X3, design choices from D11, open questions from 28. Phases continue at
Phase 11. Section numbers §1 to §12 have v3's meaning; §1 also holds the design options. File
names, env names, routes and error codes follow the code on `main` at `37f6af2`.

| v3 text | Status in v4 | Replaced by |
|---|---|---|
| v3 §2.2 non-goal "any mode that puts a value into the agent's environment, files or argv" | **narrowed** | allowed only through a release (§3.48) of a secret whose release mode is not `off`; every other secret is unchanged |
| v3 §2.2 non-goal "Reading values back, by agents or by the owner" | **narrowed** | an agent credential with a release grant obtains the value (§3.51); the owner still never reads a value from the bridge (D7 holds for the owner, §3.53) |
| v3 SR-36 "secret values never leave the bridge, including to the owner" | **narrowed** | holds for every secret whose release mode is `off` (the default); for the others SR-44 applies |
| v3 G13 "no secret value leaves the bridge" | **narrowed by one surface** | the body of `POST /api/releases/:id/collect` is the only surface that carries a value; G13's planted-secret test runs unchanged on every other surface (G18) |
| v3 §11 rejection of agentsecrets' environment-variable mode | **superseded for released secrets** | the `env` target (§3.50), with the controls of §3.48 |
| v3 §3.46 credential-helper socket sketch | **partly answered on the device** | the `kubectl_exec_credential` and `git_credential` targets (§3.50); the value does not stay in the bridge, unlike the sketch |
| `credentialIssueInputSchema.grants` `.min(1)` (`core/contract/routes.ts`) | **relaxed** | an empty grant list is admitted for a connection-less credential, so a device can hold release grants only (§3.49) |

---

## 1. Overview

**The request (*Brief*, translated from Polish, 2026-11-19).** "I was counting on us having a
CLI program to which one passes the configuration of a command, the program that our Zero
Trust program is to invoke, injecting the token into a given place. A bit like the access to
the back office server is configured on my Mac right now: there 1Password injects the token,
with Touch ID." The setup he means: a kubeconfig whose user entry is an exec credential
plugin; `kubectl` runs the 1Password CLI, the owner confirms with Touch ID, the token goes to
`kubectl` and is never stored in a file. Asked earlier whether devices should be able to get
token values, he chose "reading a value as a separate, explicitly enabled option for chosen
secrets, logged and possibly approved". The instance on the test cluster is a sandbox for the
agents of the fleet's devices, inside his tailnet; the HTTP path stays as it is.

**What the product does today.** An agent never receives a value. It proposes an
`http.request`; the bridge injects the secret at the owner's placement, makes the call to an
allowlisted public host and returns the response with every listed encoding of the value
scrubbed (v3 §3.31-§3.33). Credentials are per agent, connection-less for secrets, with grants
constrained by pool and secret, in `auto` or `approval` mode (v3 §3.34, §3.35). No route,
command or UI returns a value.

**What it cannot do today.** A tool that needs the token itself (`kubectl`, `git`, `gh`, a
container registry login) cannot use a stored secret, and an API on the tailnet cannot be
reached at all: the egress policy refuses `100.64.0.0/10` and every other private range with no
override (v3 §3.32, §12 answer 22).

### 1.1 The design question: where the command runs

**Option A: on the device.** The `ztab` CLI obtains the value for one configured command and
injects it into the child process it starts (an environment variable, a placeholder in one
argument, standard input, a private temporary file), or answers a credential-helper protocol
(`kubectl` exec credential plugin, `git` credential helper). The value then exists on the
device; an agent of the same uid can read it from the child or ask the bridge for it directly.

**Option B: on the bridge.** A new operation in which the bridge itself runs a configured
command with the secret injected and returns its scrubbed output, as it does for HTTP. The
value stays hidden from the agent.

**Option C: both**, chosen per command profile.

### 1.2 The options against the threat model

| | A: device | B: bridge | C: both |
|---|---|---|---|
| Value hidden from the agent | **no** for a released secret; yes for every other secret | yes, if the sandbox and per-tool argument rules below hold | per profile |
| Server-side code change | small: routes, tables, approval; no process execution | large: the server starts processes, which `server-side-no-process-or-datagram` (dependency-cruiser) and ESLint refuse today in `core/server`, `adapters` and `apps/server`, because a child process bypasses the egress address policy (TM §12, A3) | B's, plus A's |
| Network reach of the command | the device's: the tailnet, the back office cluster, any host the device reaches | the bridge's: every v3 §3.32 rule (one resolution, public addresses only, TLS pinning, host allowlist) applies only to the egress adapter, so a tool binary opening its own sockets needs a network sandbox with its own egress policy; the owner's own example (a cluster API on the tailnet) is a private target, refused by v3 §12 answer 22 | — |
| What an agent-chosen argument can do | nothing beyond what holding the value already allows | send the value elsewhere: `kubectl --server=https://<attacker>` or `git push https://<attacker>/…` hands the token to that host, so each tool needs an argument policy as strict as v3's placement and host rules | — |
| Interactive and streaming commands (`kubectl exec -it`, `logs -f`, `port-forward`, `git push` progress) | work: the child owns the device's terminal | do not fit a request and response ledger item | — |
| Local files (`kubectl apply -f`, a `git` working tree) | work | must be uploaded to the bridge; the bridge image must carry every tool | — |
| Output scrubbing | none on the device (the agent holds the value anyway) | arbitrary text and binary output, terminal escapes | — |
| Approval and ledger | per release, before the value leaves | per command, as for `http.request` | — |
| Fits the owner's example (Touch ID before `kubectl`) | yes: approval or a lease before the value goes to `kubectl` | no: `kubectl` would run on the bridge, not on the owner's or agent's device | — |

**What A keeps.** Central custody, encryption at rest, rotation and revocation in the bridge
(v3 §3.30); the owner's per-secret choice; owner approval before every value leaves, or a
lease the owner opened; rate limits; one ledger row and audit events per release; the HTTP path
unchanged; no process execution on the server. **What A gives up.** For a released secret:
SR-36, scrubbing, the host allowlist and the "use is not read" property (SR-38). Once released,
a value can be copied, kept and used from anywhere until it is revoked at the provider.

**What B keeps.** The value stays in the bridge. **What B gives up.** The server-side
process ban; v3's closed-world egress, unless a sandbox per command rebuilds it; reach to the
tailnet unless v3 §12 answer 22 is reversed; interactive commands; and it needs a policy per
tool against argument-based exfiltration. Each of these is a project of its own, and the
owner's example would still not work.

**C** carries all of B's cost for the profiles that use B.

### 1.3 Recommendation

**Option A for v4.** It is what the owner described, it works for the tools the fleet uses
with targets on the tailnet, and its cost is honest and local: a releasable secret is a
secret the granted devices' agents hold. The design keeps that set small and visible: release
is off server-wide by default (`ZTAB_RELEASE_ENABLED`), off per secret by default, granted
per device credential and per command profile, approved per release by default, bounded by
rate, and recorded. B stays a later option for a secret that must stay hidden while a tool
needs it; it needs its own threat-model section and an owner decision on v3 §12 answer 22.

On the **test cluster** this changes nothing about who can read values: agents there are
owner-equivalent and the instance may hold only values an agent may hold directly
(TM §1, recorded exception). On a **real vault** release would be the first path by which agents
obtain values; §12 question 35 asks the owner when, if ever, to enable it there.

---

## 2. Goals and non-goals

### 2.1 Goals

v1 G1-G7, v2 G8-G12 and v3 G13-G16 remain, with G13 narrowed as §0 states. Added:

- **G17 — No value leaves without three owner decisions and an owner act.** Zero collected
  releases unless the server switch was on, the secret's release mode was not `off`, a live
  release grant named the collecting credential and the profile, and an owner approval of
  that grant and profile configuration either approved the release or opened the lease it ran
  under. Measured by: a ledger invariant query in smoke over `secret_releases` joined with the
  grant and the approving audit event.
- **G18 — Every value delivery is recorded, and a value appears on no other surface.**
  Exactly one `release.collected` audit event per successful collect, carrying credential,
  profile, secret and version, never the value; the planted-secret test of v3 G13 extended to
  the release routes, the release audit payloads, the server log and every CLI output except
  the child process and the two helper outputs (§3.50). Measured by: a count test and the
  extended planted-secret test.
- **G19 — The HTTP path does not change.** Every v3 test passes unchanged; a secret whose
  release mode is `off` behaves exactly as in v3. Measured by: the v3 suites green with no
  edits outside the rows of §3.61.

### 2.2 Non-goals

- **Commands run on the bridge** (option B) and any process execution in the server.
- **Unattended release without any owner act.** No `auto` release mode; the closest is a lease
  that an owner approval opens (§12 question 29).
- **A device-side cache** of values between commands. Every command start is one release.
- **Values to the owner.** No owner route, command or UI returns a value (D7 holds for the
  owner); the owner re-reads a value from its source.
- **Client certificates and multi-line values** (an mTLS kubeconfig, an SSH key). Value rules
  stay v3 §3.30's: printable ASCII without whitespace, 16..8192 bytes.
- **Protection against an agent on a granted device.** §3.52 states what the device can and
  cannot enforce; nothing in v4 hides a released value from an agent of the same uid.
- **Revocation at the provider.** As in v3, revoking in the bridge does not invalidate copies
  already released.

---

## 3. Architecture additions (normative)

### 3.47 Threat model delta

**New assets.**

| # | Asset | Where it lives |
|---|---|---|
| A5 | Released values | on the device, for as long as the command or the tool keeps them: the CLI's memory, the child's environment, argument list, standard input pipe or private temporary file, `kubectl`'s in-process credential cache until `expirationTimestamp`, and whatever the tool itself persists (`docker login` writes its own file) |
| A6 | Release configuration: each secret's release mode, command profiles, release grants, leases | `secrets.release_mode`, `release_profiles`, `release_grants` (plaintext, owner-only writes) |
| A7 | Device credentials with release grants | the agent token file on each device; during a lease, a stolen token yields values without any owner act |
| A8 | The release ledger | `secret_releases` and the `release.*` audit events: which device got which version of which secret, when, approved by whom |

**Attacker goals and mitigations.** The attacker is an agent on a granted device (honest but
injected, or hostile), unless stated otherwise.

| Goal | Path | Mitigation |
|---|---|---|
| Read a non-releasable secret | any release route | release mode `off` refuses every new request and every collect (`release_disabled`); only these checks come first: at request the kill switch, the server switch, the grant check (an unknown and an ungranted profile name give the same error, so profile names stay hidden) and the `clientRef` replay (a replay returns the caller's own earlier release, never a value); at collect the kill switch and the server switch, the release status, the credential, the grant, the lease of a lease release, the profile and the secret's revocation; the HTTP path is unchanged (G19) |
| Read a releasable secret without an owner act | request releases in a loop; wait for the owner to approve by habit | approval per release by default; the approval screen names device, profile, secret and the free arguments the device claims; at most `ZTAB_RELEASE_MAX_PENDING` pending releases per credential; a lease only from an owner approval and only for a grant in `lease` mode |
| Get a value through another device's grant | present another credential | grants are per credential and profile; collect only by the credential that requested |
| Collect twice or late | replay `collect` | one collect per release, within `ZTAB_RELEASE_COLLECT_SECONDS` of the approval |
| Get a value after the owner changed the configuration | race a profile, grant or secret change against a pending or approved release | collect re-checks every condition (§3.51); a profile change ends its leases and fails approved, uncollected releases |
| Make the owner approve something other than what was shown | change the release between render and approve | the approval carries `expectedReleaseHash` over the rendered binding; a mismatch is `approval_invalid` |
| Use the value outside the profile | call `collect` directly, read the child's environment, the temporary file or the pipe, replace the executable | **not mitigated**: the profile is enforced on the device only, against mistakes (§3.52, residual 12) |
| Read the value in transit | a plain `http` server URL | the CLI refuses a non-loopback `http:` server for release commands (`insecure_server`) |
| Flood the owner's approvals or the ledger | many requests | per-credential pending cap (at most `ZTAB_RELEASE_MAX_PENDING` releases wait at one time; a cancel frees a place), per-grant daily bucket (it counts collects: once the day's collects of the grant reach `releasesPerDay`, requests and collects are refused), and the credential's inbound bucket, the only bound on requests that are never collected: a request-and-cancel loop adds a ledger row, two audit events and one owner notification per round |

**Residual risks** (stated in `docs/threat-model.md` by US-080, numbered after TM §12's ten):

11. **A released value is held by every agent of the granted device.** The bridge cannot
    hide it from a process of the same uid, cannot stop it from being copied, sent to any host
    or kept after the command ends. Treat a releasable secret as a secret those agents hold,
    and mint it with the narrowest scope the provider offers.
12. **The command profile binds nothing on a hostile device.** An agent holding the device
    token can call the release routes itself and receive the value without starting the
    profile's command; it can also read the child's environment (on Linux,
    `/proc/<pid>/environ` of a same-uid process), the temporary file while it exists, or swap
    the executable between the CLI's check and the start. The profile is a declared purpose
    shown to the owner and checked by an honest CLI, not a boundary.
13. **A lease is a window of unattended releases.** During a lease every request of that
    grant is released without the owner, so a stolen device token or a hostile agent gets the
    value at once. Leases are off unless both the secret and the grant say `lease`, are bounded
    by `ZTAB_RELEASE_MAX_LEASE_SECONDS`, and end on any configuration change.
14. **Copies outlive revocation in the bridge.** Rotating or revoking a secret stops new
    releases; released copies stay valid until the token is revoked at the provider. The
    release ledger lists which devices received which version.
15. **The `arg` target is visible to every local user** of the device through the process
    list, not only to the same uid. It needs an owner acknowledgement per profile and makes
    doctor warn.
16. **Approval of untrusted claims.** Free arguments, host name and working directory are
    what the device says; the owner approves a release to a device credential, not a command.
17. **Owner-equivalent agents approve their own releases** wherever agents hold the owner
    token, which is the case on the test cluster (TM §1, recorded exception). There, approval
    separates nothing, as it already does for `http.request`.

**Controls that stay.** TM §1 (agents never hold the owner token on a real deployment), §1b,
§2 (the web UI never receives a value: no owner capability can collect, so a confused-deputy
page cannot make the owner's browser fetch one), §7 (tamper-evident audit chain), §12 controls
for every secret whose release mode is `off`.

### 3.48 Release model

A **release** gives the current value of one secret to one agent credential, once, for one
named **command profile**. Three owner switches must be on, and stay on until the collect:

1. the server switch `ZTAB_RELEASE_ENABLED=true` (default `false`);
2. the secret's `releaseMode`: `off` (default), `approval` or `lease`;
3. a **release grant** of the profile to the credential, in mode `approval` or `lease`, where
   `lease` is admitted only when the secret's mode is `lease`.

Then one owner act per release: an approval of that release, or a lease that an owner
approval of the same grant opened and that has not ended. The effective mode is the stricter
of the secret's and the grant's.

Releases are not ledger operations. They do not go through projects, previews, the executor
or undo: a release makes no outbound call, has nothing to preview beyond its own binding, and
its result (the value) must never be stored in an operation result. They reuse credentials,
capabilities, the owner-object pattern of v3 pools, the audit chain, the rate limit table,
the kill switch and the owner notification webhook (D11).

Grants live on owner objects, not on the credential, so the owner can grant and remove a
profile for an existing device without reissuing its token. This follows v3 §3.29's live pool
membership: every grant change is audited and listed on the credential (`ztab cred list`).

### 3.49 Data model

Migrations start at `drizzle/0019_…`. Timestamps `timestamptz`, ids UUID v4, names slugs as in
v3 §3.30.

**`secrets`** gains `releaseMode: 'off' | 'approval' | 'lease'`, default `off`. A change is
audited as `secret.release_mode_changed` and does **not** bump `configVersion`, so it never
makes a queued `http.request` stale (v3 §3.34). Setting it lower ends the leases and fails the
pending and approved releases it no longer admits.

**`release_profiles`**

| Field | Type | Notes |
|---|---|---|
| `id`, `name` | uuid, slug | `name` unique, immutable |
| `description` | string 0..500 | owner text; shown to the granted agents |
| `secretId` | uuid | exactly one secret; immutable (a new secret needs a new profile) |
| `target` | `ReleaseTarget` (jsonb) | §3.50 |
| `command` | `ReleaseCommand \| null` (jsonb) | required for child targets, `null` for helper targets (§3.50) |
| `argvAcknowledged` | boolean | must be `true` for the `arg` target |
| `configVersion` | integer ≥ 1 | bumped by every change to `target`, `command`, `argvAcknowledged` |
| `createdAt`, `updatedAt`, `deletedAt` | iso | delete is soft; the row stays for the ledger |

**`release_grants`**

| Field | Type | Notes |
|---|---|---|
| `profileId`, `credentialId` | uuid | primary key; the credential must be connection-less and unrevoked |
| `mode` | `approval` \| `lease` | `lease` only when the secret's mode is `lease` at grant time; re-checked at collect |
| `leaseSeconds` | integer 60..`ZTAB_RELEASE_MAX_LEASE_SECONDS` \| null | required for `lease` |
| `releasesPerDay` | integer ≥ 1 | default `ZTAB_RELEASE_DEFAULT_PER_DAY` |
| `leaseUntil` | iso \| null | set by an owner approval that opens a lease |
| `leaseConfigVersion` | integer \| null | the profile `configVersion` the lease was opened for |
| `createdAt`, `removedAt` | iso | |

**`secret_releases`**

| Field | Type | Notes |
|---|---|---|
| `id` | uuid | |
| `credentialId`, `profileId`, `secretId` | uuid | |
| `profileConfigVersion` | integer | at request |
| `status` | §3.51 | |
| `clientRef` | string 1..64 \| null | idempotency per credential |
| `claim` | jsonb, untrusted | `{ freeArgs: string[], hostname, cwd, cliVersion, subcommand }`, at most 64 arguments and 8 KiB in total |
| `peer` | string | the socket peer as the server saw it |
| `bindingHash` | string | sha256 of the canonical JSON of credential id, profile id and `configVersion`, secret id and release mode, grant mode, the length of the lease an approval would open (the grant's `leaseSeconds` clamped to `ZTAB_RELEASE_MAX_LEASE_SECONDS` in force, the length §3.55 shows) and `claim` |
| `decidedBy` | `owner` \| `lease` \| null | |
| `openedLease` | boolean | whether the owner approval opened a lease |
| `createdAt`, `decidedAt`, `collectableUntil`, `collectedAt`, `expiresAt` | iso \| null | |
| `secretVersion` | integer \| null | the version collected |
| `refusal` | `{ code, reason }` \| null | why a collect was refused |
| `report` | jsonb, untrusted \| null | `{ exitCode, signal, durationMs }` sent by the CLI after the child ended |

No column holds a value. The retention sweep purges `claim` and `report` with the rule of the
ledger payloads (`ZTAB_LEDGER_RETENTION_DAYS`); the row and its audit events stay.

**Credentials.** `credentialIssueInputSchema.grants` admits an empty array when `connectionId`
is absent, so a device may hold release grants only. Nothing else in the credential changes.

### 3.50 Command profiles

A **command profile** is an owner object that names one secret, where its value goes, and,
for targets that start a process, which process. **It is stored on the bridge and only the
owner creates, changes or deletes it** (`release:manage`); a device downloads it at release
time and never reads a local definition, so the owner sees and approves the same profile the
CLI applies. An agent can list the profiles granted to its credential, nothing more.

**Targets** (where the value goes):

```ts
export type ReleaseTarget =
  | { kind: 'env'; name: EnvName }
  | { kind: 'stdin'; trailingNewline: boolean }
  | { kind: 'file'; pathEnv: EnvName }
  | { kind: 'arg' }
  | { kind: 'kubectl_exec_credential'; expirySeconds: number }
  | { kind: 'git_credential'; host: string; username?: string }
  | { kind: 'stdout' };
```

| Kind | Starts a child | Where the value goes | Value kinds |
|---|---|---|---|
| `env` | yes | the child's environment variable `name` | `token` |
| `stdin` | yes | written to the child's standard input, followed by `\n` when `trailingNewline`, then the pipe is closed; the child gets no other input | `token` |
| `file` | yes | a file of mode `0600` in a new `0700` directory under `$XDG_RUNTIME_DIR` (else the OS temporary directory), its path in the child's variable `pathEnv`; both removed when the child ends or the CLI is interrupted | `token`; `basic` as one line of JSON `{"username","password"}` |
| `arg` | yes | replaces the placeholder `{{ztab:value}}`, which occurs exactly once in exactly one fixed argument | `token`; needs `argvAcknowledged` |
| `kubectl_exec_credential` | no | standard output, as an `ExecCredential` of `client.authentication.k8s.io/v1` with `status.token` and `status.expirationTimestamp` = now + `expirySeconds` (60..3600), cut to the lease end when a lease applies | `token` |
| `git_credential` | no | standard output, as the reply of a git credential helper to `get`: `username=…` and `password=…` lines, only when the request's `protocol` is `https` and its `host` equals `host` | `basic`, or `token` with `username` set |
| `stdout` | no | standard output, the value alone (`basic`: one line of JSON); the owner's "reading a value as a separate, explicitly enabled option" | both |

`EnvName` matches `^[A-Z_][A-Z0-9_]{0,127}$` and is none of `PATH`, `HOME`, `NODE_OPTIONS`, and
no name starting with `ZTAB_`, `LD_` or `DYLD_`: the value must not change how the child is
loaded or how the CLI runs.

**Command** (child targets only), the fixed and free parts:

```ts
export interface ReleaseCommand {
  executable: string;               // absolute path, 1..4096 bytes, no NUL
  sha256: string | null;            // optional pin of the executable's content
  fixedArgs: readonly string[];     // 0..32, each 0..4096 bytes, no NUL; placed first
  freeArgs: 'none' | 'any';         // whether the device may append arguments after fixedArgs
  maxRunSeconds: number | null;     // 1..86400; the CLI stops the child after it
}
```

Fixed by the owner: the secret, the target, the executable and its optional digest, the
leading arguments, whether free arguments are admitted, the run limit. Free (when
`freeArgs: 'any'`): arguments the device appends after the fixed ones; the CLI sends them to
the bridge with the request (`claim.freeArgs`), where they are recorded and shown to the owner
as untrusted text. Free arguments may not contain `{{ztab:value}}` (`free_args_refused`). The
child starts with no shell (`shell: false`), in the caller's working directory, with the
caller's environment minus `ZTAB_TOKEN`, `ZTAB_TOKEN_FILE` and `ZTAB_OWNER_TOKEN_FILE`, plus the
target variable; signals the CLI receives are forwarded to it.

**Profile validation at create and change** (`validation` with the reason): a child target
without `command` or a helper target with one (`command_mismatch`); a value kind the target
cannot carry (`target_value_kind`); `arg` without exactly one placeholder or without
`argvAcknowledged` (`argv_unacknowledged`); a relative executable (`executable_not_absolute`).
Warnings: `argv_visible` (`arg`), `stdout_read` (`stdout`), `free_args_any`, and the list of
credentials whose grants the change affects.

### 3.51 Release lifecycle

| Status | Entered when | Next |
|---|---|---|
| `pending` | a request with no live lease | `approved`, `rejected`, `cancelled`, `expired` |
| `approved` | an owner approval, or a request under a live lease (`decidedBy: 'lease'`) | `collected`, `refused`, `collect_expired` |
| `collected` | the value was returned once | terminal |
| `rejected`, `cancelled`, `expired`, `refused`, `collect_expired` | owner rejection; agent or owner cancel; `ZTAB_RELEASE_PENDING_SECONDS` passed; a collect re-check failed; `ZTAB_RELEASE_COLLECT_SECONDS` passed after approval | terminal |

**Request** (`POST /api/releases`, agent). Checks in order: kill switch; server switch; the
profile name is granted to the caller, an unknown and an ungranted name give the same error;
secret release mode not `off`; secret not revoked and with an undestroyed current version;
claim within limits and admitted by `freeArgs`; pending cap; daily bucket of the grant. A
replay with the same `clientRef` returns the first release. Under a live lease
(`leaseUntil > now`, `leaseConfigVersion` equal to the profile's, grant and secret both in
`lease`) the release is created `approved` with `collectableUntil` set; otherwise `pending`,
and the owner notification webhook sends `release.awaiting_approval`.

**Approval** (`POST /api/releases/:id/approve`, owner) carries `expectedReleaseHash`, which
must equal `bindingHash` (`approval_invalid` otherwise), and `openLease` (default `true` for a
grant in `lease` mode, refused for `approval` mode). Opening a lease sets
`leaseUntil = now + leaseSeconds` and `leaseConfigVersion` on the grant.

**Collect** (`POST /api/releases/:id/collect`, the requesting credential only; any other
caller gets `not_found`). Re-checks, before reading the value: status `approved` and within
`collectableUntil`; kill switch and server switch; credential unrevoked and unexpired; grant
present and its mode still admitted; profile not deleted and `configVersion` equal to the
request's; secret not revoked, release mode still admitting the effective mode, current
version undestroyed. A failed re-check sets `refused` with the reason and returns that error.
On success the bridge decrypts the current version, returns it once, sets `collected`,
`collectedAt` and `secretVersion`, appends `release.collected`, consumes the bucket, and sets
the secret's `lastUsedAt`. The response carries `Cache-Control: no-store`; the request logger
never records its body (test).

```ts
export const releaseCollectOutputSchema = z.strictObject({
  release: releasePublicSchema,
  profile: releaseProfileAgentSchema,
  secret: z.strictObject({ pool: secretSlugSchema, name: secretSlugSchema, version: z.number().int().positive() }),
  value: z.discriminatedUnion('kind', [
    z.strictObject({ kind: z.literal('token'), value: z.string() }),
    z.strictObject({ kind: z.literal('basic'), username: z.string(), password: z.string() }),
  ]),
  leaseUntil: z.iso.datetime().nullable(),
});
```

**Report** (`POST /api/releases/:id/report`, the requesting credential, once, after
`collected`): exit code, signal and duration, stored as untrusted. A missing report means
nothing.

**What ends a lease.** Its time; `ztab release lease end`; removal of the grant; a profile
change or delete; the secret's mode set below `lease`; a rotation, rollback or revoke of the
secret; revocation of the credential. Each is audited as `release.lease_ended` with the cause.

**Audit actions** (payloads never carry a value): `secret.release_mode_changed`,
`release.profile_created`, `release.profile_changed`, `release.profile_deleted`,
`release.grant_added`, `release.grant_removed`, `release.lease_opened`, `release.lease_ended`,
`release.requested`, `release.approved`, `release.rejected`, `release.cancelled`,
`release.expired`, `release.refused`, `release.collected` (credential, profile, secret, version,
`decidedBy`), `release.reported`. `auditSubjectSchema` gains `releaseId?` and `profileId?`.

### 3.52 What the device can and cannot enforce

The CLI on the device applies the profile faithfully. That protects against mistakes, not
against an agent that wants the value: the agent runs the CLI, so it holds the device token
the CLI uses, and it runs under the same uid as the child.

| Control | Enforced by | Holds against a mistaken agent | Holds against an agent that wants the value |
|---|---|---|---|
| Server switch, release mode, grant, profile name | bridge | yes | yes |
| Owner approval or a lease the owner opened | bridge | yes | yes, until the collect |
| Pending cap, daily bucket, one collect per release, collect window | bridge | yes | yes |
| A record of every release with device credential and version | bridge | yes | yes |
| Re-check at collect after any configuration change | bridge | yes | yes |
| Executable path and digest | CLI | yes | no: the agent can collect without starting anything, or replace the file between check and start |
| Fixed arguments; free arguments only when admitted | CLI | yes | no |
| Value only in the target: not in the agent's own environment, shell history or argv, not on disk after the child ends | CLI | yes | no: a same-uid process can read the child's environment, the file while it exists, and the pipe |
| `ZTAB_TOKEN` and the token file variable removed from the child's environment | CLI | yes | no |
| Free arguments, host name, working directory in the ledger | CLI claim, bridge record | informative | no: untrusted text |
| Refusal of a plain `http` server | CLI | yes | no |

**Consequence.** A grant means "this device's agents may hold this secret, after an owner act
each time or within a lease". The profile names the purpose and keeps an honest agent from
spreading the value further than the command needs. Nothing in v4 makes the profile a
boundary; a device-side broker under a separate uid could narrow residual 12 and is not in
this version.

### 3.53 HTTP API additions

Same envelope, `authorize(ctx, capability)` rule and generated `docs/http-api.md`. New
capabilities: `release:manage`, `release:approve` (owner), `release:read` (owner; agent for its
own releases), `release:request` (agent). No owner capability collects.

| Method + path | Capability | Purpose | Notable errors |
|---|---|---|---|
| `GET /api/release-profiles` | `release:read` (owner) | list profiles with grants and lease state | — |
| `POST /api/release-profiles` | `release:manage` | create a profile; returns warnings | `validation`, `conflict`, `not_found` |
| `GET /api/release-profiles/:id` | `release:read` (owner) | one profile, its grants, recent releases | `not_found` |
| `PATCH /api/release-profiles/:id` | `release:manage` | change target, command, acknowledgement; bumps `configVersion`, ends leases | `validation`, `not_found` |
| `DELETE /api/release-profiles/:id` | `release:manage` | soft delete; removes grants, ends leases | `not_found` |
| `PUT /api/release-profiles/:id/grants/:credentialId` | `release:manage` | add or change a grant `{ mode, leaseSeconds?, releasesPerDay? }` | `validation`, `not_found` |
| `DELETE /api/release-profiles/:id/grants/:credentialId` | `release:manage` | remove a grant; ends its lease | `not_found` |
| `POST /api/release-profiles/:id/grants/:credentialId/end-lease` | `release:manage` | end a lease now | `not_found` |
| `GET /api/releases` | `release:read` | list releases (`status`, `profile`, `credential` filters; an agent sees its own) | — |
| `GET /api/releases/:id` | `release:read` | one release | `not_found` |
| `POST /api/releases/:id/approve` | `release:approve` | `{ expectedReleaseHash, openLease? }` | `approval_invalid`, `conflict`, `not_found` |
| `POST /api/releases/:id/reject` | `release:approve` | reject a pending release | `conflict`, `not_found` |
| `POST /api/releases/:id/cancel` | `release:read` | cancel a pending release (agent: its own) | `conflict`, `not_found` |
| `GET /api/registry/releases` | `release:request` | profiles granted to the caller: name, description, secret `<pool>/<name>`, target, command, grant mode, `leaseUntil` | — |
| `POST /api/releases` | `release:request` | `{ profile, claim, clientRef? }` → the release | `forbidden`, `validation`, `rate_limited` |
| `POST /api/releases/:id/collect` | `release:request` | the value, once (§3.51) | `forbidden`, `conflict`, `not_found`, `credential_expired` |
| `POST /api/releases/:id/report` | `release:request` | exit code, signal, duration | `conflict`, `not_found` |
| `GET /api/cli/bundle` | none | the CLI bundle of the running commit (§3.58); `/api/health` gains `cliBundleSha256` | — |

`PATCH /api/secrets/:id` accepts `releaseMode`; `secretPublicSchema` and the agent's
`secretsAvailableOutputSchema` gain it, so an agent can see that a secret it calls through
HTTP may also be held by devices. Every row becomes an `API_ROUTE_DOCS` entry.

### 3.54 CLI additions

**Owner.**

| Command | Maps to |
|---|---|
| `ztab secret set <pool>/<name> --release off\|approval\|lease` | `PATCH /api/secrets/:id` |
| `ztab release profile create <name> --secret <pool>/<name> --target '<spec>' [--exec <path> [--sha256 <hex>] [--args-json '<array>'] [--free-args none\|any] [--max-run <duration>]] [--acknowledge-argv] [--description …]` | create |
| `ztab release profile list` / `show <name>` / `set <name> …` / `delete <name>` | profile routes |
| `ztab release grant <profile> --cred <name> --mode approval\|lease [--lease <duration>] [--per-day <n>]` / `ztab release ungrant <profile> --cred <name>` | grant routes |
| `ztab release pending` / `ztab release history [--profile p] [--cred c]` | `GET /api/releases` |
| `ztab release approve <id> [--hash <bindingHash>] [--no-lease]` / `ztab release reject <id>` | approve, reject; `approve` sends the `--hash` of a binding the owner reviewed (`ztab release pending` prints every pending binding in full with its hash), or, on a terminal, renders the binding and sends its hash only after a y/N confirmation; without either it sends nothing |
| `ztab release lease end <profile> --cred <name>` | end-lease |
| `ztab cred create … --token-out <path>` | writes the new token to a new `0600` file instead of `data.token` |

**Target grammar** (`--target`): `env:<NAME>`, `stdin`, `stdin:no-newline`,
`file:<NAME>`, `arg`, `kubectl-exec-credential[:<duration>]` (default 5 minutes),
`git-credential:<host>[:<username>]`, `stdout`.

**Agent (device).**

| Command | What it does |
|---|---|
| `ztab release list` | `GET /api/registry/releases` |
| `ztab release run <profile> [-- <free args>…]` | child targets: fetch the profile, check the executable (absolute, regular file, executable, digest when pinned) and the free arguments, request, wait for approval (`--wait-timeout`, default 300 s; one line on stderr with the release id; Ctrl-C cancels the release), collect, start the child, pass its exit code through, report |
| `ztab release exec-credential <profile>` | `kubectl_exec_credential`: request, wait, collect, print the `ExecCredential`; reads `KUBERNETES_EXEC_INFO` when set and refuses another `apiVersion` |
| `ztab release git-credential <profile> get\|store\|erase` | `git_credential`: for `get`, reads the attributes from stdin and answers only a matching `https` host; `store` and `erase` do nothing and exit 0 |
| `ztab release print <profile>` | `stdout`: prints the value |
| `ztab release status <id>` | `GET /api/releases/:id` |

Every release command refuses a non-loopback `http:` server (`insecure_server`) and a profile
whose target does not belong to the subcommand (`target_mismatch`). Before the child starts
the CLI exits with the taxonomy code, the `--json` envelope going to stderr; after it starts,
the CLI exits with the child's code (a signal `n` gives `128 + n`), so `--json` never shares
stdout with the child. `ZTAB_TOKEN_FILE` joins the CLI environment schema, so a kubeconfig or
git configuration can point at the device token without a flag.

**Example 1: `kubectl` through the exec credential plugin** (the owner's Touch ID setup, with
an approval or a lease in place of Touch ID). Owner:

```sh
ztab secret set fleet-test/kube-agent --release lease
ztab release profile create kube-test-1 --secret fleet-test/kube-agent \
    --target kubectl-exec-credential:10m --description 'kubectl on test-1 as the agent user'
ztab release grant kube-test-1 --cred node-exec --mode lease --lease 1h
```

Device kubeconfig, user entry:

```yaml
users:
- name: ztab-kube-test-1
  user:
    exec:
      apiVersion: client.authentication.k8s.io/v1
      command: ztab
      args: ["release", "exec-credential", "kube-test-1"]
      env:
      - name: ZTAB_SERVER
        value: https://bridge.example.invalid/ztab
      - name: ZTAB_TOKEN_FILE
        value: /home/user/.config/zero-trust-ai-bridge/test-1/agent-token
      interactiveMode: Never
```

The first `kubectl get pods` waits; stderr shows the release id. The owner approves in the
web UI or with `ztab release approve <id>`, which opens the one-hour lease; the plugin prints
`{"apiVersion":"client.authentication.k8s.io/v1","kind":"ExecCredential","status":{"token":"<value>","expirationTimestamp":"<now + 10 min>"}}`
and `kubectl` proceeds. Every later `kubectl` process within the hour is one more release,
recorded, with no wait. `kubectl` keeps the token in memory only, until the expiration.

**Example 2: an environment variable.** Owner:

```sh
ztab secret set fleet-test/github-agent --release approval
ztab release profile create gh-fleet --secret fleet-test/github-agent \
    --target env:GH_TOKEN --exec /usr/bin/gh --free-args any
ztab release grant gh-fleet --cred node-exec --mode approval
```

Device:

```sh
ztab release run gh-fleet -- issue list --repo <owner>/<repo>
```

The owner sees `gh-fleet`, `fleet-test/github-agent`, `/usr/bin/gh` and, as untrusted text,
`issue list --repo <owner>/<repo>`; after approval `gh` runs with `GH_TOKEN` in its environment
only.

**Example 3: standard input.** Owner:

```sh
ztab release profile create registry-login --secret fleet-test/registry-password \
    --target stdin --exec /usr/bin/docker --free-args none \
    --args-json '["login","registry.example.com","--username","agent","--password-stdin"]'
ztab release grant registry-login --cred node-exec --mode approval
```

Device: `ztab release run registry-login`. `docker` then stores its own copy of the credential
on the device (residual 11): the profile governs the hand-over, not what the tool keeps.

**Example 4: git.** `git config credential.https://git.example.com.helper '!ztab release git-credential git-example'`
with a profile of target `git-credential:git.example.com:agent`; every `git fetch` or
`git push` to that host is one release.

### 3.55 Web UI additions

- **Secrets page**: a release column (`off`, `approval`, `lease`) and, on the secret, its
  profiles, the credentials granted each, live leases with their end and an "End lease"
  button, and recent releases (device credential, profile, version, time, decided by). The
  release mode editor states, before the confirm step, "Devices granted this secret can read
  its value. Revoking it here does not revoke copies; revoke at the provider."
- **Profiles**: list, create and edit forms with the target grammar of §3.54 as fields; the
  `argv_visible`, `stdout_read` and `free_args_any` warnings before confirm.
- **Releases waiting for approval**: a list beside the project approvals and a count in the
  navigation. Trusted labels, each bound by the binding hash: device credential, profile, secret
  name, target kind, executable and fixed arguments, effective mode, and the length of the lease
  the approval would open (clamped to the bound in force, the length the hash binds), counted
  from the approval. In a separate group marked as not part of
  the approval: the secret's pool and current version (a release gives the version current at
  its collect) and the request and expiry times. Untrusted lane: free arguments, host name, working
  directory, CLI version. A fixed banner: "Approving gives this device the value. It cannot be
  taken back." Approve (with "open a lease" when the grant allows it) and Reject. The page
  sends `expectedReleaseHash` of what it rendered.
- No page ever receives or renders a value: no owner capability collects (§3.53).

### 3.56 Error taxonomy additions

No new error code; new `details.reason` values on existing codes:

| Code (exit) | Reasons |
|---|---|
| `forbidden` (4) | `release_disabled_server`, `release_disabled` (secret mode `off`), `release_not_granted` (unknown or ungranted profile, same error), `release_mode_not_admitted`, `release_rejected`, `secret_revoked`, `secret_no_usable_version`, the kill switch |
| `conflict` (6) | `release_pending` (wait timed out; `details.releaseId`), `release_not_approved`, `already_collected`, `collect_expired`, `release_profile_changed`, `already_reported` |
| `validation` (2) | `free_args_refused`, `claim_too_large`, `command_mismatch`, `target_value_kind`, `argv_unacknowledged`, `executable_not_absolute`; CLI-local: `insecure_server`, `target_mismatch`, `executable_missing`, `executable_digest_mismatch`, `git_host_mismatch` |
| `approval_invalid` (22) | `release_hash_mismatch` |
| `rate_limited` (24) | `release_pending_cap`, `release_daily_bucket` |
| `not_found` (5) | a release of another credential, an unknown release id |

### 3.57 Limits and configuration

| Key | Default | Meaning |
|---|---|---|
| `ZTAB_RELEASE_ENABLED` | `false` | server switch; with `false` every agent release route returns `release_disabled_server`, owner configuration still works |
| `ZTAB_RELEASE_PENDING_SECONDS` | 600 | a pending release expires after it |
| `ZTAB_RELEASE_COLLECT_SECONDS` | 120 | an approved release must be collected within it |
| `ZTAB_RELEASE_MAX_LEASE_SECONDS` | 28 800 | upper bound of any grant's `leaseSeconds` |
| `ZTAB_RELEASE_MAX_PENDING` | 5 | pending releases per credential |
| `ZTAB_RELEASE_DEFAULT_PER_DAY` | 500 | a grant's daily bucket when the owner gives none (one `kubectl` process is one release) |

`ZTAB_KILL_SWITCH=agent-writes` and `all` refuse release requests and collects. **Doctor**
gains: `release.enabled` (warn when on), `release.lease` (warn per lease grant, names only),
`release.argv` (warn per `arg` profile), `release.stdout` (warn per `stdout` profile),
`release.overdue` (warn when approved releases past `collectableUntil` were not swept).

### 3.58 Fleet devices: what the product offers

The fleet's own repository carries the installer; the product offers it four things.

1. **A CLI that runs without a checkout.** Today the CLI runs as `pnpm -s run cli` or
   `apps/cli/bin/ztab`, both of which need the repository and its `node_modules`. v4 adds
   `pnpm run build:cli`, a self-contained bundle of `apps/cli` for Node ≥ 24, and the server
   serves the bundle of its own commit at `GET /api/cli/bundle` (no authentication; the bundle
   holds no secret) with its sha256 in `/api/health`, so a device installs the CLI that matches
   the instance it talks to.
2. **A token file the installer can move without printing it.** `ztab cred create
   --token-out <path>` (owner) writes a new `0600` file and prints no token.
3. **Configuration by environment.** `ZTAB_SERVER` and the new `ZTAB_TOKEN_FILE`.
4. **A check.** `ztab --json release list` and `ztab --json secrets available` show what the
   device may do.

Per device on the sandbox: the owner (on the test cluster, the deploying agent with the owner
token) issues one connection-less credential per device, as `docs/ops/test-server.md`
describes, adds release grants, and the installer places the bundle and the token file
(`0600`, directory `0700`). The owner token never goes to a device.

### 3.59 Scrubbing and the HTTP path

Nothing changes on the HTTP path. A releasable secret used through `http.request` is still
injected, allowlisted and scrubbed exactly as in v3, which still protects against accidental
reflection; it no longer keeps the value from the granted devices' agents. A released value
is outside the scrubber's reach: the CLI never prints a value itself except in the
`kubectl_exec_credential`, `git_credential` and `stdout` outputs, and it does not filter the
child's output, which may contain the value if the tool prints it. The bridge's own surfaces
(ledger, audit, logs, every other route) are covered by the extended planted-secret test (G18).

### 3.60 Migration

Additive only. `0019` adds `secrets.release_mode` with default `off`, `release_profiles`,
`release_grants`, `secret_releases` and the new audit actions; no existing row changes value,
so every existing secret keeps v3 behaviour and every existing credential keeps its grants.
Key rotation needs no change (no new encrypted column). Backups carry the new tables; restore
prints, next to v3's warning, the profiles and grants it restored, because a restore can bring
back a grant the owner removed. Rollback of the deployment: with `ZTAB_RELEASE_ENABLED=false`
the new tables are inert.

### 3.61 Deliberate exceptions and files touched

| # | Invariant | Exception | Why it is acceptable |
|---|---|---|---|
| X3 | v3 SR-36: no value leaves the bridge | `collect` returns a value to an agent credential | the owner asked for it (*Brief*); three owner switches, an owner act per release or lease, a record per release, and the default `off` everywhere bound it |

| # | File(s) | Change |
|---|---|---|
| E38 | `core/domain/release.ts` (new), `core/domain/secret.ts` | profiles, targets, grants, release statuses; `releaseMode` |
| E39 | `adapters/db/schema.ts`, `drizzle/0019_…`, `adapters/db/release-repository.ts` (new) | tables; MUST-ATOMIC request, approve, collect, profile and grant changes with their audit events |
| E40 | `core/server/usecases/releases.ts` (new), `core/server/ports.ts` | lifecycle, re-checks, leases, buckets |
| E41 | `core/domain/actor.ts`, `core/domain/audit.ts` | capabilities; audit actions and subjects |
| E42 | `core/contract/routes.ts`, `core/contract/notifications.ts`, `docs/http-api.md` | routes, schemas, `release.awaiting_approval` |
| E43 | `core/contract/routes.ts` (`credentialIssueInputSchema`), `core/server/usecases/credentials.ts` | empty grant list for connection-less credentials |
| E44 | `apps/server/src/app.ts`, `apps/server/src/composition.ts`, `apps/server/src/sweeper.ts`, `core/server/config.ts`, `.env.example` | mounting, wiring, expiry sweep, env keys, collect body excluded from logging, bundle route |
| E45 | `core/client/**`, `apps/cli/src/**`, `apps/web/src/**` | client methods, `ztab release …`, `ZTAB_TOKEN_FILE`, `--token-out`, the UI of §3.55 |
| E46 | `core/server/usecases/doctor.ts`, `apps/server/src/restore.ts` | doctor checks, restore listing |
| E47 | `docs/threat-model.md`, `docs/agents/README.md`, `docs/agents/skill/SKILL.md`, `docs/ops/test-server.md`, `README.md` | documentation |
| E48 | `adapters/db/repositories.ts`, `adapters/db/secret-repository.ts` | the release repository on the ledger, `releaseId` and `profileId` in the audit hash input, the claim and report purge of the retention sweep; leases ended inside rotation, rollback and revocation, in the global lock order |
| E49 | `adapters/db/seed.ts` | the G17 invariant and the G18 count of the smoke invariant query |
| E50 | `core/domain/index.ts`, `core/server/index.ts` | barrel exports of the release modules |
| E51 | `core/server/usecases/secrets.ts`, `core/server/usecases/health.ts`, `apps/server/src/notifier.ts` | the release mode on the secret views and in agent discovery, the lease audit factory on rotate, rollback and revoke; `cliBundleSha256` in `/api/health`; delivery of `release.awaiting_approval` |
| E52 | `Dockerfile`, `package.json`, `scripts/generate-http-api-doc.ts` | the CLI bundle build and its `build:cli` script; route documents that name their callers |
| E53 | `eslint.config.js` | `no-console` over `adapters/**` and `core/**` as well as `apps/server/**`; the process and egress import rules stay as they are |
| E54 | `ops/k8s/test-cluster/server.yaml` | the release switch of the test cluster instance only, following owner answer 35 (a) and OA-19 (audit D-1) |

E48 to E53 were added by the Phase 12 audit (finding N-15) for the shared files the stories
changed outside E38 to E47, each for a reason that follows from an accepted story; they await
the owner's acceptance. E54 was added by audit GATE-2 under the same N-15 decision to cover
the test cluster release switch of D-1; M28 remains 0.

Untouched (asserted by the US-080 story log): the project state machine, the executor, undo,
`http.request` and every file under `adapters/http/`, every Gmail and Drive handler, and the
server-side process and egress import rules.

---

## 4. User Stories

The v1 §4, v2 §4 and v3 §4 rules apply unchanged: one focused session per story, `pnpm run
check` and `pnpm run smoke` green, smoke only grows, zero code comments except a non-obvious
`// why:`, every new module wired by non-test code by the end of its story.

### Phase 11 — Commands run with an injected secret

### US-073: Release domain, tables and the server switch
**Description:** As an owner, I want each secret to carry a release mode, off by default, and the
server to refuse every release unless I switch it on, so nothing changes until I decide.

**Acceptance Criteria:**
- [ ] `core/domain/release.ts`: zod schemas for `ReleaseTarget`, `ReleaseCommand`, profile, grant and release (§3.49, §3.50); a test asserts no schema field holds a value
- [ ] Migration `0019` per §3.60; migration test: existing secrets read `releaseMode: 'off'`, existing credentials unchanged
- [ ] `releaseMode` on `PATCH /api/secrets/:id` and `ztab secret set --release`; audited `secret.release_mode_changed`; `configVersion` unchanged (test: a queued `http.request` stays executable)
- [ ] `ZTAB_RELEASE_ENABLED` in `serverEnvSchema` and `.env.example`, default `false`; doctor `release.enabled`
- [ ] Every v3 test passes unchanged (G19)
- [ ] `pnpm run check` and `pnpm run smoke` pass

### US-074: Command profiles and release grants
**Description:** As an owner, I want to define command profiles and grant them to device credentials, so I decide which device may get which secret for which purpose.

**Acceptance Criteria:**
- [ ] Profile and grant routes of §3.53 with `release:manage`, `release:read`; `API_ROUTE_DOCS`, `docs/http-api.md` regenerated
- [ ] Validation table of §3.50 (`command_mismatch`, `target_value_kind`, `argv_unacknowledged`, `executable_not_absolute`, `EnvName` refusals) and warnings `argv_visible`, `stdout_read`, `free_args_any`
- [ ] A grant needs a connection-less, unrevoked credential; `lease` needs the secret in `lease`; `leaseSeconds` bounded by `ZTAB_RELEASE_MAX_LEASE_SECONDS`
- [ ] Connection-less credentials may be issued with an empty grant list; a credential with a connection may not (test)
- [ ] `ztab release profile …`, `ztab release grant|ungrant`, target grammar of §3.54; `ztab cred list` shows release grants
- [ ] `pnpm run check` and `pnpm run smoke` pass

### US-075: Request, approval, lease and collect
**Description:** As an owner, I want every release to wait for my approval or run under a lease I opened, and to be collected once, so a value leaves only after my act and only to the device that asked.

**Acceptance Criteria:**
- [ ] Lifecycle of §3.51 with an injected clock: pending expiry, collect window, one collect, `clientRef` replay
- [ ] Request checks in order; an unknown and an ungranted profile name return the same error (test)
- [ ] Approval binding: `expectedReleaseHash` mismatch is `approval_invalid` (`release_hash_mismatch`); `openLease` refused for an `approval` grant
- [ ] Every collect re-check of §3.51 has a test that changes one condition between approval and collect and gets `refused` with its reason
- [ ] Every lease-ending cause of §3.51 ends the lease (one test each)
- [ ] Pending cap, daily bucket, kill switch (`agent-writes`, `all`)
- [ ] Collect response `Cache-Control: no-store`; request logging never records it; planted-value test over the server log, the audit payloads and every release route other than collect (G18)
- [ ] `release.awaiting_approval` notification
- [ ] **Smoke content at this story:** with `ZTAB_RELEASE_ENABLED=true`, the owner creates `smoke/release` with mode `approval`, a `stdout` profile and a grant; the agent's request is `pending`; the owner approves; the collect returns a value equal to the planted one exactly once and a second collect is `conflict`; the G17 invariant query returns zero rows
- [ ] `pnpm run check` and `pnpm run smoke` pass

### US-076: `ztab release run` on the device
**Description:** As an agent on a fleet device, I want to run a configured command with the secret injected where the owner said, so I can use tools that need the token without the token reaching my own environment or files.

**Acceptance Criteria:**
- [ ] `ztab release list`, `run`, `status`; `env`, `stdin`, `file` and `arg` targets per §3.50 against a test executable that records what it received (environment, argv, stdin, file mode and removal)
- [ ] The child starts without a shell, without `ZTAB_TOKEN`, `ZTAB_TOKEN_FILE` and `ZTAB_OWNER_TOKEN_FILE` in its environment; signals are forwarded; `maxRunSeconds` stops it; the exit code passes through (`128 + n` for a signal)
- [ ] The temporary file and directory are removed after exit and after SIGINT (test)
- [ ] CLI-local refusals: `insecure_server`, `target_mismatch`, `executable_missing`, `executable_digest_mismatch`, `free_args_refused`; `--json` errors go to stderr
- [ ] Ctrl-C while waiting cancels the release; `--wait-timeout` gives `conflict` (`release_pending`)
- [ ] `ZTAB_TOKEN_FILE` in `cliEnvSchema`
- [ ] The CLI's own output never carries the value for child targets (planted-value test over stdout and stderr of the CLI, excluding the child's)
- [ ] `pnpm run check` and `pnpm run smoke` pass

### US-077: `kubectl`, `git` and `stdout` targets
**Description:** As an agent, I want `kubectl` and `git` to obtain the secret through their own credential protocols, so the owner's exec-plugin setup works with the bridge.

**Acceptance Criteria:**
- [ ] `ztab release exec-credential`: the `ExecCredential` shape of §3.50, `expirationTimestamp` cut to the lease end, `KUBERNETES_EXEC_INFO` with another `apiVersion` refused; an e2e test runs a real `kubectl` binary when present in CI, otherwise a recorded `ExecCredential` parser test
- [ ] `ztab release git-credential`: `get` answers only `protocol=https` and the profile host (`git_host_mismatch` otherwise, nothing printed); `store`, `erase` exit 0 without contacting the bridge; tested with `git credential fill` against the fake bridge
- [ ] `ztab release print` for `stdout` profiles
- [ ] `pnpm run check` and `pnpm run smoke` pass

### US-078: Releases in the web UI
**Description:** As an owner, I want to see releasable secrets, manage profiles and approve releases in the web UI, so I can answer a device's request as I answer Touch ID.

**Acceptance Criteria:**
- [ ] §3.55: release column and secret detail, profile forms with warnings, the waiting list with trusted and untrusted lanes, the banner, approve with optional lease, reject, end lease
- [ ] The approve request carries the hash of what was rendered (test)
- [ ] No value in the DOM, storage or any response the UI receives (test)
- [ ] `e2e-web/*.spec.ts` screenshots: secret with release mode, profile form, a pending release, an active lease
- [ ] `pnpm run check` and `pnpm run smoke` pass

### US-079: Fleet device support
**Description:** As the fleet installer, I want a CLI bundle from the instance and a token file I can move without printing it, so each device gets the CLI and its own credential.

**Acceptance Criteria:**
- [ ] `pnpm run build:cli` produces a bundle that runs `ztab --json health` with Node ≥ 24 and no `node_modules` (test in a temporary directory)
- [ ] `GET /api/cli/bundle` serves the bundle of the running commit; `/api/health` carries its sha256; the bundle contains no secret (test greps the bundle for the server env values)
- [ ] `ztab cred create --token-out <path>` writes a new `0600` file, refuses an existing path, prints no token
- [ ] `docs/ops/test-server.md` "Another fleet device" updated to the bundle, `--token-out` and release grants
- [ ] `pnpm run check` and `pnpm run smoke` pass

### US-080: Threat model, doctor, agent guide and end-to-end smoke
**Description:** As an owner, I want the threat model, doctor and the agent guide to say what release now means, so the feature is honestly documented and operable.

**Acceptance Criteria:**
- [ ] `docs/threat-model.md` gains a "Secret release" section with §3.47's assets, attacker table, residuals 11-17 and §3.52's table; TM §12's opening states that SR-36 holds for secrets whose release mode is `off`
- [ ] Doctor checks of §3.57 table-tested
- [ ] `docs/agents/README.md` and `skill/SKILL.md` gain a release section (rules: never collect outside a profile command, never store a released value, tell the user the release id while waiting); examples run in `e2e/agent-guide.test.ts`
- [ ] Restore lists restored profiles and grants (§3.60)
- [ ] Story log checked against E38-E54 (M28)
- [ ] **Smoke content at this story:** the US-075 sequence, then a `lease` grant: the first `ztab release run` waits, the owner approves with a lease, a second run is released without approval, `ztab release lease end` makes the third wait; an `env` profile run of a recording executable receives the value in its variable and the CLI's own output does not contain it; release with `ZTAB_RELEASE_ENABLED=false` exits 4
- [ ] `pnpm run check` and `pnpm run smoke` pass

---

## 5. Phase 12 — Secret release audit (process)

Same shape as v3 §5: two security auditors of different model families, a correctness
auditor, a test-quality auditor, an arbiter, remediation, and `docs/audits/secret-release-audit.md`
with a "Pending owner acceptance" section only the owner fills. It gates enabling release on
any instance other than the test cluster.

**Focus:** every path to a value other than `collect`; the order and completeness of the
collect re-checks; lease opening and ending; approval binding; existence hiding of profile
names; the empty-grant credential; logging of the collect body; the CLI's handling of the
value (environment of the child, temporary file lifetime, signals, `--json` on stderr).
**Mutation probes**, each of which the suite must kill: skip the server switch; skip the secret
mode check at collect; let a lease survive a profile change; admit `openLease` on an
`approval` grant; allow a second collect; let another credential collect; skip the
`expectedReleaseHash` check; log the collect body; leave `ZTAB_TOKEN` in the child's
environment; leave the temporary file after exit; print the value on the CLI's stdout for a
child target; accept a non-loopback `http:` server.

**Done when:** zero open critical or high findings that are neither fixed nor accepted by the
owner in writing; every probe killed; `pnpm run check`, `pnpm run smoke` and
`pnpm run test:postgres` green; threat model current.

---

## 6. Functional Requirements

v1 FR-1..FR-45, v2 FR-46..FR-76 and v3 FR-77..FR-90 remain, except as narrowed in §0.

- FR-91: Each secret has a release mode `off`, `approval` or `lease`, default `off`; the server has a release switch, default off.
- FR-92: The owner can create, change and delete command profiles, each naming one secret, a target and, for child targets, an executable, fixed arguments, a free-argument policy and a run limit.
- FR-93: The owner can grant a profile to a connection-less credential in `approval` or `lease` mode, change and remove the grant, and end a lease.
- FR-94: An agent can list its granted profiles, request a release, wait for it, cancel it, collect the value once within the collect window, and report the command's outcome.
- FR-95: The owner can list pending releases and approve (optionally opening a lease) or reject each, in the CLI and the web UI, bound to the rendered binding hash.
- FR-96: The CLI runs a child command with the value in an environment variable, a placeholder argument, standard input or a private temporary file, and answers the `kubectl` exec credential and `git` credential helper protocols and a plain print.
- FR-97: Every release is a row in `secret_releases` and a sequence of `release.*` audit events with device credential, profile, secret and version.
- FR-98: The server serves a CLI bundle of its own commit; `ztab cred create --token-out` writes a token file without printing the token; the CLI reads `ZTAB_TOKEN_FILE`.
- FR-99: The HTTP path is unchanged for every secret.

---

## 7. Security Requirements

v1, v2 and v3 security requirements remain; SR-36 is narrowed as §0 states.

- SR-44: **A value leaves the bridge only through `collect`**, only to the credential that requested, only once, only with the three switches of §3.48 on and an owner act (approval or a lease opened by one), re-checked at collect.
- SR-45: **No owner surface carries a value.** No owner capability can collect; the web UI never receives a value.
- SR-46: **Approval binds what was shown.** An approval carries the hash of the rendered binding; any change of profile, grant, secret mode or claim invalidates it.
- SR-47: **Leases are bounded and fragile.** Opened only by an owner approval of a `lease` grant on a `lease` secret, bounded by `ZTAB_RELEASE_MAX_LEASE_SECONDS`, ended by every cause of §3.51.
- SR-48: **The collect body is never logged or stored**; the planted-secret test covers every other surface of the bridge and the CLI's own output.
- SR-49: **The device CLI does not widen exposure by mistake**: no shell, no bridge token in the child, no value on disk after the child ends, no plain-`http` server, no value on its own stdout for child targets.
- SR-50: **The limits of release are stated.** The threat model records residuals 11-17; documentation calls a releasable secret one that the granted devices' agents hold.

---

## 8. Technical considerations

**MUST-ATOMIC additions:** `ReleaseRepository.request` (row + bucket + audit),
`approve` (status + lease on the grant + audit), `collect` (re-check read, status, version,
bucket, `lastUsedAt`, audit; the decrypt happens inside the transaction and the value is
returned to the use case only after commit), `changeProfile` (bump + end leases + fail
approved, uncollected releases + audit), `setReleaseMode` (mode + end leases + fail releases +
audit).

**Testing.** The CLI's child handling is tested against a small recording executable built in
the test; `kubectl` and `git` against their real binaries where CI has them, otherwise
against recorded protocol fixtures. Smoke uses the fake adapters as today; no real secret.

**Layering.** `core/domain/release.ts` is pure; the CLI may import `node:child_process` (the
process ban covers `core/server`, `adapters` and `apps/server` only, and stays).

---

## 9. Success Metrics

| # | Metric | Target | How measured |
|---|---|---|---|
| M26 | Collected releases without the three switches and an owner act | 0 | G17 invariant in smoke |
| M27 | Planted values on any bridge surface other than the collect body, and on the CLI's own output | 0 | G18 test |
| M28 | Shared files touched that are not an E row of §3.61 | 0 | US-080 story log |
| M29 | Phase 12 mutation probes killed | 100% | audit report |

---

## 10. Owner actions

| # | Action | Command / place |
|---|---|---|
| OA-18 | Answer the open questions of §12 | chat |
| OA-19 | After Phase 11, switch release on for the test cluster instance only | done by the manifest: `ZTAB_RELEASE_ENABLED: "true"` in ConfigMap `ztab-server-config` of `ops/k8s/test-cluster/server.yaml`; removing the line and redeploying switches it off (§3.60) |
| OA-20 | Store one test secret, set its release mode, create a `kubectl` profile and approve the first release from the web UI | §3.54 Example 1 |
| OA-21 | Review the Phase 12 report's pending items | `docs/audits/secret-release-audit.md` |
| OA-22 | Decide release on the back office vault (§12 question 35) | — |

---

## 11. Prior art

- **The `kubectl` exec credential plugin** (`client.authentication.k8s.io/v1`): `kubectl` runs
  a configured command and reads an `ExecCredential` from its stdout; the owner's 1Password
  setup uses it. v4's `kubectl_exec_credential` target speaks the same protocol.
- **Git credential helpers**: `git` runs a helper with `get`, `store` or `erase` and key-value
  lines on stdin and stdout. v4's `git_credential` target answers `get` only.
- **The owner's 1Password setup**: the password manager releases the token after Touch ID; in
  v4 the owner approval, or a lease opened by one, takes that place, and the bridge records
  every release, which a local password manager does not do for the owner's other devices.
- **agentsecrets** (v3 §11): its environment-variable mode, rejected in v3, is the `env`
  target here, admitted only under §3.48's switches and with residual 11 stated.

---

## 12. Questions answered by the owner

The owner answered all eight on 2026-11-20 in the project thread: "wszystko wg rekomendacji"
(everything as recommended). Each entry keeps the options, the answer and what a later change
costs.

28. **Where the command runs.** A (device), B (bridge) or C (both, per profile)?
    **Recommended: A** (§1.3). *Later change:* adding B later is a new feature with its own
    threat-model section and needs question 22 of v3 reversed for tailnet targets; nothing in A
    blocks it.
    **Answer (owner, 2026-11-20):** A, the command runs on the device.

29. **Release modes.** (a) approval of every release only; (b) (a) plus a lease that an
    approval opens; (c) (b) plus `auto`, release without any owner act.
    **Recommended: (b)**, with approval as the default of every grant. `kubectl` starts one
    release per process, so without a lease every command waits for the owner. *Later change:*
    adding `auto` is one enum value, a doctor warning and the G17 query; removing leases
    is the same size.
    **Answer (owner, 2026-11-20):** (b), approval of every release plus a lease that an approval opens; approval is the default of every grant.

30. **Plain read.** Offer the `stdout` target, which prints the value, as the "reading a value
    as a separate, explicitly enabled option"? Options: yes, per profile with a warning; no,
    only child and helper targets.
    **Recommended: yes**, per profile, with the `stdout_read` warning. Since the profile binds
    nothing on a hostile device (residual 12), `stdout` adds no exposure, only honesty.
    *Later change:* free to remove (one target kind).
    **Answer (owner, 2026-11-20):** yes, the `stdout` target per profile with the `stdout_read` warning.

31. **Where profiles live.** On the bridge, defined by the owner; or in a file on the device.
    **Recommended: on the bridge**, so the owner sees and approves the profile the CLI applies,
    and an agent cannot write its own. *Later change:* a device-side file can be added as an
    override later; moving the other way would migrate data.
    **Answer (owner, 2026-11-20):** on the bridge, defined by the owner.

32. **The `arg` target.** Refuse it; or allow it per profile with an owner acknowledgement,
    knowing the value is visible to every local user in the process list.
    **Recommended: allow with acknowledgement** (some tools take a token only as an argument);
    doctor warns. *Later change:* free to refuse later (one target kind, existing profiles
    become invalid and are listed by doctor).
    **Answer (owner, 2026-11-20):** allow the `arg` target per profile with an owner acknowledgement; doctor warns.

33. **Device credentials.** (a) The owner (on the test cluster, the deploying agent) issues a
    credential per device and the installer copies the token file (`--token-out`); (b) a
    one-time enrollment code the device redeems for its own credential.
    **Recommended: (a)** for v4; it needs no new route and matches `docs/ops/test-server.md`.
    *Later change:* (b) is a new feature (a route, a code table, its own threat-model entry).
    **Answer (owner, 2026-11-20):** (a), the owner (on the test cluster, the deploying agent) issues a credential per device and the installer copies the token file.

34. **CLI distribution.** The bridge serves a bundle of its own commit; a release asset on
    the private GitHub repository; or a full checkout per device as today.
    **Recommended: served by the bridge** (§3.58): devices need no GitHub access and always get
    the CLI matching the instance. *Later change:* small either way; the bundle build is the
    same.
    **Answer (owner, 2026-11-20):** the bridge serves a bundle of its own commit.

35. **Release beyond the test cluster.** On the test cluster agents are owner-equivalent, so
    release changes nothing there. On the back office vault it would be the first path by
    which agents hold values. Options: (a) test cluster only, decided again after Phase 12;
    (b) enable on the vault once Phase 12 is accepted; (c) never on the vault, which then
    stays HTTP-only.
    **Recommended: (a).** Ship with `ZTAB_RELEASE_ENABLED=false`, switch it on for the test
    cluster only, and decide the vault with the audit report and some weeks of the release
    ledger in hand. *Later change:* free (one environment key per instance).
    **Answer (owner, 2026-11-20):** (a), the test cluster only; the vault is decided again after Phase 12.

**Design choices of this draft** (not open questions; the owner may reverse any):

| # | Choice | Where |
|---|---|---|
| D11 | Releases are their own table and lifecycle, not ledger operations | §3.48 |
| D12 | Grants live on owner objects and can change without reissuing a device token | §3.48 |
| D13 | Changing a secret's release mode does not bump `configVersion` | §3.49 |
| D14 | One collect per release; no device cache; one `kubectl` process is one release | §3.51, §2.2 |
| D15 | Rotation, rollback and revoke end every lease of the secret | §3.51 |
| D16 | No new error code; reasons on existing codes | §3.56 |
| D17 | No owner capability collects | §3.53 |
