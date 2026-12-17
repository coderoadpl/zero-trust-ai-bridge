# PRD v6: zero-trust-ai-bridge production instance and machine-bound credentials

Status: written on 2026-11-20 from the owner's three must-haves of that night (quoted in §1);
every open question is answered by its recommendation (§12), as his standing instruction asks;
nothing in it is built yet. Addendum to v1, v2, v3,
[`tasks/prd-zero-trust-ai-bridge-v4.md`](prd-zero-trust-ai-bridge-v4.md) (*v4*) and the PRD v5
"live approval" written in parallel on branch `live-approval` (*v5*). Security basis
[`docs/threat-model.md`](../docs/threat-model.md) (*TM §n*). External facts carry their source in
§11; every page there was read on 2026-11-20.

**Recommendation in brief.** Bind a credential to its machine by **proof of possession of a
device key**: every request of a bound credential carries the bearer token *and* an HTTP Message
Signature (RFC 9421) made with a P-256 key enrolled for that credential and activated by the
owner. The key lives in the machine's TPM 2.0 or Secure Enclave where it has one (cannot be
copied off), in a `0600` file where it has none (can be copied, so it rotates hourly and a
clone is caught at the next rotation, which revokes the credential and alerts the owner). This
works over any HTTPS path on the open internet. On top of it sits an **optional, pluggable
network attestation**; its first provider is Tailscale, which tells the bridge through
`Tailscale-App-Capabilities` that the request arrived over the tailnet from a node the owner's
policy names. Each credential shows its **assurance level** in plain words, and an instance,
pool or secret can demand a minimum, so the payment and ad secrets demand
`machine-bound`. Every CLI command refuses a plain `http:` server off loopback. The
production instance is **SIL-2** on prod-1 with PGlite and encrypted off-node backups. Only the
owner promotes an image from his builder; Flux pulls the signed revision. Release stays off, and
provider tokens live in the broker, not in ZTAB. The first rollout uses the operator Ingress and
a restricted Home Assistant bearer grant in approval mode, not machine binding. The marketing
machine and its Stripe/Meta operations wait for the `machine-bound` proof and broker acceptance.

---

## 0. How to read this addendum

v1 to v5 stay normative for everything this document does not change. **Numbering leaves a gap**,
because v5 is being written at the same time and takes the numbers right after v4 (its §0:
sections from §3.62, goals G20, FR-100, SR-51, stories US-081, metrics M30, owner actions
OA-23, file rows E55, design choices D17, residual risks 19, open questions 36, Phase 13). v6
starts each series at the next hundred above v5's start: architecture sections from **§3.100**,
assets **A100**, goals **G100**, requirements **FR-200** (v5 already starts at FR-100) and
**SR-100**, stories **US-100**, metrics **M100**, owner actions **OA-100**, file rows **E100**,
exceptions **X100**, design choices **D100**, residual risks **100**, open questions **100**.
Phases continue at **Phase 20** (gap after v5's 13). File names, routes, env names and error
codes for the Phase 20 device-binding proposal follow `main` at `02274e8`; release commands follow
`origin/secret-release` at `6cd22d1`. For the first prod-1 rollout, §3.116, the merged deployment
kit and its reviewed command sheet take precedence over earlier examples.

| Earlier text | Status in v6 | Replaced by |
|---|---|---|
| state file 2026-11-20 "bind each credential to the network identity of its machine (tailnet node)" | **superseded** (owner ruling: no core feature may rest on Tailscale) | device-key proof as the core (§3.102), Tailscale only as an optional provider (§3.107) |
| v4 §3.54 "every release command refuses a non-loopback `http:` server" | **widened** | every CLI command (§3.110) |
| TM §1 "a credential is a bearer token" (implicit in v1 §3) | **narrowed** | a credential may additionally require a device signature and a network attestation (§3.105) |
| v1 single listener (`ZTAB_HOST`, `ZTAB_PORT`) | **extended** | named listeners with roles (§3.109); unset = today's single listener |
| fleet ruling 2026-09-06 "no persistence on own hosts" | **narrow prod-1 exception** (D12) | PGlite on prod-1 with verified encrypted off-node backups; no policy change for other apps (§3.116) |

---

## 1. Overview

**The request (owner, 2026-11-20, translated).** (A) "Real secrets in the bridge soon": a Stripe
token and a Facebook token for an advertising campaign, used like Home Assistant (the bridge
makes the calls, no value on a device), by the marketing machine `node-research` only, in auto
mode. (B) A credential bound to its machine: a token copied off the machine must not work
elsewhere; then his ruling: "the product is meant to be generally available and must work outside
Tailscale", so nothing in the core may rest on Tailscale; a Tailscale binding may exist only as
an optional extra for devices in a tailnet. (C) The token never travels unencrypted: HTTPS
only; and "where a machine can hold a key in hardware, requests are signed with it".

**Today.** A credential is a server record plus a random bearer token whose hash the server
stores (`apps/server/src/app.ts:172-174`, `:250-287`). Whoever holds the token is the credential,
from any machine. The CLI sends it to any URL `z.url()` accepts (`apps/cli/src/config.ts:6,29`),
plain `http:` included. The only instance is the test-1 sandbox, where every agent is
owner-equivalent (TM §1, recorded exception), so it may not hold campaign tokens
(sandbox clusters never hold payment or production credentials).

### 1.1 Binding mechanisms compared

The attacker of (B) is anyone who obtains a copy of the credential's files (a prompt-injected
agent pasting them elsewhere, a backup, a transcript, a stolen disk) and uses them from another
machine. An agent that keeps a shell *on* the machine can always use the bridge from there: no
mechanism below stops that, and none is meant to.

| | (i) Tailscale app capabilities via Serve | (ii) Tailscale WhoIs on the peer address | (iii) source address binding | (iv) mutual TLS | (v) signed requests, device key |
|---|---|---|---|---|---|
| Agent shell on the machine can copy or forge | cannot forge the header (Serve adds it and strips any incoming copy); can copy the node identity only if it can read tailscaled's state (root-owned on Linux: to verify, §A) | cannot forge the WireGuard-authenticated source; same state-file caveat | cannot forge, but every machine behind the same NAT shares the address | a file key and certificate: copied like the token; a hardware key: not copied | file key: copied with the token (caught at the next rotation, §3.104); TPM or Secure Enclave key: cannot be copied, only used on the machine |
| Compromised ingress or proxy can forge | the Serve node can write any header, and anything reaching the backend around Serve can; hence backend on loopback beside Serve | any hop that rewrites the source (Serve, the operator proxy, Traefik) breaks it | the hop that reports the client address decides it | a terminating ingress forwards a "verified" header it can forge | cannot forge or alter: the signature covers method, target URI, token and body digest; it can only delay or drop |
| Server must trust | the Serve instance in its pod and the owner-edited tailnet policy | the local tailscaled LocalAPI and that the TCP peer is the tailnet peer | the network path, or a trusted proxy's header | its CA, and the ingress if it terminates | the owner-activated public key and its own clock |
| Operating cost | one sidecar with a tagged auth key, one grant in the policy (applied by hand) | tailscaled in the pod plus LocalAPI access from the bridge | one list per credential; breaks when the address changes | a CA, issuance, renewal, TLS passthrough | CLI code per key store, one enrolment per machine; no infrastructure |
| Tagged nodes | **yes** (kb/1312: the capability header carries "selected app capabilities of the connected user or tagged device"; identity headers do not) | yes (WhoIs answers any node) | n/a | n/a | n/a |
| Kubernetes behind an ingress | not through the operator: its Ingress cannot set `--accept-app-caps` (issue #18641, open on 2026-11-20; operator source has no `AcceptAppCaps`); works with a tailscale sidecar in the bridge pod whose serve config sets `AcceptAppCaps` (field in `ipn.ServeConfig`, `ipn/serve.go:177`) | the operator's L3 path DNATs and its L7 path proxies; whether the pod sees the tailnet source is not documented (pages of 2026-06-05): to verify | needs client-address preservation through ServiceLB and Traefik: to verify | needs TLS passthrough to the pod | **yes**: the bridge rebuilds the signed target URI from its configured origin, so path stripping and TLS termination do not matter |
| Shared-ingress sandbox example | Node Serve fronts a shared ingress without `AcceptAppCaps`; with the flag, any pod reaching that ingress could forge the header: demo only | no: the pod sees Traefik | no: the pod sees Traefik | no: Serve terminates TLS | yes |
| Outside a tailnet | no | no | yes | yes | **yes** |

**Choice.** (v) is the core (§3.102): the only option that is transport-independent, survives
any ingress and gives a hardware binding where hardware exists. (i) is the first network
attestation provider (§3.107), because it works for tagged nodes and needs no privileged
coupling. (iii) stays a generic optional extra (§3.108). (ii) is left for a later provider; (iv)
is rejected (D100).

---

## 2. Goals and non-goals

### 2.1 Goals

- **G100 — A copied token alone works nowhere.** For a credential with an active device key, a
  request with the right token and no valid signature is `unauthorized`, byte-identical to a
  wrong token. Measured by: a test comparing both responses and the failed-auth counter.
- **G101 — A copied file key is caught.** A clone and the original of a file-bound credential
  cannot both keep working past one rotation; the second use of a retired key revokes the
  credential and notifies the owner. Measured by: a two-client clock-driven test (US-103).
- **G102 — A secret is used only at its assurance floor.** Zero executed `http.request` items
  whose recorded request assurance is below the secret's effective floor at proposal and at
  execution. Measured by: a ledger invariant query in smoke.
- **G103 — No token or session leaves the CLI over plain `http:`** to a non-loopback host.
  Measured by: a table test over every command key of `COMMAND_CALLERS` plus `owner init`.
- **G104 — The campaign runs only from its machine.** With fake data in an isolated
  device-binding trial, the campaign-shaped credential succeeds from `node-research` and is
  refused with the same files on a second machine. This is required before the campaign, not
  a claim about first-rollout Home Assistant bearers (§3.117). Staging remains the public-ingress proof.

### 2.2 Non-goals

- **Binding to one process or one agent on the machine.** Every mechanism here binds to the
  machine: any process that can run the CLI as that user can sign. A device-side broker under
  a separate uid is a later feature.
- **Verified hardware attestation** (TPM EK-certified key certification, Apple attestation).
  The store is what the device reports and the owner accepts at activation (residual 101).
- **Replacing the bearer token.** A bound credential needs both; no new `Authorization` scheme.
- **Tailscale as a requirement** anywhere in the core, or as the only route to production.
- **Owner routes on the internet.** The production owner listener is reachable over the tailnet
  only (§3.109); owner device binding is a later feature.
- **Release on production.** `ZTAB_RELEASE_ENABLED=false` there until the owner decides (v4
  question 35).

---

## 3. Architecture additions (normative)

### 3.100 Threat model delta

**New assets.**

| # | Asset | Where it lives |
|---|---|---|
| A100 | Device private keys | TPM (wrapped blob in a `0600` file, loadable only by that TPM), Secure Enclave (encrypted `dataRepresentation` in a `0600` file, usable only by that enclave), or a PKCS#8 file `0600` in a `0700` directory |
| A101 | Enrolled public keys, their state and activation | `credential_device_keys` (owner-only activation) |
| A102 | Attestation inputs | the tailscale sidecar in the bridge pod and the tailnet policy file (owner-only writes) |
| A103 | Replay state | `request_nonces` (hashes, swept after the window) |

**Attacker goals and mitigations** (attacker: a holder of copied credential files on another
machine, unless stated otherwise).

| Goal | Path | Mitigation |
|---|---|---|
| Use a copied token | send it from elsewhere | a bound credential needs a valid signature; failure is a bare `unauthorized` like a wrong token, counted as a failed authentication (§3.105) |
| Use a copied token and file key | sign with the copy | hourly rotation; the first use of a retired key after its overlap revokes the credential (§3.104); a `machine-bound` floor also demands a hardware key or a network attestation the copy cannot produce |
| Enrol own key with a stolen token | call the enrolment route first | a key works only after owner activation; the panel shows every pending key with its peer, time and attestation, and a second pending key flags the credential |
| Replay a captured request | resend headers and body | single-use nonce per credential, `created` within 60 s, body digest covered |
| Change a captured request | alter body, path or method in transit (compromised ingress) | covered components (§3.102); the bridge rebuilds `@target-uri` from its configuration, never from `Host` or `X-Forwarded-*` |
| Forge a network attestation | send `Tailscale-App-Capabilities` | trusted only on the attested listener, bound to loopback beside the sidecar; Serve strips incoming copies (kb/1312) |
| Read a token in transit | plain `http:` server URL | every CLI command refuses a non-loopback `http:` server (§3.110); HSTS; no app route on port 80 |
| Downgrade a secret's floor | none for an agent | floors are owner writes, audited; G102 invariant |
| Probe which credentials are bound | compare error responses | identical `unauthorized` for unknown id, wrong token, missing or bad signature, network mismatch |

**Residual risks** (stated in `docs/threat-model.md` by US-110, numbered 100 onwards):

100. **The binding is to the machine, not to a process.** Every process able to run the CLI as
     the agent user signs; with a hardware key the agent can use the key on the machine, never
     take it away.
101. **The key store is claimed, not proven.** The CLI reports TPM, Secure Enclave or file; the
     owner accepts it at activation. A hostile agent at enrolment time could present a file key
     as hardware. Verified attestation is a non-goal (§2.2).
102. **A file key copied continuously defeats rotation.** An agent that keeps access to the
     machine and copies every new key keeps a working clone; rotation catches a one-time copy only.
103. **The clone window.** A one-time copy of a file key works until the original's next
     rotation (default at most one hour plus the overlap), and the owner learns of it then.
104. **Network attestation trusts the sidecar and the tailnet policy.** Whoever can change the
     policy or the pod can grant the capability; both are owner-only on production.
105. **Clock dependence.** A device clock off by more than the window fails every request;
     the error to the honest CLI names the skew (§3.105, local check).

### 3.101 Assurance levels

Each request gets one level, from what its authentication proved; each credential is listed
with the level it reaches. The order is total: `bearer` < `device-key` < `machine-bound` <
`hardware`.

| Level | Request proved | What it stops | What remains | Panel and `ztab cred list` text |
|---|---|---|---|---|
| `bearer` | the token | nothing beyond v1 | a copy of the token works anywhere | "Token only: works from any computer that has a copy of the token." |
| `device-key` | token + signature by an active **file** key | a copied token alone | a copied token and key file work elsewhere until the next key rotation, then the credential is revoked and you are alerted | "Token + key file on ‹machine›: a copied token alone fails; a copied key file works elsewhere for at most ‹rotation› before it is caught." |
| `machine-bound` | `hardware`, or a file-key signature plus a matching network attestation | a copied token and key file used outside the attested network | a clone inside the same attested network (the same tailnet node) | "Bound to ‹machine›: key file plus tailnet check of node ‹node›." (or the hardware text) |
| `hardware` | token + signature by an active TPM or Secure Enclave key | any copy of files: the key cannot leave the chip | any process on that machine can sign | "Token + key in ‹machine›'s TPM / Secure Enclave: cannot be copied off this machine." |

Every row ends with one line on every surface: "Binds to the machine, not to one program or
agent on it." A key whose store is hardware shows "(store reported by the device)" (residual 101).

### 3.102 Device keys and signed requests (the core)

**Key.** One ECDSA P-256 key per credential, `keyid` = the RFC 7638 JWK thumbprint
(base64url SHA-256). P-256 is the curve the Secure Enclave supports (Apple, "Protecting keys
with the Secure Enclave") and that RFC 9421 registers as `ecdsa-p256-sha256`.

**Scheme: RFC 9421 HTTP Message Signatures with RFC 9530 `Content-Digest`**, profile
`ztab-device-v1`:

```
Content-Digest: sha-256=:<base64 of SHA-256 of the exact body bytes, empty body included>:
Signature-Input: ztab=("@method" "@target-uri" "authorization" "content-digest");created=<unix>;expires=<created+60>;nonce="<22+ base64url chars, 128 random bits>";keyid="<jwk thumbprint>";alg="ecdsa-p256-sha256";tag="ztab-device-v1"
Signature: ztab=:<base64 of r||s, 64 octets>:
```

- Covered components are fixed and in this order; a request with another list, another label
  than `ztab`, another `tag` or `alg`, or several signatures is refused.
- `@target-uri` is verified against the URI **rebuilt by the server** from the listener's
  configured public origin, the mount base path and the raw path and query it received. With
  Traefik's `StripPrefix` (test-1) the device signs `https://…/ztab/api/…` and the server, which
  sees `/api/…`, rebuilds the same string. `Host` and `X-Forwarded-*` are never read.
- `authorization` binds the signature to the token (the role DPoP's `ath` plays).
- `Content-Digest` is recomputed over the received bytes and compared before the signature is
  checked (RFC 9421 §7.2.8 requires both).
- Encoding is the raw 64-octet `r||s` (RFC 9421 §3.3.4); the verifier uses Node `crypto.verify`
  with `dsaEncoding: 'ieee-p1363'` in a new adapter.
- **Replay window:** `created` within `[now − ZTAB_SIGNATURE_MAX_AGE_SECONDS, now +
  ZTAB_SIGNATURE_FUTURE_SKEW_SECONDS]` (60 s, 5 s), `expires − created` ≤ 60; `nonce` single-use
  per credential, its SHA-256 stored in `request_nonces` until `created + 60 + 5` s.

**Why RFC 9421 and not DPoP (RFC 9449).** DPoP signs method and URI only ("DPoP does not ensure
the integrity of the payload or headers of requests"); with a TLS-terminating ingress in the
threat model (A102, test-1, staging-1, prod-1), body integrity matters, and RFC 9421 plus
Content-Digest gives it with the same P-256 key. DPoP's server-provided nonce is not needed:
`created` plus a stored nonce bound the replay. D101 records the alternative.

### 3.103 Enrolment and activation

1. The owner issues the credential with a floor above `bearer` (`--min-assurance`); it starts in
   `awaiting_key`: it can call only the enrolment route and `GET /api/whoami`.
2. On the device the agent runs `ztab device key create` (strongest store available, §3.111),
   then `ztab device enrol`: `POST /api/device/keys` with the bearer token, signed by the new
   key, body `{ publicJwk, store, hostname, cliVersion }`. The server checks the signature with the
   presented key, records it `pending` with the socket peer and the request's network
   attestation, if any, and notifies the owner (`credential.key_pending`, webhook).
3. The owner compares the thumbprint the device printed (`ztab device key show`) with the panel
   and activates: `POST /api/credentials/:id/keys/:keyId/activate` with `expectedKeyId` and the
   accepted `store`. Only then does the credential work; a second pending key, or one enrolled
   without the expected attestation, is flagged in red.
4. Enrolment is open while the credential has no active key, or for
   `ZTAB_ENROLMENT_WINDOW_SECONDS` (900) after the owner runs `ztab cred reenrol`. A key
   expires after `ZTAB_FILE_KEY_MAX_DAYS` (30) when its store is `file`, after which the owner
   re-enrols; hardware keys do not expire.

### 3.104 File keys: rotation and clone detection

A file key is as copyable as the token. Two controls narrow that without any network assumption:

- **Rotation with reuse detection** (the refresh-token rotation of RFC 9700 §4.14.2: when a
  clone and the original both use a rotated credential, "one of them will present an
  invalidated refresh token", and the server "will revoke the active refresh token"). When the
  active file key is older than `ZTAB_DEVICE_KEY_ROTATE_SECONDS` (3600), success responses carry
  `ZTAB-Key-Rotate: due`. The CLI, under an advisory lock on the key directory, creates a new
  key and calls `POST /api/device/keys/rotate`, signed by the active key, with the new public key
  and a second signature by the new key over `ztab-rotate|<credentialId>|<oldKeyId>|<newKeyId>|<created>`.
  The server stores it `next`. The first request signed by `next` makes it `active` and the old
  key `retired`. Until then the old key stays valid, so a crash between server and disk loses
  nothing (the CLI retries; a new `next` replaces the old one).
- **Reuse is a clone.** A request signed by a `retired` key is accepted only within
  `ZTAB_DEVICE_KEY_OVERLAP_SECONDS` (30) after retirement and only when its `created` is earlier
  than the retirement (concurrent CLI processes on the one machine). Any other use revokes the
  credential in the same transaction, appends `credential.clone_detected` (key ids, both peers,
  attestation, never a token), sends the owner webhook and returns bare `unauthorized`. Original
  and clone are both cut off; the owner re-issues.
- **Short life.** File keys expire after 30 days (§3.103); the credential's own `expiresAt`
  stays available.
- **Source address allowlist** (§3.108) as a generic extra where the machine has a fixed address.

### 3.105 Authentication order, errors and existence hiding

`resolveCredentialActor` (`apps/server/src/app.ts:250`) becomes, in order:

1. bearer parse (unchanged, `:186-195`);
2. lookup and failed-auth peek (unchanged, `:256-264`);
3. token hash check (unchanged, `:265-275`) → `unauthorized`;
4. **device proof** when the credential has an active, next or pending key or its effective
   floor is above `bearer`: §3.102 checks, then the key state (§3.104) → bare `unauthorized`,
   failed-auth bucket consumed, audit `credential.proof_failed` with the reason (`missing`,
   `profile`, `digest`, `window`, `replay`, `unknown_key`, `signature`, `retired_key`);
5. **network attestation** of the listener (§3.107), which can only raise the level;
6. **source address** when the credential has `allowedSourceCidrs` (§3.108) → bare
   `unauthorized`, audit `credential.source_refused`;
7. **credential floor**: the request's level ≥ max(`ZTAB_MIN_ASSURANCE`, the credential's
   `minAssurance`) → else bare `unauthorized`, audit `credential.assurance_refused`;
8. revoked or expired (unchanged, `:277-279`): now after the proof, so a bound credential tells
   a copy of its token nothing, not even that it was revoked;
9. inbound bucket (unchanged, `:280-285`).

Steps 4, 6 and 7 return the same status, body and headers as step 3, and every agent `401`
carries one fixed `WWW-Authenticate: Bearer realm="ztab"` whatever the cause. The honest CLI
diagnoses locally: missing key file, clock skew against the `Date` of the `401`, key store
errors. **A credential without a key on an instance or pool that requires one** fails at step 7;
issuance refuses a credential whose floor its grants' pools or secrets exceed only when the
owner passes no `--min-assurance` (`validation`, reason `assurance_below_floor`), and doctor
lists every unbound credential under such a floor (`credentials.unbound`, fail).

**Per-secret floor.** The `http.request` use case computes the effective floor = max(instance,
pool, secret) after the grant check and before the call is queued; a lower request level is
`forbidden`, reason `assurance_too_low`, details `{ required, presented }`. The grant check
comes first, so only a credential granted the secret learns its floor (which `secrets
available` lists anyway). The level is stored on the project item (`requestAssurance`) and the
executor refuses an item whose stored level is below the floor at execution
(`assurance_too_low`), so a floor raised while a call waits applies.

### 3.106 Minimum assurance: instance, pool, secret, credential

| Where | Field | Default | Set by |
|---|---|---|---|
| instance | `ZTAB_MIN_ASSURANCE` | `bearer` (test-1); `device-key` on production | config |
| pool | `secret_pools.min_assurance` | `bearer` | `ztab pool set <pool> --min-assurance <level>` |
| secret | `secrets.min_assurance` | `bearer` | `ztab secret set <pool>/<name> --min-assurance <level>` |
| credential | `credentials.min_assurance` | `bearer` | `ztab cred create … --min-assurance <level>`, `ztab cred set` |

Changes are owner-only and audited (`*.min_assurance_changed`); none bumps `configVersion`.

### 3.107 Network attestation: the plug point and the Tailscale provider

**Plug point** (`core/server/ports.ts`):

```ts
export interface NetworkAttestation {
  provider: 'tailscale';
  device: string;
  capabilityValues: readonly unknown[];
}
export interface NetworkAttestationProvider {
  readonly id: NetworkAttestation['provider'];
  attest(facts: { listener: string; header: (name: string) => string | undefined }): Result<NetworkAttestation | null, AppError>;
}
```

A listener names at most one provider (§3.109); a listener without one never attests, and no
provider ever reads headers on another listener. A credential field `networkBinding:
{ provider: 'tailscale'; devices: string[] } | null` says which attested devices count. A
request is attested for the credential when the provider returns a `device` in that list.

**Tailscale provider** (`adapters/attestation/tailscale.ts`), for instances and devices in a
tailnet, optional:

- **Placement.** A `tailscale/tailscale` sidecar in the bridge pod, its own tagged node
  (`tag:ztab`), runs Serve with a handler that proxies to the attested listener on
  `127.0.0.1` and sets `AcceptAppCaps: ["<instance host>/cap/ztab"]`. Serve adds
  `Tailscale-App-Capabilities` for tagged nodes, strips incoming copies, and its docs advise a
  backend on localhost only (kb/1312, validated 2026-01-20); the listener is bound to
  `127.0.0.1` inside the pod. Not the operator Ingress: it cannot forward app capabilities today
  (issue #18641). How containerboot loads a serve config file with that field is to verify (§A).
- **Parsing.** The header is RFC 2047 "Q"-decoded when encoded, parsed as JSON with zod
  (`Record<string, unknown[]>`); only `ZTAB_TAILSCALE_CAPABILITY` is read; each value must be
  `{ "device": "<name>" }`; several values (several grants) → refused as ambiguous. A malformed
  header → no attestation and audit `attestation.malformed`.
- **Future app-capability grant.** On the later reviewed sidecar route, grant only the named
  device its `<instance host>/cap/ztab` capability. The first production route instead uses the
  operator and the owner-reviewed OA-104 policy in the fleet clone; do not apply an app-capability
  example or replace the operator's tag ownership. Policy tests check network access, not app
  capabilities; the latter require a fake-data whoami read-back on an authorized and an unauthorized
  node, with no attestation accepted on the operator-only route.
- **What it proves.** The request entered the tailnet from the node the owner's policy names. The
  node key sits in tailscaled's state, which a non-root agent cannot read (to verify on
  `node-research`, §A); a root agent could clone the node.

**Panel and audit.** The credential shows its binding ("tailnet node node-research"), each key
row shows whether it was enrolled attested, and every `http.call` audit event gains
`assurance`, `keyId` and `attestation` (`{ provider, device }` or `null`).

### 3.108 Source address allowlist (generic, optional)

`credentials.allowed_source_cidrs: string[] | null`. The client address is the socket peer on a
listener with `clientAddress: 'socket'`; on a listener behind a proxy, `clientAddress: {
trustedProxies: [cidr…], header: 'x-forwarded-for' }` takes the rightmost address not in
`trustedProxies`, only when the socket peer is in `trustedProxies`. It never feeds an owner
decision: owner peer checks stay socket-derived (TM §1a). Not used for the campaign: the
marketing machine's public address is not known to be fixed (D107).

### 3.109 Listeners

`ZTAB_LISTENERS` (JSON, zod) replaces the single `serve()` of `apps/server/src/entry.node.ts:45`
when set; unset keeps today's one listener with both roles.

```ts
type Listener = {
  name: string; host: string; port: number;
  roles: readonly ('agent' | 'owner')[];
  publicOrigin: string;
  attestation?: 'tailscale';
  clientAddress?: 'socket' | { trustedProxies: readonly string[]; header: 'x-forwarded-for' };
};
```

The listener of a request is socket-derived (the server it arrived on). Owner credentials and
sessions authenticate only on an owner listener. Owner-only routes and the web UI are absent on
agent listeners. For the first prod-1 deployment the layout is:

| Listener | Bind | Role | Reached by |
|---|---|---|---|
| `agent` | `0.0.0.0:47310` | agent | Tailscale operator Ingress `tag:ztab:443` only |
| `owner` | `127.0.0.1:47311` | owner | owner CLI through `kubectl exec` inside the Pod |

There is no owner network route and `ZTAB_OWNER_ALLOW_REMOTE` is false. The optional attested
loopback listener and a public agent listener behind Traefik are Phase 20 variants for later
review, not step-one listener names or ports. See §3.116.

### 3.110 HTTPS only

**Which commands send a token or a session today** (`main` at `02274e8`):

- every command key of `COMMAND_CALLERS` (`apps/cli/src/cli.ts:89-156`) runs through
  `withClient` (`cli.ts:1182-1208`, 54 call sites), whose client sends `authorization: Bearer`
  with the agent or owner token from `authHeaders` (`cli.ts:175-176`) whenever one is
  configured, `health`, `doctor` and the other `any` commands included;
- `owner init` (`cli.ts:1349-1385`) runs through `withAnonymousClient` (`cli.ts:1210-1232`) and
  sends the one-time setup code (`cli.ts:1385`);
- responses carry tokens too: `cred create` (`cli.ts:1538`) and `owner rotate` (`cli.ts:1435`);
  `secret create` and `secret rotate` (`cli.ts:2922`, `:3073`) send secret values;
- nothing refuses `http:`: `resolveCliConfig` accepts any URL (`apps/cli/src/config.ts:6,24-33`).
  On `origin/secret-release` only `release*` keys refuse (`cli.ts:1320`, `insecureServerRefusal`
  in `apps/cli/src/release-run.ts:81-86`, also called at `release-run.ts:367` and
  `release-helpers.ts:102,150,165`).

**CLI rule.** `resolveCliConfig` refuses a server URL whose scheme is not `https:` unless its host
is loopback (`localhost`, `127.0.0.0/8`, `[::1]`), `validation` reason `insecure_server`, before
any token file is read. Both `withClient` and `withAnonymousClient` call it, so the rule covers
every command; the release-only check is removed (one rule, one test table). `ZTAB_SERVER` with
userinfo is refused (`server_userinfo`). Nothing relaxes it.

**Server rule.** Boot refuses a non-loopback listener whose `publicOrigin` is not `https:`
(`validation`, the env schema), so the session cookie is always `Secure`
(`apps/server/src/app.ts:391-414`) and HSTS is always sent (`app.ts:738`, `max-age=15552000`
when the public origin is `https:`). The cookie flags stay as they are (`HttpOnly`,
`SameSite=Strict`, `__Host-` or `__Secure-`).

**Ingress rule** (`ops/k8s/production`, `ops/k8s/staging`): the app is routed on 443 only;
port 80 answers the ACME HTTP-01 challenge and nothing else (no redirect: a redirect comes
after the token already crossed in clear text).

**Tests.** A table over every `COMMAND_CALLERS` key plus `owner init` with `http://example.test`
→ exit 2 `insecure_server` and zero fetches (injected `fetchImpl` counts calls); `http://127.0.0.1`
and `http://[::1]` pass; boot refuses `publicOrigin: 'http://…'` on `0.0.0.0`; the production
manifest test asserts no app route on the `web` entrypoint.

### 3.111 The CLI per platform and the fleet machines

`ztab device key create --store auto|tpm|secure-enclave|file` picks the first available of
Secure Enclave, TPM, file. Keys live in `~/.config/zero-trust-ai-bridge/<instance>/device/`
(`0700`; files `0600`; `<instance>` = the server origin's host). Every request of a CLI with a
key for that server is signed (`core/client/http.ts` gains an async `sign` hook).

| Store | Tool or API | Availability (checked) | Signing |
|---|---|---|---|
| Secure Enclave (Apple silicon) | a small Swift helper `ztab-se` on CryptoKit `SecureEnclave.P256.Signing.PrivateKey`, compiled on the device from source shipped in the CLI bundle with `swiftc` (Xcode Command Line Tools); the key's `dataRepresentation` is stored, never the key ("no mechanism to transfer plain-text key data into or out of the Secure Enclave", Apple); the same approach as `age-plugin-se` | CryptoKit `SecureEnclave` since macOS 10.15 (Apple docs); every Mac with Apple silicon has a Secure Enclave (Apple Platform Security) | helper prints `rawRepresentation` (r‖s) |
| TPM 2.0 (Linux) | `tpm2-tools`: `tpm2_createprimary -C o -G ecc256`, `tpm2_create -G ecc256:ecdsa-sha256` with `fixedtpm|fixedparent|sensitivedataorigin|userwithauth|sign`, then per request `tpm2_load` and `tpm2_sign -g sha256 -f plain` | Check the target distribution package and TPM device permissions; a signing principal may require membership of a dedicated TPM access group | `-f plain` is the format `openssl dgst -verify` accepts in the man page example, so DER: the CLI converts it to r‖s (to verify, §A) |
| file | Node WebCrypto P-256, PKCS#8 | everywhere | WebCrypto ECDSA output is r‖s |

**Illustrative fleet roles, not hardware attestations.** Verify capabilities on each target before enrollment. An unavailable hardware store must not silently lower a hardware-required policy.

| Role | Required verification | Possible level |
|---|---|---|
| node-exec | TPM presence, non-exportable key attributes, tool output format and signing-account permissions | `hardware` after OA-106 when verified |
| node-hub | Inspect available hardware store and demonstrate signing; no assumed TPM | Unknown until measured |
| node-build | Demonstrate Secure Enclave availability and helper verification on supported hardware | `hardware` when verified |
| node-portable | Keep owner authority outside agent credentials; verify signer isolation separately | Not an agent credential host |
| node-research | If no hardware store exists, use a file key and independently checked network binding only where policy permits | At most `machine-bound` without hardware |
| test-1, staging-1, prod-1 | Server roles do not establish client key assurance | Not client attestations |

### 3.112 Data model and migration

Next free migration number when US-101 lands (after v4's `0019` and whatever v5 adds), additive:

- `credentials`: `min_assurance` (`bearer|device-key|machine-bound|hardware`, default `bearer`),
  `network_binding` (jsonb, null), `allowed_source_cidrs` (text[], null), state value
  `awaiting_key` derived from "floor above `bearer` and no active key".
- `credential_device_keys`: `id`, `credential_id`, `key_id` (unique per credential),
  `public_jwk` (jsonb, P-256 only), `store` (`tpm|secure-enclave|file`), `state`
  (`pending|active|next|retired|rejected`), `enrolled_peer`, `enrolled_attestation` (jsonb),
  `created_at`, `activated_at`, `retired_at`, `last_used_at`, `expires_at`.
- `request_nonces`: `credential_id`, `nonce_hash`, `expires_at`; unique on the pair; swept.
- `secret_pools.min_assurance`, `secrets.min_assurance` (default `bearer`); project items gain
  `request_assurance`.

Existing credentials stay `bearer` and behave exactly as today unless a floor above `bearer`
applies (G19-style compatibility). No column holds a private key.

### 3.113 HTTP API, CLI, web UI and audit additions

| Method + path | Capability | Purpose |
|---|---|---|
| `POST /api/device/keys` | agent (bearer, signed by the presented key) | enrol a key (§3.103) |
| `POST /api/device/keys/rotate` | agent (signed by the active key) | rotate a file key (§3.104) |
| `GET /api/whoami` | agent | credential name, request level, key id, attestation, effective floor, rotation due |
| `GET /api/credentials/:id/keys` | owner | keys with state, store, peer, attestation |
| `POST /api/credentials/:id/keys/:keyId/activate` | owner | `{ expectedKeyId, store }` |
| `POST /api/credentials/:id/keys/:keyId/reject` | owner | reject a pending key |
| `POST /api/credentials/:id/reenrol` | owner | open the enrolment window |
| `PATCH /api/credentials/:id` | owner | `minAssurance`, `networkBinding`, `allowedSourceCidrs` |
| `PATCH /api/pools/:id`, `PATCH /api/secrets/:id` | owner | `minAssurance` |

`credentialPublicSchema` gains `assurance` (level reached, key store, binding) and
`secretsAvailableOutputSchema` gains `minAssurance` per item. Every row becomes an
`API_ROUTE_DOCS` entry.

**CLI.** Agent: `ztab device key create|show`, `ztab device enrol`, `ztab whoami`, automatic
signing and rotation. Owner: `ztab cred create … --min-assurance <level> [--network
tailscale:<device>] [--source <cidr>]`, `ztab cred keys <name>`, `ztab cred activate-key <name>
<keyId> --store <store>`, `ztab cred reject-key`, `ztab cred reenrol`, `ztab cred set`,
`--min-assurance` on `pool set` and `secret set`. `ztab cred list` prints the §3.101 text.

**Web UI.** Credentials page: an "Assurance" column with the §3.101 text; a credential detail
with its keys (thumbprint, store "reported by the device", enrolled from peer and over tailnet
or not, state) and Activate / Reject; pending keys counted in the navigation; red flag for two
pending keys or an enrolment without the expected attestation; pools and secrets show and
edit `minAssurance` with the warning "Credentials below this level stop using this secret".

**Audit actions** (never a token or private key): `credential.key_pending`,
`credential.key_activated`, `credential.key_rejected`, `credential.key_rotated`,
`credential.key_expired`, `credential.reenrol_opened`, `credential.proof_failed`,
`credential.source_refused`, `credential.assurance_refused`, `credential.clone_detected`,
`credential.min_assurance_changed`, `pool.min_assurance_changed`,
`secret.min_assurance_changed`, `attestation.malformed`; `http.call` gains `assurance`, `keyId`,
`attestation`. Owner webhook: `credential.key_pending`, `credential.clone_detected`.

### 3.114 Error taxonomy

No new code. `unauthorized` (bare) for every proof, source and floor failure at authentication.
`forbidden` reasons `assurance_too_low` (secret floor), `awaiting_key`. `validation` reasons
`insecure_server`, `server_userinfo`, `assurance_below_floor`, `key_not_p256`; CLI-local
`key_store_unavailable`, `key_missing`, `clock_skew`. `conflict` reasons `key_not_pending`,
`enrolment_closed`, `rotation_superseded`.

### 3.115 Configuration

| Key | Default | Meaning |
|---|---|---|
| `ZTAB_LISTENERS` | unset | §3.109 |
| `ZTAB_MIN_ASSURANCE` | `bearer` | instance floor |
| `ZTAB_SIGNATURE_MAX_AGE_SECONDS` / `ZTAB_SIGNATURE_FUTURE_SKEW_SECONDS` | 60 / 5 | replay window |
| `ZTAB_DEVICE_KEY_ROTATE_SECONDS` | 3600 | file-key rotation age |
| `ZTAB_DEVICE_KEY_OVERLAP_SECONDS` | 30 | retired key grace for concurrent processes |
| `ZTAB_FILE_KEY_MAX_DAYS` | 30 | file key lifetime |
| `ZTAB_ENROLMENT_WINDOW_SECONDS` | 900 | re-enrolment window |
| `ZTAB_TAILSCALE_CAPABILITY` | unset | e.g. `<instance host>/cap/ztab`; required when a listener names `tailscale` |
| `ZTAB_DEVICE_KEY_DIR` (CLI) | `~/.config/zero-trust-ai-bridge/<instance>/device` | key directory |

Doctor gains `credentials.unbound` (fail under a floor), `credentials.bearer_on_floor`,
`devicekeys.file_expiring` (warn 3 days before), `listeners.owner_public` (fail when an owner
listener binds a non-loopback address on a production-shaped config), `release.enabled` (fail on
production, §3.116).

### 3.116 The production instance

**Class: SIL-2 back-office.** An outage affects the owner's automation and, after separate
acceptance, the campaign. There are no paying users or customer records. An outage of up to a
week is tolerable; the restore drill targets under 30 minutes.

| Topic | SIL-2 rule | Here |
|---|---|---|
| Repository | private on free GitHub accepted | private product repository, separate inaccessible owner promotion repository |
| Hosting | owner VPS or commercial-use hosting tier | self-hosted on the owner's prod-1; encrypted off-node backups in OVH Object Storage |
| Deploy path | no agent-held hosting identity or write token; read back the deployed revision | the owner signs a digest promotion in his repository; Flux pulls it; images come from the owner-held builder; agent reads `/api/health` |
| Agent autonomy | permitted only within class limits | not used: every production deploy is the owner's; product merges and CI cannot deploy; agent production Kubernetes access remains narrowed and read-only |
| Backups | automatic, tested, restore target under 30 min | verified app backups shipped by restic and a quarterly two-Pod restore drill from the bucket |

**Where and how it is reached.** `ztab` on prod-1. The owner-applied Tailscale operator Ingress
serves `tag:ztab` on 443 to the `agent` listener only (see §3.109 and [the route inventory](../docs/threat-model.md#agent-listener-route-inventory)).
The `owner` listener binds the Pod's loopback, reached only by the owner through `kubectl exec`
with the in-image CLI. There is no public DNS/Traefik app Ingress or sidecar in this rollout;
sidecar attestation and public Traefik exposure are separately reviewed later. No first-rollout
agent is required to have the as-yet-unshipped device key core; Home Assistant is bearer with the
restricted approval grant if accepted, campaign is blocked without a `machine-bound` floor.

**Database.** PGlite on `ztab-data`, a local-path PVC, with the independent anchor PVC
`ztab-anchor`. No Postgres server, database URL, database credential or managed DB project.
`ZTAB_BACKUP_DIR=/data/backups` holds verified backups; the pinned restic job reads only those
archives and encrypts them off the node to OVH Object Storage. The approved region is `sbg`
(Strasbourg), or `rbx` if the VPS itself is in Strasbourg; the reviewed region file drives the
private backup proxy and S3 endpoint. The owner reads a fresh snapshot weekly, repairs failed
shipping and requires a fresh read after the repair. Until shipping is repaired there is no hard
loss bound. Exact recovery steps, retention, and master-key retention are in the [runbook](../docs/ops/release-review.md).

**Owner bootstrap.** Use the separate `ztab-owner` workstation account and 1Password member/vault,
not the sandbox procedure. E42/E43 replace acceptance-only values through file or pipe transfer
with the owner admin kubeconfig, never values on argv or in logs; the master key (no DB URL) lives
in the Private vault and `ztab-server-env`. E46 initializes against Pod loopback using the private
setup-code path in `ztab-server-config`, saves the owner token only into 1Password and removes the
temporary token file. The seven Secret groups and their staged read-backs are OA-103. E47 uses a
fetch-only Pod, then a restore/server Pod without network access to the bucket or provider. In
real recovery no agent can reach the restored instance until the restored authorization state is
revoked or reconciled.

**Deploy.** An owner-held builder builds the source at the accepted revision; no cluster builds.
The owner uses `ztab-promote` to check the applied base, signatures and digests and commit a signed
change in the promotion repository; Flux reconciles only that repository with a scoped service
account. Admission pins the image/command/mount matrix. The broker's recipe and diff are fully
read and the candidate verified against source before its digest can be promoted. An owner read
of the actual Pods and image identities follows the apply; Flux `Ready` alone is insufficient.
`ZTAB_RELEASE_ENABLED=false` stays enforced until separately authorized.

**Threat.** Keeping provider tokens outside ZTAB is a technical guarantee of custody: no agent
account or promoted ZTAB code ever holds them; the independent broker owns the token files and
accepts only its catalogue. A bad ZTAB release has the authority of the whole catalogue, not
an individual device grant, and it can take the ZTAB master key, owner verifier and database
it already holds (X7). Rotate after suspicion, and do not confuse that with a rotated provider
credential. A broker release or a compromised provider endpoint or node can still expose provider
tokens; see [TM §15](../docs/threat-model.md#15-production-deployment) for residuals. Product PRs,
agent CI, and other apps cannot write the promotion repository or force a ZTAB release.

**Acceptance.** F1 is the isolated VM rehearsal of the reviewed prod-1 build, manifests,
permissions, promotion/rollback, backup and restore controls. F2 is the owner/agent acceptance on
prod-1 using fake values, before real credentials are loaded. Neither is replaced by staging-1.
Staging-1 retains only the public-ingress proof with test values (Traefik/cert-manager,
`@target-uri` and real CLI HTTPS access); the future attestation provider is tested on test-1 and
G104's device/moved-token proof uses fake data before any campaign values. No live campaign tokens
are placed on staging-1 or test-1.

### 3.117 The campaign

Deferred until the conditions of cutover B4 step 10 all hold: the device-key core with a
`machine-bound` floor works and refuses a moved token in a fake-data trial; the broker implements
reviewed Stripe and Meta operations with per-field allow-lists; provider accounts and scopes are
limited as below; an acceptance probe proves the credential was used without logging its value.
A Home Assistant credential or a test-1 grant is not a campaign credential.

| Provider token, held by the broker only | Scope and operation |
|---|---|
| Stripe restricted key | Read only on the exact report resources (charges, payment intents, checkout sessions, customers, balance as needed); none elsewhere. Apply a provider IP access policy for the verified prod-1 egress address. Fixed read operations to `api.stripe.com` only. |
| Meta system-user token | Non-admin system user, `ads_read` only on the accepted ad account(s), planned 60-day expiry. Fixed insights reads to `graph.facebook.com`; provider scope bounds expanded fields too. The owner re-mints before expiry. The broker owns the placement and must prove it does not log the token. The existing decision not to implement `appsecret_proof` is unchanged. |

The owner grants only the named `broker.call` operations, against fixed catalogue tuples and
provider/query/response templates. The read credential is `node-research--marketing` with the
`machine-bound` floor. Prove its enrolled key and attestation from that device and reject a
moved token plus key file on a second machine. No generic `http.request` grant, caller-selected
URL/header/body or stored provider secret in ZTAB. Broker probes run through the actual operation
and an owner approval, without bypass. The unattended read mode requested for the campaign is
conditional on a later reviewed policy and capability that permits it; W7 requires approval and
this PRD does not waive it. Device enrollment, grant and delivery are owner actions using the
explicit grant inventory, not a shared file drop.

**Write variant.** Separate token with `ads_management` only on the authorized Meta account,
separate `node-research--marketing-write` credential with the same floor, only approved named
budget/status write tuples with bounded parameters. Never add it to the read credential. Each
write action requires the owner's approval and a separately reviewed acceptance; Stripe remains
read-only. Alternative: keep the campaign integration read-only.

### 3.118 Exceptions and files touched

| # | Invariant | Exception | Why acceptable |
|---|---|---|---|
| X100 | TM preamble: peer decisions never use headers | the `tailscale` provider reads `Tailscale-App-Capabilities`; the source allowlist may read `x-forwarded-for` from a trusted proxy | only on a listener configured for it, bound to loopback beside Serve or behind listed proxies; neither feeds an owner decision |

| # | File(s) | Change |
|---|---|---|
| E100 | `core/domain/device-key.ts` (new), `core/domain/credential.ts`, `core/domain/secret.ts` | levels, key states, floors |
| E101 | `core/contract/signature-profile.ts` (new), `core/contract/routes.ts`, `docs/http-api.md` | signature base, routes, schemas |
| E102 | `adapters/crypto/ecdsa-verifier.ts` (new), `adapters/attestation/tailscale.ts` (new) | verify r‖s, parse capabilities |
| E103 | `adapters/db/schema.ts`, `drizzle/<next>_device_binding.sql`, `adapters/db/device-key-repository.ts` (new) | tables; MUST-ATOMIC rotation, clone revocation, activation |
| E104 | `core/server/usecases/device-keys.ts` (new), `core/server/usecases/credentials.ts`, `core/server/usecases/http-request.ts` (or the file holding the `http.request` proposal), the executor, `core/server/ports.ts`, `core/server/config.ts` | enrolment, floors, plug point, env |
| E105 | `apps/server/src/app.ts`, `apps/server/src/entry.node.ts`, `apps/server/src/composition.ts`, `apps/server/src/sweeper.ts`, `.env.example` | auth order, listeners, wiring, nonce sweep |
| E106 | `core/client/http.ts`, `apps/cli/src/config.ts`, `apps/cli/src/cli.ts`, `apps/cli/src/device-key/*` (new), `apps/cli/se-helper/ztab-se.swift` (new) | HTTPS rule, signing hook, key stores |
| E107 | `apps/web/src/**` | assurance column, keys, floors |
| E108 | `deployment/recipes/`, `deployment/bootstrap/`, `deployment/clusters/production/`, `deployment/promote/` | W1 owner builder, W3 scoped Flux bootstrap/admission, W4 signed owner promotion gate; staging retains its public-ingress proof separately |
| E109 | `docs/threat-model.md`, `docs/ops/release-review.md` (new), `docs/ops/staging.md` (new), `docs/agents/README.md`, `docs/agents/skill/SKILL.md`, `README.md` | documentation |

---

### 3.119 Broker-backed secrets

`fleet/home-assistant` names logical broker custody, not a ZTAB secret entry. The token lives
only in the broker's owner-provisioned file Secret, never in the ZTAB process or database. The
owner defines explicit operation–resource–parameter tuples in the signed broker catalogue, which
starts empty. The signed ConfigMap is authoritative; there is no ZTAB-side registration route or
writable copy. A device proposes `broker.call` in a project, with a grant naming the operation
through the required `exact` or `one_of` constraint. ZTAB checks at proposal and execution;
W7 requires completed owner approval and applies ledger, audit and the kill switch. ZTAB forwards
only the operation and parameters. The broker independently validates the tuple, provider
method/path and response projection; approval never bypasses its catalogue.

## 4. User stories

v1 to v5 story rules apply: one focused session per story, `pnpm run check` and `pnpm run smoke`
green, smoke only grows, zero code comments except a non-obvious `// why:`, every new module
wired by non-test code by the end of its story. Each story is shippable alone: until a floor
above `bearer` is set, nothing changes for existing credentials.

### Phase 20 — Machine-bound credentials and the production instance

### US-100: HTTPS only for every command
**Description:** As the owner, I want no CLI command to send a token, a session or a setup code over plain `http:` off loopback, so nothing travels unencrypted.
**Owns:** `apps/cli/src/config.ts`, `apps/cli/src/cli.ts`, `apps/cli/src/release-run.ts` (on the merged release code), `core/server/config.ts`.

**Acceptance Criteria:**
- [ ] `resolveCliConfig` refuses non-`https:` non-loopback servers and userinfo (§3.110); the release-only check is removed
- [ ] Table test over every `COMMAND_CALLERS` key and `owner init`: `insecure_server`, exit 2, zero fetches; loopback `http:` passes
- [ ] Boot refuses a non-loopback bind whose public origin is not `https:`; test
- [ ] `pnpm run check` and `pnpm run smoke` pass

### US-101: Device keys and signature verification on the server
**Description:** As the owner, I want the bridge to verify an RFC 9421 signature by an activated device key for a bound credential, so a copied token alone works nowhere.
**Owns:** E100, E101, E102 (verifier), E103, E104 (enrolment, auth), E105 (`app.ts`, composition, sweeper).

**Acceptance Criteria:**
- [ ] Profile `ztab-device-v1` per §3.102; tests from a fixed key: valid; each covered component altered; wrong label, tag, alg, extra signature; digest mismatch; `created` outside the window; reused nonce
- [ ] `@target-uri` rebuilt from the listener origin and base path; a test behind a stripped `/ztab` prefix; `Host` and `X-Forwarded-Host` ignored (test)
- [ ] Authentication order of §3.105; G100 test: wrong token vs right token without signature vs bad signature give byte-identical responses and both consume the failed-auth bucket
- [ ] Enrolment, activation (`expectedKeyId`), rejection, re-enrolment window; `awaiting_key` credentials reach only enrolment and `whoami`
- [ ] Credential floor and `ZTAB_MIN_ASSURANCE`; existing credentials unchanged at `bearer` (every earlier test passes unchanged)
- [ ] Audit actions of §3.113 for this story; no payload holds a token or a private key (planted-value test)
- [ ] `pnpm run check` and `pnpm run smoke` pass

### US-102: File keys and signing in the CLI
**Description:** As an agent on any machine, I want the CLI to create a device key, enrol it and sign every request, so the owner can bind my credential.
**Owns:** E106 (`core/client/http.ts` sign hook, `apps/cli/src/device-key/file.ts`, commands).

**Acceptance Criteria:**
- [ ] `ztab device key create --store file|auto`, `show`, `ztab device enrol`, `ztab whoami`; key directory `0700`, files `0600`, refusal of looser modes
- [ ] Every request to a server with a key is signed; the signature verifies on the US-101 server in an e2e test through the real CLI
- [ ] Owner commands `cred keys`, `activate-key`, `reject-key`, `reenrol`, `--min-assurance`
- [ ] Local diagnostics `key_missing`, `clock_skew` (from the `Date` of a `401`)
- [ ] **Smoke content at this story:** the owner issues a credential with `--min-assurance device-key`; the agent enrols; before activation `call` is refused; after it the call passes; the same token from a second key directory without the key is `unauthorized`
- [ ] `pnpm run check` and `pnpm run smoke` pass

### US-103: Rotation and clone detection
**Description:** As the owner, I want a file key to rotate and a clone to revoke the credential and alert me, so a copied key file is caught.
**Owns:** E103 (rotation, revocation), E104, E106 (rotation in the CLI).

**Acceptance Criteria:**
- [ ] §3.104 with an injected clock: `ZTAB-Key-Rotate: due`, two-signature rotation, `next` promoted on first use, a crash before the local save loses nothing
- [ ] G101 test: two key directories with the same files; one rotates; the other's next request revokes the credential, emits `credential.clone_detected` and the webhook; both are then `unauthorized`
- [ ] Concurrency test: two processes on one key directory around a rotation never trigger a false clone (advisory lock and the overlap rule)
- [ ] File keys expire after `ZTAB_FILE_KEY_MAX_DAYS`; doctor warns three days before
- [ ] `pnpm run check` and `pnpm run smoke` pass

### US-104: Floors on pools and secrets, and the assurance in every list
**Description:** As the owner, I want to require a minimum level per pool or secret and see each credential's level in plain words, so a payment secret is used only by bound credentials.
**Owns:** E104 (`http.request` floor, executor), E107, E101 (schemas).

**Acceptance Criteria:**
- [ ] Effective floor = max(instance, pool, secret); `assurance_too_low` at proposal after the grant check; stored `requestAssurance`; executor refusal when the floor rose while the item waited (test)
- [ ] G102 invariant query in smoke returns zero rows
- [ ] `ztab cred list`, `secrets available` and the web UI show the §3.101 texts; `e2e-web` screenshots of the credentials page, a credential with a pending key, a pool floor editor
- [ ] `pnpm run check` and `pnpm run smoke` pass

### US-105: Hardware key stores
**Description:** As an agent on a machine with a TPM or a Secure Enclave, I want my key created and used inside it, so it cannot be copied off.
**Owns:** `apps/cli/src/device-key/tpm.ts`, `apps/cli/src/device-key/secure-enclave.ts`, `apps/cli/se-helper/ztab-se.swift`.

**Acceptance Criteria:**
- [ ] TPM via `tpm2-tools` per §3.111; the DER-to-r‖s conversion is tested on fixtures; an integration test runs when `/dev/tpmrm0` is accessible (node-exec after OA-106) and is skipped with a reason otherwise
- [ ] Secure Enclave helper builds with `swiftc` on node-build, creates, signs and refuses on a machine without an enclave; integration run recorded on node-build
- [ ] `--store auto` order and the reported store; the key files hold only the wrapped blob or `dataRepresentation` (test)
- [ ] Signing latency per store measured on the two machines and recorded in `docs/ops/release-review.md` (no estimate)
- [ ] `pnpm run check` and `pnpm run smoke` pass

### US-106: Listeners with roles
**Description:** As the owner, I want owner routes and the web UI on a listener of their own, so the production panel is not on the internet.
**Owns:** E105 (`entry.node.ts`, `app.ts`), `core/server/config.ts`.

**Acceptance Criteria:**
- [ ] `ZTAB_LISTENERS` per §3.109; unset keeps today's behaviour (every earlier test unchanged)
- [ ] Owner token and session on an agent-only listener: `not_found` for every owner route and the UI (table test)
- [ ] Per-listener public origin drives cookie name, HSTS, browser-source checks and `@target-uri`
- [ ] Doctor `listeners.owner_public`
- [ ] `pnpm run check` and `pnpm run smoke` pass

### US-107: Network attestation and the Tailscale provider
**Description:** As the owner, I want a tailnet node named in my policy to count as attestation for a credential, so a machine without hardware keys can still reach `machine-bound`.
**Owns:** E102 (`tailscale.ts`), E104 (plug point), `ops/k8s/test-cluster/server.yaml` (sidecar variant, test-1 only).

**Acceptance Criteria:**
- [ ] Plug point and provider per §3.107: RFC 2047 decoding, zod parsing, single value, only on the configured listener (a test sends the header to another listener and gets no attestation)
- [ ] `networkBinding` field; levels raised only on a matching device; `whoami` shows it
- [ ] Sidecar manifest with a serve config carrying `AcceptAppCaps`; on test-1 (after OA-104) `ztab --json whoami` from node-exec shows the attestation and from node-build shows none; recorded with the commands in `docs/ops/test-server.md`
- [ ] Record the separately reviewed app-capability policy/test for the Phase 20 variant; use OA-104 operator policy, not the sidecar variant, for the first prod-1 rollout
- [ ] `pnpm run check` and `pnpm run smoke` pass

### US-108: Source address allowlist
**Description:** As the owner of a machine with a fixed address, I want to limit a credential to that address, as a generic extra without any tailnet.
**Owns:** E104, E105, E106 (`--source`).

**Acceptance Criteria:**
- [ ] §3.108 with socket and trusted-proxy modes; a header from an untrusted socket peer is ignored (test); owner decisions unaffected (test)
- [ ] `pnpm run check` and `pnpm run smoke` pass

### US-109: Staging and production deployment kit
**Description:** As the owner, I want signed pull-based promotion and an owner runbook so production starts the same way after the isolated rehearsal and fake-value production acceptance.
**Owns:** E108, `docs/ops/release-review.md`, production evidence for F1/F2 and the separate staging public-ingress proof.

**Acceptance Criteria:**
- [ ] W1 pins owner-built candidates, W3 scopes Flux and pins admission, W4 checks owner-signed promotions against the applied revision; no cluster builds
- [ ] Manifest and route tests prove release off, prod-1 Tailscale operator 443 to agent only, owner confined to Pod loopback and no owner endpoints on agent
- [ ] F1 rehearsal and F2 acceptance prove the production path with fake values before installing real credentials; record the staging-1 public ingress proof separately
- [ ] The runbook documents the seat, every merged owner step, backup/restore, branch conditions and later broker campaign gate
- [ ] `pnpm run check` and `pnpm run smoke` pass

### US-110: Threat model, doctor, agent guide and end-to-end smoke
**Description:** As the owner, I want the threat model, doctor and agent guide to say what binding means and what it does not, so the feature is honestly documented.
**Owns:** E109, `core/server/usecases/doctor.ts`.

**Acceptance Criteria:**
- [ ] `docs/threat-model.md` "Machine-bound credentials" section with §3.100 assets, attacker table and residuals 100-105, §1.1's table, and X100
- [ ] Doctor checks of §3.115 table-tested
- [ ] Agent guide: enrol, never copy the key directory, `whoami` before reporting a binding problem
- [ ] **Smoke content at this story:** US-102's sequence, then a rotation and a clone revocation, a pool floor `hardware` refusing a file-key call with `assurance_too_low`, and the G102 query at zero
- [ ] `pnpm run check` and `pnpm run smoke` pass

---

## 5. Phase 21 — Binding audit (process)

As v4 §5: two security auditors of different families (Opus and Astra), a correctness auditor, a
test-quality auditor, an arbiter, remediation, `docs/audits/machine-binding-audit.md` with a
"Pending owner acceptance" section. It gates storing the live campaign values. **Mutation
probes** the suite must kill: skip the digest check; drop `authorization` from the covered list;
read `Host` for `@target-uri`; accept a reused nonce; accept a retired key after the overlap;
promote `next` without a signature by it; let a pending key sign; reveal a reason on a bound
credential's `401`; check revocation before the proof; read the capability header on the public
listener; let the floor check run before the grant check; skip the executor floor re-check;
accept `http:` in one command.

---

## 6. Functional requirements

- FR-200: A credential can require a device key; the device enrols a P-256 key; the owner activates or rejects it.
- FR-201: Every request of a CLI holding a key is signed with RFC 9421 profile `ztab-device-v1`; the server verifies it before any other credential state.
- FR-202: File keys rotate; reuse of a retired key revokes the credential and notifies the owner.
- FR-203: Instance, pool, secret and credential carry a minimum assurance; a call below the effective floor is refused at proposal and at execution.
- FR-204: An optional network attestation provider raises a request's level; the first provider is Tailscale app capabilities through a sidecar.
- FR-205: A credential can carry a source address allowlist.
- FR-206: The server can run named listeners with roles; owner routes and the UI answer only on an owner listener.
- FR-207: Every CLI command refuses a non-loopback plain `http:` server.
- FR-208: The repository holds the owner build, promotion/Flux deployment kit, its runbook and the separate staging public-ingress proof.

## 7. Security requirements

- SR-100: **A bound credential's token alone authenticates nothing**, and every failure looks like a wrong token.
- SR-101: **What is signed cannot change in transit**: method, target URI rebuilt by the server, token, body digest; single-use nonce; 60 s window.
- SR-102: **A key works only after owner activation**; enrolment attempts are visible and flagged.
- SR-103: **A file-key clone revokes the credential** at its first use after a rotation.
- SR-104: **Attestation headers are read only on their listener**, bound to loopback beside the provider.
- SR-105: **No owner route on a public listener** in the production configuration.
- SR-106: **No token, session, setup code or value over plain `http:`** off loopback, from any CLI command.
- SR-107: **The limits are stated**: residuals 100-105; every surface says the binding is to the machine.

## 8. Technical considerations

**MUST-ATOMIC:** `DeviceKeyRepository.recordUse` (nonce insert + key state + `lastUsedAt`, and on
a retired key past the overlap: revoke the credential + `credential.clone_detected` in the same
transaction, webhook after commit), `rotate` (insert `next` + audit), `activate` (pending →
active, reject other pending keys of the credential + audit).

**Body access.** Verification reads the raw body once in the agent auth middleware, capped by the
existing request-size limit, and hands the same bytes to the route.

**Layering.** Signature-base construction is pure (`core/contract`), shared by client and server;
`node:crypto` stays in `adapters/crypto` and the CLI; the CLI may spawn `tpm2_*` and `ztab-se`
(the process ban covers the server side only).

**Testing.** Fixed test keys; an injected clock for windows and rotation; the CLI against the real
server in e2e; hardware stores in integration runs on the machines named in US-105.

## 9. Success metrics

| # | Metric | Target | How measured |
|---|---|---|---|
| M100 | Requests of a bound credential accepted without a valid signature | 0 | G100 test, smoke |
| M101 | File-key clones surviving a rotation | 0 | G101 test, staging drill |
| M102 | Executed calls below the secret floor | 0 | G102 query |
| M103 | CLI commands that send over plain `http:` off loopback | 0 | US-100 table |
| M104 | Phase 21 probes killed | 100 % | audit report |

## 10. Owner actions

| # | Action | Where | Explicit OK |
|---|---|---|---|
| OA-100 | SIL-2 confirmed; no agent may perform a production deployment | decision record | no |
| OA-101 | Public DNS and Traefik Ingress deferred to later public rollout; first rollout uses the operator's `tag:ztab` hostname | owner | deferred (**yes** when undertaken) |
| OA-102 | Approve and create the OVH Object Storage backup bucket (E42a); create the bucket-scoped S3 user and restic password | OVH console, `ztab-owner` Private vault | **yes** (paid charge) |
| OA-103 | Provision the seven owner-held Secret groups of C1: `ztab-server-env`, `ztab-backup-env`, `ztab-broker-tokens`, `ghcr-pull` (each consuming namespace), `ztab-git`, `ztab-release-signers`, and the temporary drill pair `ztab-drill-server-env` / `ztab-drill-backup-env`. Use distinct ACLs and checks; the drill server Secret follows the verified fetch. | `ztab-owner`, separate Private vault and admin kubeconfig | **yes** (production) |
| OA-104 | Save the reviewed fleet policy: `tag:ztab` owned by `tag:prod--k8s-operator`; B2 policy tests prove allowed 443 and denials for owner/cluster ports and the proxy's lateral reach. Any future app-capability policy is separate. | Tailscale console after S19c | **yes** (production access) |
| OA-105 | Deferred to the sidecar rollout: create its tagged auth key and provision its Secret | Tailscale console, `ztab-owner` | deferred (**yes** when undertaken) |
| OA-106 | On node-exec: add the agent user to group `tss` and install `tpm2-tools` (needs sudo) | node-exec | no |
| OA-107 | First production rollout E26–E45: render the bootstrap, apply suspended, verify RBAC, promote the first pair, resume, pass fake-value F2 and complete the owner-controlled real-value replacement/read-backs | `ztab-owner` | **yes** (production) |
| OA-108 | Run the restore drill from the real encrypted bucket before real provider values and quarterly, and record the result and time | `ztab-owner`, owner exec only | **yes** (production) |
| OA-109 | After campaign prerequisites, mint the Stripe restricted read key and set the tested prod-1 egress IP policy | Stripe dashboard | **yes** (payment account) |
| OA-110 | After campaign prerequisites, create the Meta non-admin system user, assign the accepted ad account(s), mint the scoped `ads_read` token | Meta Business Manager | **yes** (ad account) |
| OA-111 | Put the provider values only in broker custody after endpoint ownership/readers checks and run a real, projected, approved broker probe for each | `ztab-owner` | **yes** (production) |
| OA-112 | Issue the campaign's `machine-bound` credential with named grants and pinned delivery; compare the key thumbprint before activation and prove copied files fail | `ztab-owner`, panel | **yes** (production) |
| OA-113 | Re-mint the Meta token before expiry and replace in the broker; re-activate the marketing file key before its 30-day expiry | Meta, `ztab-owner` | **yes** (ad account/production) |
| OA-114 | Review the Phase 21 report's pending items | `docs/audits/machine-binding-audit.md` | no |
| OA-115 | Establish the `ztab-owner` account on the workstation (D49), separate 1Password membership, verified tools and E15e identity/recovery list; verify main-account exclusion | workstation, owner seat | no production action in this step |
| OA-116 | Build prod-1 as owner from the verified fleet W20 scripts (Phase 1a, P1–P11) after identity rotation and implementation manifest verification | OVH, Tailscale, `ztab-owner` | **yes** (production reinstall/access) |
| OA-117 | Create the signing key and private owner promotion repository with no agent collaborators; accept the broker base and reference files (E24d) | `ztab-owner` | **yes** (production trust) |
| OA-118 | Put the real bucket destination in its own signed commit (E42d) and load the real backup Secret only after the applied ConfigMap matches and `readback.sh` and reader checks pass (E42c) | `ztab-owner` | **yes** (production) |
| OA-119 | Pin owner routes, complete the recipient checks and Home Assistant host read (E48a) in sitting 3, then revoke old tokens/access (E0/E0b, D90) only after both answers are yes; read the provider's remaining access before minting a new token | `ztab-owner`, Home Assistant | **yes** (external revocation) |
| OA-120 | Commit and apply the first broker tuple separately before its restart; load/probe the new non-admin Home Assistant token; deliver initial devices via pinned owner routes, with the read-only approval grant only at the accepted revision | `ztab-owner` | **yes** (production) |

The first rollout has **89 steps**: seven preflight steps and three sittings of 19, 40 and 23
steps. The reviewed [command sheet and runbook](../docs/ops/release-review.md#numbered-command-sheet-reference)
set the order, including S46a, S48a and S48b. An implementation merge alone does not authorize any
of the sensitive steps above.

---

## 11. Sources (all read on 2026-11-20)

- Tailscale Serve, identity and capability headers, "Last validated Jan 20, 2026": https://tailscale.com/kb/1312/serve
- Tailscale Kubernetes operator cluster ingress, "Last validated Jun 5, 2026": https://tailscale.com/kb/1439/kubernetes-operator-cluster-ingress ; L7 guide (same date): https://tailscale.com/docs/kubernetes-operator/ingress/expose-workload-to-tailnet-l7 ; L3 guide (same date): https://tailscale.com/docs/kubernetes-operator/ingress/expose-workload-to-tailnet-l3 (neither mentions identity headers, app capabilities or source addresses)
- Operator app-capability request, open, created 2026-02-07: https://github.com/tailscale/tailscale/issues/18641 ; `AcceptAppCaps` in `ipn.ServeConfig`: https://github.com/tailscale/tailscale/blob/main/ipn/serve.go ; LocalAPI `WhoIs`: https://github.com/tailscale/tailscale/blob/main/client/local/local.go ; latest release v1.104.7 (2026-11-12)
- Application capabilities, "Last validated Dec 1, 2025": https://tailscale.com/docs/features/access-control/grants/grants-app-capabilities ; grants syntax, "Last validated Jan 5, 2026": https://tailscale.com/docs/reference/syntax/grants ; policy syntax and `tests`, "Last validated Apr 8, 2026": https://tailscale.com/kb/1337/policy-syntax
- RFC 9421 HTTP Message Signatures (February 2024): https://www.rfc-editor.org/rfc/rfc9421.html ; RFC 9530 Digest Fields (February 2024): https://www.rfc-editor.org/rfc/rfc9530.html ; RFC 9449 DPoP (September 2023): https://www.rfc-editor.org/rfc/rfc9449.html ; RFC 9700 OAuth 2.0 Security BCP (January 2025), §4.14.2: https://www.rfc-editor.org/rfc/rfc9700.html
- Apple Platform Security, the Secure Enclave (published 2024-12-19): https://support.apple.com/guide/security/the-secure-enclave-sec59b0b31ff/web ; Macs with the T2 chip (published 2026-05-27): https://support.apple.com/en-us/103265 ; CryptoKit `SecureEnclave` (macOS 10.15+): https://developer.apple.com/documentation/cryptokit/secureenclave ; Protecting keys with the Secure Enclave: https://developer.apple.com/documentation/security/protecting-keys-with-the-secure-enclave ; precedent CLI: https://github.com/remko/age-plugin-se
- tpm2-tools `tpm2_sign`: https://github.com/tpm2-software/tpm2-tools/blob/master/man/tpm2_sign.1.md ; signature formats: https://github.com/tpm2-software/tpm2-tools/blob/master/man/common/signature.md ; Ubuntu package `tpm2-tools` 5.7-1build1 (`apt-cache policy` on node-exec)
- Stripe API keys, restricted keys, access policies: https://docs.stripe.com/keys ; https://docs.stripe.com/keys/restricted-api-keys ; authentication (Basic or Bearer, HTTPS only): https://docs.stripe.com/api/authentication
- Meta Marketing API authorization (`ads_read`, access levels): https://developers.facebook.com/docs/marketing-api/get-started/authorization ; system users: https://developers.facebook.com/docs/marketing-api/system-users ; system user tokens (scopes, 60-day expiry): https://developers.facebook.com/docs/marketing-api/businessmanager/systemuser/install-apps-and-generate-tokens ; Graph API overview (`access_token`, HTTPS): https://developers.facebook.com/docs/graph-api/overview ; `appsecret_proof`: https://developers.facebook.com/docs/graph-api/guides/secure-requests
- Internal operations references: server-class inventory, access model, network ACL policy, and repository SIL classification guidelines.

---

## 12. Questions answered by the recommendation

Standing design rulings (2026-11-20): each answer below
is taken as decided; each names the alternative and how to reverse it.

100. **Core binding mechanism.** **Answer: signed requests with a device key (RFC 9421).**
     Alternative: mutual TLS. *Reverse:* a new authentication path; the key enrolment and the
     levels stay.
101. **Signature scheme.** **Answer: RFC 9421 + Content-Digest.** Alternative: DPoP (RFC 9449),
     no body coverage. *Reverse:* swap the profile in `core/contract/signature-profile.ts`; keys
     and enrolment stay.
102. **File-key protection.** **Answer: hourly rotation with reuse revocation, 30-day key life.**
     Alternative: no rotation, owner re-enrolment only. *Reverse:* set
     `ZTAB_DEVICE_KEY_ROTATE_SECONDS` very high (one key value).
103. **First network provider.** **Answer: Tailscale app capabilities through a sidecar Serve.**
     Alternative: WhoIs on the peer address. *Reverse:* a second provider behind the same plug point.
104. **Production deploy.** **Answer: Flux pulls from the private owner promotion repository.**
     Only the owner signs and pushes an accepted image digest; product merges do not deploy.
     Alternative: push-based deployment with a replacement owner-only gate.
105. **Production database.** **Answer: PGlite on prod-1 with encrypted off-node restic backups.**
     Alternative: an independently reviewed in-cluster or managed PostgreSQL service.
106. **Owner reach.** **Answer: owner listener only on Pod loopback, via owner exec.** A network
     owner route needs a new production access decision. Alternative: a separately reviewed owner network route.
107. **Source allowlist for the campaign.** **Answer: off** (address not known to be fixed).
     Alternative: allowlist the home address. *Reverse:* `ztab cred set --source`.
108. **Meta `appsecret_proof`.** **Answer: not supported; "Require App Secret" off.** Alternative: a
     placement that computes the HMAC from a second secret. *Reverse:* a new placement kind.
109. **Public listener on production.** **Answer: deferred.** Operator Ingress with agent-only
     routes is first. Revisit public HTTPS and minimum `device-key` for a reviewed Phase 20 route.
     Alternative: a separately approved public listener.
110. **Hardware attestation of the key store.** **Answer: reported by the device, accepted by the
     owner.** Alternative: TPM EK-certified key certification. *Reverse:* a later feature that
     raises keys to "attested hardware".

**Design choices** (the owner may reverse any):

| # | Choice | Where |
|---|---|---|
| D100 | mTLS rejected: copies like a file key, needs a CA and TLS passthrough, cannot cross Serve | §1.1 |
| D101 | DPoP kept as the alternative scheme | §3.102 |
| D102 | Bound-credential failures are bare `unauthorized`; revocation is checked after the proof | §3.105 |
| D103 | One linear level order; "machine-bound" accepts hardware or file key + attestation | §3.101 |
| D104 | Production promotions are owner-signed; Flux is pull-only, no agent write credential on prod-1 | §3.116 |
| D105 | Listeners are socket-derived; owner capability only on an owner listener | §3.109 |
| D106 | No new error code; reasons on existing codes | §3.114 |
| D107 | Source allowlist generic and off for the campaign | §3.108 |
| D108 | No `appsecret_proof` support | §3.117 |
| D109 | Staging proves public ingress only; F1 and F2 exercise the prod-1 PGlite deployment and backup controls | §3.116 |

---

## A. To verify on a machine or cluster (read-only unless marked)

| What | Where | Command |
|---|---|---|
| tailscaled state not readable by the agent user | node-research | `ls -ld /var/lib/tailscale; id; sudo -n true` |
| no TPM, tag of the node | node-research | `ls /sys/class/tpm; tailscale status --self --json` |
| the CLI bundle runs under bun | node-research | `bun <bundle> --json health` (after US-109 on staging) |
| reach to staging-1 over the internet | node-research | `curl -sI https://zero-trust-ai-bridge.<staging address>.sslip.io/api/health` |
| `tpm2_sign -f plain` output is DER for ECDSA | node-exec (after OA-106) | sign a digest, check the first byte `0x30` and the length |
| Secure Enclave from a CLI | node-build | `echo 'import CryptoKit; print(SecureEnclave.isAvailable)' \| swift -` |
| TPM on the orchestrator host | node-hub | `ls /sys/class/tpm; cat /sys/class/tpm/tpm0/tpm_version_major` |
| containerboot loads a serve config with `AcceptAppCaps` | test-1 (US-107) | `kubectl -n ztab exec deploy/ztab-server -c tailscale -- tailscale serve status --json` |
| operator Ingress routes only the agent listener | owner seat and read-only agent | F2 reachability and owner-route refusal from the production runbook |
| client address through ServiceLB and Traefik | staging-1 public ingress proof | `kubectl -n kube-system get svc traefik -o jsonpath='{.spec.externalTrafficPolicy}'` |
| a `grants` block beside `acls` | Tailscale console, future app-capability variant only | that variant's separate console validation; not the first OA-104 save |
| Broker uses the Meta token without exposing it | isolated fake-data acceptance and later owner campaign approval | projected, named broker-operation probe per §3.117; no token printed |
