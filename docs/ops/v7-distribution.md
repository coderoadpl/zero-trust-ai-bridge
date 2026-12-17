# Signed native v7 releases

**Status: synthetic Z14 trial only.** This slice installs no service, creates no system account and supplies no downloader. Do not enable updates on any host without Phase 23 evidence for that platform, role and exact signed bytes.

## Targets and offline recipes

The verifier recognizes only `linux/x64` (`amd64` in Debian packages) and `darwin/arm64`, each with `profile=pilot`, `abi=node24-v7` and role `signer` or `executor`. It never derives the target from a package, environment variables or machine parameters. The approved target comes from local installation configuration.

| Role | Exact signed executable inventory | Dedicated v7 account |
|---|---|---|
| `signer` | `node`, `ztab-v7-owner.mjs` | `ztab-v7-signer` |
| `executor` | `node`, `ztab-v7-device.mjs`, `ztab-v7-executor-step.mjs` | `ztab-v7-executor` |

Linux role files live under `/opt/ztab-v7/<role>/`; signer Node lives at `/opt/ztab-v7/signer/node/bin/node`, while the existing executor-step path `/opt/ztab-v7/node/bin/node` is executor-only. On macOS, files live under `/Library/Application Support/ztab-v7/<role>/`, with `node/bin/node` inside the role directory. Packages contain only the listed role files: no install scripts, state, keys, configuration, updater or service. Accounts, permissions, service units and private directories require separate platform commissioning. A1 shares neither these paths nor these accounts.

Run `ops/v7-release/linux-package.sh` and `ops/v7-release/macos-package.sh` as an unprivileged user in an isolated workspace. The `build` invocation takes `ROLE VERSION INPUT_DIR NEW_OUTPUT_DIR NODE_SHA256 ENTRY_SHA256 [STEP_SHA256]`; paths must be absolute and the output directory new. `STEP_SHA256` is executor-only. Obtain input hashes from binary review, not the input directory. The result is a package **to sign**, not an update ready to activate.

- **Linux:** package identifier `ztab-v7-<role>`. After independently signing the exact `.deb` bytes, run `verify ROLE VERSION DEB DEB_SHA256 SIGNATURE PUBLIC_KEY_PEM SIGNER_SPKI_SHA256`. The final argument pins the package signing key's DER SPKI SHA-256. Verification covers the detached signature over SHA-256, name, architecture, version and absence of extra control files. The script does not run `dpkg -i`.
- **macOS:** package identifier `io.ztab.v7.<role>`. `node` must already be a signed ARM64 Mach-O file; `.mjs` bytes are bound by manifest hashes and the package signature, not Mach-O signing. An independent release seat signs the `.pkg`, notarizes it and staples the ticket; only then compute the final package digest. `verify ROLE VERSION PKG PKG_SHA256 INSTALLER_CERT_SHA256 EMBEDDED_CODE_CERT_SHA256` verifies pinned leaf-certificate DER hashes for the installer and Node, signatures, Gatekeeper assessment, stapled ticket, identifier and version. The script neither signs, submits to Apple nor installs. If platform tools cannot confirm required trust and the ticket in isolation, the target stays disabled.

## Two signatures and independent state

1. **Publisher:** signs canonical `{format:7,kind:'native-release',body,signature}`. The body contains `target`, `counter`, `version`, `sourceSha` (40 lowercase hexadecimal digits), `packageBytes` (1–256 MiB), `packageSha256` and exactly the table's `executables` object. All hashes are lowercase hexadecimal. Version is `major.minor.patch`; counter is a positive safe integer. ES256 uses 64-byte IEEE P1363 in canonical base64url over canonical `[v7Protocol,'native-release',body.target,body]`. The publisher key is canonical P-256 DER SPKI in base64url, pinned before receiving the artifact.
2. **Owner:** independently approves verified `installationId`, `target`, `counter`, `packageSha256` and `manifestSha256` (SHA-256 of the entire canonical signed manifest). `{format:7,kind:'native-release-approval',body,signature}` uses a separate pinned P-256 key and signature domain `[v7Protocol,'native-release-approval',body.installationId,body]`. Neither package, publisher, relay nor A1 may write the pin or supply this confirmation. A Git SHA, publisher signature, package signature or distribution URL alone is not consent.
3. **Independent state port:** under exclusive installation access, reads the authenticated current checkpoint and an independent owner copy. Both must agree with each other and local `installationId` and `target`. A signed stale copy is not freshness evidence: the port must confirm latest state from an independent durable authority, not the installation directory or publisher. The first release requires explicit `unused`, counter 0 and independent observation of an unused installation. Missing files, disagreement or `pending` never imply a new installation. Every compare-and-swap persists the previous checkpoint hash in the attempt record and requires read-back of the exact value, not just write success.

Package signing keys (and macOS code signing keys) have separate pins and roles; they replace neither v7 signature. Local configuration outside the package and A1 supplies every pin and the trusted staging directory. A semantic version floor or rollback does not replace the independent counter.

## Activation and refusal

`verifyAndInstallV7Release` accepts no download URL, input filename or shell command. Each attempt creates a SHA-256-prefixed subdirectory in private staging; the file is named by SHA-256 and has mode `0400`. Staging and its parents must have canonical paths protected against other accounts' writes. Staging writes, syncs and reads through the same handle. The native verifier and activator receive copies of that same read-back snapshot, never a package-supplied filename. The native port verifies signature/assessment, pinned key and snapshot identity; additional data such as detached signatures comes from an independent source keyed by that digest. It must not substitute a different package before activation. No production port is wired here.

Under exclusive access, the installer compares the current version with the independent checkpoint, verifies the native package and confirms durable `pending`. It rechecks previous state and staging identity before activation. After activation it observes **running** executable bytes, version, role, profile and ABI, plus independent fingerprints of custody material and authority. Those fingerprints must equal pre-activation observations. Only then may it write and read back `accepted`.

Interruption before activation preserves the running program. An ambiguous post-activation interruption must not resume `pending`, automatically restore the old program, change authority or fall back to A1. Independent recovery must establish actual state without resetting the counter and approve a signed forward release; a compatible older payload may be repackaged only as a new release with the next counter. Without that evidence, halt. This module does not implement ambiguous-checkpoint recovery.

## Phase 23 gate

On the actual signer and executor, with the exact signed artifacts, prove separate consent for the correct digest among two signed candidates; refusal of replay, wrong platform/key and changed bytes; preservation before activation; and halt after unconfirmed activation. Observations must come from the running program, not a manifest. The actual A1 account must be unable to replace v7 binaries/pins, read custody material, use signing keys or force fallback to A1. A synthetic A1 test does not prove OS permissions. Z12/Z13, Z15A and host-specific evidence remain release prerequisites.
