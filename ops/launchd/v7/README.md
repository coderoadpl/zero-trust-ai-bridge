# macOS: v7 key custody on a supervised seat

These are Z12 source files, not an installer or proof of hardware execution. Future Z15A/Z15B integration must compile `secure-enclave-provider.swift` **inside the same signed role binary** and inject the `SecureEnclaveProvider` port. This source provides no standalone process, CLI, signing socket, or network service and is not wired into the current binary or schedule.

## Identity and access boundaries

- The installer pins the absolute binary path, publisher signature, artifact digest, installation id, `IOPlatformUUID`, UID of the non-admin role account, and a dedicated Keychain access group. The binary, its config, and the plist must not be writable by the role or agent account. The role account requires a `0700` state directory. Installer-pinned values are passed separately to the adapter and provider configurations—never from a request or the process working directory.
- The signed binary must hold a `keychain-access-groups` entitlement dedicated exclusively to this role. No agent app or other role may share that group, hold a signature able to claim it, or access the role account. On macOS, the provider verifies real and effective UID, entitlement, and device; the OS enforces group access. The device identifier is a local pin, not remote attestation.
- The provider requests a non-exportable P-256 key with `kSecAttrTokenIDSecureEnclave` and re-verifies token type, key type and size, required operation support, tag scope, and per-item Keychain ACL (`WhenUnlockedThisDeviceOnly`, `privateKeyUsage`) on read. It disables sync, user-interactive login, automatic unlock, and prompts. Handles are non-portable (local item id + KID verified against pinned installation, device, account, tenant, and purpose); treat handles as opaque strings and never derive privileges from them.

## Provider contract

`create` and `describe` return evidence including `id`, `binding`, `scope`, canonical SPKI and SHA-256 KID (`spki` and `kid` as unpadded base64url), and `secure-enclave` origin. `sign` and `open` re-verify the key within the same native operation, returning `{ ok: true, value }` or `{ ok: false, error }` from the closed Z11 error set. The bridge preserves raw bytes without text encoding and never logs raw `OSStatus`, exceptions, inputs, or outputs. A successful `open` transfers ownership of a mutable plaintext buffer to the adapter with no copy retained in the bridge; the adapter zeroes the transferred buffer and the caller zeroes its returned buffer. The provider zeroes its own ECDH and intermediate HKDF buffers (it cannot control internal Security.framework, CryptoKit, or OS buffers).

Signatures are ES256 P1363 (64 bytes). HPKE uses RFC 9180 base mode: DHKEM(P-256, HKDF-SHA256) / HKDF-SHA256 / AES-256-GCM. Only the native provider uses the ECDH output; the private key never leaves the Secure Enclave. Modifying `enc`, `wrappedKey`, `info`, or `aad` yields no plaintext. Both hardware profiles allow a real hardware path; no Keychain-wrapped software recipient or test mode is implemented in the production adapter. If the device cannot perform the exact Secure Enclave operation, the provider refuses rather than downgrading protection.

## launchd: intentionally logged-in session only

The template is a **LaunchAgent in the `gui/<dedicated-uid>` domain**, not a LaunchDaemon. Render the two pinned-path substitutions, validate plist syntax, and run only in that account's Aqua session. `UserName` does not switch UID in a GUI domain: domain and provider UID checks must match the same account. The plist neither runs at load nor auto-restarts, and adds no listening sockets or debug outputs. Before admitting a role, verify umask `077`, hard core limit `0`, descriptor limits, debugger protection, and absence of TLS key logging. Require disabled or encrypted swap and verify it on the real host without weakening OS security.

## Release gate on real hardware

1. Build the signed role on the target macOS version and hardware. Verify signature, entitlement, and permissions from the role account as well as from a separate account and a signed app without the entitlement. Wrong account, app, device, tenant, or purpose must fail.
2. Create a synthetic key for each issued purpose. Inspect the real token/ACL, independently confirm SPKI and KID, verify signatures with an independent verifier, and open a compatible HPKE vector. Mutate `enc`, `wrappedKey`, `info`, and `aad` individually and confirm zero plaintext. Do not treat a single token attribute or successful signature as proof of the remaining checks.
3. Repeat read and operations across process restart, locked and unlocked Keychain, locked and unlocked screen session, logout, and reboot (before and after login). Screen lock is not proof of Keychain lock. Record each phase separately. Missing or locked Keychain must refuse without prompting; once available again, expect the same handle, SPKI, and KID.
4. With a lost synthetic key, a copied handle, and unavailable hardware, confirm refusal without creating or using a substitute key. Recovery goes through fencing off and explicitly re-enrolling the seat rather than restoring a key from backup. Stopping or rolling back an installation leaves Keychain and role state intact.

Linux tests use a synthetic port without Apple binaries and do not prove Keychain behavior, hardware ECDH, locked-state behavior, or pre-login behavior. Without a recorded target-hardware rehearsal, this path remains disabled.
