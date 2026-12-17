# Linux v7 key custody (Z13)

**Status: integration code, not a ready service.** This slice supplies the Z11 adapter, TPM provider C source, and `systemd` unit template. It does not install `/usr/libexec/ztab-v7-custody` or start any role. Z15A/Z15B must compile and pin the provider in the role process. The platform remains disabled until qualified on target hardware.

## What is protected

- TPM 2.0 generates a P-256 signing key with `fixedTPM`, `fixedParent`, and `sensitiveDataOrigin`. State stores the TPM public area and TPM-sealed private object—never raw key material. Files use mode `0600`; the service directory uses `0700`. Writes never overwrite an existing handle and fsync both file and directory. Failure after publication may leave an unannounced object, but cannot replace a prior key.
- Device identity is the unpadded Base64url SHA-256 of the TPM Name of a separate deterministic primary key (not a serial number or manufacturer remote attestation). The process sees only `/dev/tpmrm0` and never selects an alternate device or emulator. A separate storage parent key is bound to installation, observed device, real UID, tenant, purpose, and assurance floor; copying the object into another context cannot load it even after editing the file header.
- The handle is the canonical public SPKI digest (KID), treated as opaque by callers. Public identity read from the loaded key must match the handle. `describe` and `sign` never call `Esys_Create` for a missing key. Re-creating the parent on read builds only a transient TPM context, never a user signing key. Signatures are strictly 64-byte `r || s`, never DER.
- `hardware-required` and `hardware-signer-with-wrapped-recipient` allow hardware signing only here. This provider **has no HPKE recipient**: it implements neither TPM-based HPKE open nor a paired wrapped recipient. Recipient `create`/`describe` and `open` return `assurance_floor` with no software fallback or guarantee downgrade. Signing availability alone does not qualify a complete installation profile.
- The trust boundary is the dedicated role process and the host OS running it—not protection against full-host root compromise or code running under the same UID. Never assign that UID to other services or login sessions.

## Native boundary

Compile the C17 object with `libtss2` and OpenSSL 3 headers and link it into the role process. Link `tss2-tcti-device` directly; never use automatic TCTI selection.

```sh
cc -std=c17 -O2 -Wall -Wextra -Wpedantic -Werror -fstack-protector-strong -fPIC $(pkg-config --cflags tss2-esys tss2-mu tss2-tcti-device libcrypto) -c ops/systemd/v7/tpm-provider.c -o tpm-provider.o
```

Link with the libraries returned by `pkg-config --libs tss2-esys tss2-mu tss2-tcti-device libcrypto`. `ztab_tpm_execute` accepts `CREATE`, `DESCRIBE`, or `SIGN` per the C declarations (`CREATE` takes no handle; `SIGN` takes strictly a 32-byte SHA-256 digest; other operations take no signing payload). The ABI receives a private length-checked copy. Status codes map without extra detail to `invalid_input`, `wrong_scope_or_purpose`, `lost_handle`, `assurance_floor`, or `operation_refused`. Success carries observed fields including SPKI and KID; for `SIGN`, the bridge encodes TPM `r || s` to canonical Base64url. TypeScript independently verifies identity and signature, re-reading identity before signing, and the native provider re-verifies the loaded object immediately before signing. No arbitrary function dispatch, CLI subprocess, external queue, or listener is introduced.

## Preparing the target role

1. Create a dedicated system user and group `ztab-v7-custody` with no login shell and pin its UID for the life of the installation. Grant `rw` via a local udev rule **only** to that user and **only** on `/dev/tpmrm0`, persisting across reboots and udev events. Do not add the user to a general TPM group, alter `/dev/tpm0`, or widen `DeviceAllow`. `PrivateDevices=no` keeps the device in the namespace while `DevicePolicy=closed` restricts access.
2. During controlled enrollment, observe `ztab_tpm_device_id` under the real role identity on the physical TPM and store the expected value independently of the key store. Replacing the TPM or clearing its hierarchy never updates the pin. This provider requires a compatible owner hierarchy policy; if `CreatePrimary` refuses, abort without clearing the TPM or lowering protection.
3. Render the unit template with approved `@INSTALLATION_ID@` (lowercase UUIDv4) and `@TPM_DEVICE_ID@` (canonical Base64url SHA-256) in a root-owned unit file. The native provider checks requests against these pins, real UID, and live TPM identity. Disallow client-controlled environment overrides or state-file pin overrides. The role binary and libraries must come from a pinned release, owned by root and not writable by the service.
4. On the target host, verify device restriction, `MemorySwapMax=0` in cgroup v2, disabled or encrypted swap, and no unencrypted hibernation. Verify no core dumps (including piped `core_pattern`), no TLS key logs, no secret-bearing diagnostics, and no listeners. If any restriction fails to enforce on the target OS, the role does not qualify.

## Required proof before enabling

On a disposable dedicated test installation, run `create` and independently verify ES256; record only public SPKI/KID, then verify `describe` and signing with the same key across process and host restarts. Test refusals after revoking TPM access and with wrong UID, device, installation, tenant, purpose, swapped object, or missing handle, confirming refusal creates no successor and emits no signature. Never simulate key loss by clearing an active TPM; simulate with detached state or a separate test device.

Node tests with a synthetic port and a software emulator prove syntax, compatibility, and refusals, but not hardware guarantees, live unit startup, or host hardening.
