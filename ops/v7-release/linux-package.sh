#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C
umask 077

fail() { printf '%s\n' "$1" >&2; exit 1; }
usage() {
  fail 'Usage: linux-package.sh build ROLE VERSION INPUT_DIR NEW_OUTPUT_DIR NODE_SHA256 ENTRY_SHA256 [STEP_SHA256] | verify ROLE VERSION DEB DEB_SHA256 SIGNATURE PUBLIC_KEY_PEM SIGNER_SPKI_SHA256'
}

check_digest() {
  [[ $2 =~ ^[0-9a-f]{64}$ ]] || fail 'Expected a lowercase SHA-256 pin'
  local sum
  sum=$(sha256sum -- "$1")
  [[ ${sum%% *} == "$2" ]] || fail 'SHA-256 pin mismatch'
}

copy_reviewed() {
  [[ -f $1 && ! -L $1 ]] || fail 'Expected a regular reviewed input'
  install -m 0555 -- "$1" "$2"
  check_digest "$2" "$3"
}

[[ $# -ge 3 ]] || usage
mode=$1 role=$2 version=$3
[[ $role == signer || $role == executor ]] || usage
[[ $version =~ ^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$ ]] || usage
package="ztab-v7-$role"
work=$(mktemp -d "${TMPDIR:-/tmp}/ztab-v7-linux.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
trap 'exit 1' HUP INT TERM

case "$mode" in
  build)
    [[ $role == signer && $# -eq 7 || $role == executor && $# -eq 8 ]] || usage
    [[ $4 == /* && $5 == /* ]] || usage
    root="$work/root"
    base="$root/opt/ztab-v7"
    runtime="$base/signer/node/bin"
    [[ $role == signer ]] || runtime="$base/node/bin"
    (umask 022; mkdir -p -- "$runtime" "$base/$role" "$root/DEBIAN")
    copy_reviewed "$4/node" "$runtime/node" "$6"
    readelf -h -- "$runtime/node" | grep -E '^ *Machine: +Advanced Micro Devices X86-64 *$' >/dev/null
    if [[ $role == signer ]]; then
      copy_reviewed "$4/ztab-v7-owner.mjs" "$base/$role/ztab-v7-owner.mjs" "$7"
    else
      copy_reviewed "$4/ztab-v7-device.mjs" "$base/$role/ztab-v7-device.mjs" "$7"
      copy_reviewed "$4/ztab-v7-executor-step.mjs" "$base/$role/ztab-v7-executor-step.mjs" "$8"
    fi
    printf 'Package: %s\nVersion: %s\nArchitecture: amd64\nMaintainer: ZTAB Release\nDescription: ZTAB v7 pilot %s\n' \
      "$package" "$version" "$role" > "$root/DEBIAN/control"
    chmod 0644 -- "$root/DEBIAN/control"
    dpkg-deb --root-owner-group --build "$root" "$work/package.deb"
    mkdir -- "$5"
    install -m 0400 -- "$work/package.deb" "$5/$package.deb"
    ;;
  verify)
    [[ $# -eq 8 && $4 == /* && $6 == /* && $7 == /* ]] || usage
    copy_reviewed "$4" "$work/package.deb" "$5"
    [[ -f $6 && ! -L $6 && -f $7 && ! -L $7 ]] || fail 'Expected a detached signature and local signer key'
    install -m 0400 -- "$6" "$work/package.sig"
    openssl pkey -pubin -in "$7" -outform DER -out "$work/signer.der"
    check_digest "$work/signer.der" "$8"
    openssl dgst -sha256 -keyform DER -verify "$work/signer.der" -signature "$work/package.sig" "$work/package.deb"
    [[ $(dpkg-deb --field "$work/package.deb" Package) == "$package" \
      && $(dpkg-deb --field "$work/package.deb" Architecture) == amd64 \
      && $(dpkg-deb --field "$work/package.deb" Version) == "$version" ]] || fail 'Native package identity mismatch'
    dpkg-deb --control "$work/package.deb" "$work/control"
    [[ $(find "$work/control" -mindepth 1 -maxdepth 1 -printf '%f\n') == control ]] || fail 'Unexpected native package control files'
    ;;
  *) usage ;;
esac
