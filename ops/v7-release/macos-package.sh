#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C
umask 077

fail() { printf '%s\n' "$1" >&2; exit 1; }
usage() {
  fail 'Usage: macos-package.sh build ROLE VERSION INPUT_DIR NEW_OUTPUT_DIR NODE_SHA256 ENTRY_SHA256 [STEP_SHA256] | verify ROLE VERSION PKG PKG_SHA256 INSTALLER_CERT_SHA256 EMBEDDED_CODE_CERT_SHA256'
}

check_digest() {
  [[ $2 =~ ^[0-9a-f]{64}$ ]] || fail 'Expected a lowercase SHA-256 pin'
  local sum
  sum=$(shasum -a 256 < "$1")
  [[ ${sum%% *} == "$2" ]] || fail 'SHA-256 pin mismatch'
}

copy_reviewed() {
  [[ -f $1 && ! -L $1 ]] || fail 'Expected a regular reviewed input'
  install -m 0555 "$1" "$2"
  check_digest "$2" "$3"
}

verify_code() {
  [[ -f $1 && ! -L $1 && $(lipo -archs "$1") == arm64 ]] || fail 'Expected a single ARM64 native executable'
  codesign --verify --strict "$1"
}

[[ $# -ge 3 ]] || usage
mode=$1 role=$2 version=$3
[[ $role == signer || $role == executor ]] || usage
[[ $version =~ ^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$ ]] || usage
package="io.ztab.v7.$role"
work=$(mktemp -d "${TMPDIR:-/tmp}/ztab-v7-macos.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
trap 'exit 1' HUP INT TERM
payload="Library/Application Support/ztab-v7/$role"

case "$mode" in
  build)
    [[ $role == signer && $# -eq 7 || $role == executor && $# -eq 8 ]] || usage
    [[ $4 == /* && $5 == /* ]] || usage
    base="$work/root/$payload"
    (umask 022; mkdir -p "$base/node/bin")
    copy_reviewed "$4/node" "$base/node/bin/node" "$6"
    verify_code "$base/node/bin/node"
    if [[ $role == signer ]]; then
      copy_reviewed "$4/ztab-v7-owner.mjs" "$base/ztab-v7-owner.mjs" "$7"
    else
      copy_reviewed "$4/ztab-v7-device.mjs" "$base/ztab-v7-device.mjs" "$7"
      copy_reviewed "$4/ztab-v7-executor-step.mjs" "$base/ztab-v7-executor-step.mjs" "$8"
    fi
    pkgbuild --root "$work/root" --identifier "$package" --version "$version" --install-location / \
      --ownership recommended "$work/unsigned.pkg"
    mkdir "$5"
    install -m 0400 "$work/unsigned.pkg" "$5/$package.unsigned.pkg"
    ;;
  verify)
    [[ $# -eq 7 && $4 == /* ]] || usage
    copy_reviewed "$4" "$work/package.pkg" "$5"
    mkdir "$work/certs"
    xar -f "$work/package.pkg" --extract-certs "$work/certs"
    check_digest "$work/certs/cert00" "$6"
    pkgutil --check-signature "$work/package.pkg"
    spctl --assess --type install "$work/package.pkg"
    xcrun stapler validate "$work/package.pkg"
    pkgutil --expand-full "$work/package.pkg" "$work/expanded"
    info="$work/expanded/PackageInfo"
    [[ $(xmllint --nonet --xpath 'string(/pkg-info/@identifier)' "$info") == "$package" \
      && $(xmllint --nonet --xpath 'string(/pkg-info/@version)' "$info") == "$version" \
      && $(xmllint --nonet --xpath 'string(/pkg-info/@install-location)' "$info") == / \
      && ! -e $work/expanded/Scripts ]] || fail 'Native package identity mismatch'
    node="$work/expanded/Payload/$payload/node/bin/node"
    verify_code "$node"
    codesign -d --extract-certificates "$work/node-cert" "$node"
    check_digest "$work/node-cert0" "$7"
    ;;
  *) usage ;;
esac
