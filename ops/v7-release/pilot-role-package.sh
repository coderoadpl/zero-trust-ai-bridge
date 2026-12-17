#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C
umask 077

fail() { printf '%s\n' "$1" >&2; exit 1; }
usage() {
  fail 'Usage: pilot-role-package.sh bundle NEW_ROLE_CJS | build ROLE VERSION SEQUENCE INSTALLATION_ID DEVICE_ID UID TEAM CODE_CERT_SHA1 PKG_CERT_SHA1 ROLE_CJS ROLE_HEX_SHA256 NODE_SDK LIBNODE_HEX_SHA256 NEW_OUTPUT_DIR'
}

sha_hex() { /usr/bin/shasum -a 256 < "$1" | /usr/bin/cut -d ' ' -f 1; }
sha_pin() { /usr/bin/shasum -a 256 -b < "$1" | /usr/bin/cut -d ' ' -f 1 | /usr/bin/xxd -r -p | /usr/bin/base64 | /usr/bin/tr '/+' '_-' | /usr/bin/tr -d '=\n'; }
check_file() { [[ -f $1 && ! -L $1 ]] || fail 'Expected a regular reviewed input'; }
check_digest() { [[ $2 =~ ^[0-9a-f]{64}$ && $(sha_hex "$1") == "$2" ]] || fail 'SHA-256 pin mismatch'; }

repo=$(cd -- "$(dirname -- "$0")/../.." && pwd -P)
mode=${1:-}
case "$mode" in
  bundle)
    [[ $# -eq 2 && $2 == /* && ! -e $2 && ! -L $2 ]] || usage
    cd -- "$repo"
    node --input-type=commonjs - "$2" <<'JS'
const { createRequire } = require('node:module');
const { writeFileSync } = require('node:fs');
const { buildSync } = createRequire(require.resolve('vite/package.json'))('esbuild');
const output = buildSync({
  entryPoints: ['adapters/crypto/v7-installed-role.ts'], bundle: true, platform: 'node', format: 'cjs',
  target: 'node24', supported: { 'dynamic-import': false }, write: false, metafile: true, legalComments: 'eof',
});
const imports = Object.values(output.metafile.outputs).flatMap(({ imports }) => imports);
if (imports.some(({ path, kind }) => !['node:crypto', 'crypto'].includes(path) || kind !== 'require-call')) {
  throw new Error('Unapproved installed role import');
}
writeFileSync(process.argv[2], output.outputFiles[0].contents, { flag: 'wx', mode: 0o400 });
JS
    ;;
  build)
    [[ $# -eq 15 ]] || usage
    [[ $(/usr/bin/uname -s) == Darwin && $(/usr/bin/uname -m) == arm64 ]] || fail 'Packaging requires macOS arm64'
    role=$2 version=$3 sequence=$4 installation=$5 device=$6 uid=$7 team=$8
    code_cert=$9 pkg_cert=${10} module=${11} module_pin=${12} sdk=${13} node_pin=${14} output=${15}
    [[ $role == owner-signer-reviewer || $role == requester || $role == outbound-executor ]] || usage
    [[ $version =~ ^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$ ]] || usage
    [[ $sequence =~ ^[1-9][0-9]{0,8}$ && $uid =~ ^[1-9][0-9]{0,8}$ && $team =~ ^[A-Z0-9]{10}$ ]] || usage
    [[ $installation =~ ^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$ ]] || usage
    [[ $device =~ ^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$ ]] || usage
    [[ $code_cert =~ ^[A-Fa-f0-9]{40}$ && $pkg_cert =~ ^[A-Fa-f0-9]{40}$ ]] || usage
    [[ $module == /* && $sdk == /* && $output == /* && ! -e $output && ! -L $output ]] || usage
    archive="$sdk/lib/libnode.a"
    check_file "$archive"
    check_file "$sdk/include/node/node.h"
    check_file "$sdk/include/node/node_version.h"
    /usr/bin/grep -Ex '#define NODE_MAJOR_VERSION 24' "$sdk/include/node/node_version.h" >/dev/null || fail 'Expected reviewed Node 24 SDK'
    [[ $(/usr/bin/lipo -archs "$archive") == arm64 ]] || fail 'Expected arm64 static Node SDK'
    check_digest "$archive" "$node_pin"
    check_file "$module"
    work=$(/usr/bin/mktemp -d "${TMPDIR:-/tmp}/ztab-pilot-role.XXXXXXXX")
    trap '/bin/rm -rf -- "$work"' EXIT
    trap 'exit 1' HUP INT TERM
    app="io.ztab.v7.pilot.$role"
    group="$team.$app"
    payload="$work/root/Library/Application Support/ztab-v7-pilot/$role"
    (umask 022; /bin/mkdir -p "$payload")
    /usr/bin/install -m 0444 "$module" "$payload/role.cjs"
    check_digest "$payload/role.cjs" "$module_pin"
    /bin/cat > "$work/pilot-role-pins.swift" <<SWIFT
import Foundation

enum PilotPin {
    static let installationId = "$installation"
    static let deviceId = "$device"
    static let uid: UInt32 = $uid
    static let accessGroup = "$group"
    static let role = "$role"
}
SWIFT
    /bin/cat > "$work/entitlements.plist" <<XML
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>com.apple.application-identifier</key><string>$group</string>
<key>com.apple.developer.team-identifier</key><string>$team</string>
<key>com.apple.security.cs.allow-jit</key><true/>
<key>keychain-access-groups</key><array><string>$group</string></array>
</dict></plist>
XML
    /usr/bin/xcrun swiftc -target arm64-apple-macosx13.0 -swift-version 5 -emit-library -O -module-name ZtabPilotBridge \
      -framework AppKit -framework Carbon -framework Security -framework IOKit -framework SystemConfiguration \
      "$repo/ops/launchd/v7/secure-enclave-provider.swift" "$repo/ops/v7-release/pilot-role-bridge.swift" "$work/pilot-role-pins.swift" \
      -o "$payload/bridge.dylib"
    /usr/bin/codesign --force --options runtime --timestamp --identifier "$app.bridge" --sign "$code_cert" "$payload/bridge.dylib"
    bridge_pin=$(sha_pin "$payload/bridge.dylib")
    role_pin=$(sha_pin "$payload/role.cjs")
    /bin/cat > "$work/pilot-role-pins.h" <<PIN
#define PILOT_UID $uid
#define PILOT_ROLE "$role"
#define PILOT_SEQUENCE "$sequence"
#define PILOT_BRIDGE "$bridge_pin"
#define PILOT_MODULE "$role_pin"
#define PILOT_BINDING "{\\\"accessGroup\\\":\\\"$group\\\",\\\"deviceId\\\":\\\"$device\\\",\\\"installationId\\\":\\\"$installation\\\",\\\"uid\\\":$uid}"
PIN
    /usr/bin/xcrun clang++ -arch arm64 -std=c++20 -mmacosx-version-min=13.0 -O2 -I "$work" -isystem "$sdk/include/node" \
      "$repo/ops/v7-release/pilot-role-host.cc" "$archive" -framework CoreFoundation -framework Security -framework SystemConfiguration \
      -o "$payload/host"
    /usr/bin/codesign --force --options runtime --timestamp --identifier "$app" --entitlements "$work/entitlements.plist" --sign "$code_cert" "$payload/host"
    for binary in "$payload/host" "$payload/bridge.dylib"; do
      [[ $(/usr/bin/lipo -archs "$binary") == arm64 ]] || fail 'Unexpected native architecture'
      /usr/bin/codesign --verify --strict "$binary"
      /usr/bin/codesign -d --verbose=4 "$binary" 2>&1 | /usr/bin/grep -Fx "TeamIdentifier=$team" >/dev/null || fail 'Signing team mismatch'
      own_id=0
      if [[ $binary == */bridge.dylib ]]; then own_id=1; fi
      /usr/bin/otool -L "$binary" | /usr/bin/awk -v own_id="$own_id" \
        'NR > 1 && $1 !~ /^\/usr\/lib\// && $1 !~ /^\/System\/Library\/Frameworks\// { if (NR != 2 || own_id != 1) exit 1 }'
    done
    /bin/chmod 0555 "$payload/host" "$payload/bridge.dylib" "$payload"
    /usr/bin/pkgbuild --root "$work/root" --identifier "$app" --version "$version" --install-location / \
      --ownership recommended --sign "$pkg_cert" "$work/role.pkg"
    /usr/sbin/pkgutil --check-signature "$work/role.pkg"
    /bin/mkdir -- "$output"
    /usr/bin/install -m 0400 "$work/role.pkg" "$output/$app.pkg"
    host_pin=$(sha_pin "$payload/host")
    printf '{"abi":"ztab-v7-installed-role-1","bridge":"%s","host":"%s","module":"%s","platform":"macos-arm64","sequence":%s}' \
      "$bridge_pin" "$host_pin" "$role_pin" "$sequence" > "$output/artifact.json"
    printf '%s\n' "$(sha_hex "$output/$app.pkg")" > "$output/package.sha256"
    /bin/chmod 0400 "$output/artifact.json" "$output/package.sha256"
    ;;
  *) usage ;;
esac
