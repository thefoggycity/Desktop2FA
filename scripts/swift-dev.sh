#!/bin/bash
# Debug build / test of the macOS shell with the same link fix as
# build-macos-app.sh: SwiftPM links through clang with --sysroot, so ld records
# the deployment target (15.0) as the "SDK" version, AppKit runs the app in
# macOS 15 compatibility mode and a stray separator line appears in the title
# bar once the toolbar shows. Passing -platform_version records the real SDK.
# Always use this instead of plain `swift build` / `swift test`.
#
#   scripts/swift-dev.sh build    debug app; asserts the SDK field with vtool
#   scripts/swift-dev.sh test     swift test; asserts the SDK field of the test bundle
#   scripts/swift-dev.sh check    only the vtool assertion on the debug app
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PKG="$ROOT/apps/macos-swift"
export DEVELOPER_DIR="${DEVELOPER_DIR:-/Applications/Xcode.app/Contents/Developer}"
MIN_MACOS="15.0"   # must match platforms: [.macOS(...)] in Package.swift
SDK_VERSION="$(xcrun --sdk macosx --show-sdk-version)"
LINK_SDK=(-Xlinker -platform_version -Xlinker macos -Xlinker "$MIN_MACOS" -Xlinker "$SDK_VERSION")
BIN_DIR="$(cd "$PKG" && swift build --show-bin-path)"
APP="$BIN_DIR/Desktop2FA"
TESTBIN="$BIN_DIR/Desktop2FAKitTests.xctest/Contents/MacOS/Desktop2FAKitTests"

assert_sdk() {
  local got
  got="$(vtool -show-build "$1" | awk '$1 == "sdk" { print $2; exit }')"
  [[ "$got" == "$SDK_VERSION" ]] || { echo "error: $1 records SDK '$got', expected $SDK_VERSION" >&2; exit 1; }
  echo "ok: $(basename "$1") records SDK $got"
}

filter() { grep -v -e "built for newer 'macOS' version" -e "search path '.*' not found" || true; }

case "${1:-build}" in
  build)
    rm -f "$APP"   # changing only linker flags does not always relink
    (cd "$PKG" && swift build "${LINK_SDK[@]}" 2>&1) | filter
    [[ "${PIPESTATUS[0]}" == "0" ]] || exit 1
    assert_sdk "$APP"
    ;;
  test)
    shift
    rm -f "$TESTBIN"
    set +e
    (cd "$PKG" && swift test "${LINK_SDK[@]}" "$@" 2>&1) | filter
    status=${PIPESTATUS[0]}
    set -e
    assert_sdk "$TESTBIN"
    exit "$status"
    ;;
  check) assert_sdk "$APP" ;;
  *) echo "usage: $0 build|test|check" >&2; exit 2 ;;
esac
