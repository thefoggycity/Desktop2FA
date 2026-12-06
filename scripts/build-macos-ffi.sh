#!/usr/bin/env bash
# Build the vault-ffi static library and generate Swift bindings for the
# SwiftPM package in apps/macos-swift/ (no Xcode project / xcodebuild needed).
#
# Output layout (git-ignored, recreated on every run):
#
#   apps/macos-swift/Generated/
#     lib/libvault_ffi.a                  static library (host arch, or universal
#                                         arm64+x86_64 if that Rust target is installed)
#     vault_ffiFFI/                       C module for the low-level FFI symbols
#       vault_ffiFFI.h                    generated C header
#       module.modulemap                  `module vault_ffiFFI { header "vault_ffiFFI.h" ... }`
#     Swift/vault_ffi.swift               generated Swift API (VaultEngine, DTOs, errors)
#
# SwiftPM consumption (in apps/macos-swift/Package.swift), e.g.:
#
#   .systemLibrary(name: "vault_ffiFFI", path: "Generated/vault_ffiFFI"),
#   .target(name: "VaultFFI", dependencies: ["vault_ffiFFI"], path: "Generated/Swift",
#           linkerSettings: [.unsafeFlags(["-L", "Generated/lib"]), .linkedLibrary("vault_ffi")]),
#
# Plain swiftc equivalent (what this script's smoke test uses):
#
#   swiftc -I Generated/vault_ffiFFI -L Generated/lib -lvault_ffi \
#          Generated/Swift/vault_ffi.swift main.swift -o app
#
# Options / environment:
#   --debug             build the debug profile instead of release
#   UNIVERSAL=0         never attempt a universal build
#   MACOSX_DEPLOYMENT_TARGET (default 13.0) passed through to rustc/cc.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="$ROOT/apps/macos-swift/Generated"
PROFILE=release
CARGO_PROFILE_FLAG=(--release)
if [[ "${1:-}" == "--debug" ]]; then
  PROFILE=debug
  CARGO_PROFILE_FLAG=()
fi
export MACOSX_DEPLOYMENT_TARGET="${MACOSX_DEPLOYMENT_TARGET:-13.0}"

cd "$ROOT"

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "error: this script targets macOS" >&2
  exit 1
fi

HOST_TRIPLE="$(rustc -vV | sed -n 's/^host: //p')"
SYSROOT="$(rustc --print sysroot)"
case "$HOST_TRIPLE" in
  aarch64-apple-darwin) OTHER_TRIPLE=x86_64-apple-darwin ;;
  x86_64-apple-darwin)  OTHER_TRIPLE=aarch64-apple-darwin ;;
  *) echo "error: unexpected host $HOST_TRIPLE" >&2; exit 1 ;;
esac

# The other arch is built only if its std is already installed (we never install toolchains).
BUILD_UNIVERSAL=0
if [[ "${UNIVERSAL:-1}" != "0" && -d "$SYSROOT/lib/rustlib/$OTHER_TRIPLE/lib" ]]; then
  BUILD_UNIVERSAL=1
fi

echo "==> cargo build -p vault-ffi ($PROFILE, $HOST_TRIPLE)"
cargo build -p vault-ffi --lib "${CARGO_PROFILE_FLAG[@]}" --target "$HOST_TRIPLE"

# Locate artifacts via cargo's JSON messages (robust to target-dir layout changes).
artifact_dir() {
  local triple="$1"
  cargo build -p vault-ffi --lib "${CARGO_PROFILE_FLAG[@]}" --target "$triple" --message-format=json 2>/dev/null \
    | python3 -I -c '
import json, sys, os
for line in sys.stdin:
    try: m = json.loads(line)
    except Exception: continue
    if m.get("reason") == "compiler-artifact" and m.get("target", {}).get("name") == "vault_ffi":
        for f in m.get("filenames", []):
            if f.endswith(".a"):
                print(os.path.dirname(f)); sys.exit(0)
sys.exit(1)'
}

HOST_DIR="$(artifact_dir "$HOST_TRIPLE")"
HOST_A="$HOST_DIR/libvault_ffi.a"
HOST_DYLIB="$HOST_DIR/libvault_ffi.dylib"
[[ -f "$HOST_A" && -f "$HOST_DYLIB" ]] || { echo "error: artifacts not found in $HOST_DIR" >&2; exit 1; }

rm -rf "$OUT"
mkdir -p "$OUT/lib" "$OUT/vault_ffiFFI" "$OUT/Swift"

if [[ "$BUILD_UNIVERSAL" == "1" ]]; then
  echo "==> cargo build -p vault-ffi ($PROFILE, $OTHER_TRIPLE)"
  cargo build -p vault-ffi --lib "${CARGO_PROFILE_FLAG[@]}" --target "$OTHER_TRIPLE"
  OTHER_A="$(artifact_dir "$OTHER_TRIPLE")/libvault_ffi.a"
  echo "==> lipo -> universal libvault_ffi.a"
  lipo -create "$HOST_A" "$OTHER_A" -output "$OUT/lib/libvault_ffi.a"
else
  echo "note: Rust target $OTHER_TRIPLE is not installed; building host-only ($HOST_TRIPLE)."
  echo "      (install it yourself with 'rustup target add $OTHER_TRIPLE' for a universal build)"
  cp "$HOST_A" "$OUT/lib/libvault_ffi.a"
fi

echo "==> uniffi-bindgen generate (library mode, Swift)"
TMP_GEN="$(mktemp -d)"
trap 'rm -rf "$TMP_GEN"' EXIT
cargo run -q -p vault-ffi --features bindgen --bin uniffi-bindgen -- \
  generate --library "$HOST_DYLIB" --language swift --out-dir "$TMP_GEN"

cp "$TMP_GEN/vault_ffi.swift" "$OUT/Swift/vault_ffi.swift"
cp "$TMP_GEN/vault_ffiFFI.h" "$OUT/vault_ffiFFI/vault_ffiFFI.h"
# SwiftPM / clang look for a file literally named module.modulemap.
cp "$TMP_GEN/vault_ffiFFI.modulemap" "$OUT/vault_ffiFFI/module.modulemap"

echo "==> done"
lipo -info "$OUT/lib/libvault_ffi.a" || true
find "$OUT" -type f | sed "s|$ROOT/||" | sort
