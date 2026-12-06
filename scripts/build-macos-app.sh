#!/usr/bin/env bash
# Build, assemble and code-sign "build/Desktop 2FA.app".
#
# USAGE
#   scripts/build-macos-app.sh            release build, signed with the local identity if present
#   scripts/build-macos-app.sh --adhoc    force ad-hoc signing (no keychain prompt)
#
#   D2FA_APP_OUT=/path/X.app   assemble there instead of build/Desktop 2FA.app (e.g. a scratch
#                              build while the real app is running)
#   D2FA_BUNDLE_ID=id          other bundle identifier (scratch builds, so LaunchServices never
#                              confuses them with a running real app; also a separate
#                              preferences domain)
#
# The app is menu bar only: Info.plist sets LSUIElement (no Dock icon, no ⌘-Tab entry).
#
# STEPS
#   1. scripts/build-macos-ffi.sh        Rust static lib + UniFFI Swift bindings -> apps/macos-swift/Generated/
#   2. swift build -c release            in apps/macos-swift (SwiftPM, no Xcode project)
#   3. assemble build/Desktop 2FA.app    Info.plist, AppIcon.icns, executable
#   4. codesign --options runtime        hardened runtime, no entitlements
#
# TOOLCHAIN
#   The macOS 27 SDK implements SwiftUI's @State as a compiler macro whose plugin
#   (libSwiftUIMacros) ships with Xcode, not with the Command Line Tools. If the
#   selected developer directory lacks it and /Applications/Xcode.app has it, this
#   script sets DEVELOPER_DIR for the swift steps only (it never runs xcode-select).
#   Override with DEVELOPER_DIR=/path/to/Xcode.app/Contents/Developer.
#   The link step passes -platform_version so the executable records the real SDK
#   version (plain `swift build` records 15.0, which puts AppKit in compatibility mode).
#
# SIGNING
#   If scripts/setup-signing.sh has created the dedicated signing keychain
#   (~/Library/Keychains/desktop2fa-signing.keychain-db, override with
#   D2FA_SIGNING_KEYCHAIN), you are prompted for its password (or set
#   D2FA_SIGNING_KEYCHAIN_PASSWORD); the keychain is unlocked only for the
#   codesign call and locked again afterwards. It is never added to the
#   keychain search list. Otherwise the app is signed ad hoc, with a warning.
#
#   Either way, macOS ties the keychain item holding the vault key to the exact
#   build that created it (partition list "cdhash:..."; only an Apple-issued
#   Team ID would avoid that), so after every rebuild the first unlock shows a
#   keychain password prompt ("Always Allow" adds the new build). See README.
#
# RUN (with a throwaway vault, never touching your real one):
#   open -n "build/Desktop 2FA.app" --args --vault-dir /tmp/d2fa-test --keychain-service local.desktop2fa.test

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PKG="$ROOT/apps/macos-swift"
APP="${D2FA_APP_OUT:-$ROOT/build/Desktop 2FA.app}"
BUNDLE_ID="${D2FA_BUNDLE_ID:-local.desktop2fa.app}"
[[ "$APP" == *.app ]] || { echo "error: D2FA_APP_OUT must end in .app (it is replaced)" >&2; exit 1; }
EXE_NAME="Desktop2FA"
VERSION="$(sed -n 's/^version = "\(.*\)"/\1/p' "$ROOT/Cargo.toml" | head -1)"
KEYCHAIN="${D2FA_SIGNING_KEYCHAIN:-$HOME/Library/Keychains/desktop2fa-signing.keychain-db}"
IDENTITY="${D2FA_SIGNING_IDENTITY:-Desktop 2FA Local Signing}"
ADHOC=0
[[ "${1:-}" == "--adhoc" ]] && ADHOC=1

[[ "$(uname -s)" == "Darwin" ]] || { echo "error: macOS only" >&2; exit 1; }

# ---------------------------------------------------------------- 1. Rust FFI
"$ROOT/scripts/build-macos-ffi.sh"

# ---------------------------------------------------------------- 2. Swift
plugin_rel="Platforms/MacOSX.platform/Developer/usr/lib/swift/host/plugins/libSwiftUIMacros.dylib"
has_swiftui_macros() {
  [[ -f "$1/$plugin_rel" ]] || [[ -f "$1/Toolchains/XcodeDefault.xctoolchain/usr/lib/swift/host/plugins/libSwiftUIMacros.dylib" ]]
}
if [[ -z "${DEVELOPER_DIR:-}" ]]; then
  SELECTED="$(xcode-select -p 2>/dev/null || true)"
  if [[ -n "$SELECTED" ]] && has_swiftui_macros "$SELECTED"; then
    :
  elif has_swiftui_macros /Applications/Xcode.app/Contents/Developer; then
    export DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer
    echo "note: using DEVELOPER_DIR=$DEVELOPER_DIR for the Swift build (SwiftUI macros)"
  else
    echo "warning: no SwiftUI macro plugin found; the Swift build will probably fail." >&2
    echo "         Install Xcode or set DEVELOPER_DIR to an Xcode developer directory." >&2
  fi
fi

echo "==> swift build -c release"
# Record the real SDK version in the executable. SwiftPM links through clang with
# --sysroot, from which clang cannot read the SDK version, so ld falls back to the
# deployment target (15.0) as the "SDK" version. AppKit then runs the app in
# macOS 15 compatibility mode, whose title bar on macOS 26+ draws a stray
# separator line at the old title-bar height once the toolbar appears after unlock.
# MIN_MACOS must match `platforms: [.macOS(...)]` in Package.swift.
MIN_MACOS="15.0"
SDK_VERSION="$(xcrun --sdk macosx --show-sdk-version)"
LINK_SDK=(-Xlinker -platform_version -Xlinker macos -Xlinker "$MIN_MACOS" -Xlinker "$SDK_VERSION")
BIN_DIR="$(cd "$PKG" && swift build -c release --show-bin-path)"
# Changing only linker flags does not always trigger a relink; force one.
rm -f "$BIN_DIR/$EXE_NAME"
# (Homebrew's prebuilt Rust std objects target the build host's macOS version;
# the linker's "built for newer macOS" warnings about them are filtered out.)
set +e
(cd "$PKG" && swift build -c release --product "$EXE_NAME" "${LINK_SDK[@]}" 2>&1) \
  | grep -v -e "built for newer 'macOS' version" -e "search path '.*' not found"
status=${PIPESTATUS[0]}
set -e
[[ "$status" == "0" ]] || { echo "error: swift build failed" >&2; exit 1; }
linked_sdk="$(vtool -show-build "$BIN_DIR/$EXE_NAME" | awk '$1 == "sdk" { print $2; exit }')"
[[ "$linked_sdk" == "$SDK_VERSION" ]] \
  || { echo "error: executable records SDK '$linked_sdk', expected $SDK_VERSION" >&2; exit 1; }

# ---------------------------------------------------------------- 3. Bundle
echo "==> assembling $APP"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp "$BIN_DIR/$EXE_NAME" "$APP/Contents/MacOS/$EXE_NAME"

cat > "$APP/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleDevelopmentRegion</key><string>en</string>
  <key>CFBundleExecutable</key><string>$EXE_NAME</string>
  <key>CFBundleIdentifier</key><string>$BUNDLE_ID</string>
  <key>CFBundleInfoDictionaryVersion</key><string>6.0</string>
  <key>CFBundleName</key><string>Desktop 2FA</string>
  <key>CFBundleDisplayName</key><string>Desktop 2FA</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>$VERSION</string>
  <key>CFBundleVersion</key><string>$(date +%Y%m%d%H%M)</string>
  <key>CFBundleIconFile</key><string>AppIcon</string>
  <key>LSMinimumSystemVersion</key><string>15.0</string>
  <key>LSApplicationCategoryType</key><string>public.app-category.utilities</string>
  <key>LSUIElement</key><true/>
  <key>NSHighResolutionCapable</key><true/>
  <key>NSSupportsAutomaticTermination</key><false/>
  <key>NSSupportsSuddenTermination</key><false/>
  <key>NSQuitAlwaysKeepsWindows</key><false/>
</dict>
</plist>
EOF
plutil -lint "$APP/Contents/Info.plist" >/dev/null

ICON_TMP="$(mktemp -d)"
trap 'rm -rf "$ICON_TMP"' EXIT
if (cd "$ICON_TMP" && swift "$ROOT/scripts/macos/make-icon.swift" "$ICON_TMP/icon.png" >/dev/null 2>&1); then
  ICONSET="$ICON_TMP/AppIcon.iconset"
  mkdir -p "$ICONSET"
  for s in 16 32 128 256 512; do
    sips -z $s $s "$ICON_TMP/icon.png" --out "$ICONSET/icon_${s}x${s}.png" >/dev/null
    sips -z $((s * 2)) $((s * 2)) "$ICON_TMP/icon.png" --out "$ICONSET/icon_${s}x${s}@2x.png" >/dev/null
  done
  iconutil -c icns "$ICONSET" -o "$APP/Contents/Resources/AppIcon.icns"
else
  echo "note: icon generation failed; continuing without an icon"
fi

# ---------------------------------------------------------------- 4. Sign
sec_quote() { local s=${1//\\/\\\\}; s=${s//\"/\\\"}; printf '"%s"' "$s"; }

sign_adhoc() {
  echo "==> codesign (ad hoc, hardened runtime)"
  codesign --force --options runtime --timestamp=none --sign - --identifier "$BUNDLE_ID" "$APP"
  cat >&2 <<'EOF'

WARNING: signed AD HOC. The app's code identity changes with every build, so
macOS will ask for your login keychain password the first time each new build
unlocks the vault (choose "Always Allow"). Screen Recording permission may also
need to be granted again. Run scripts/setup-signing.sh once for a stable
signing identity (the keychain prompt after a rebuild still happens; see README).

EOF
}

if [[ "$ADHOC" == "1" || ! -f "$KEYCHAIN" ]]; then
  [[ "$ADHOC" == "1" ]] || echo "note: no signing keychain at $KEYCHAIN"
  sign_adhoc
else
  echo "==> codesign with \"$IDENTITY\" from $KEYCHAIN"
  if [[ -n "${D2FA_SIGNING_KEYCHAIN_PASSWORD:-}" ]]; then
    PASS="$D2FA_SIGNING_KEYCHAIN_PASSWORD"
  else
    [[ -t 0 ]] || { echo "error: no terminal; set D2FA_SIGNING_KEYCHAIN_PASSWORD or use --adhoc" >&2; exit 1; }
    read -r -s -p "Password for the signing keychain: " PASS; echo
  fi
  trap 'rm -rf "$ICON_TMP"; /usr/bin/security lock-keychain "$KEYCHAIN" 2>/dev/null || true' EXIT
  # Password goes to `security` on stdin, never on a command line.
  if ! printf 'unlock-keychain -p %s %s\n' "$(sec_quote "$PASS")" "$(sec_quote "$KEYCHAIN")" \
      | /usr/bin/security -i; then
    echo "error: could not unlock $KEYCHAIN (wrong password?)" >&2; exit 1
  fi
  unset PASS
  HASH="$(/usr/bin/security find-identity -p codesigning "$KEYCHAIN" \
    | awk -v n="\"$IDENTITY\"" 'index($0, n) { print $2; exit }')"
  [[ -n "$HASH" ]] || { echo "error: identity \"$IDENTITY\" not found in $KEYCHAIN" >&2; exit 1; }
  codesign --force --options runtime --timestamp=none --sign "$HASH" --keychain "$KEYCHAIN" \
    --identifier "$BUNDLE_ID" "$APP"
  /usr/bin/security lock-keychain "$KEYCHAIN"
fi

codesign --verify --strict --verbose=1 "$APP"
echo "==> designated requirement:"
codesign -d -r- "$APP" 2>&1 | sed -n 's/^#* *designated => /  /p'
echo "==> built: $APP"
