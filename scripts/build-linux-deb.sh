#!/usr/bin/env bash
# Build the Linux (GTK4 + libadwaita) app and package it as a .deb:
#   build/desktop2fa_<version>_<arch>.deb
# The package installs the binary, desktop entry, icons and the polkit policy
# that enables "When opening the app: Login password". Install with
#   sudo apt install ./build/desktop2fa_<version>_<arch>.deb
#
# Build requirements (Ubuntu 24.10+ / Debian 13+): cargo, pkg-config,
# libgtk-4-dev (>= 4.14), libadwaita-1-dev (>= 1.6), dpkg-deb.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
APP="$ROOT/apps/linux-gtk"
DATA="$APP/data"
APP_ID="local.desktop2fa.Desktop2FA"

cd "$ROOT"
cargo build --release --locked -p desktop2fa-gtk

VERSION="$(cargo metadata --format-version 1 --no-deps \
  | python3 -I -c 'import json,sys; print(next(p["version"] for p in json.load(sys.stdin)["packages"] if p["name"]=="desktop2fa-gtk"))')"
ARCH="$(dpkg --print-architecture)"
OUT="$ROOT/build"
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT
PKG="$STAGE/desktop2fa"

install -Dm755 "$ROOT/target/release/desktop2fa" "$PKG/usr/bin/desktop2fa"
strip --strip-unneeded "$PKG/usr/bin/desktop2fa"
install -Dm644 "$DATA/$APP_ID.desktop" "$PKG/usr/share/applications/$APP_ID.desktop"
install -Dm644 "$DATA/$APP_ID.policy" "$PKG/usr/share/polkit-1/actions/$APP_ID.policy"
install -Dm644 "$DATA/icons/hicolor/scalable/apps/$APP_ID.svg" \
  "$PKG/usr/share/icons/hicolor/scalable/apps/$APP_ID.svg"
install -Dm644 "$DATA/icons/hicolor/symbolic/apps/$APP_ID-symbolic.svg" \
  "$PKG/usr/share/icons/hicolor/symbolic/apps/$APP_ID-symbolic.svg"
install -Dm644 "$ROOT/README.md" "$PKG/usr/share/doc/desktop2fa/README.md"

SIZE_KB="$(du -sk "$PKG/usr" | cut -f1)"
install -d "$PKG/DEBIAN"
cat > "$PKG/DEBIAN/control" <<EOF
Package: desktop2fa
Version: $VERSION
Architecture: $ARCH
Maintainer: Desktop 2FA <noreply@localhost>
Installed-Size: $SIZE_KB
Depends: libc6, libgtk-4-1 (>= 4.14), libadwaita-1-0 (>= 1.6), libglib2.0-0t64 | libglib2.0-0
Recommends: gnome-keyring, polkitd, xdg-desktop-portal, gnome-shell-extension-appindicator
Section: utils
Priority: optional
Description: Two-factor authenticator (TOTP/HOTP) for the desktop
 Keeps two-factor accounts in an encrypted vault (XChaCha20-Poly1305,
 Argon2id passphrase). The vault key can be kept in the login keyring,
 optionally behind a polkit (login password / fingerprint) or app-password
 prompt. Imports otpauth links, Google Authenticator exports, 2FAS backups
 and QR codes from images or the screen.
EOF
# Refresh icon caches; polkit picks up the new action file by itself.
cat > "$PKG/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
  gtk-update-icon-cache -q -t -f /usr/share/icons/hicolor || true
fi
EOF
cp "$PKG/DEBIAN/postinst" "$PKG/DEBIAN/postrm"
chmod 755 "$PKG/DEBIAN/postinst" "$PKG/DEBIAN/postrm"

mkdir -p "$OUT"
DEB="$OUT/desktop2fa_${VERSION}_${ARCH}.deb"
dpkg-deb --root-owner-group --build "$PKG" "$DEB" >/dev/null
echo "$DEB"
