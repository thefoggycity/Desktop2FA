#!/usr/bin/env bash
# Create a self-signed code-signing identity for local Desktop 2FA builds.
#
# USAGE
#   scripts/setup-signing.sh            create the identity (refuses if the keychain exists)
#   scripts/setup-signing.sh --info     show the identity and keychain, if present
#   scripts/setup-signing.sh --delete   delete the dedicated keychain (and with it the identity)
#
# WHAT IT DOES
#   * Generates an RSA-3072 key and a self-signed certificate (10 years) with
#     the codeSigning extended key usage, using the stock /usr/bin/openssl.
#   * Imports it into a DEDICATED keychain file protected by its own password:
#       ~/Library/Keychains/desktop2fa-signing.keychain-db
#     not your login keychain. The keychain is not added to the keychain
#     search list, auto-locks after 5 minutes / on sleep, and is locked again
#     when this script exits. Only /usr/bin/codesign may use the key without
#     a prompt (and only while the keychain is unlocked).
#   * The certificate is NOT added to any trust settings (codesign does not
#     need it to be trusted; `security find-identity -v` will list it as
#     CSSMERR_TP_NOT_TRUSTED, which is expected).
#   * Key material only touches a private temporary directory that is deleted
#     before the script exits. The keychain password is never written to disk
#     and never passed on a command line (it is sent to `security -i` on stdin).
#
# The keychain password is yours to choose: you are prompted for it (no echo),
# or set D2FA_SIGNING_KEYCHAIN_PASSWORD for non-interactive use.
#
# scripts/build-macos-app.sh then signs with this identity (prompting for the
# same password), giving the app a stable designated requirement
#   identifier "local.desktop2fa.app" and certificate leaf = H"<sha1 of this cert>"
# Back up the keychain file if you want to keep the same identity on reinstall.
#
# Environment (mainly for testing):
#   D2FA_SIGNING_KEYCHAIN           keychain path (default above)
#   D2FA_SIGNING_IDENTITY           certificate common name (default "Desktop 2FA Local Signing")
#   D2FA_SIGNING_KEYCHAIN_PASSWORD  keychain password (otherwise prompted)

set -euo pipefail

KEYCHAIN="${D2FA_SIGNING_KEYCHAIN:-$HOME/Library/Keychains/desktop2fa-signing.keychain-db}"
IDENTITY="${D2FA_SIGNING_IDENTITY:-Desktop 2FA Local Signing}"
OPENSSL=/usr/bin/openssl

# Quote a value for `security -i` (double quotes; escape \ and ").
sec_quote() {
  local s=${1//\\/\\\\}
  s=${s//\"/\\\"}
  printf '"%s"' "$s"
}
# Run one `security` command with its arguments passed on stdin (keeps secrets out of argv).
sec_stdin() {
  local line="" a
  for a in "$@"; do line+="$(sec_quote "$a") "; done
  printf '%s\n' "$line" | /usr/bin/security -i
}

case "${1:-}" in
  --info)
    if [[ -f "$KEYCHAIN" ]]; then
      echo "keychain: $KEYCHAIN"
      /usr/bin/security find-identity -p codesigning "$KEYCHAIN" || true
    else
      echo "no signing keychain at $KEYCHAIN"
    fi
    exit 0 ;;
  --delete)
    if [[ -f "$KEYCHAIN" ]]; then
      /usr/bin/security delete-keychain "$KEYCHAIN"
      echo "deleted $KEYCHAIN"
      echo "note: the next build will have a different designated requirement."
    else
      echo "nothing to delete at $KEYCHAIN"
    fi
    exit 0 ;;
  "") ;;
  *) echo "usage: $0 [--info|--delete]" >&2; exit 2 ;;
esac

[[ "$(uname -s)" == "Darwin" ]] || { echo "error: macOS only" >&2; exit 1; }
if [[ -e "$KEYCHAIN" ]]; then
  echo "error: $KEYCHAIN already exists. Use --info to inspect it or --delete to start over." >&2
  exit 1
fi

if [[ -n "${D2FA_SIGNING_KEYCHAIN_PASSWORD:-}" ]]; then
  PASS="$D2FA_SIGNING_KEYCHAIN_PASSWORD"
else
  [[ -t 0 ]] || { echo "error: no terminal; set D2FA_SIGNING_KEYCHAIN_PASSWORD" >&2; exit 1; }
  read -r -s -p "New password for the signing keychain: " PASS; echo
  read -r -s -p "Repeat password: " PASS2; echo
  [[ "$PASS" == "$PASS2" ]] || { echo "error: passwords do not match" >&2; exit 1; }
  unset PASS2
fi
[[ ${#PASS} -ge 8 ]] || { echo "error: use at least 8 characters" >&2; exit 1; }
[[ "$PASS" != *$'\n'* ]] || { echo "error: password must not contain a newline" >&2; exit 1; }

umask 077
TMP="$(mktemp -d "${TMPDIR:-/tmp}/d2fa-signing.XXXXXX")"
cleanup() {
  rm -rf "$TMP"
  [[ -f "$KEYCHAIN" ]] && /usr/bin/security lock-keychain "$KEYCHAIN" 2>/dev/null || true
}
trap cleanup EXIT

cat > "$TMP/cert.cnf" <<EOF
[ req ]
distinguished_name = dn
x509_extensions = ext
prompt = no
[ dn ]
CN = $IDENTITY
[ ext ]
basicConstraints = critical,CA:false
keyUsage = critical,digitalSignature
extendedKeyUsage = critical,codeSigning
subjectKeyIdentifier = hash
EOF

echo "==> generating key and self-signed code-signing certificate"
"$OPENSSL" req -x509 -newkey rsa:3072 -nodes -sha256 -days 3650 \
  -config "$TMP/cert.cnf" -keyout "$TMP/key.pem" -out "$TMP/cert.pem" 2>/dev/null
P12PASS="$("$OPENSSL" rand -hex 24)"
P12PASS="$P12PASS" "$OPENSSL" pkcs12 -export -inkey "$TMP/key.pem" -in "$TMP/cert.pem" \
  -name "$IDENTITY" -out "$TMP/identity.p12" -passout env:P12PASS
rm -f "$TMP/key.pem"

echo "==> creating dedicated keychain $KEYCHAIN"
sec_stdin create-keychain -p "$PASS" "$KEYCHAIN"
/usr/bin/security set-keychain-settings -l -u -t 300 "$KEYCHAIN"
sec_stdin unlock-keychain -p "$PASS" "$KEYCHAIN"
# Only codesign may use the private key (no prompt while the keychain is unlocked).
sec_stdin import "$TMP/identity.p12" -k "$KEYCHAIN" -f pkcs12 -P "$P12PASS" -T /usr/bin/codesign >/dev/null
sec_stdin set-key-partition-list -S "apple-tool:,apple:" -s -k "$PASS" "$KEYCHAIN" >/dev/null
unset PASS P12PASS
rm -f "$TMP/identity.p12"
/usr/bin/security lock-keychain "$KEYCHAIN"

echo "==> done (keychain locked; not in the search list; no trust settings changed)"
/usr/bin/security find-identity -p codesigning "$KEYCHAIN" | sed -n '1,4p'
echo "Fingerprint (SHA-1) of the certificate:"
"$OPENSSL" x509 -in "$TMP/cert.pem" -noout -fingerprint -sha1
