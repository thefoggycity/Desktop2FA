# Desktop 2FA

A native desktop TOTP/HOTP authenticator. The vault format, crypto, OTP
generation, QR decoding and importers live in a shared Rust core; each
platform gets a thin native shell. The macOS shell (SwiftUI/AppKit, menu bar
quick panel + management window) and the Linux shell (GTK4 + libadwaita, built
and tested on Ubuntu 26.04 / GNOME) are implemented; the Windows shell is not
yet.

## Layout

```
crates/
  vault-core/        vault format (XChaCha20-Poly1305, Argon2id), OTP, otpauth/migration URIs,
                     2FAS import, QR decoding
  vault-ffi/         UniFFI surface: VaultEngine + the PlatformSecurity callback interface
  vault-cli/         `d2fa`, a headless DEV/TEST CLI (stores the key in a plaintext file!)
apps/linux-gtk/      GTK4 + libadwaita app (Cargo workspace member; uses vault-ffi's VaultEngine
                     directly as a Rust crate, no FFI layer)
  src/security/      Secret Service keystore, polkit gate, concealed clipboard
  data/              desktop entry, polkit policy, icons
apps/macos-swift/    SwiftPM package (no .xcodeproj)
  Package.swift
  Sources/Desktop2FAKit/   Keychain + Touch ID adapter, concealed pasteboard, view model,
                           QR/screen-capture helpers (no SwiftUI; unit tested)
  Sources/Desktop2FA/      SwiftUI app: menu bar panel, main window, sheets, settings
  Tests/Desktop2FAKitTests Swift Testing tests (keychain adapter, pasteboard, view model
                           against a real VaultEngine)
  Generated/               (git-ignored) Rust static lib + generated bindings
scripts/
  build-macos-ffi.sh       Rust static lib + Swift bindings -> apps/macos-swift/Generated
  build-macos-app.sh       full build -> build/Desktop 2FA.app (signed)
  setup-signing.sh         one-time: self-signed code-signing identity in its own keychain
  build-linux-deb.sh       release build -> build/desktop2fa_<version>_<arch>.deb
  macos/make-icon.swift    renders the app icon
```

## Build and run (macOS)

Requirements: Rust (cargo, host target), Xcode installed in /Applications (it
does not need to be the selected developer directory: the macOS 27 SDK's
SwiftUI macros ship only with Xcode, and the build script sets `DEVELOPER_DIR`
for the Swift steps when needed). The app targets macOS 15+, but has only been
built and run on macOS 27 (Apple silicon); the Rust static library is host-arch
only unless the other Rust target is installed.

```sh
scripts/setup-signing.sh          # optional, once: create the signing identity (asks for a new password)
scripts/build-macos-app.sh        # -> build/Desktop 2FA.app (asks for that password; --adhoc to skip)
open "build/Desktop 2FA.app"
```

The app lives in the menu bar only (no Dock icon, no ⌘-Tab entry; `LSUIElement`).
The menu bar panel opens the window, Settings, Lock and Quit; opening the app
again (Finder, Spotlight, `open`) brings the window back. Closing the window
keeps it running in the menu bar unless Settings › General › "Quit when the
window is closed" is on.

Development against a throwaway vault and keychain entry (never your real one):

```sh
open -n "build/Desktop 2FA.app" --args --vault-dir /tmp/d2fa-dev --keychain-service local.desktop2fa.dev
# or: D2FA_VAULT_DIR=... D2FA_KEYCHAIN_SERVICE=... "build/Desktop 2FA.app/Contents/MacOS/Desktop2FA"
```

Default vault: `~/Library/Application Support/Desktop 2FA/vault.d2fa` (folder mode 0700).

Tests:

```sh
cargo test --workspace
scripts/build-macos-ffi.sh
scripts/swift-dev.sh test     # swift test, linked with the real SDK version (vtool-checked)
scripts/swift-dev.sh build    # debug app; never use plain `swift build` (title-bar line)
```

The Swift keychain tests add and delete items in your login keychain under a
random `local.desktop2fa.test.<uuid>` service (created and read by the same
test binary, with a fake authenticator: no system prompts); nothing else is
touched. The debug snapshot harness (`Sources/Desktop2FA/DebugSnapshot.swift`)
refuses to run without `D2FA_DEBUG_FAKE_AUTH`, an explicit test vault dir and a
`local.desktop2fa.debug.*` keychain service.

## Security model (macOS)

- **Vault**: one file, encrypted (XChaCha20-Poly1305) with a random 256-bit
  vault master key (VMK). Codes are computed in Rust; secrets don't cross into
  Swift except when you explicitly export an account.
- **Vault passphrase (always required).** The VMK is wrapped with
  Argon2id(passphrase) (64 MiB, t = 3) in the vault header. It is never stored,
  always opens the vault on any Mac, and can be changed (with the current one)
  but never removed. There is no recovery if you forget it. New vaults can't be
  created without it (at least 8 characters).
- **System keychain (optional, default on).** On: the VMK is also stored as a
  non-synchronizable generic password in your *login* keychain (service
  `local.desktop2fa.app.vault-key`, account = vault id), so you don't type the
  passphrase each time. Its default ACL lets only the build that created it read
  it silently; other programs (including `security` on the command line) get a
  keychain dialog. Off ("passphrase only"): nothing is stored, you type the
  passphrase every time.
- **When opening the app** (keychain on only), one of:
  - *Touch ID or login password* (default): LocalAuthentication asks before the
    app reads the keychain item. Greyed out where there is no system
    authentication (the app password is preselected then).
  - *App password*: a separate password (at least 4 characters) checked by the
    Rust engine. Only an Argon2id hash (19 MiB, t = 2, own random salt) is
    stored, *inside* the encrypted payload, compared in constant time; the
    vault is decrypted and checked before anything reaches the UI. Wrong
    attempts are throttled (2 free, then 2, 4, 8 … up to 60 s; in memory only).
  - *Don't ask*: the app reads the key without asking and unlocks itself when
    shown. **Anyone using your Mac account can see your codes and export
    secrets.**

  These are **locks on the app, not encryption**: the key comes from the
  keychain either way. They stop someone else at your unlocked Mac, not
  software running as you.
- **The mode is in the header FLAGS byte** (bit0 passphrase slot, bit1 Touch ID
  only [legacy], bit2 passphrase only, bit3 don't ask, bit4 app password),
  which is AEAD associated data: readable while locked, not changeable without
  the key. It lives in the shared Rust core (`UnlockMode`), so the Windows and
  Linux shells inherit it. Each platform adapter reports how isolated its
  keystore is (`KeystoreIsolation`: per app on macOS); on a keystore any
  process of the user can read, the app warns next to the keychain switch.
- **"Use vault passphrase instead"** is on every lock screen and can save the
  key in the keychain again (repair after the item was deleted or on a new
  Mac).
- **Settings changes**: weakening changes and secret changes need the vault
  passphrase: turning the keychain on, switching to "don't ask", switching
  between Touch ID and app password, setting or changing the app password, and
  changing the vault passphrase. Strengthening changes (keychain off, "don't
  ask" to Touch ID) need nothing extra. The engine enforces this, not the UI.
- **Export of an account's secret** asks again: Touch ID / login password,
  the app password, nothing ("don't ask"), or the vault passphrase (keychain
  off). The vault passphrase works in every mode.
- **Older vaults** keep opening. A vault made without a passphrase (older
  builds allowed that in keychain modes) unlocks as before, then shows a
  blocking "Set a vault passphrase" sheet whose only other option is Lock;
  codes are hidden and settings changes are refused until it is set (with
  Touch ID mode the system asks once more before the passphrase is set).
- **Locking**: manual (⌘L), idle auto-lock, and (setting "lock on sleep") on
  system/display sleep, screen lock and fast user switching. Locking wipes the
  key and decrypted data in Rust; the UI drops all codes and closes sheets.
- **Clipboard**: copied codes are marked `org.nspasteboard.ConcealedType` and
  `TransientType` and cleared after the configured delay if still unchanged.
- **Signing**: `setup-signing.sh` creates a self-signed certificate whose key
  lives in a separate, password-protected, normally locked keychain
  (`~/Library/Keychains/desktop2fa-signing.keychain-db`), usable only by
  `codesign`. Builds use the hardened runtime (no debugger attach or dylib
  injection).

### Limits (read these)

- **The gates are not encryption.** Touch ID, the app password and "don't ask"
  only decide whether this app reads the key. Same-user software that could
  read the keychain item, or a debugger on an unsigned build, bypasses them.
- **No Apple Developer ID.** Without a team ID there is no Data Protection
  keychain, no Secure Enclave / biometry-bound key and no keychain-enforced
  Touch ID; the keychain itself only enforces "same build".
- **Rebuilding prompts once.** macOS binds the keychain item to the exact build
  (partition `cdhash:…`); a self-signed certificate does not avoid that
  (tested). After each rebuild the first unlock shows a keychain password
  dialog; "Always Allow" adds the new build. Or use "Use vault passphrase
  instead" with "Save the key in my keychain again".
- **Same-user malware** cannot read the key silently, but it can delete the
  keychain item (you then unlock with the vault passphrase, which is why it is
  mandatory), read the clipboard during the clear delay, capture the screen,
  or log keystrokes (including the passphrase or app password). Anyone who
  knows your login password and has your unlocked Mac can unlock in Touch ID
  mode (the login password is the fallback).
- **Rollback.** Anyone who can write files as you can put back an older copy of
  the vault file saved in a weaker mode (e.g. "don't ask"), as long as the key
  in the keychain still matches. Changing the vault passphrase does not change
  the key. Lock your Mac when you step away.
- **No downgrade of the app** after using "don't ask" or the app password:
  builds from before those modes refuse such a vault ("unknown header flags").
  Vaults in the other modes open in both.
- Swift `String`s holding passphrases are cleared from the UI after use, but
  can't be zeroized in memory; the Rust side zeroizes its copies.
- Not notarized: Gatekeeper rejects the app if it is copied to another Mac
  with a quarantine flag. Build it on the Mac that runs it.
- The `d2fa` CLI is for development only (plaintext key file; it reports its
  keystore as readable by any of your processes and warns accordingly).

## Build and run (Linux)

Requirements: Rust, `pkg-config`, `libgtk-4-dev` (>= 4.14) and
`libadwaita-1-dev` (>= 1.6) (Ubuntu 24.10+ / Debian 13+). At run time: a
Secret Service (GNOME Keyring), polkit, xdg-desktop-portal, and for the
top-bar icon a StatusNotifierItem host (Ubuntu's AppIndicator extension).

```sh
sudo apt install build-essential pkg-config libgtk-4-dev libadwaita-1-dev
scripts/build-linux-deb.sh                 # -> build/desktop2fa_0.1.0_amd64.deb
sudo apt install ./build/desktop2fa_0.1.0_amd64.deb
```

The package installs `/usr/bin/desktop2fa`, the desktop entry, icons and the
polkit policy `/usr/share/polkit-1/actions/local.desktop2fa.Desktop2FA.policy`.
Without that policy (e.g. `cargo run`), "Login password" is greyed out and the
app password is preselected.

**Codes in the top-bar menu** (like the macOS menu bar list): open the
Desktop 2FA icon's menu to see every account with its current code and seconds
left, updated live; click an entry to copy the code. GNOME only lets the
focused app write the Wayland clipboard, so a copy from the menu goes through
Xwayland (no focus rule there; Mutter mirrors the X11 clipboard into the
Wayland one). Without Xwayland, the click opens the main window instead. Accounts are
only published in the menu for 30 s after it's opened; after that it offers
just "Open Desktop 2FA". (The top bar shows labels as plain text, so codes
can't be bold or monospace.)

The app lives in the top bar while the window is closed (unless Settings ›
"Quit when the window is closed" is on, or there is no tray host). Settings ›
"Start at login" adds an XDG autostart entry that starts it hidden
(`--background`). Launching it again brings the window back.

Development against a throwaway vault and keyring attribute (runs as a
separate instance, with a banner):

```sh
cargo run -p desktop2fa-gtk -- --vault-dir /tmp/d2fa-dev --keystore-service local.desktop2fa.dev
# or D2FA_VAULT_DIR=... D2FA_KEYSTORE_SERVICE=...
```

Default vault: `~/.local/share/desktop2fa/vault.d2fa` (folder mode 0700).

Tests:

```sh
cargo test -p desktop2fa-gtk
D2FA_TEST_SECRET_SERVICE=1 cargo test -p desktop2fa-gtk security   # uses your real keyring
```

The keyring tests store, read and delete items under a random
`local.desktop2fa.test.<n>` service attribute only. Debug builds have a
snapshot tour that drives the real UI and saves PNGs, best run in a headless
compositor (it uses passphrase-only mode, so no keyring or polkit):

```sh
weston --backend=headless --socket=d2fa-test --idle-time=0 &
WAYLAND_DISPLAY=d2fa-test target/debug/desktop2fa --vault-dir /tmp/d2fa-tour --debug-snapshot /tmp/d2fa-shots
```

## Security model (Linux)

Same vault, unlock modes and engine-enforced rules as on macOS (the shared
engine decides; see above). What differs:

- **Keystore: Secret Service** (GNOME Keyring), one item per vault in the
  default collection, attributes `service = local.desktop2fa.app.vault-key`,
  `account = <vault id>`. While the login keyring is unlocked, **any program
  running as you can read it without a prompt** (`KeystoreIsolation::UserSession`),
  so the app shows a warning under "Use system keyring". This is weaker than
  the macOS keychain, which ties the item to the app build.
- **"Login password" = polkit.** Before reading the key the app asks polkit
  for `local.desktop2fa.app.unlock` (`auth_self`, never cached), which shows
  the desktop's authentication dialog; with fprintd enrolled and enabled in
  PAM it accepts a fingerprint ("Fingerprint or login password"). Like Touch
  ID on macOS it is a **lock on the app, not encryption**: software running
  as you can read the keyring item directly.
- **Locking**: manual (Ctrl+L), idle auto-lock, and (setting "Lock when the
  screen locks") on `org.gnome.ScreenSaver` / `org.freedesktop.ScreenSaver`
  ActiveChanged, logind `PrepareForSleep` and the session's `Lock` signal.
  Locking also closes all dialogs.
- **Clipboard**: copied codes carry `x-kde-passwordManagerHint: secret`
  (clipboard managers that honour it don't keep them) and are cleared after
  the configured delay if still ours. Copies from the top-bar menu go through
  Xwayland (see above); quitting the app always drops the clipboard.
- **Screen QR scan** goes through the xdg-desktop-portal Screenshot portal
  (interactive: the desktop asks what to capture). The image file the portal
  writes is deleted right after decoding.
- **Not signed**; install it from your own build.

### Linux: not yet verified

- The real polkit dialog and fingerprint path (needs the .deb installed and a
  person at the keyboard), and the keyring's own unlock prompt when the login
  keyring is locked.
- Start at login and the screenshot portal on a real GNOME session. (Verified
  on GNOME 26.04 Wayland: the top-bar icon, the live code menu, copying from
  it through Xwayland, and that copy's auto-clear.)
- Desktops other than GNOME on Ubuntu 26.04 (KDE, X11 sessions, older GTK).

## Not implemented

- Windows shell (Windows Hello / Credential Manager). The `PlatformSecurity`
  trait in `crates/vault-ffi` is the integration point.
- Universal (x86_64) macOS binary unless that Rust target is installed.
