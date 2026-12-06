// swift-tools-version: 6.0
//
// Desktop 2FA — macOS shell (SwiftUI/AppKit) over the Rust vault core.
//
// The `Generated/` directory is produced by `scripts/build-macos-ffi.sh` (it is
// git-ignored): run that script (or `scripts/build-macos-app.sh`, which calls
// it) before `swift build` / `swift test`.
import Foundation
import PackageDescription

// Absolute path of this package, so the static-library search path does not
// depend on the directory `swift build` is invoked from.
let packageDir = URL(fileURLWithPath: #filePath).deletingLastPathComponent().path
let ffiLibDir = "\(packageDir)/Generated/lib"

let package = Package(
    name: "Desktop2FA",
    platforms: [.macOS(.v15)],
    products: [
        .executable(name: "Desktop2FA", targets: ["Desktop2FA"]),
    ],
    targets: [
        // C module for the low-level UniFFI symbols (header + module.modulemap).
        .systemLibrary(name: "vault_ffiFFI", path: "Generated/vault_ffiFFI"),
        // The generated Swift API (VaultEngine, DTOs, errors) + the Rust static library.
        .target(
            name: "VaultFFI",
            dependencies: ["vault_ffiFFI"],
            path: "Generated/Swift",
            swiftSettings: [.swiftLanguageMode(.v5)],
            linkerSettings: [
                .unsafeFlags(["-L", ffiLibDir]),
                .linkedLibrary("vault_ffi"),
            ]
        ),
        // Platform adapter (Keychain + LocalAuthentication + pasteboard), view
        // models and helpers. No SwiftUI views here so it is testable headlessly.
        .target(
            name: "Desktop2FAKit",
            dependencies: ["VaultFFI"],
            path: "Sources/Desktop2FAKit",
            linkerSettings: [
                .linkedFramework("Security"),
                .linkedFramework("LocalAuthentication"),
                .linkedFramework("AppKit"),
                .linkedFramework("Vision"),
            ]
        ),
        .executableTarget(
            name: "Desktop2FA",
            dependencies: ["Desktop2FAKit", "VaultFFI"],
            path: "Sources/Desktop2FA"
        ),
        .testTarget(
            name: "Desktop2FAKitTests",
            dependencies: ["Desktop2FAKit", "VaultFFI"],
            path: "Tests/Desktop2FAKitTests"
        ),
    ]
)
