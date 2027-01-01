# Platform providers and portability

Manual delegates the two verification requests to the OS default HTTPS handler. Automatic uses a managed Chromium profile and a private CDP pipe.

| Boundary | Implementation | Coverage |
|---|---|---|
| KeyStore | crates/desktop/src/identity/keystore.rs offers get, put and remove. macOS uses Security Framework. Linux uses the Secret Service CLI. | Real isolated GNOME Keyring, simulated failures and a Mac-only opt-in test |
| Authority | identity/macos.rs signs with a Keychain reference. identity/linux.rs uses ring with a P-256 key in Secret Service. | The Linux key enters process memory during signing. Legacy Mac statement labels preserve wire compatibility. Missing keys for known identities block signing. |
| FileTransfer | transfer/mod.rs receives validated file paths for native copy drags or clipboard transfer. AppKit reports pasteboard types. Linux supplies a GTK window. | Native OS acceptance does not confirm that a message was sent. Native Finder and Linux desktop drag acceptance still need device testing. |
| Browser handoff | The provider invokes browser_challenge. The Rust verifier constructs each URL after TLS validation and delegates to the selected browser. | Foreground verification and explicit user sign-in. Browser launch is separate from proof validation. |

For Linux development, install Tauri 2 Linux prerequisites including WebKitGTK 4.1, GTK 3, a C toolchain, Rust 1.93.0, libsecret-tools and GNOME Keyring. Run bash scripts/build.sh --assets and cargo run --locked --manifest-path crates/desktop/Cargo.toml in a graphical session. This is a development path. Linux provider tests do not qualify the full GUI or its media codecs.

Run bash tests/linux-keys.sh on Linux with GNOME Keyring, D-Bus and cached dependencies. It starts a disposable keyring under a temporary home and private session bus. Run bash tests/projects.sh for error injection. On macOS, the following explicit test creates a fresh snapshot, checks its key and removes both.

    cargo test --manifest-path crates/desktop/Cargo.toml disposable_project_keychain_roundtrip -- --ignored

A Windows port still needs native key storage and signing, secure file identity and permissions, downloads handling, installer work and native drag testing. The Linux receiver requirements apply independently of the client OS.

## KeychainProvider acceptance

The KeychainProvider contract in crates/desktop/src/identity/keystore.rs exposes get, put and remove. Platform selects MacKeychainProvider or LinuxSecretService at compile time. On Mac the adapter calls Security Framework. A missing item is distinct from denied access. Readback checks new writes. Matching writes and repeated deletion are safe to retry. Invitation and publisher signing use separate named native keys so the desktop never needs to export Mac signing secrets.

On Linux run bash tests/projects.sh for the simulated Mac API with injected failures. Run bash tests/linux-keys.sh and bash tests/publisher-keys.sh with GNOME Keyring, secret-tool, D-Bus and cached Rust dependencies for the isolated Linux checks. The Mac test below creates only random disposable test entries and removes them. Run it on a Mac in the source directory with Cargo available.

    cargo test --locked --manifest-path crates/desktop/Cargo.toml mac_provider_roundtrip -- --ignored
    cargo test --locked --manifest-path crates/desktop/Cargo.toml disposable_project_keychain_roundtrip -- --ignored

## Desktop transport v1

The composition point is `protocolRegistry()` in `web/provider.js`. The browser manager uses `newTransport()` in `web/ui/chat.js`. Desktop uses `desktopTransport(invoke, CdpProvider)` by default. To test another implementation, inject its constructor into the factory. Browserless manual use still works with FileSystemProvider. A provider can reuse the desktop inbox and outbox by extending FileSystemProvider. Each UI session owns its file state. Profile discovery and browser actions share the native browser manager.

| Caller | Interface | Responsibility |
|---|---|---|
| Session engine | prepare, commit, openReply, acceptReceipt, status | Keys, signature verification, sequence, replay and release |
| InboxLoop | start, list, accepts, read, presented, stop | Watch and retire only verified unchanged transport files |
| Outbox | restore, publish, disconnect | Hand off public setup or encrypted files and retire this session's generated files |
| Automatic | step(action) | Profiles, rules, locale, launch, tab selection, probes, draft, send, response, focus and downloads |
| Verification | collect(config, automatic) | Delegate preview verification to native code. Never accept page text as proof |
| Presentation | createCheckPresenter(catalogs, language, load) | Convert stable IDs and canonical results to plain text view models. No DOM or transport operations |

Browser actions carry the selected target, validated URL, tag and operation-specific metadata. The send path uses published filenames and a public instruction. Never serialize the session, decrypted body, drafts, secrets or personal files into a browser action. New providers must preserve trust checks, foreground authentication, one-shot delivery, original chat binding and cancellation. Uncertain submissions require human review.


## Strategy selection

![Desktop and test strategy class diagram](Strategies.svg)

The desktop and test runners choose implementations at their entry points. Each session keeps the same implementation until cleanup. Unsupported modes fail at selection.

| Entry point | Contract | Implementations |
|---|---|---|
| Desktop `protocolRegistry` | `select(mode).connect()` | `CodexProtocol` for manual handoff, `ChromeProtocol` for CDP, `ResponsesProtocol` for credential controls and disposable pairing |
| Hosted receiver test | `open`, `step`, `read`, `close` | `LocalReceiver` uses a temporary directory. `HostedReceiver` owns the API container ID |
| Linux Direct test | Rust `DirectBackend` with `begin`, `exchange`, `finish` | `JavaLoopback`, `WorkspaceAgent`, `CliBackend`, `ResponsesBackend` |

A desktop connection freezes the provider, packaging contract and browser requirement. Manual and Chrome can use the same Codex Cloud session because they share the same verification protocol. ResponsesProtocol.testPairing() uses a separate sender. The native API module delegates storage to KeychainProvider and shares the TLS transport with the command-line tests. The production API strategy refuses to connect while independent receiver verification is unresolved. Test constructors stay outside desktop assets.

The hosted test creates one sender with disposable keys. It selects one receiver implementation before packaging. The shared session driver retrieves artifacts through that implementation, verifies the receiver proof locally, checks both encrypted messages and all three returned attachments and validates signed cleanup. Only the hosted implementation sees the container ID. See [live results and limits](API.md).

<!-- Copyright (c) 2026 Software Security Consultants, LLC. | SPDX-License-Identifier: MIT -->
