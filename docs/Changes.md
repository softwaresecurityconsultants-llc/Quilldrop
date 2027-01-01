# Changes from Quilldrop Automatic v5

## 0.5.71

Build from a text-only checkout. Generate the receiver, icons and certificate fixtures locally, verify cached dependencies and use written help when tutorial media is absent.

## 0.5.70

Updated the README and desktop release metadata.

## 0.5.69

Added [interactive API tests](API.md) with a shared Chat composer, attachments, follow-ups and signed cleanup. The Chrome test now verifies a random value recovered from captured upload bytes. [Results](API-handoff.md)

## 0.5.68

Added an MIT license, a quick start and [API startup checks](API-handoff.md). Six final hosted exchanges passed. Software update checks and remote publishing have been removed. Signing produces separate local files.

## 0.5.67

The test-build API panel can run a two-message Java exchange with three generated files, multipart validation, byte comparisons and signed cleanup. See [API tests and receiver identity](API.md). The desktop keeps user transfers disabled in API mode.

## 0.5.65

Added a headless Codex CLI test backend, a standalone connection preview and regression checks. The standard desktop and protected Java receiver are unchanged. The source ZIP omits the generated QA demo. Regenerate it with `bash scripts/build.sh --assets`.

## 0.5.64

The compiled Java receiver is generated from preserved developer source with reflective calls, masked strings and opaque internal names. Original source, tests and Bash-compatible generation tools live in receiver-java/. Asset generation checks receiver provenance. The default uses one reflection level with optional tamper protection enabled. Reflective dispatch preserves the original exception object.


## 0.5.63

Added a Linux test channel with local, workspace and Responses backends. The desktop pauses on questions above file links until Resume. Final checks accept 28 observations and preserve older 6- and 24-field reports with unknown results for missing evidence.

## 0.5.62

Added system verification, a separate restricted CA check, local connection diagnostics and a persistent strict option. The Linux preflight tests use a disposable TLS server. Browser tests exercise warnings, blocks and failed saves.

## 0.5.61

Version 0.5.61 incorporates the fixes tested against 0.5.60. The original archive remains unchanged.

* The Mac runner stages the manifest in a fresh temporary directory, caches target files outside Downloads and writes reports under `~/.quilldrop/build-tools/reports/`. The desktop check runs the two disposable Keychain tests serially.
* The Rust runner controls isolated Chromium sessions, starts the Java receiver, checks setup signatures, and serves disposable loopback TLS fixtures. The browser test suite uses the shared web engine. No Node, npm, Playwright, Python, virtual environment or Java verification helper is required.
* The only receiver is Receiver.java. DragSource.java stays in the Linux test suite for native drag gestures. The experimental GitHub adapter uses browser Web Crypto. Private material checks and source packaging use Rust.

| Change | What it fixes | Verification |
|---|---|---|
| Patch 1 | Rejects an incompatible compiler and probes Rust 1.93.0. Uses a private toolchain if needed. | The Mac log shows the private Apple silicon toolchain, publisher and loopback test working. |
| Patch 2 | Moves Mac Cargo output outside Downloads, stops the loopback server before closing its socket and chooses the default plan by platform. | The Mac TSV shows 16 of 17 original groups passing, including publisher. The only failing group was installer. |
| Patch 3 | Requires explicit failure propagation on Bash 3.2 in installer checks, including the mock signing failure. | Failure reproduced under Bash 3.2.57 on Linux. The patched fixture passed twice there and subsequently passed on the user's Mac. |
| Workspace | Moves the three packages to crates, shares the lockfile, pins Rust and keeps Install.command at the root. | All 487 original third-party package versions are retained. No registry version was changed. |
| Desktop | Groups browser, identity, preview and transfer modules, with commands in commands.rs. Preserves paths for existing user prompt overrides. | The prompt fallback and override regression exercises the original on-disk paths. |
| Cleanup | Removes the prototype extension relay, origin, registration contract and synthetic relay suite. CDP remains the automation transport. Removes the two first-party root license documents at the owner's request. | See the separate distribution review. The original ZIP and third-party notices remain intact. |
| Shared code | Consolidates the thread protocol into tests/browser/protocol.js. The experiment imports the same implementation as integration tests. | 28 thread tests and the Java receiver integrations exercise it. |
| Tools | Bash 3.2 launches Rust asset generation, compilation, signing, verification and ZIP packaging. The signing key stays in its original store. | Disposable signing and recovery tests use isolated credentials and a temporary home. No external upload or public release is performed. |

## Remaining integration decisions

* The receiver registry accepts only 01-java21. The legacy, chat and codex test names represent browser layouts. Keep those CDP fixtures unless support for those pages ends.
* The CLI in crates/preflight/src/main.rs and the desktop browser provider both implement Chrome lifecycle and CDP operations. The desktop includes chat_trust.rs directly. The standalone CLI also drives profile tests. Consolidate the shared lifecycle code only after preserving the CLI checks.
* The GitHub provider is an opt-in attestation lab. Normal desktop pairing never selects it. It has dedicated substitution and service-failure tests. It is a removal candidate if GitHub identity support is abandoned.
* The thread experiment CLI and standalone server are independent research tools. The shared thread protocol is used by receiver integration tests. Retiring the standalone programs need not remove those tests.
* The prompt helpers effective and method_path are currently called only by regression tests. Production uses selected. Consolidate the path helper while keeping override, symlink, invalid UTF-8 and size checks.
* The real key store contract and browser test hooks can look unused in ordinary builds. The disposable fixtures exercise them. Keep these, the Java receiver, manual transfers, CDP and publisher recovery.

## Compatibility

Use a recent Chrome or Chromium with Web Crypto and Uint8Array Base64 and hex support. JavaScript runs in the webview or browser. Set QD_CHROME to the full path of the browser executable when it cannot be discovered. Use Bash 3.2 or later on macOS and Linux.

## Platform setup

The root command remains `bash certify.sh`. The shared runner reads the selection and loads just one platform helper after processing help and list requests.

* On macOS, scripts/certify_mac.sh checks the selected tools. If a selected test needs an unavailable tool, the helper uses an existing Homebrew installation. Install Apple's command-line developer tools first. No Linux package commands run. Explicit --all still includes Linux-only fixtures and is intended for Linux.
* On Debian and compatible apt-based systems, scripts/certify_linux.sh probes selected suites and requests missing packages in one apt transaction with --no-remove. Run as an ordinary user. When system packages are missing, sudo may prompt. QD_NO_INSTALL=1 prevents the apt transaction. It does not disable toolchain, browser, or development test cache downloads. Other distributions need equivalent packages installed manually. On Ubuntu set QD_CHROME to an installed Chrome or Chromium if discovery fails.
* A full Linux run uses a writable /dev/shm, a full JDK with Swing, Chromium, an isolated display and disposable D-Bus sessions. Allow outbound package downloads, local loopback and a free port 3000. The installer checks use simulated macOS tools on Linux.
* Run `bash scripts/build-linux.sh --check` to check desktop build prerequisites without installing packages. Run `bash certify.sh --list` for the selected certification plan.
* Java private keys are generated in the receiver JVM. Method 1 stores received attachments under its configured Linux tmpfs directory. Neither tmpfs nor Java heap storage guarantees that the operating system cannot swap pages.

<!-- Copyright (c) 2026 Software Security Consultants, LLC. | SPDX-License-Identifier: MIT -->
