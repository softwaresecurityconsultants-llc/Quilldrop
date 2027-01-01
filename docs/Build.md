# Building from a clean clone

[Quick start on macOS](../README.md#build-and-run-on-macos)

The build needs a writable checkout, a full JDK 11 or newer (21 recommended), a C compiler, curl and internet access on first use. For macOS, finish installing the Apple Command Line Tools before building. If Java detection fails, set JAVA_HOME to your JDK home. Install Google Chrome for the browser checks. Homebrew can supply OpenJDK 21 and OpenSSL 3.

## Developer commands

| From the repository root | Result |
|---|---|
| `bash scripts/start.sh` | Build and launch the debug app without replacing an installed app |
| `bash scripts/start.sh --certify` | Run local certification, then build and launch only on success |
| `bash scripts/build.sh` | Build without launching |
| `bash certify.sh` | Run platform checks without a paid API call |
| `bash tests/bootstrap.sh` | Check rejection of missing, modified and linked dependency files |

## Linux desktop

Use a Debian or Ubuntu desktop. Run commands from the repository root.

| Command | Result |
|---|---|
| `bash scripts/build-linux.sh --check` | Check prerequisites, including the pinned Rust toolchain, without installing them |
| `bash scripts/start.sh` | Build and launch a debug copy |
| `bash scripts/build-linux.sh` | Build the release executable |
| `"${CARGO_TARGET_DIR:-target}/release/quilldrop"` | Launch the release executable from the default or configured build directory |

These commands run from the checkout. They do not register an application launcher.

On Debian or Ubuntu, the build checks for GTK 3, WebKitGTK 4.1, AppIndicator, D-Bus, Secret Service, Java and Chromium or Chrome. It may request sudo for missing apt packages. Use QD_NO_INSTALL=1 to check without installing system packages or Rust. A graphical session and unlocked secret store are needed for normal use. Set QD_CHROME to the browser executable if detection fails.

## macOS installation

The Mac debug build uses the same user settings as an installed app. Quit other copies before launching. The optional installer uses a local signing identity in Keychain. Keep that identity for subsequent updates. Do not disable Gatekeeper. If a build fails, check the first error and the prerequisites above. Mac certification writes reports to `~/.quilldrop/build-tools/reports/`. Linux writes to `dist/`.

## What the build retrieves

The build selects the pinned Rust version, checking installed tools first. If needed it verifies rustup-init by SHA-256 before installing a private Rust toolchain. Cargo uses Cargo.lock. The Java build fetches ASM from Maven Central. Tests also use JUnit and JaCoCo. The expected hashes are in [DEPENDENCIES.sha256](../receiver-java/DEPENDENCIES.sha256). A mismatch stops the build. Investigate changed files before replacing them.

The build generates Receiver.jar, the runtime manifest, desktop icons, test certificates in DER format and the desktop HTML. All stay outside Git tracking. The initial checkout contains public certificate fixtures and a vector icon. Optional tutorials can be copied from a verified full distribution with `bash scripts/restore-tutorials.sh /path/to/full-source` before building. A normal checkout uses written help.

For another checkout on the same machine, keep the Rust and Cargo caches and `~/.quilldrop/build-tools/downloads` (or set QD_CACHE). Warm dependencies with an online build and certification first. Run `QD_OFFLINE=1 bash scripts/build.sh` to require local inputs. Missing packages, toolchains or downloads stop this build.

<!-- Copyright (c) 2026 Software Security Consultants, LLC. | SPDX-License-Identifier: MIT -->
