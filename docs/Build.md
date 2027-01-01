# Building from a clean clone

[Quick start on macOS](../README.md#build-and-run-on-macos)

The build needs a writable checkout, a full JDK 11 or newer (21 recommended), a C compiler, curl and internet access on first use. For macOS, finish installing the Apple Command Line Tools before building. If Java detection fails, set JAVA_HOME to your JDK home. Install Google Chrome for the browser checks. Homebrew can supply OpenJDK 21 and OpenSSL 3.

## Clean source build on GitHub

Batch related changes on a feature branch. Run `bash certify.sh` locally before
opening a PR against `main`. Pushes to feature branches alone receive no automatic
build. Opening, reopening or updating a PR targeting `main` runs one workflow with
both desktop jobs. The PR tests GitHub’s proposed merge. A push to `main`,
including a merge, checks the integrated commit again. Tag pushes are excluded.

For an independent build after this workflow lands on the default branch, use
**Actions → Clean source build → Run workflow**, select the branch and confirm.
With write access, the equivalent command for the current branch is

```bash
gh workflow run clean-build.yml --ref "$(git branch --show-current)"
```

A dispatch starts an additional run. Keep one PR per related batch, record each
issue’s tests separately and check both platform results before merging.

### Verify the event policy (QD-31, #32)

Run `bash certify.sh --only runner` for the policy regression check. Run
`actionlint .github/workflows/clean-build.yml` for YAML and Actions validation.
Check the branch rules before rollout. Keep the existing desktop check names.
If a merge queue is enabled later, add and test the `merge_group` trigger first.

| Event | Expected runs | Desktop jobs |
| --- | ---: | ---: |
| Feature push without a PR, tag push or PR targeting another branch | 0 | 0 |
| PR opened or updated against main | 1 | 2 |
| Main push or manual dispatch | 1 | 2 |

For a live check, push a temporary branch containing this policy, open a draft
PR and push a second commit. For each SHA, inspect events and link the runs in
the issue. After merge, check the main push and dispatch once on main.

```bash
gh run list --workflow clean-build.yml --commit "$(git rev-parse HEAD)" --json event,status,conclusion,url
```

On a disposable protected test branch with equivalent checks, verify a failing
required job prevents merging, then restore it. Record skips explicitly. At
review time main was unprotected with no required contexts or merge queue.
A failing job alone cannot enforce a merge block under those settings.

PR #28 at `efe2ff3` used four jobs. The [push run](https://github.com/softwaresecurityconsultants-llc/Quilldrop/actions/runs/53164588099)
used 15m47s and the [PR run](https://github.com/softwaresecurityconsultants-llc/Quilldrop/actions/runs/53164592334)
used 18m04s, summed across jobs. The new policy would retain the two PR jobs
for that update. Compare actual job durations on the next update, excluding
queue time. These figures measure runner usage, not wall time or billing.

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

The build generates a local comparison Receiver.jar, the runtime manifest, desktop icons, test certificates in DER format and the desktop HTML. All stay outside Git tracking. The initial checkout contains public certificate fixtures and a vector icon. Optional tutorials can be copied from a verified full distribution with `bash scripts/restore-tutorials.sh /path/to/full-source` before building. A normal checkout uses written help.

For another checkout on the same machine, keep the Rust and Cargo caches and `~/.quilldrop/build-tools/downloads` (or set QD_CACHE). Warm dependencies with an online build and certification first. Run `QD_OFFLINE=1 bash scripts/build.sh` to require local inputs. Missing packages, toolchains or downloads stop this build.

<!-- Copyright (c) 2026 Software Security Consultants, LLC. | SPDX-License-Identifier: MIT -->

## Source receiver and comparison builds

All desktop, Automatic and API pairing paths use the original `receiver-java/original/Receiver.java`. The receiving Linux environment needs Java 11+ with the source launcher and jdk.compiler. Keep certificate, signature and pin checks enabled. Generated JARs remain available for offline comparisons. Their optional obfuscation and runtime tamper instrumentation do not apply to source execution.

See [session lifecycle certification](testing/session-lifecycle.md) for the four local variants and the live test worksheet.
