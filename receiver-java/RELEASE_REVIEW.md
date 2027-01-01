# Receiver update — Quilldrop 0.5.64

The runtime setup now contains `Receiver.jar` and uses `java -jar Receiver.jar`. This keeps the protected build's zero-JVM-option policy compatible with the normal launch command. Source launching injects a JVM option and is intentionally not used for the protected runtime.

The default `protected` build combines balanced obfuscation and optional tamper checks. `obfuscated` keeps obfuscation without those checks; `unprotected` compiles the original implementation. All profiles retain the original signature, encryption, storage, filename, sequence and cleanup validations. JSON, encoding, filename and application SHA-256 utilities stay direct; sensitive crypto/session/storage code and all tamper checks stay reflective. No logging or data export was added.

Original source, tool entry points, tests and scripts are under `receiver-java/`. The original source hash matches the supplied Receiver.java. The runtime setup contains no original Java source, private mapping, ASM, JUnit, or JaCoCo libraries. The developer archive includes the original source as requested.

## Validation

- Same 69 unit tests pass on the original and four transformed configurations.
- 21 protocol checks and 3 terminal/timer/exit probes pass for each configuration.
- 11 protection checks pass, including JVM-option rejection and modified payload rejection.
- 22 setup/manual/protocol/engine/rule browser regressions pass.
- 80 automatic UI checks pass.
- 5 Rust direct-backend tests pass.
- 9 local direct runs pass: three each for unprotected, obfuscated-only and protected builds.
- Real compiled receiver integration passes on Java 11 and Java 21.

The original reaches 99.71% line coverage and about 80% branch coverage, not exhaustive coverage. See TEST_RESULTS.json and generated JaCoCo reports for exact current counters. The test-only exit interception probe requires Java 11; the shipped application does not depend on SecurityManager.

## Handshake and performance

Median local launch-to-verified-proof timing: unprotected 1.082 s, obfuscated-only 1.338 s, protected 1.415 s (three samples each). Network/model latency is excluded; RSA key-generation variability is included. See HANDSHAKES.md and PERFORMANCE.md for samples, methodology, allocation and operation timings. These are directional machine-specific measurements.

## Compatibility changes

- Port 3000 remains fixed. An occupied port still returns QD_BLOCKED_1 PORT and its existing owner is left alone.
- Large setup bundles use a compact introduction plus an attached ZIP in one message. Automatic mode already uploads the ZIP and verification file. Small bundles retain bounded inline Base85 delivery.
- Manual health tests now explicitly preserve unknown results for legacy 24-field reports and test all 28 observations for a full pass.
- Receiver provenance is checked during asset generation. Builds without a local compiler may use a matching checked-in runtime; changing profiles or inputs requires regeneration.
- The Java package builder, Bash scripts and Rust QA helper replace the temporary Python helpers. No additional source programming language is introduced.
- Zelix and another obfuscation pass remain deferred.

Native macOS build/signing and live account/model backends were not tested here. This is a developer source update, not a signed native application release.

<!-- Copyright (c) 2026 Software Security Consultants, LLC. | SPDX-License-Identifier: MIT -->
