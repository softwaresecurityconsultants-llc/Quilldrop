# ReceiverObfuscator (Java 11+)

A Receiver-specific obfuscator, generated Receiver variants, and the same behavioral tests against the original and transformed implementations.

## Bash 3 compatible entry point

```sh
./obfuscate.sh original/Receiver.java output/Receiver.java
./obfuscate.sh original/Receiver.java output/Receiver.java --tamper-protection
```

`obfuscate.sh` compiles and calls `Obfuscation.java`, which delegates to `ReceiverObfuscator.java`. It uses Bash 3 compatible syntax, handles spaces in paths, preserves the invoking directory for relative arguments, and honors `JAVA_HOME`. Its Java dependencies are the three included ASM JARs; No additional scripting runtime is needed. The script itself uses no associative arrays, `mapfile`, process substitution, or Bash 4+ features.

The original uploaded source is included byte for byte at `original/Receiver.java`.

## Build and use

Use a **full JDK 11 or newer**, including `javac`. Full QA uses the project’s Rust tooling. Runtime execution needs a JVM, without ASM or JUnit.

```sh
./build.sh
java -jar dist/ReceiverObfuscator.jar path/to/Receiver.java output/Receiver.java
javac --release 11 -d output/classes output/Receiver.java
java -cp output/classes Receiver check
```

The executable obfuscator JAR includes ASM. The source file `ReceiverObfuscator.java` includes its launcher template; it has no dependency on a separate template file. To compile it directly:

```sh
javac --release 11 -cp 'lib/asm.jar:lib/asm-tree.jar:lib/asm-commons.jar' ReceiverObfuscator.java
java -cp '.:lib/asm.jar:lib/asm-tree.jar:lib/asm-commons.jar' ReceiverObfuscator input/Receiver.java output/Receiver.java
```

Input and output files must both be named `Receiver.java` in different locations. The tool refuses to overwrite the input. `output/payload/` contains transformed class files for inspection/coverage; the generated Java source embeds them and does **not** need that directory at runtime. Keep **all** classes emitted when compiling the generated source, including its nested loader and reflection helper classes.

Use `--reflection-levels N` for 1–16 dispatch levels; default **1**. Additional levels add masked reflective hops before actual method/constructor/field dispatch and preserve the original exception object through each wrapper. This is an optional experiment, not a claim of proportional resistance to recovery. Decoder/class-loader bootstrap operations remain necessary. Tests exercise three levels with protection both off and on.

For reproducible output use `--seed 42`. Without `--seed`, a random seed is selected for each run. Build scripts use a fixed seed so artifacts can be compared.

The original input requires **Linux**, POSIX/Unix file attributes, writable **tmpfs** storage configured in `profile.json`, and the EC/RSA/AES algorithms supplied by standard OpenJDK distributions. Those requirements remain. Java 11 class files can run on later compatible JVMs; this is not a promise that every JVM distribution supplies every required module/provider. The original protocol's `01-java21` string is deliberately preserved for interoperability even though the code targets Java 11.

## Balanced protection

The protected and obfuscated profiles keep generic JSON parsing/serialization, encoding, filename validation and application SHA-256 helpers as direct standard-library operations. Their validation and data flow are unchanged; no logging or exports are added. Class/member renaming and constant masking remain in place. Signing, encryption, key wrapping, session flow, storage and all tamper checks stay reflective. Use `--all-reflective` only for the slower experimental baseline.

## What is transformed

* The input is compiled to Java 11 bytecode, then transformed before embedding. This is not a launcher around the unchanged original.
* Sensitive method calls and ordinary allocations, including Receiver's own calls, use generated bridges and reflective lookup (`Class.forName`, `getMethod`/`getDeclaredMethod`, `invoke`, and reflective construction).
* External field accesses in protected methods use reflective field lookup. Application fields retain their JVM semantics, including final initialization.
* String literals, reflection class/member names, and sensitive string-concatenation recipes are replaced with integer masks. This adapts the supplied shift/noise idea to **UTF-16 code units**, preserving Unicode without platform charset assumptions.
* Original string concatenation bootstraps are lowered to masked recipes; original lambda bootstraps remain JVM machinery.
* Transformed payloads are compressed, XOR masked, and Base64 encoded in the generated source. Large payloads are split to respect JVM constant-size limits.
* Generated source has no imports or fully qualified library type references. Its small bootstrap uses implicit `java.lang` types and reflection; sensitive call targets are reconstructed at runtime; direct utilities retain ordinary library references in bytecode. Encoded payload fragments remain string literals, but contain no readable application text.

**Literal reflection for every Java operation is impossible.** Assignments, arithmetic, branches, arrays, monitors, type checks, and mandatory superclass initialization remain JVM operations. The loader, primitive boxing/unboxing, string decoder, reflection bootstrap, and lambda machinery necessarily retain direct operations. Class names, descriptors, and member metadata also remain recoverable from the decoded class files. This does not remove the JVM type system or make obfuscation irreversible.

This tool is tailored to the supplied Receiver, not a general Java obfuscator. It rejects unsupported constructor/super-call shapes rather than silently pretending to transform them. Reflection increases code size and execution overhead. Tests demonstrate exercised behavior, not a universal equivalence proof.

## Optional tamper protection

Enabled by default. Disable explicitly with `--no-tamper-protection`. Explicit enable remains available:

```sh
java -jar dist/ReceiverObfuscator.jar input/Receiver.java output/Receiver.java --tamper-protection
```

This adds:

* SHA-256 integrity checks of every unpacked payload class before definition.
* Checks at `main` and a random selection of original method entries. `--seed` also makes point selection reproducible.
* Reflective inspection of JVM launch arguments through `RuntimeMXBean.getInputArguments()`, rejecting **every reported JVM option**, including memory flags, `-D` properties, debug options, and agents. Classpath selection and application arguments are not reported by this API.

Any reported JVM option raises `SecurityException`; an unavailable protection API also fails closed. Ordinary receiver behavior is retained when these options are absent. The explicit unprotected variant accepts diagnostic options.

These checks are deterrents. A modified launcher can replace the embedded digest or remove a check. JVM argument inspection does not detect every debugger, runtime attachment, native tracing, or patched VM. **strace/ptrace and OS tracing detection are not implemented**, as deferred in the request. Strict protected runs reject coverage agents and are tested without JVM options. Coverage is measured for the original and default unprotected transformation. Rejecting all options also rejects `-XX:+DisableAttachMechanism`; the generated program does not promise to prevent later attachment. Same-process instrumentation cannot be reliably blocked by Java-level reflection checks.

## Tests and coverage

```sh
./test.sh
```

Tests run the same suite against:

1. The untouched uploaded source.
2. The transformed implementation with protection disabled.
3. The transformed implementation with protection enabled and no reported JVM options.
4. A three-level reflection version, with protection disabled and enabled.

JUnit loads the actual embedded implementation through its loader; it does not accidentally exercise the original from another classpath. CLI checks execute the generated launcher's `main` in fresh JVMs. Independent sender fixtures create and verify encrypted messages using the original implementation, covering interoperability across the transformation boundary.

Coverage includes JSON validation, Unicode, filenames, encoding, authenticated encryption and tampering, block streams, file ownership, request/reply/replay/resume/end, invitation identity signatures, pairing proof, HTTP download/accept, terminal echo restoration through a real PTY, scheduled listener shutdown, and cleanup. Cryptographic results and dynamic IDs are compared semantically; randomized ciphertext is not expected to be byte-identical.

The CLI tests create short-lived fixtures under `build/` and ephemeral private storage under `/dev/shm`, required by the original tmpfs check. They bind the original fixed HTTP port 3000 serially. Run them on Linux with that port available. They remove only their own fixture directories. The original source is never edited to make tests pass.

`ReceiverProbe` uses a SecurityManager **only in a Java 11 test process** to intercept `System.exit` and let JaCoCo observe the original main method's finally block. This is not application behavior or a runtime dependency; that probe requires JDK 11 (later JDKs may disable SecurityManager). The ordinary unit suite is also tested on Java 21.

Reports:

* `TEST_RESULTS.json`: measured coverage and check counts.
* `build/coverage-original/index.html`: original line and branch coverage.
* `build/coverage-obfuscated/index.html`: transformed application coverage, excluding bootstrap/helper classes and synthetic bridges.
* Protected and additional layered builds have behavioral pass/fail results; no protected coverage report is claimed, since strict protection rejects the coverage agent.
* `build/*-tests.txt`, `build/*-cli.json`, and `build/protection-results.json`: test evidence.
* `build/bytecode-audit.txt`: verifies class-file version 55 (Java 11), no plaintext application `LDC` string literals, and no remaining original direct API calls. Boxing/unboxing, mandatory super constructors, and bootstrap machinery are explicitly allowed.

The embedded loader needs JaCoCo `inclnolocationclasses=true`; the test scripts set this explicitly and assert that all 66 application methods are measured, preventing a misleading empty coverage report.

Coverage percentage is not equivalent to exhaustive validation. In particular, branch coverage is reported separately; untested failure combinations must not be described as full coverage.

## Performance

`PERFORMANCE.md` and `PERFORMANCE.json` contain measurements of the original, default, protected, and three-level versions: fresh-JVM startup, runtime size, warmed operation time, and thread allocation. Reproduce after `./test.sh` using:

```sh
bash scripts/qa.sh benchmark --java "$JAVA_HOME/bin/java" --javac "$JAVA_HOME/bin/javac"
```

## Dependencies

Pinned local copies are included: ASM/ASM Tree/ASM Commons 9.8, JUnit Platform Console Standalone 1.12.2, and JaCoCo Agent/CLI 0.8.13. `DEPENDENCIES.sha256` records their hashes. ASM is used by the build tool; JUnit and JaCoCo are used only for testing. Their upstream licenses apply.

## Quilldrop integration

From the project root, run `bash scripts/build.sh --assets` with a full JDK. This verifies the ASM dependencies, builds the runtime under `protocol/receivers/01-java21/` and checks the generated JAR against its provenance manifest. The original lives under `receiver-java/original/`.

The generator emits a private `mapping.properties` beside build outputs for tests and debugging. It is not added to the runtime setup bundle. Original source and tooling are included in the developer source archive requested here; deploy only the generated runtime setup to end users.

## Direct compiled-JAR tests

Run `./direct-test.sh` with a full JDK in JAVA_HOME. Set DIRECT_JAVA_BIN to another Java executable to test that runtime. It runs original, unprotected and protected implementations through `java -jar` with the same protocol fixture. Source launching is incompatible with the strict zero-option policy because the launcher adds a VM option automatically.

Original fields/classes and private helper methods have opaque names. Local-variable and parameter debug names are stripped from embedded payloads. Generated loader/helper identifiers are opaque; Receiver.main and required overrides remain callable. Private build mappings let the same tests address renamed members.

Generated intermediate source uses Unicode escapes for executable source tokens, while keeping already-masked payload literals compact. `--no-unicode-source` emits the opaque identifiers in ordinary Java syntax for review. Compilation normalizes these escapes; this formatting adds no runtime protection to the JAR.

The historical .64 runtime was Receiver.jar, launched using `java -jar Receiver.jar`. This preserves the zero-option policy: source launching would automatically add --add-modules=ALL-DEFAULT and is intentionally unsupported in protected mode. Original source remains under original/Receiver.java for developer review and baseline tests.

## Integrated receiver profiles

From the project root:

```bash
bash scripts/build.sh --assets --receiver protected
bash scripts/build.sh --assets --receiver unprotected
bash scripts/build.sh --assets --receiver obfuscated
```

`protected` is the default: balanced obfuscation plus tamper checks. `unprotected` compiles the preserved original implementation, with only the generated copy’s runtime filename adapted to Receiver.jar. `obfuscated` leaves optional tamper checks off. All profiles preserve the same encryption, signature, file and protocol checks. These profiles build comparison artifacts. All new desktop and API sessions load original/Receiver.java directly. Use bash tests/receiver-matrix.sh on Linux for the compiled comparisons.

The Java tool, Java package builder, Bash scripts, and Rust QA helpers introduce no additional source programming language.

<!-- Copyright (c) 2026 Software Security Consultants, LLC. | SPDX-License-Identifier: MIT -->
