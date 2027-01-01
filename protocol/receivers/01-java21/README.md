# Codex Cloud receiver and trust

Quilldrop uses one compiled Java receiver. The remote Linux workspace needs a Java 11+ runtime, a real CODEX_THREAD_ID, a private authenticated preview on port 3000, persistent terminal input, uploads, downloads and writable tmpfs. No standalone javac, Node bridge or third-party JAR is required. The optional single paste uses the RFC 1924 Base85 alphabet. See the [phase contract](../../ai/api/codex/README.md) and [manual pairing](../../../docs/Browser-Verification.md).

After verification, run java -jar Receiver.jar check in the verified directory. Require QD_READY_1 and all additional workspace checks before starting the bridge per README.txt. The JDK HTTP server closes after a signed acknowledgment or ten minutes. The receiver continues in the same JVM until a verified end, terminal closure or process termination.


The shipped Receiver.jar is generated and intentionally obfuscated. It embeds its Java 11 payload and needs no external runtime JARs. Developer source, tests, and build tooling are in receiver-java/. The standard release uses one reflection level and enables optional tamper protection.

<!-- Copyright (c) 2026 Software Security Consultants, LLC. | SPDX-License-Identifier: MIT -->
