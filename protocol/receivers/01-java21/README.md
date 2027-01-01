# Codex Cloud receiver and trust

Quilldrop uses the original Java receiver source. The remote Linux workspace needs a Java 11+ runtime, a real CODEX_THREAD_ID, a private authenticated preview on port 3000, persistent terminal input, uploads, downloads and writable tmpfs. No standalone javac, Node bridge or third-party JAR is required. The optional single paste uses the RFC 1924 Base85 alphabet. See the [phase contract](../../ai/api/codex/README.md) and [manual pairing](../../../docs/Browser-Verification.md).

After verification, run java Receiver.java check in the verified directory. Require QD_READY_1 and all additional workspace checks before starting the bridge per README.txt. The JDK HTTP server closes after a signed acknowledgment or ten minutes. The receiver continues in the same JVM until a verified end, terminal closure or process termination.


The signed setup carries receiver-java/original/Receiver.java unchanged. Review the source before execution. A Java runtime with jdk.compiler is required. Compiled JAR profiles remain available for local comparisons only.

<!-- Copyright (c) 2026 Software Security Consultants, LLC. | SPDX-License-Identifier: MIT -->
