# JVM validation

Runtime and real protocol integration: Zulu OpenJDK 11.0.28 and OpenJDK 21.0.13, Linux x86_64. All generated classes target class-file version 55 (Java 11).

Runtime invocation is `java -jar Receiver.jar`. No named module or third-party runtime dependency is introduced. The JDK-provided java.base, java.management and jdk.httpserver modules are required for the protected receiver. The Java 11 test-only exit probe uses SecurityManager; production does not.

<!-- Copyright (c) 2026 Software Security Consultants, LLC. | SPDX-License-Identifier: MIT -->
