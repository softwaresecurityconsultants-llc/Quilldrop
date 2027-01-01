// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
/** Java 11 compatible command-line entry point used by obfuscate.sh. */
public final class Obfuscation {
    private Obfuscation() {}

    public static void main(String[] args) throws Exception {
        ReceiverObfuscator.main(args);
    }
}
