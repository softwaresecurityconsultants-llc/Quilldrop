#!/usr/bin/env bash
# Copyright (c) 2026 Software Security Consultants, LLC.
# SPDX-License-Identifier: MIT
set -euo pipefail
cd -- "$(dirname -- "$0")"
(cd ..; . scripts/bootstrap.sh; qd_dependencies build)
if [[ $(uname -s) == Linux ]];then
 . ../scripts/certify_linux.sh
 linux_packages install jdk
fi
JAVA_BIN="${JAVA_HOME:+$JAVA_HOME/bin/}java"
JAVAC_BIN="${JAVA_HOME:+$JAVA_HOME/bin/}javac"
if ! command -v "$JAVAC_BIN" >/dev/null; then
    echo 'A full JDK 11 or newer is required. Set JAVA_HOME to its directory.' >&2
    exit 1
fi
mkdir -p build/tool dist/plain dist/protected
rm -f dist/plain/classes/Receiver*.class dist/protected/classes/Receiver*.class

"$JAVAC_BIN" --release 11 -cp lib/asm.jar:lib/asm-tree.jar:lib/asm-commons.jar -d build/tool ReceiverObfuscator.java Obfuscation.java PackageTool.java
"$JAVA_BIN" -cp build/tool PackageTool .
"$JAVA_BIN" -jar dist/ReceiverObfuscator.jar original/Receiver.java dist/plain/Receiver.java --no-tamper-protection --seed 42
"$JAVA_BIN" -jar dist/ReceiverObfuscator.jar original/Receiver.java dist/protected/Receiver.java --tamper-protection --seed 42
"$JAVAC_BIN" --release 11 -d dist/plain/classes dist/plain/Receiver.java
"$JAVAC_BIN" --release 11 -d dist/protected/classes dist/protected/Receiver.java
printf 'Built dist/ReceiverObfuscator.jar and both generated Receiver variants.\n'
