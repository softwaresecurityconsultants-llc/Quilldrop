#!/bin/bash
# Copyright (c) 2026 Software Security Consultants, LLC.
# SPDX-License-Identifier: MIT
# Bash 3.2 compatible compiled-JAR regression: original, obfuscated, protected.
set -euo pipefail
cd "$(dirname "$0")"
JAVA_BIN="${JAVA_HOME:+$JAVA_HOME/bin/}java"
JAVAC_BIN="${JAVA_HOME:+$JAVA_HOME/bin/}javac"
DIRECT_JAVA_BIN=${DIRECT_JAVA_BIN:-$JAVA_BIN}
./build.sh
mkdir -p build/original build/fixtures
"$JAVAC_BIN" --release 11 -g -d build/original original/Receiver.java
"$JAVAC_BIN" --release 11 -g -cp build/original -d build/fixtures tests/ReceiverFixture.java
"$JAVAC_BIN" --release 11 -d build/cli-tool PackReceiver.java
"$JAVA_BIN" -cp build/cli-tool PackReceiver build/original build/original-runtime.jar
"$JAVA_BIN" -cp build/cli-tool PackReceiver dist/plain/classes build/obfuscated-runtime.jar
"$JAVA_BIN" -cp build/cli-tool PackReceiver dist/protected/classes build/protected-runtime.jar
bash scripts/qa.sh cli --java "$(command -v "$DIRECT_JAVA_BIN")" --classes build/original --label jar-original --jar build/original-runtime.jar --no-agent > build/jar-original-cli.txt
bash scripts/qa.sh cli --java "$(command -v "$DIRECT_JAVA_BIN")" --classes build/obfuscated --label jar-obfuscated --jar build/obfuscated-runtime.jar --no-agent > build/jar-obfuscated-cli.txt
bash scripts/qa.sh cli --java "$(command -v "$DIRECT_JAVA_BIN")" --classes build/protected --label jar-protected --jar build/protected-runtime.jar --no-agent > build/jar-protected-cli.txt
printf '%s\n' 'Direct compiled-JAR protocol checks passed for all three versions.'
