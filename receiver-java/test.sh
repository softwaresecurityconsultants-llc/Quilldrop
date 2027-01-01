#!/usr/bin/env bash
# Copyright (c) 2026 Software Security Consultants, LLC.
# SPDX-License-Identifier: MIT
set -euo pipefail
cd -- "$(dirname -- "$0")"
(cd ..; . scripts/bootstrap.sh; qd_dependencies test)
unit_only=0
if [ "${1:-}" = --unit-only ]; then unit_only=1; fi
JAVA_BIN="${JAVA_HOME:+$JAVA_HOME/bin/}java"
JAVAC_BIN="${JAVA_HOME:+$JAVA_HOME/bin/}javac"
rm -f build/obfuscated/Receiver*.class build/protected/Receiver*.class build/layered/Receiver*.class build/layered-protected/Receiver*.class
./build.sh
mkdir -p build/original build/tests build/fixtures build/probes build/generated build/protected-source
cp dist/plain/Receiver.java build/generated/Receiver.java
cp dist/protected/Receiver.java build/protected-source/Receiver.java
"$JAVAC_BIN" --release 11 -g -d build/original original/Receiver.java
"$JAVAC_BIN" --release 11 -g -d build/obfuscated build/generated/Receiver.java
"$JAVAC_BIN" --release 11 -g -d build/protected build/protected-source/Receiver.java
"$JAVAC_BIN" --release 11 -g -cp lib/junit.jar -d build/tests tests/ReceiverTest.java
"$JAVAC_BIN" --release 11 -g -cp build/original -d build/fixtures tests/ReceiverFixture.java
"$JAVAC_BIN" --release 11 -g -d build/probes tests/ReceiverProbe.java
"$JAVAC_BIN" --release 11 -cp lib/asm.jar:lib/asm-tree.jar:lib/asm-commons.jar -d build/tests tests/BytecodeAudit.java
"$JAVA_BIN" -jar dist/ReceiverObfuscator.jar original/Receiver.java build/layered-source/Receiver.java --reflection-levels 3 --no-tamper-protection --seed 42
"$JAVA_BIN" -jar dist/ReceiverObfuscator.jar original/Receiver.java build/layered-protected-source/Receiver.java --reflection-levels 3 --tamper-protection --seed 42
"$JAVAC_BIN" --release 11 -g -d build/layered build/layered-source/Receiver.java
"$JAVAC_BIN" --release 11 -g -d build/layered-protected build/layered-protected-source/Receiver.java
rm -f build/*.exec
for variant in original obfuscated protected layered layered-protected; do
    case "$variant" in
        original) unset RECEIVER_MAPPING ;;
        obfuscated) export RECEIVER_MAPPING="$PWD/dist/plain/mapping.properties" ;;
        protected) export RECEIVER_MAPPING="$PWD/dist/protected/mapping.properties" ;;
        layered) export RECEIVER_MAPPING="$PWD/build/layered-source/mapping.properties" ;;
        layered-protected) export RECEIVER_MAPPING="$PWD/build/layered-protected-source/mapping.properties" ;;
    esac
    if [ "$variant" = protected ] || [ "$variant" = layered ] || [ "$variant" = layered-protected ]; then
        "$JAVA_BIN" -jar lib/junit.jar execute --class-path "build/$variant:build/tests" --select-class ReceiverTest --details summary > "build/$variant-tests.txt" 2>&1
        if [ "$unit_only" = 0 ]; then
            bash scripts/qa.sh cli --java "$(command -v "$JAVA_BIN")" --classes "build/$variant" --label "$variant" --no-agent > "build/$variant-cli.txt"
        fi
        if [ "$unit_only" = 0 ]; then
            bash scripts/qa.sh probes --java "$(command -v "$JAVA_BIN")" --classes "build/$variant" --label "$variant" --no-agent > "build/$variant-probes.txt"
        fi
    else
        "$JAVA_BIN" "-javaagent:lib/jacoco-agent.jar=destfile=build/$variant.exec,append=false,inclnolocationclasses=true,includes=Receiver*" -jar lib/junit.jar execute --class-path "build/$variant:build/tests" --select-class ReceiverTest --details summary > "build/$variant-tests.txt" 2>&1
        if [ "$unit_only" = 0 ]; then
            bash scripts/qa.sh cli --java "$(command -v "$JAVA_BIN")" --classes "build/$variant" --label "$variant" > "build/$variant-cli.txt"
        fi
        if [ "$unit_only" = 0 ]; then
            bash scripts/qa.sh probes --java "$(command -v "$JAVA_BIN")" --classes "build/$variant" --label "$variant" > "build/$variant-probes.txt"
        fi
    fi
    tail -14 "build/$variant-tests.txt"
done
if [ "$unit_only" = 1 ]; then exit 0; fi
bash scripts/qa.sh protection --java "$(command -v "$JAVA_BIN")" --javac "$(command -v "$JAVAC_BIN")" > build/protection-tests.txt
"$JAVA_BIN" -cp build/tests:lib/asm.jar:lib/asm-tree.jar:lib/asm-commons.jar BytecodeAudit dist/plain/payload dist/plain/mapping.properties > build/bytecode-audit.txt
for variant in original obfuscated; do
    if [[ "$variant" == original ]]; then
        classfiles=build/original
    elif [[ "$variant" == obfuscated ]]; then
        classfiles=dist/plain/payload
    else
        classfiles=dist/protected/payload
    fi
    "$JAVA_BIN" -jar lib/jacoco-cli.jar report "build/$variant.exec" "build/$variant-cli.exec" "build/$variant-probes.exec" --classfiles "$classfiles" --sourcefiles original --html "build/coverage-$variant" --xml "build/coverage-$variant.xml" > "build/coverage-$variant.log"
done
bash scripts/qa.sh report
