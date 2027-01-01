#!/bin/bash
# Copyright (c) 2026 Software Security Consultants, LLC.
# SPDX-License-Identifier: MIT
# Bash 3.0+; no associative arrays, mapfile, process substitution, or newer syntax.
# Usage: ./obfuscate.sh input/Receiver.java output/Receiver.java [--tamper-protection|--no-tamper-protection] [--seed N] [--reflection-levels N]
set -eu

if [ "$#" -lt 2 ]; then
    printf '%s\n' 'Usage: obfuscate.sh input/Receiver.java output/Receiver.java [--tamper-protection|--no-tamper-protection] [--seed N] [--reflection-levels N]' >&2
    exit 2
fi

script_dir=$(CDPATH= cd "$(dirname "$0")" && pwd -P)
if [ "$(uname -s)" = Linux ];then
 . "$script_dir/../scripts/certify_linux.sh"
 linux_packages install jdk
fi
if [ -n "${JAVA_HOME:-}" ]; then
    java_bin="$JAVA_HOME/bin/java"
    javac_bin="$JAVA_HOME/bin/javac"
else
    java_bin=java
    javac_bin=javac
fi

if ! command -v "$javac_bin" >/dev/null 2>&1; then
    printf '%s\n' 'A full JDK 11 or newer is required. Set JAVA_HOME to its directory.' >&2
    exit 1
fi
if ! command -v "$java_bin" >/dev/null 2>&1; then
    printf '%s\n' 'Java was not found. Check JAVA_HOME or PATH.' >&2
    exit 1
fi

class_dir="$script_dir/build/cli-tool"
asm_cp="$script_dir/lib/asm.jar:$script_dir/lib/asm-tree.jar:$script_dir/lib/asm-commons.jar"
mkdir -p "$class_dir"

# Compile Obfuscation.java together with its implementation; all outputs target Java 11.
"$javac_bin" --release 11 -cp "$asm_cp" -d "$class_dir" \
    "$script_dir/ReceiverObfuscator.java" "$script_dir/Obfuscation.java"

# Retain the caller's working directory, so relative input/output paths retain their meaning.
exec "$java_bin" -cp "$class_dir:$asm_cp" Obfuscation "$@"
