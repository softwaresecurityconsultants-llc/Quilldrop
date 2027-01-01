#!/usr/bin/env bash
# Copyright (c) 2026 Software Security Consultants, LLC.
# SPDX-License-Identifier: MIT
# Linux source-mode compatibility and receiver round trip.
set -euo pipefail
cd "$(dirname "$0")/.."
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
if (( $# == 0 )); then set -- "${JAVA_HOME:-.}"; fi
for home in "$@"; do
  (
    if [[ $home == . ]]; then
      home=$(dirname "$(dirname "$(readlink -f "$(command -v java)")")")
    fi
    [[ -x "$home/bin/java" ]] || { echo "Set JAVA_HOME to a JDK with java and jdk.compiler." >&2; exit 1; }
    export JAVA_HOME="$home" PATH="$home/bin:$PATH"
    export CODEX_THREAD_ID="$(cat /proc/sys/kernel/random/uuid)"
    java -version
    (cd protocol/receivers/01-java21 && test "$(java ../../../receiver-java/original/Receiver.java check)" = QD_READY_1)
    "$QD_TEST" integration
  )
done
