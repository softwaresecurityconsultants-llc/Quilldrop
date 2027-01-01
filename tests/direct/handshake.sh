#!/bin/bash
# Copyright (c) 2026 Software Security Consultants, LLC.
# SPDX-License-Identifier: MIT
# Linux local fixture only. No model API, login, production keys, or external service.
set -euo pipefail
cd "$(dirname "$0")/../.."
runs=${1:-3}
case "$runs" in 1|2|3|4|5);;*) echo 'Usage: tests/direct/handshake.sh [1..5]' >&2;exit 2;;esac
mkdir -p receiver-java/build
for profile in unprotected obfuscated protected;do
 bash tests/direct/run.sh local --runs "$runs" --receiver "$profile" >"receiver-java/build/handshake-$profile.txt" 2>&1
 cat "receiver-java/build/handshake-$profile.txt"
done
bash receiver-java/scripts/qa.sh handshakes
