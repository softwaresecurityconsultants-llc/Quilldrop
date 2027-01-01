#!/bin/bash
# SPDX-License-Identifier: MIT
set -euo pipefail
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
sed -n '/^const sec1Example=/,/^}`;/p' web/engine/packages.js |
 sed '1s/^const sec1Example=`//;$s/`;$//' > "$tmp/decode"
(cd "$tmp"; sed '/^ *\/\/ DECODER$/r decode') < tests/SetupVerifier.java.in > "$tmp/SetupVerifier.java"
"${JAVA_HOME:+$JAVA_HOME/bin/}java" --source 11 "$tmp/SetupVerifier.java"
