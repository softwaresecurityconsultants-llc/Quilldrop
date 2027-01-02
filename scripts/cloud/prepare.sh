#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Use in a trusted Linux environment before pairing. Check only by default.
set -euo pipefail
if (( $# > 1 )) || [[ $# == 1 && ${1:-} != --check && ${1:-} != --install ]]; then
  echo 'Usage: bash prepare.sh [--check|--install]' >&2
  exit 2
fi
umask 077
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
cat > "$dir/Probe.java" <<'JAVA'
class Probe {
    public static void main(String[] args) {
        if (Runtime.version().feature() < 11 ||
            javax.tools.ToolProvider.getSystemJavaCompiler() == null) System.exit(1);
        System.out.println("source-ok");
    }
}
JAVA
java_ok() {
  local result
  result=$(java "$dir/Probe.java" 2>/dev/null) && [[ $result == source-ok ]]
}
missing=()
java_ok || missing+=(default-jdk-headless)
command -v unzip >/dev/null || missing+=(unzip)
if (( ${#missing[@]} )); then
  if [[ ${1:-} != --install ]] || ! command -v apt-get >/dev/null; then
    echo "Require Java 11+ with source-file support and unzip. Check ${missing[*]}." >&2
    exit 1
  fi
  prefix=()
  if (( EUID != 0 )); then prefix=(sudo -n); fi
  "${prefix[@]}" apt-get update
  "${prefix[@]}" apt-get install -y --no-install-recommends "${missing[@]}"
  hash -r
  java_ok || { echo 'Select a Java 11+ JDK on PATH and retry.' >&2; exit 1; }
  command -v unzip >/dev/null || { echo 'unzip missing from PATH' >&2; exit 1; }
fi
echo 'Quilldrop dependencies available'
