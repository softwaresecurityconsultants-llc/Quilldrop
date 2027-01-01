#!/bin/bash
# Copyright (c) 2026 Software Security Consultants, LLC.
# SPDX-License-Identifier: MIT
# Source this from the repository root or invoke it directly.
qd_java(){
  if [[ $(uname -s) == Darwin && -z ${JAVA_HOME:-} ]]; then
    if command -v brew >/dev/null && [[ -x "$(brew --prefix)/opt/openjdk@21/bin/javac" ]]; then
      export JAVA_HOME="$(brew --prefix)/opt/openjdk@21/libexec/openjdk.jdk/Contents/Home"
    else
      JAVA_HOME=$(/usr/libexec/java_home -v 11+ 2>/dev/null || true)
      export JAVA_HOME
    fi
  fi
  if [[ -n ${JAVA_HOME:-} ]]; then export PATH="$JAVA_HOME/bin:$PATH"; fi
  javac -version 2>&1 | awk '/^javac /{ok=$2+0>=11} END{exit !ok}' || {
    echo "Install a full JDK 11+ (on Mac: brew install openjdk@21), then retry." >&2; return 1; }
}
qd_digest(){
  if command -v sha256sum >/dev/null; then sha256sum "$1"; else shasum -a 256 "$1"; fi | awk '{print $1}'
}
qd_fetch(){
  local path=$1 expected=$2 url=$3 cache tmp
  cache="${QD_CACHE:-$HOME/.quilldrop/build-tools/downloads}/$expected"
  [[ $expected =~ ^[0-9a-f]{64}$ && ! -L "$path" && ! -L "$cache" ]] || return 1
  if [[ -e "$path" ]]; then
    [[ -f "$path" && $(qd_digest "$path") == "$expected" ]] || {
      echo "Checksum mismatch: $path" >&2; return 1; }
    return 0
  fi
  mkdir -p "$(dirname "$cache")" "$(dirname "$path")"
  if [[ ! -e "$cache" ]]; then
    [[ ${QD_OFFLINE:-0} != 1 ]] || { echo "Offline cache miss: $path" >&2; return 1; }
    tmp=$(mktemp "$cache.XXXXXXXX")
    echo "Fetching $path"
    if ! curl --proto '=https' --proto-redir '=https' -fsSL --retry 3 --max-time 150 "$url" -o "$tmp" ||
      [[ $(qd_digest "$tmp") != "$expected" ]]; then
      rm -f "$tmp"; echo "Download or checksum failed: $path" >&2; return 1
    fi
    mv "$tmp" "$cache"
  fi
  [[ -f "$cache" && $(qd_digest "$cache") == "$expected" ]] || {
    echo "Untrusted cache entry: $cache" >&2; return 1; }
  tmp=$(mktemp "$path.XXXXXXXX")
  cp "$cache" "$tmp"
  [[ $(qd_digest "$tmp") == "$expected" ]] || return 1
  mv "$tmp" "$path"
}
qd_dependencies(){
  local sha path name url
  while read -r sha path; do
    name=${path#lib/}; name=${name%.jar}
    case "$name" in
      asm|asm-commons|asm-tree) url="org/ow2/asm/$name/9.8/$name-9.8.jar" ;;
      *) [[ $1 == test ]] || continue
         case "$name" in
           junit) url=org/junit/platform/junit-platform-console-standalone/1.12.2/junit-platform-console-standalone-1.12.2.jar ;;
           jacoco-cli) url=org/jacoco/org.jacoco.cli/0.8.13/org.jacoco.cli-0.8.13-nodeps.jar ;;
           jacoco-agent) url=org/jacoco/org.jacoco.agent/0.8.13/org.jacoco.agent-0.8.13-runtime.jar ;;
           *) return 1 ;;
         esac ;;
    esac
    qd_fetch "receiver-java/$path" "$sha" "https://repo.maven.apache.org/maven2/$url" || return 1
  done < receiver-java/DEPENDENCIES.sha256
}
qd_offline(){
  if [[ ${QD_OFFLINE:-0} == 1 ]]; then
    export QD_NO_INSTALL=1 CARGO_NET_OFFLINE=true RUSTUP_AUTO_INSTALL=0
  fi
}
qd_prepare(){
  qd_offline
  qd_java
  qd_dependencies "${1:-build}"
  java -Djava.awt.headless=true scripts/DesktopAssets.java
}
if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
  set -euo pipefail
  cd "$(dirname "$0")/.."
  qd_prepare "${1:-build}"
fi
