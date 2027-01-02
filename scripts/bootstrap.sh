#!/bin/bash
# Copyright (c) 2026 Software Security Consultants, LLC.
# SPDX-License-Identifier: MIT
# Source this from the repository root or invoke it directly.
qd_java(){
  local platform runtime compiler major
  platform=$(uname -s)
  if [[ $platform == Darwin && -z ${JAVA_HOME:-} ]]; then
    if command -v brew >/dev/null && [[ -x "$(brew --prefix)/opt/openjdk@21/bin/javac" ]]; then
      export JAVA_HOME="$(brew --prefix)/opt/openjdk@21/libexec/openjdk.jdk/Contents/Home"
    elif [[ -x /usr/libexec/java_home ]]; then
      JAVA_HOME=$(/usr/libexec/java_home -v 11+ 2>/dev/null || true)
      export JAVA_HOME
    fi
  fi
  if [[ -n ${JAVA_HOME:-} ]]; then
    if [[ ! -x "$JAVA_HOME/bin/java" ]]; then
      echo "Missing $JAVA_HOME/bin/java. Correct or unset JAVA_HOME." >&2
      qd_java_help; return 1
    fi
    if [[ ${PATH%%:*} != "$JAVA_HOME/bin" ]]; then export PATH="$JAVA_HOME/bin:$PATH"; fi
  fi
  if ! runtime=$(java -version 2>&1); then
    echo "No working java found on PATH." >&2
    qd_java_help; return 1
  fi
  echo "Java: ${runtime%%$'\n'*} ($(command -v java))" >&2
  if [[ -n ${JAVA_HOME:-} && ! -x $JAVA_HOME/bin/javac ]] || ! compiler=$(javac -version 2>&1); then
    echo "No working javac found. Check JAVA_HOME and PATH." >&2
    qd_java_help; return 1
  fi
  echo "Compiler: $compiler ($(command -v javac))" >&2
  major=$(printf '%s\n' "$runtime" | awk -F'"' '/version "/ {print $2+0;exit}')
  if [[ ! $major =~ ^[0-9]+$ || $major -lt 11 ]] ||
     ! printf '%s\n' "$compiler" | awk -v n="$major" '$1=="javac"{ok=int($2)==n} END{exit !ok}' ||
     ! java --list-modules 2>/dev/null | grep '^jdk.compiler@' >/dev/null; then
    echo "Use java and javac from the same JDK with jdk.compiler." >&2
    qd_java_help; return 1
  fi
}
qd_java_help(){
  echo "A full JDK 11 or newer is required. Java 11 is the source target. JDK 21 is recommended." >&2
  if [[ $(uname -s) == Darwin ]]; then
    echo 'With Homebrew run brew install openjdk@21, then unset JAVA_HOME and retry.' >&2
  else
    echo 'On Debian or Ubuntu install default-jdk, or set JAVA_HOME to a full JDK.' >&2
  fi
}
qd_build_check(){
  local tool sdk
  qd_java || return 1
  for tool in curl awk grep sed mktemp; do
    command -v "$tool" >/dev/null || { echo "Missing build tool: $tool" >&2; return 1; }
  done
  if ! command -v sha256sum >/dev/null && ! command -v shasum >/dev/null; then
    echo "Install shasum or sha256sum for download verification." >&2; return 1
  fi
  if [[ $(uname -s) == Darwin ]]; then
    xcrun --sdk macosx --find clang && sdk=$(xcrun --sdk macosx --show-sdk-path) || {
      echo 'Run xcode-select --install and finish the installation before retrying.' >&2; return 1; }
    [[ -d "$sdk/System/Library/Frameworks/WebKit.framework" ]] || {
      echo "Missing WebKit in $sdk. Check the selected Apple SDK with xcode-select -p." >&2; return 1; }
    if [[ ! -x ${QD_CHROME:-} && ! -x "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" &&
          ! -x "$HOME/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" ]]; then
      echo 'Automatic mode and browser tests need Chrome. Set QD_CHROME for a custom path.' >&2
    fi
  fi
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
qd_start_help(){
  printf '%s\n' \
    'For help installing missing prerequisites, run this from the Quilldrop folder' \
    '  bash scripts/start.sh --install-deps' \
    'After resolving the checks above, restart Quilldrop with' \
    '  bash scripts/start.sh' >&2
}
qd_prepare(){
  qd_offline
  qd_build_check || { qd_start_help; return 1; }
  java -Djava.awt.headless=true scripts/DesktopAssets.java
}
if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
  set -euo pipefail
  cd "$(dirname "$0")/.."
  qd_prepare "${1:-build}"
fi
