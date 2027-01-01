#!/bin/bash
# Copyright (c) 2026 Software Security Consultants, LLC.
# SPDX-License-Identifier: MIT
# Bash 3.2 front end. Rust handles asset validation and generation.
set -euo pipefail
cd "$(dirname "$0")/.."
. scripts/bootstrap.sh
qd_offline
build=--debug
receiver=protected
while [ "$#" -gt 0 ];do
 case "$1" in
  test|--debug|--release|--assets) build=$1;shift ;;
  --receiver) receiver=${2:-};shift 2 ;;
  *) echo 'Usage: scripts/build.sh [test|--debug|--release|--assets] [--receiver protected|obfuscated|unprotected]' >&2;exit 2 ;;
 esac
done
if [[ $(uname -s) == Linux ]]; then
 . scripts/certify_linux.sh
 case "$build" in
  --assets) linux_packages install rust jdk ;;
  test) linux_packages install rust browser jdk ;;
  *) linux_packages install rust desktop runtime browser jdk ;;
 esac
fi
qd_prepare build
export QD_RECEIVER_PROFILE="$receiver"
bash scripts/obfuscate-receiver.sh --if-available --profile "$receiver"
. scripts/rust.sh
rust_deps
cargo run --locked --quiet -p quilldrop-publish --bin qd-assets
if [[ $build == test ]]; then
 cargo build --locked -p quilldrop-publish --bin qd-test --bin qd-cli-check --features direct-tests
 mkdir -p dist
 for tool in qd-test qd-cli-check;do
  cp "${CARGO_TARGET_DIR:-target}/debug/$tool" "dist/$tool"
 done
 {
  while IFS= read -r line; do
   case "$line" in
    'const chrome='*)
     if [[ -s docs/video/automatic.mp4 && -s docs/video/cli.mp4 ]]; then
       printf "const chrome='data:video/mp4;base64,"
       base64 <docs/video/automatic.mp4 | tr -d '\n'
       printf "',cli='data:video/mp4;base64,"
       base64 <docs/video/cli.mp4 | tr -d '\n'
       printf "';\n"
     else
       echo "const chrome='',cli='';"
     fi ;;
    *) printf '%s\n' "$line" ;;
   esac
  done <tests/fixtures/qa/Connection.html
 } >dist/Connection.html
 echo 'Built dist/qd-test and dist/qd-cli-check. Open dist/Connection.html for the four-tab preview.'
 exit 0
fi
case "$build" in --assets) exit 0;;--release) cargo build --locked --release -p quilldrop;;--debug) cargo build --locked -p quilldrop;;esac
