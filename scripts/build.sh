#!/bin/bash
# Copyright (c) 2026 Software Security Consultants, LLC.
# SPDX-License-Identifier: MIT
# Bash 3.2 front end. Rust handles asset validation and generation.
set -euo pipefail
cd "$(dirname "$0")/.."
. scripts/bootstrap.sh
qd_offline
build=--debug
while [ "$#" -gt 0 ];do
 case "$1" in
  test|--debug|--release|--assets) build=$1;shift ;;
  *) echo 'Usage: scripts/build.sh [test|--debug|--release|--assets]' >&2;exit 2 ;;
 esac
done
if [[ $(uname -s) == Linux ]]; then
 . scripts/certify_linux.sh
 case "$build" in
  --assets) linux_packages install rust jdk ;;
  test) linux_packages install rust browser jdk ;;
  *)
   mode=check
   if [[ ${QD_INSTALL_DEPS:-0} == 1 || ${GITHUB_ACTIONS:-} == true ]]; then mode=install; fi
   if [[ $mode == check ]]; then
    linux_packages check rust desktop runtime browser jdk || { qd_java || true; qd_start_help; exit 1; }
   else
    linux_packages install rust desktop runtime browser jdk || { qd_start_help; exit 1; }
   fi ;;
 esac
fi
qd_prepare build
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
