#!/bin/bash
# Copyright (c) 2026 Software Security Consultants, LLC.
# SPDX-License-Identifier: MIT
set -eu
cd "$(dirname "$0")/../.."
umask 077
. scripts/rust.sh
rust_deps
publisher_keys(){
 cargo run --locked --quiet --manifest-path crates/publisher/Cargo.toml -- --keys "$@"
}
case ${1:-} in
 public|recovery|restore) publisher_keys "$@"; exit ;;
 init)
  if [[ ${3:-} == --recovery ]]; then
   [[ $# == 3 && $2 == 1 ]] || { echo 'Use bash packaging/macos/sign.sh init 1 --recovery' >&2; exit 2; }
   publisher_keys create
   set -- init 1
  fi ;;
 --help|-h) echo 'Use init 1 [--recovery], public [--copy], recovery [--copy], restore [FILE], sign REVISION or verify'; exit ;;
esac
for arg in "$@"; do
 [[ "$arg" != --recovery ]] || { echo 'Use bash packaging/macos/sign.sh init 1 --recovery' >&2; exit 2; }
done
while ! cargo run --locked --quiet -p quilldrop-publish -- --metadata "$@"; do
  [[ -t 0 ]] || exit 1
  read -r -p "Check the error and unlock the original key store if needed. Retry [y/N]? " answer
  [[ "$answer" == y || "$answer" == Y ]] || exit 1
done
if [[ $1 == init ]]; then bash scripts/build.sh --assets; fi
