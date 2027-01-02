#!/bin/bash
# Copyright (c) 2026 Software Security Consultants, LLC.
# SPDX-License-Identifier: MIT
set -euo pipefail
cd "$(dirname "$0")/.."
case "${1:-}" in
  --check)
    . scripts/bootstrap.sh
    status=0
    qd_build_check || status=1
    if [[ $(uname -s) == Linux ]]; then
      . scripts/certify_linux.sh
      linux_packages check rust desktop runtime browser jdk
    fi
    [[ $status == 0 ]] || exit 1
    echo "Local prerequisites found. The build selects Rust $(awk -F'\"' '/^channel/ {print $2}' rust-toolchain.toml) and downloads it if needed."
    exit 0 ;;
  --certify) bash scripts/start.sh --check; bash certify.sh ;;
  '') ;;
  *) echo "Usage: bash scripts/start.sh [--check|--certify]" >&2; exit 2 ;;
esac
if [[ $(uname -s) == Darwin && -z ${CARGO_TARGET_DIR:-} ]]; then
  export CARGO_TARGET_DIR="$HOME/.quilldrop/build-tools/target/certify-0.5.71"
fi
bash scripts/build.sh
exec "${CARGO_TARGET_DIR:-target}/debug/quilldrop"
