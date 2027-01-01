#!/bin/bash
# Copyright (c) 2026 Software Security Consultants, LLC.
# SPDX-License-Identifier: MIT
set -euo pipefail
cd "$(dirname "$0")/.."
case "${1:-}" in
  --certify) bash certify.sh ;;
  '') ;;
  *) echo "Usage: bash scripts/start.sh [--certify]" >&2; exit 2 ;;
esac
if [[ $(uname -s) == Darwin && -z ${CARGO_TARGET_DIR:-} ]]; then
  export CARGO_TARGET_DIR="$HOME/.quilldrop/build-tools/target/certify-0.5.71"
fi
bash scripts/build.sh
exec "${CARGO_TARGET_DIR:-target}/debug/quilldrop"
