#!/bin/bash
# Copyright (c) 2026 Software Security Consultants, LLC.
# SPDX-License-Identifier: MIT
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
if [[ $# != 4 ]]; then echo "Usage: $0 ZIP DIGEST PUBLIC SIGNATURE" >&2; exit 2; fi
bin=$(cd "$root"
 . scripts/rust.sh
 rust_deps >&2
 cargo build --locked -q -p quilldrop-publish --bin qd-test --features qa
 printf '%s/debug/qd-test' "${CARGO_TARGET_DIR:-$PWD/target}")
exec "$bin" verify "$@"
