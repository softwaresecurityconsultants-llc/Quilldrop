#!/bin/bash
# Copyright (c) 2026 Software Security Consultants, LLC.
# SPDX-License-Identifier: MIT
set -euo pipefail
cd "$(dirname "$0")/../.."
. scripts/rust.sh
rust_deps
cargo run --locked --quiet -p quilldrop-publish --bin qd-receiver-qa --features qa -- "$@"
