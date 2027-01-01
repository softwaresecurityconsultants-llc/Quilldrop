#!/bin/bash
# Copyright (c) 2026 Software Security Consultants, LLC.
# SPDX-License-Identifier: MIT
# Bootstrap the private toolchain with the pinned upstream executable.
set -euo pipefail
. scripts/bootstrap.sh
qd_offline
case "$1" in
  x86_64-apple-darwin) digest=9c331076f62b4d0edeae63d9d1c9442d5fe39b37b05025ec8d41c5ed35486496 ;;
  aarch64-apple-darwin) digest=20ef5516c31b1ac2290084199ba77dbbcaa1406c45c1d978ca68558ef5964ef5 ;;
  x86_64-unknown-linux-gnu) digest=20a06e644b0d9bd2fbdbfd52d42540bdde820ea7df86e92e533c073da0cdd43c ;;
  aarch64-unknown-linux-gnu) digest=e3853c5a252fca15252d07cb23a1bdd9377a8c6f3efa01531109281ae47f841c ;;
  *) echo "Install Rust manually for $1." >&2; exit 1 ;;
esac
qd_fetch "$2/rustup-init" "$digest" "https://static.rust-lang.org/rustup/archive/1.28.2/$1/rustup-init"
chmod 700 "$2/rustup-init"
"$2/rustup-init" -y --no-modify-path --profile minimal --default-toolchain none
