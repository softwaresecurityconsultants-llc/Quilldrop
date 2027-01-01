#!/usr/bin/env bash
# Copyright (c) 2026 Software Security Consultants, LLC.
# SPDX-License-Identifier: MIT
# Debian/Ubuntu desktop build. No changes to shell startup files or system Rust.
set -euo pipefail
cd "$(dirname "$0")/.."
[[ $(uname -s) == Linux ]] || { echo "On macOS use Install.command"; exit 1; }
mode=release
install=yes
for option in "$@"; do
 case "$option" in
  --debug) mode=debug ;;
  --check) install=no ;;
  *) echo "Usage: $0 [--debug] [--check]"; exit 2 ;;
 esac
done
. scripts/certify_linux.sh
if [[ $install == no ]]; then
 linux_packages check rust desktop runtime browser jdk
 version=$(awk -F'"' '/^rust-version *=/ {print $2;exit}' crates/desktop/Cargo.toml)
 export PATH="$HOME/.quilldrop/build-tools/rustup/toolchains/$version-$(uname -m)-unknown-linux-gnu/bin:$PATH"
 [[ $(rustc --version) == "rustc $version "* && $(cargo --version) == "cargo $version "* ]] || { echo "Need Rust $version"; exit 1; }
 echo "Desktop prerequisites found."
 exit 0
fi
exec bash scripts/build.sh "--$mode"
