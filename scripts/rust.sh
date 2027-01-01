#!/bin/bash
# Copyright (c) 2026 Software Security Consultants, LLC.
# SPDX-License-Identifier: MIT
# Source in a subshell from the repository root.
rust_deps(){
 local version host bin tools manager
 # Keep Cargo's temporary directories and build products outside Downloads.
 if [[ $(uname -s) == Darwin && -z ${CARGO_TARGET_DIR:-} ]]; then
  export CARGO_TARGET_DIR="$HOME/.quilldrop/build-tools/target/certify-0.5.70"
  mkdir -p "$CARGO_TARGET_DIR"
 fi
 version=$(awk -F'"' '/^rust-version *=/ {print $2;exit}' crates/desktop/Cargo.toml)
 [[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "Invalid Rust version in crates/desktop/Cargo.toml" >&2; exit 1; }
 unset RUSTC RUSTDOC RUSTC_WRAPPER RUSTC_WORKSPACE_WRAPPER RUSTFLAGS CARGO_ENCODED_RUSTFLAGS RUSTUP_TOOLCHAIN
 if [[ $(uname -s) == Darwin ]]; then
  xcrun --sdk macosx --find clang >/dev/null && xcrun --sdk macosx --show-sdk-path >/dev/null || {
   echo "Install Apple's tools with xcode-select --install and retry." >&2; exit 1; }
  case $(uname -m) in
   arm64) host=aarch64-apple-darwin ;;
   x86_64) host=x86_64-apple-darwin ;;
   *) echo "Unsupported Mac architecture" >&2; exit 1 ;;
  esac
 else
  if [[ $(uname -s) == Linux ]];then
   . scripts/certify_linux.sh
   linux_packages install rust
  fi
  command -v cc >/dev/null || { echo "Install a C compiler and linker." >&2; exit 1; }
  host=$(rustc -vV 2>/dev/null | awk '/^host:/ {print $2}') || host=""
  if [[ -z $host ]]; then
   case $(uname -m) in
    x86_64|aarch64) host="$(uname -m)-unknown-linux-gnu" ;;
    *) echo "Install Rust $version with Cargo." >&2; exit 1 ;;
   esac
  fi
 fi
 tools="$HOME/.quilldrop/build-tools"
 qd_rust_work=$(mktemp -d)
 trap 'rm -rf -- "$qd_rust_work"' EXIT
 printf 'fn main() {}\n' >"$qd_rust_work/check.rs"
 probe_pair(){
  local info
  [[ -x "$1/cargo" && -x "$1/rustdoc" && -x "$1/rustc" ]] || return 1
  [[ $("$1/cargo" --version) == "cargo $version "* ]] || return 1
  info=$("$1/rustc" -vV) || return 1
  grep -Fxq "release: $version" <<<"$info" && grep -Fxq "host: $host" <<<"$info" || return 1
  "$1/rustc" "$qd_rust_work/check.rs" -o "$qd_rust_work/check" && "$qd_rust_work/check"
 }
 local private="$tools/rustup/toolchains/$version-$host/bin" user="${RUSTUP_HOME:-$HOME/.rustup}" cargo_path
 cargo_path=$(command -v cargo || true)
 for bin in "$private" "$user/toolchains/$version-$host/bin" "$user/toolchains/stable-$host/bin" "${cargo_path%/*}"; do
  [[ -n $bin ]] || continue
  if probe_pair "$bin" >"$qd_rust_work/probe.log" 2>&1; then break; fi
  bin=""
 done
 if [[ -z $bin || $bin == "$private" ]]; then
  export CARGO_HOME="$tools/cargo" RUSTUP_HOME="$tools/rustup"
  mkdir -p "$CARGO_HOME" "$RUSTUP_HOME"
 fi
 if [[ -z $bin ]]; then
  [[ ${QD_NO_INSTALL:-0} != 1 ]] || { echo "Rust $version missing and QD_NO_INSTALL=1" >&2;exit 1; }
  echo "Installing private Rust $version for $host in $tools"
  manager="$CARGO_HOME/bin/rustup"
  if ! "$manager" --version >/dev/null 2>&1; then
   curl --proto '=https' --proto-redir '=https' -fsSL --retry 3 https://sh.rustup.rs -o "$qd_rust_work/rustup-init.sh"
   sh "$qd_rust_work/rustup-init.sh" -y --no-modify-path --profile minimal --default-toolchain none
  fi
  "$manager" toolchain install "$version-$host" --profile minimal --no-self-update
  bin="$private"
  probe_pair "$bin" || { echo "Rust $version failed to compile/link. Check the SDK and compiler output." >&2; exit 1; }
 fi
 echo "Using Rust $version from $bin"
 export PATH="$bin:$PATH" RUSTC="$bin/rustc" RUSTDOC="$bin/rustdoc"
}
