#!/bin/bash
# Copyright (c) 2026 Software Security Consultants, LLC.
# SPDX-License-Identifier: MIT
set -euo pipefail
cd "$(dirname "$0")/.."
case "${1:-}" in
  --install-deps)
    . scripts/bootstrap.sh
    [[ ${QD_NO_INSTALL:-0} != 1 && ${QD_OFFLINE:-0} != 1 ]] || { echo 'Installation disabled.' >&2; exit 1; }
    confirm_install(){
      local answer
      printf '%s [y/N] ' "$1"
      read -r answer && [[ $answer == y || $answer == Y || $answer == yes ]]
    }
    case $(uname -s) in
      Linux)
        . scripts/certify_linux.sh
        if ! linux_packages check rust desktop runtime browser jdk; then
          confirm_install 'Install the missing packages with apt?' || exit 1
          linux_packages install rust desktop runtime browser jdk
        fi ;;
      Darwin)
        if ! xcrun --sdk macosx --find clang >/dev/null 2>&1; then
          confirm_install 'Open Apple Command Line Tools installation?' || exit 1
          xcode-select --install
          echo "Finish installation, then run bash scripts/start.sh --install-deps again."
          exit 0
        fi
        if ! qd_java; then
          command -v brew >/dev/null || { echo 'Install a full JDK 11+ or Homebrew from https://brew.sh/.' >&2; exit 1; }
          confirm_install 'Install OpenJDK 21 with Homebrew?' || exit 1
          brew install openjdk@21
          echo 'If JAVA_HOME points to an old installation, run unset JAVA_HOME in your shell.'
          unset JAVA_HOME
        fi
        if [[ -z ${QD_CHROME:-} && ! -x "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" &&
              ! -x "$HOME/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" &&
              ! -x "/Applications/Chromium.app/Contents/MacOS/Chromium" ]] && command -v brew >/dev/null &&
              confirm_install 'Install optional Google Chrome with Homebrew for Automatic mode?'; then
          brew install --cask google-chrome
        fi ;;
      *) echo 'Supported platforms are macOS and Debian/Ubuntu.' >&2; exit 1 ;;
    esac
    bash scripts/start.sh --check
    echo "Ready. Start Quilldrop with bash scripts/start.sh"
    exit 0 ;;
  --check)
    . scripts/bootstrap.sh
    status=0
    qd_build_check || status=1
    if [[ $(uname -s) == Linux ]]; then
      . scripts/certify_linux.sh
      linux_packages check rust desktop runtime browser jdk || status=1
    fi
    [[ $status == 0 ]] || { qd_start_help; exit 1; }
    echo "Local prerequisites found. The build selects Rust $(awk -F'\"' '/^channel/ {print $2}' rust-toolchain.toml) and downloads it if needed."
    exit 0 ;;
  --certify) bash scripts/start.sh --check; bash certify.sh ;;
  '') ;;
  *) echo "Usage: bash scripts/start.sh [--check|--install-deps|--certify]" >&2; exit 2 ;;
esac
if [[ $(uname -s) == Darwin && -z ${CARGO_TARGET_DIR:-} ]]; then
  export CARGO_TARGET_DIR="$HOME/.quilldrop/build-tools/target/certify-0.5.71"
fi
bash scripts/build.sh
exec "${CARGO_TARGET_DIR:-target}/debug/quilldrop"
