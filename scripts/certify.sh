#!/usr/bin/env bash
# Copyright (c) 2026 Software Security Consultants, LLC.
# SPDX-License-Identifier: MIT
# Local certification only. No live chats, production credentials or publishing.
set -euo pipefail
# Include Rust panic locations in certification logs unless the caller opts out.
export RUST_BACKTRACE="${RUST_BACKTRACE:-1}"
cd "$(dirname "$0")/.."
manual="setup methods drag"
automatic="automatic-ui contract watcher cdp profiles pipe codex chat legacy"
ui="automatic-ui rules engine trust contract watcher"
native="desktop preflight pipe"
keys="keyring publisher-keys projects"
all="$ui $manual cdp profiles pipe codex chat legacy direct java desktop preflight $keys chrome restart stage2 installer thread actions publisher issues runner"
usage() {
 cat <<EOF
Usage: bash scripts/certify.sh [--all | --manual | --automatic | --only NAME ...] [options]

No selection runs --mac on macOS and --all elsewhere. Full certification needs a Linux build
host with /dev/shm, a full JDK, Xvfb, xfwm4, Rust and Secret Service tools.
No live Codex messages, publishing or real customer profiles.

  --mac           Mac-compatible selection, excludes Linux receiver and keyring tests
  --manual        Manual setup, transfer and Linux cross-window drag
  --automatic     Automatic UI, CDP, profile, pipe and three receiver layouts
  --ui            Browser UI and protocol regression including Downloads
  --native        Rust desktop, preflight and Chrome pipe
  --linux-keys    Disposable keyring, publisher credentials and projects
  --only NAME     Select one suite or group. Repeat to combine.
  --only-NAME     Same selection, including --only-watcher
  --list          Print selected suites in execution order without running them
  --headed        Show the Automatic UI browser
  --package       Build and scan a local ZIP only after all selected tests pass
  --help, -h      Show this help

Examples:
  bash scripts/certify.sh
  bash scripts/certify.sh --manual
  bash scripts/certify.sh --automatic
  bash scripts/certify.sh --only methods --only codex
  bash scripts/certify.sh --only-automatic-ui --headed

Individual suites:
  $ui
  $manual cdp profiles pipe codex chat legacy direct java
  desktop preflight $keys
  chrome restart stage2 installer thread actions publisher issues runner
EOF
}
invalid(){ echo "Invalid selection '$1'. See bash scripts/certify.sh --help." >&2; exit 2; }
selection=""
select_tests(){
 case "$1" in
  all) selection="$selection $all" ;;
  mac) selection="$selection $ui setup cdp profiles pipe desktop preflight chrome restart stage2 installer thread actions publisher issues runner" ;;
  manual) selection="$selection $manual" ;;
  automatic) selection="$selection $automatic" ;;
  ui) selection="$selection $ui" ;;
  native) selection="$selection $native" ;;
  linux-keys) selection="$selection $keys" ;;
  '') invalid "$1" ;;
  *) case "$1" in *[!a-z0-9-]*) invalid "$1" ;; esac
     case " $all " in *" $1 "*) selection="$selection $1" ;; *) invalid "$1" ;; esac ;;
 esac
}
original_args=("$@")
list=no package=no
while (( $# )); do
 case "$1" in
  -h|--help) usage; exit 0 ;;
  --list) list=yes ;;
  --package) package=yes ;;
  --headed) export QD_HEADED=1 ;;
  --only) shift; select_tests "${1:-}" ;;
  --only-*) select_tests "${1#--only-}" ;;
  --*) select_tests "${1#--}" ;;
  *) invalid "$1" ;;
 esac
 shift
done
if [[ -z $selection ]]; then
 case $(uname -s) in
  Darwin) select_tests mac; plan_name="macOS (--mac)" ;;
  *) select_tests all; plan_name="full (--all)" ;;
 esac
 if [[ $list != yes ]]; then echo "Default certification plan: $plan_name"; fi
fi
selected(){ [[ " $selection " == *" $1 "* ]]; }
if [[ $list == yes ]]; then
 for suite in $all; do if selected "$suite"; then echo "$suite"; fi; done
 exit 0
fi
unset QD_DRAG_TEST QD_DRAG_DISPLAY QD_DRAG_CLASSES QD_KEEP_TEST QD_MOCK QD_NATIVE_VERIFIER QD_DRAIN_ALL QD_STRESS_BYTES QD_PART_SIZE QD_ACTIONS_TEST
if [[ $(uname -s) == Darwin && ${QD_MAC_STAGED:-} != "$PWD" && -f crates/publisher/files.txt ]]; then
 exec bash scripts/stage_mac.sh ${original_args[@]+"${original_args[@]}"}
fi
has_jdk(){ java --list-modules 2>/dev/null | grep "^jdk.compiler@" >/dev/null; }
case $(uname -s) in
 Darwin) . scripts/certify_mac.sh ;;
 Linux) . scripts/certify_linux.sh ;;
 *) echo "Certification currently supports Linux and macOS." >&2; exit 1 ;;
esac
mkdir -p dist
browser=no build=no jdk_tests=no qa=no ui_suites=""
for suite in $all; do
 selected "$suite" || continue
 case " $ui " in *" $suite "*) ui_suites="$ui_suites $suite" ;; esac
 case "$suite" in
  automatic-ui|rules|engine|trust|contract|watcher|setup|methods|drag|cdp|profiles|codex|chat|legacy|direct|java|actions|thread) browser=yes; qa=yes ;;
  pipe) browser=yes ;;
 esac
 case "$suite" in
  setup|methods|drag|codex|chat|legacy|direct|java) jdk_tests=yes ;;
 esac
 case "$suite" in
  automatic-ui|rules|engine|trust|contract|setup|methods|drag|codex|chat|legacy|direct|java|desktop|installer) build=yes ;;
 esac
done
if [[ -f scripts/bootstrap.sh ]]; then
 . scripts/bootstrap.sh
 qd_offline
fi
platform_prepare
if [[ $browser == yes && ! -x ${QD_CHROME:-} ]]; then echo 'Set QD_CHROME to Chrome or Chromium.' >&2; exit 1; fi
. scripts/rust.sh
if [[ $qa == yes ]]; then
 rust_deps
 cargo build --locked -q -p quilldrop-publish --bin qd-test --features qa
 export QD_TEST="${CARGO_TARGET_DIR:-$PWD/target}/debug/qd-test"
fi
if [[ $build == yes ]]; then bash scripts/build.sh --assets --receiver "${QD_CERTIFY_RECEIVER:-protected}"; fi
if [[ -f scripts/bootstrap.sh ]]; then
 if selected java; then qd_dependencies test; fi
 if [[ $build == no ]] && { selected pipe || selected profiles || selected preflight; }; then bash scripts/bootstrap.sh; fi
fi
suite_deps(){
 case "$1" in
  methods|drag|codex|chat|legacy|direct|java)
   has_jdk || {
    echo "Install a full JDK (recommended 21) and set JAVA_HOME and PATH." >&2; exit 1; } ;;
 esac
 case "$1" in
  installer) command -v openssl >/dev/null ;;
 esac
 case "$1" in
  profiles|pipe|codex|chat|legacy|direct|desktop|publisher|preflight|keyring|projects|publisher-keys) rust_deps ;;
 esac
}

run_suite(){
 case "$1" in
  methods|drag|codex|chat|legacy|direct|java)
   if [[ $(uname -s) != Linux || ! -w /dev/shm ]]; then
    echo "The Java receiver requires Linux with writable /dev/shm. Use --setup or --automatic-ui for browser checks on macOS." >&2
    return 1
   fi ;;
  keyring|publisher-keys|projects)
   [[ $(uname -s) == Linux ]] || { echo "Run isolated key store fixtures on Linux." >&2; return 1; } ;;
 esac
 suite_deps "$1"
 case "$1" in
  codex|chat|legacy|direct|keyring|projects|publisher-keys)
   # The disposable fixture builds run offline, including after switching HOME.
   manifest=crates/desktop/Cargo.toml
   if [[ $1 == publisher-keys ]]; then manifest=crates/publisher/Cargo.toml; fi
   cargo metadata --locked --offline --manifest-path "$manifest" --filter-platform "$(rustc -vV | awk '/^host:/ {print $2}')" --format-version 1 >/dev/null 2>&1 ||
    cargo fetch --locked --manifest-path "$manifest" --target "$(rustc -vV | awk '/^host:/ {print $2}')" ;;
 esac
 case "$1" in
  ui) "$QD_TEST" $ui_suites ;;
  drag) bash tests/linux-drag.sh ;;
  setup) bash tests/setup-verifier.sh && "$QD_TEST" setup ;;
  methods|cdp|actions|thread) "$QD_TEST" "$1" ;;
  profiles) cargo test --locked --manifest-path crates/preflight/Cargo.toml --no-run
            "$QD_TEST" profiles ;;
  pipe) cargo test --locked --manifest-path crates/preflight/Cargo.toml --test automatic -- --include-ignored ;;
  codex|chat|legacy) QD_MOCK=$1 QD_DRAIN_ALL=1 QD_PART_SIZE=2000000 QD_STRESS_BYTES=38500001 bash tests/preview.sh ;;
  direct) QD_DRAIN_ALL=1 QD_STRESS_BYTES=64000001 bash tests/preview.sh ;;
  java) QD_KEEP_TEST=1 bash tests/java-compat.sh ;;
  desktop|publisher)
   cargo test --locked --manifest-path "crates/$1/Cargo.toml"
   if [[ $1 == publisher ]]; then
    # Exercise native process handling offline on both Linux and macOS.
    cargo test --locked -p quilldrop-publish --features direct-tests --bin qd-test --bin qd-cli-check
   fi
   if [[ $1 == desktop && $(uname -s) == Darwin ]]; then
    echo "Running two disposable macOS Keychain tests. macOS may request access."
    cargo test --locked -p quilldrop --bin quilldrop -- --ignored --exact identity::keystore::mac_provider_roundtrip projects::disposable_project_keychain_roundtrip --test-threads=1
   fi ;;
  preflight) cargo test --locked --manifest-path crates/preflight/Cargo.toml --bin quilldrop-check --test tls ;;
  keyring) bash tests/linux-keys.sh ;;
  issues|projects|publisher-keys) bash "tests/$1.sh" ;;
  chrome|restart|stage2) bash "tests/mac-$1.sh" ;;
  installer) bash tests/test_install.sh ;;
  runner) bash tests/certify.sh ;;
  *) invalid "$1" ;;
 esac
}
report=dist/certification.tsv
printf 'suite\tresult\tseconds\n' > "$report"
failed=""
check(){
 local name=$1 start=$SECONDS status result
 echo "=== $name ==="
 set +e
 (set -e; run_suite "$name")
 status=$?
 set -e
 case $status in
  0) result=PASS ;;
  130|143) exit "$status" ;;
  *) result=FAIL; failed="$failed $name" ;;
 esac
 printf '%s\t%s\t%s\n' "$name" "$result" "$((SECONDS-start))" | tee -a "$report"
}
if [[ -n $ui_suites ]]; then check ui; fi
for suite in $all; do
 selected "$suite" || continue
 case " $ui " in *" $suite "*) continue ;; esac
 check "$suite"
done
if [[ -n "$failed" ]]; then echo "Failed groups:$failed. See $report." >&2; exit 1; fi
if [[ $package == yes ]]; then bash scripts/publish.sh package; fi
echo "All selected checks passed. Timings saved in $report."
