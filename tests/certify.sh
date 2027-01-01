#!/usr/bin/env bash
# Copyright (c) 2026 Software Security Consultants, LLC.
# SPDX-License-Identifier: MIT
# Dispatch tests. Run the real CLI in a minimal tree, with inert test executables.
set -euo pipefail
cd "$(dirname "$0")/.."
# Pin the event policy without adding a YAML dependency to Mac certification.
# Compare all workflow-level keys so an extra trigger cannot slip in.
workflow=.github/workflows/clean-build.yml
policy=$(awk '/^jobs:/ {jobs=1; next} /^[[:space:]]*(#|$)/ {next}
  !jobs || /^[^[:space:]]/ {print}' "$workflow")
diff -u <(printf '%s\n' "$policy") - <<'POLICY'
name: Clean source build
on:
  push:
    branches: [main]
  pull_request:
    branches: [main]
  workflow_dispatch:
permissions:
  contents: read
POLICY
echo "PASS Clean source build triggers and read-only permissions"
# Run only against stubs so this test cannot update the host.
if [[ $(uname -s) == Linux && -f scripts/certify_linux.sh ]]; then
 (
  . scripts/certify_linux.sh
  calls=0
  java(){ echo 'openjdk version "21.0.1"' >&2; }
  linux_probe jre
  [[ ${#packages[@]} == 0 ]]
  java(){ return 1; }
  linux_probe jre
  [[ ${packages[*]} == default-jre-headless ]]
  linux_probe(){ packages=(); if [[ $calls -lt 2 ]];then linux_missing xvfb;linux_missing xvfb;fi; }
  sudo(){ "$@"; }
  apt-get(){
   case "$*" in
    update) [[ $calls == 0 ]] || exit 41 ;;
    'install --no-remove -y xvfb') [[ $calls == 1 ]] || exit 42 ;;
    *) exit 43 ;;
   esac
   calls=$((calls+1))
  }
  if linux_packages check drag 2>/dev/null;then exit 44;fi
  if QD_NO_INSTALL=1 linux_packages install drag 2>/dev/null;then exit 45;fi
  [[ $calls == 0 ]]
  QD_NO_INSTALL=0 linux_packages install drag 2>/dev/null
  QD_NO_INSTALL=0 linux_packages install drag 2>/dev/null
  [[ $calls == 2 ]]
  echo 'PASS Linux dependency checks, deduplication, dry run and idempotent install'
 )
fi
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
# Dispatch fixtures must never download dependencies or probe the host.
mkdir "$tmp/scripts"
sed 's/^ suite_deps "\$1"$/ :/' scripts/certify.sh >"$tmp/scripts/certify.sh"
echo 'platform_prepare(){ :; }' >"$tmp/scripts/certify_linux.sh"
cp scripts/certify_mac.sh scripts/stage_mac.sh "$tmp/scripts/"
cd "$tmp"
mkdir bin tests
echo "exit 0" >tests/setup-verifier.sh
echo 'rust_deps(){ :; }' >scripts/rust.sh
echo 'echo scripts/build.sh >>calls' >scripts/build.sh
export PATH="$PWD/bin:$PATH" CARGO_TARGET_DIR="$PWD" QD_CHROME="$PWD/bin/chrome"
mkdir debug
cat >debug/qd-test <<'EOF'
#!/bin/bash
echo "$RUST_BACKTRACE" >backtrace-setting
echo "$*" >>calls
exit "${FAKE_STATUS:-0}"
EOF
chmod +x debug/qd-test
for cmd in cargo rustc chrome; do echo '#!/bin/bash' >"bin/$cmd"; done
chmod +x bin/*
echo 'echo packaged >>calls' >scripts/publish.sh
echo 'echo chrome >>calls' >tests/mac-chrome.sh
plan(){ bash scripts/certify.sh --list "$@"; }
case $(uname -s) in
 Darwin) [[ $(plan) == "$(plan --mac)" ]] ;;
 *) [[ $(plan) == "$(plan --all)" ]] ;;
esac
mkdir -p fake-mac
printf '%s\n' '#!/bin/bash' 'echo Darwin' >fake-mac/uname
chmod +x fake-mac/uname
[[ $(PATH="$PWD/fake-mac:$PATH" plan) == "$(plan --mac)" ]]
[[ $(PATH="$PWD/fake-mac:$PATH" plan --all) == "$(plan --all)" ]]
plan --mac | grep -Fx issues >/dev/null
plan --mac | grep -Fx publisher >/dev/null
if plan --mac | grep -Ex 'methods|drag|codex|chat|legacy|direct|java|keyring|publisher-keys|projects'; then exit 1; fi
[[ $(plan --manual) == "$(printf 'setup\nmethods\ndrag')" ]]
[[ $(plan --only manual --manual --only-setup) == "$(plan --manual)" ]]
[[ $(plan --only-watcher) == watcher ]]
for name in automatic-ui profiles cdp pipe codex chat legacy; do
 plan --automatic | grep -Fx "$name" >/dev/null
done
for name in $(plan); do
 [[ $(plan --only "$name") == "$name" ]]
done
for bad in --only --only- --unknown '--manual --bogus' '--only a*'; do
 status=0
 bash scripts/certify.sh $bad >/dev/null 2>&1 || status=$?
 [[ $status == 2 ]]
done
[[ ! -f calls && ! -e dist ]]
# A Mac run cannot even source the Linux package installer.
mv scripts/certify_linux.sh scripts/linux.stub
echo 'exit 81' >scripts/certify_linux.sh
# The real staging helper must preserve explicit selectors, spaces and failure codes.
# This fixture stubs Cargo and runs without any real Keychain operations.
mkdir -p crates/publisher
cat >crates/publisher/files.txt <<'LIST'
crates/publisher/files.txt
scripts/certify.sh
scripts/certify_mac.sh
scripts/rust.sh
scripts/stage_mac.sh
scripts/build.sh
LIST
cat >bin/cargo <<'STUB'
#!/bin/bash
echo "$*" >>"$HOME/cargo.calls"
exit "${FAKE_CARGO:-0}"
STUB
chmod +x bin/cargo
(
 export PATH="$PWD/fake-mac:$PATH" HOME="$PWD/test home"
 unset QD_MAC_STAGED
 base="$HOME/.quilldrop/build-tools"
 mkdir -p "$HOME"
 for pass in 1 2; do
  bash scripts/certify.sh --only desktop >/dev/null
  grep -q '^desktop[[:space:]]PASS' "$base/reports/certification.tsv"
  [[ $(wc -l <"$base/reports/certification.tsv") -eq 2 ]]
  [[ -s "$base/reports/certification.log" ]]
 done
 [[ $(grep -c -- '--ignored --exact identity::keystore::mac_provider_roundtrip projects::disposable_project_keychain_roundtrip --test-threads=1' "$HOME/cargo.calls") == 2 ]]
 status=0
 FAKE_CARGO=8 bash scripts/certify.sh --only-desktop >/dev/null 2>&1 || status=$?
 [[ $status == 1 ]]
 grep -q '^desktop[[:space:]]FAIL' "$base/reports/certification.tsv"
 [[ -z $(find "$base" -type d -name 'certify.*' -print) ]]
)
mv crates/publisher/files.txt manifest.fixture
echo '#!/bin/bash' >bin/cargo
echo "PASS staged Mac selectors, two Keychain filters, repeat run, reports and failure exit"
PATH="$PWD/fake-mac:$PATH" bash scripts/certify.sh --only-watcher >/dev/null
mv scripts/linux.stub scripts/certify_linux.sh
: >calls
if [[ $(uname -s) == Linux && -w /dev/shm ]]; then
 # Assert actual no-argument dispatch, independently of --list.
 for file in tests/{preview,linux-drag,java-compat,linux-keys,publisher-keys,projects,mac-restart,mac-stage2,issues,certify}.sh tests/test_install.sh; do
  echo 'echo "$0 ${QD_MOCK:-direct}" >>calls' >"$file"
 done
 bash scripts/certify.sh >default.log
 grep -q 'automatic-ui' calls
 grep -Fxq 'setup' calls
 grep -Fxq 'methods' calls
 grep -Fxq 'tests/issues.sh direct' calls
 for layout in direct codex chat legacy; do
  [[ $(grep -Fxc "tests/preview.sh $layout" calls) == 1 ]]
 done
 ! grep -q packaged calls || exit 1
 : >calls
 bash scripts/certify.sh --automatic >automatic.log
 grep -q 'automatic-ui' calls
 ! grep -Eq '^(setup|methods)$|preview.sh direct' calls || exit 1
 : >calls
 bash scripts/certify.sh --manual >manual.log
 [[ $(cat calls) == "$(printf 'scripts/build.sh\nsetup\nmethods\ntests/linux-drag.sh direct')" ]]
 : >calls
fi
(unset RUST_BACKTRACE; bash scripts/certify.sh --only-setup --only setup)
[[ $(cat backtrace-setting) == 1 ]]
[[ $(cat calls) == "$(printf 'scripts/build.sh\nsetup')" ]]
for setting in 0 full; do
 RUST_BACKTRACE="$setting" bash scripts/certify.sh --only-watcher >/dev/null
 [[ $(cat backtrace-setting) == "$setting" ]]
done
echo "PASS certification backtrace default and caller overrides"
: >calls
status=0
FAKE_STATUS=9 bash scripts/certify.sh --watcher --chrome --package >/dev/null 2>&1 || status=$?
[[ $status == 1 && $(tail -1 calls) == chrome ]]
grep -q FAIL dist/certification.tsv
! grep -q packaged calls || exit 1
bash scripts/certify.sh --only-watcher --package
[[ $(tail -1 calls) == packaged ]]
echo "PASS default plan, groups, individual selection, deduplication, invalid flags, failure propagation and package gate"
