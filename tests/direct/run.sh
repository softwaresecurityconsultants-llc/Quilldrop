#!/bin/bash
# Copyright (c) 2026 Software Security Consultants, LLC.
# SPDX-License-Identifier: MIT
set -euo pipefail
set +x
umask 077
cd "$(dirname "$0")/../.."
[[ $(uname -s) == Linux ]] || { echo "Linux test only" >&2; exit 2; }
unset secret
secret='' 
backend=local runs=1 headed=0 capture=0 receiver=protected
usage(){ echo "bash tests/direct/run.sh [local|workspace|cli|api|responses] [--runs 1..50] [--show] [--capture] [--receiver protected|obfuscated|unprotected]"; }
case "${1:-}" in api) backend=responses;shift;; local|workspace|cli|responses) backend=$1;shift;; esac
while (($#));do
 case "$1" in
 --runs) runs=${2:-}; [[ $runs =~ ^([1-9]|[1-4][0-9]|50)$ ]] || { usage; exit 2; };shift 2;;
 --capture) capture=1;shift;;
 --receiver) receiver=${2:-};case "$receiver" in protected|obfuscated|unprotected);;*) usage;exit 2;;esac;shift 2;;
 --show) headed=1;shift;;
 --help) usage;exit 0;;
 *) usage;exit 2;;
 esac
done
if [[ $backend == responses ]];then
 secret=${OPENAI_API_KEY:?Responses requires OPENAI_API_KEY. Never paste it in chat.}
fi
unset OPENAI_API_KEY QD_TRACE QD_DRAG_TEST
if ((headed));then [[ -n ${DISPLAY:-} ]] || { echo "No Linux display. Omit --show for headless." >&2;exit 2; };fi
. scripts/certify_linux.sh
if [[ $receiver == protected ]]; then
 linux_packages install rust browser jre
else
 linux_packages install rust browser jdk
fi
if [[ $backend == cli ]];then
 "${QD_CODEX_BIN:-codex}" --version
 "${QD_CODEX_BIN:-codex}" login status
fi
. scripts/rust.sh
rust_deps
export QD_CHROME=${QD_CHROME:-$(command -v chromium || command -v google-chrome || command -v google-chrome-stable || command -v chromium-browser)}
[[ -w /dev/shm ]] || { echo 'Writable /dev/shm required.' >&2;exit 1; }
cargo build --locked -q -p quilldrop-publish --bin qd-test --features direct-tests
# Copy the exact binary so normal certification can rebuild the default feature set in parallel.
mkdir -p dist
dir=$(mktemp -d "$PWD/dist/direct.XXXXXXXX")
cp "${CARGO_TARGET_DIR:-$PWD/target}/debug/qd-test" "$dir/runner"
trap 'rm -f "$dir/runner"' EXIT
bash scripts/build.sh --assets --receiver "$receiver"
export QD_CAPTURE=$capture QD_DIRECT_BACKEND=$backend QD_HEADED=$headed
echo "Test results in $dir"
printf 'run\tbackend\tresult\tseconds\n' >"$dir/results.tsv"
failed=0
for ((i=1;i<=runs;i++));do
 export QD_MAILBOX="$dir/session-$i"
 echo "=== $backend $i/$runs ==="
 start=$SECONDS
 if printf '%s' "$secret" | timeout -k 10s 660s "$dir/runner" direct-agent 2>&1 | tee "$dir/run-$i.log";then
  status=PASS
 else
  status=FAIL
 fi
 printf '%s\t%s\t%s\t%s\n' "$i" "$backend" "$status" "$((SECONDS-start))" | tee -a "$dir/results.tsv"
 if [[ $status == FAIL ]];then failed=$((failed+1));fi
 if [[ $status == FAIL && $backend != local ]];then break;fi
done
((failed==0))
