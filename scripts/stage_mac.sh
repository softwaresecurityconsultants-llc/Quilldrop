#!/bin/bash
# Copyright (c) 2026 Software Security Consultants, LLC.
# SPDX-License-Identifier: MIT
# Called before any write to a downloaded source tree.
set -euo pipefail
cd "$(dirname "$0")/.."
[[ $(uname -s) == Darwin ]] || exit 2
umask 077
base="$HOME/.quilldrop/build-tools"
mkdir -p "$base" "$base/reports"
stage=$(mktemp -d "$base/certify.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT
while IFS= read -r file; do
 case "/$file/" in /-*|*"/../"*|*"//"*|*"/./"*) echo "Invalid package path" >&2; exit 1;; esac
 [[ -f $file && ! -L $file ]] || { echo "Missing or linked source $file" >&2; exit 1; }
done <crates/publisher/files.txt
COPYFILE_DISABLE=1 tar -cf - -T crates/publisher/files.txt | tar -xf - -C "$stage"
[[ ! -e "$stage/dist" && ! -L "$stage/dist" ]]
ln -s "$base/reports" "$stage/dist"
echo "Running in a private copy. Reports and local packages go to $base/reports"
cd "$stage"
QD_MAC_STAGED="$stage" bash scripts/certify.sh "$@" 2>&1 | tee "$base/reports/certification.log"
