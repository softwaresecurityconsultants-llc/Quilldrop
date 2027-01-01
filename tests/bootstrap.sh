#!/bin/bash
# Copyright (c) 2026 Software Security Consultants, LLC.
# SPDX-License-Identifier: MIT
set -euo pipefail
cd "$(dirname "$0")/.."
. scripts/bootstrap.sh
sandbox=$(mktemp -d)
trap 'rm -rf "$sandbox"' EXIT
cd "$sandbox"
export QD_CACHE="$sandbox/cache" QD_OFFLINE=1
mkdir cache
printf 'verified' > input
sha=$(qd_digest input)
fetch(){ qd_fetch lib/input "$sha" https://example.invalid/fixture; }
reject(){ if fetch; then echo 'Unexpected acceptance' >&2; exit 1; fi; }
reject
echo corrupt > "cache/$sha"
reject
[[ ! -e lib/input ]]
cp input "cache/$sha"
fetch
cmp lib/input input
echo corrupt > lib/input
reject
grep -qx corrupt lib/input
mv lib/input lib/old
ln -s ../input lib/input
reject
echo 'PASS missing, corrupt, verified, modified and symlink inputs'
