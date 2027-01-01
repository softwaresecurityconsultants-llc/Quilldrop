#!/bin/bash
# Copyright (c) 2026 Software Security Consultants, LLC.
# SPDX-License-Identifier: MIT
# Offline mutation checks. Only the private copy ever contains a deliberate bug.
set -euo pipefail
unset OPENAI_API_KEY
export QD_OFFLINE_CONTAINER=1
cd "$(dirname "$0")/../.."
root=$PWD
tool=$root/dist/qd-test
test -x "$tool" || { echo 'Run bash scripts/build.sh test first.' >&2; exit 1; }
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/crates/desktop/src" "$tmp/crates/preflight/src" "$tmp/tests"
cp -R protocol web docs providers "$tmp/"
cp -R tests/api tests/browser tests/fixtures "$tmp/tests/"
cp -R crates/desktop/src/browser "$tmp/crates/desktop/src/"
cp crates/preflight/src/chat.js "$tmp/crates/preflight/src/"
cd "$tmp"
page=tests/fixtures/qa/Connection.html
red(){
 local name=$1 expected=$2
 shift 2
 if "$@" >"$tmp/log" 2>&1;then echo "Missed regression $name" >&2;exit 1;fi
 grep -Fq "$expected" "$tmp/log" || { cat "$tmp/log";exit 1; }
 echo "RED caught $name"
}
# First establish a working environment. A missing dependency never counts as detection.
"$tool" contract
node --test tests/api/session.test.js
sed 's/api:\["Pair","Transfer"/api:["Pair","Chat"/' "$root/$page" >"$page"
red 'Chrome Chat label in API' 'FAIL Connection pages' "$tool" contract
sed 's/#automatic \.panel h2/.panel h2/' "$root/$page" >"$page"
red 'Manual title overwritten' 'FAIL Connection pages' "$tool" contract
sed "s/\['chrome','cli'\]/['chrome','cli','api']/" "$root/$page" >"$page"
red 'Chrome video shown on API' 'FAIL Connection pages' "$tool" contract
sed '/if(file.container_id!==container) throw Error/d' "$root/tests/api/session.js" >tests/api/session.js
red 'foreign container accepted' 'direct file selection requires one complete' node --test tests/api/session.test.js
sed '/if(item.stdout?.trim()/d' "$root/tests/api/session.js" >tests/api/session.js
red 'empty zero-exit accepted' 'reject empty zero-exit startup' node --test tests/api/session.test.js
sed 's/result.call_id!==call.call_id||//' "$root/tests/api/session.js" >tests/api/session.js
red 'uncorrelated result accepted' 'reject foreign shell result' node --test tests/api/session.test.js
cp "$root/tests/api/session.js" tests/api/
sed "s/bytes.length<=1000000\&\&bytes.toString('base64')===data/bytes.length<=1000000/" "$root/tests/api/receiver.js" >tests/api/receiver.js
red 'noncanonical part data accepted' 'reject noncanonical' node --test tests/api/session.test.js
cp "$root/tests/api/receiver.js" tests/api/
sed "s/cmd.trim()!==open/false/" "$root/tests/api/conversation.js" > tests/api/conversation.js
red "unexpected interactive command" "interactive rejects extra command" node --test tests/api/session.test.js
cp "$root/tests/api/conversation.js" tests/api/
sed "s/ids.has(c.call_id)/false/" "$root/tests/api/conversation.js" > tests/api/conversation.js
red "reused interactive ID" "interactive rejects reused tool ID" node --test tests/api/session.test.js
cp "$root/tests/api/conversation.js" tests/api/
cp "$root/$page" "$page"
"$tool" contract
node --test tests/api/session.test.js
echo 'GREEN all restored checks passed'
