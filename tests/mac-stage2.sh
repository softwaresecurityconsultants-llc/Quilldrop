#!/bin/bash
# Copyright (c) 2026 Software Security Consultants, LLC.
# SPDX-License-Identifier: MIT
set -eu
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export HOME="$tmp/Mac Home"
sed -e 's|^chrome="/Applications/|chrome="$HOME/System Applications/|' -e 's|/usr/bin/curl|"$HOME/mockcurl"|' -e 's/SECONDS+20/SECONDS+2/' scripts/Quilldrop-Stage2.command >"$tmp/run"
profile="$HOME/Library/Application Support/Quilldrop Chrome Test"
exe="$HOME/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
reject(){ if bash "$tmp/run" >"$tmp/log" 2>&1;then exit 1;fi; grep -q "$1" "$tmp/log"; }
reject 'profile missing'
[[ ! -e "$profile" ]]
mkdir -p "$profile" "$(dirname "$exe")"
touch "$profile/Local State"
reject 'not found'
cat >"$exe" <<'SH'
#!/bin/bash
set -eu
profile="$HOME/Library/Application Support/Quilldrop Chrome Test"
[[ "$3" == "--user-data-dir=$profile" && "$4" == --remote-debugging-address=127.0.0.1 && "$5" == --remote-debugging-port=0 && "$7" == https://chatgpt.com/codex/cloud ]]
if [[ -z "${STALE:-}" ]];then echo 12345 > "$profile/DevToolsActivePort";fi
sleep 3
SH
cat > "$HOME/mockcurl" <<'SH'
#!/bin/bash
[[ "${!#}" == http://127.0.0.1:12345/json/version ]] || exit 1
echo '{"webSocketDebuggerUrl":"fixture"}'
SH
chmod +x "$exe" "$HOME/mockcurl"
echo 12345 > "$profile/DevToolsActivePort"
STALE=yes reject 'inconclusive'
echo 12344 > "$profile/DevToolsActivePort"
bash "$tmp/run" | grep -q 'CDP is responding locally'
ln -s "mac-$$" "$profile/SingletonLock"
reject 'running process'
[[ -L "$profile/SingletonLock" ]]
echo 'PASS profile reuse, missing profile, missing Chrome, stale port rejection, CDP verification, lock handling'
