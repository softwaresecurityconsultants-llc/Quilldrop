#!/bin/bash
# Copyright (c) 2026 Software Security Consultants, LLC.
# SPDX-License-Identifier: MIT
set -eu
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export HOME="$tmp/Test Home"
mkdir -p "$HOME"
sed -e 's|^chrome="/Applications/|chrome="$HOME/System Applications/|' -e 's|/usr/bin/curl|"$HOME/mockcurl"|' scripts/Quilldrop-Login-Restart.command > "$tmp/run"
if bash "$tmp/run" 2>/dev/null; then exit 1;fi
exe="$HOME/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
mkdir -p "$(dirname "$exe")"
cat > "$exe" <<'SH'
#!/bin/bash
set -eu
profile="$HOME/Library/Application Support/Quilldrop Chrome Test"
[[ "$3" == "--user-data-dir=$profile" ]]
if [[ "$5" == https://chatgpt.com/ ]];then
 [[ $# == 5 ]]
 echo first >> "$HOME/events"
 touch "$profile/marker" "$profile/Local State"
 if [[ -n "${LINGER:-}" ]];then sleep 12;fi
 exit "${FAIL:-0}"
fi
[[ -f "$profile/marker" && "$4" == --remote-debugging-address=127.0.0.1 && "$5" == --remote-debugging-port=0 && "$7" == https://chatgpt.com/codex/cloud ]]
echo second >> "$HOME/events"
echo 12345 > "$profile/DevToolsActivePort"
sleep 2
SH
cat > "$HOME/mockcurl" <<'SH'
#!/bin/bash
[[ "${!#}" == http://127.0.0.1:12345/json/version ]] || exit 1
echo '{"webSocketDebuggerUrl":"fixture"}'
SH
chmod +x "$exe" "$HOME/mockcurl"
if FAIL=1 bash "$tmp/run" <<<y 2>/dev/null; then exit 1;fi
bash "$tmp/run" <<<n
start=$SECONDS
LINGER=yes bash "$tmp/run" <<<y > "$tmp/log"
((SECONDS-start<10))
grep -q 'CDP is responding' "$tmp/log"
[[ $(cat "$HOME/events") == $'first\nfirst\nfirst\nsecond' ]]
ln -s busy "$HOME/Library/Application Support/Quilldrop Chrome Test/SingletonLock"
if bash "$tmp/run" <<<y 2>/dev/null; then exit 1;fi
echo 'PASS missing Chrome, failed login launch, cancel, same profile, CDP only on restart, version check and profile lock'
