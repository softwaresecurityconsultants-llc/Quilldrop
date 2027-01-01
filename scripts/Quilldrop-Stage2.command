#!/bin/bash
# Copyright (c) 2026 Software Security Consultants, LLC.
# SPDX-License-Identifier: MIT
# Stage 2 only. Uses the dedicated profile from Quilldrop-Login-Restart.
set -eu
umask 077
fail() { echo "$1" >&2; exit 1; }
profile="$HOME/Library/Application Support/Quilldrop Chrome Test"
[[ -d "$profile" && ! -L "$profile" && -f "$profile/Local State" ]] ||
  fail "Stage 1 profile missing or incomplete at $profile. No new profile was created."
chrome="/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
[[ -x "$chrome" ]] || chrome="$HOME/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
[[ -x "$chrome" ]] || fail "Google Chrome was not found in Applications."

lock="$profile/SingletonLock"
if [[ -L "$lock" || -e "$lock" ]]; then
  owner=$(readlink "$lock" 2>/dev/null || true)
  pid=${owner##*-}
  if [[ "$pid" =~ ^[1-9][0-9]*$ ]] && kill -0 "$pid" 2>/dev/null; then
    echo "The profile lock points to running process $pid. Check it in Activity Monitor." >&2
  fi
  fail "The test profile is locked. Quit the test Chrome instance or restart your Mac and run Stage 2 again. Leave the lock in place."
fi

echo "Stage 2 only. Opening Codex Cloud with your existing test profile."
echo "Other local programs can control this Chrome instance while CDP is active. Quit it with Command-Q after testing."
info="$profile/DevToolsActivePort"
previous=''
if [[ -f "$info" && ! -L "$info" ]]; then previous=$(head -n 2 "$info" 2>/dev/null || true); fi
nohup "$chrome" --no-first-run --no-default-browser-check \
  "--user-data-dir=$profile" --remote-debugging-address=127.0.0.1 \
  --remote-debugging-port=0 --new-window https://chatgpt.com/codex/cloud \
  </dev/null >/dev/null 2>&1 &
child=$!
deadline=$((SECONDS+20))
while ((SECONDS<deadline)); do
  kill -0 "$child" 2>/dev/null || fail "Chrome exited before CDP was confirmed. Check whether the earlier launcher already opened Chrome."
  if [[ -f "$info" && ! -L "$info" ]]; then
    current=$(head -n 2 "$info" 2>/dev/null || true)
    port=${current%%$'\n'*}
    if [[ "$current" != "$previous" && "$port" =~ ^[1-9][0-9]{0,4}$ ]] && ((port<=65535)) &&
       /usr/bin/curl -q --noproxy '*' -fs --max-time 1 "http://127.0.0.1:$port/json/version" | grep -q '"webSocketDebuggerUrl"'; then
      echo "CDP is responding locally. Check whether Codex Cloud opens already signed in."
      exit 0
    fi
  fi
  sleep 0.5
done
fail "Could not confirm CDP within 20 seconds. The test is inconclusive. Quit the test browser before retrying."
