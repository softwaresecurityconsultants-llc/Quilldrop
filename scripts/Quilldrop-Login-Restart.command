#!/bin/bash
# Copyright (c) 2026 Software Security Consultants, LLC.
# SPDX-License-Identifier: MIT
# Standalone Mac login test. Run with /bin/bash or double-click in Finder.
set -eu
umask 077
chrome="/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
if [[ ! -x "$chrome" ]]; then
  chrome="$HOME/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
fi
if [[ ! -x "$chrome" ]]; then
  echo "Install Google Chrome in Applications first." >&2
  exit 1
fi

profile="$HOME/Library/Application Support/Quilldrop Chrome Test"
if [[ -L "$profile" ]]; then
  echo "The test profile is a symbolic link. Choose a dedicated directory." >&2
  exit 1
fi
mkdir -p "$profile"
if [[ -L "$profile/SingletonLock" || -e "$profile/SingletonLock" ]]; then
  echo "The test profile appears to be in use. Quit its Chrome instance before repeating the test." >&2
  exit 1
fi

common=(--no-first-run --no-default-browser-check "--user-data-dir=$profile" --new-window)
echo "1 of 2 | Normal Chrome, debugging off"
echo "Sign in to ChatGPT in the new window. Keep Terminal open."
echo "When your account is visible, press Command-Q in that Chrome instance."
echo "If login fails, quit the test browser and decline the next step."
fail() { echo "$1" >&2; exit 1; }
nohup "$chrome" "${common[@]}" https://chatgpt.com/ </dev/null >/dev/null 2>&1 &
child=$!
sleep 1
if ! kill -0 "$child" 2>/dev/null; then
  wait "$child" || fail "Chrome exited unexpectedly. The restart was cancelled."
fi
echo "Stage 2 allows other local programs to control this Chrome instance until you quit."
printf 'After signing in and quitting Chrome, start stage 2? [y/N] '
read -r answer || exit 0
case "$answer" in
  y|Y|yes|Yes|YES) ;;
  *) echo "Stopped. No debugging session was started."; exit 0 ;;
esac
lock="$profile/SingletonLock"
deadline=$((SECONDS+20))
while [[ -L "$lock" || -e "$lock" || ! -f "$profile/Local State" ]]; do
  ((SECONDS<deadline)) || fail "Still waiting for Chrome. Quit it completely, then run scripts/Quilldrop-Stage2.command."
  sleep 0.5
done
sleep 1
[[ ! -L "$profile" && ! -L "$lock" && ! -e "$lock" ]] || fail "Profile in use. Quit the test Chrome and try again."
echo "2 of 2 | Reopening the same profile. Quit with Command-Q after testing."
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
