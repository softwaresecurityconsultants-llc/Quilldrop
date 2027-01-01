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

echo "Opening ChatGPT in Google Chrome with a separate, reusable test profile."
echo "Profile: $profile"
echo "CDP is local only. Other local programs may control this browser while it runs."
echo "Sign in manually in Chrome. Keep this Terminal window open until you quit the test browser."
echo "Do not share the DevTools URL or use this profile for unrelated browsing."
exec "$chrome" \
  --no-first-run \
  --no-default-browser-check \
  --user-data-dir="$profile" \
  --remote-debugging-address=127.0.0.1 \
  --remote-debugging-port=0 \
  --new-window 'https://chatgpt.com/'
