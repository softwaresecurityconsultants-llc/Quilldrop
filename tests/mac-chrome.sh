#!/bin/bash
# Copyright (c) 2026 Software Security Consultants, LLC.
# SPDX-License-Identifier: MIT
# Launch argument tests only. Never invoke an installed browser.
set -eu
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export HOME="$tmp/Mac Home"
mkdir -p "$HOME"
sed 's|^chrome="/Applications/|chrome="$HOME/System Applications/|' scripts/Quilldrop-Chrome-Test.command >"$tmp/test"
run(){ /bin/bash "$tmp/test" > "$tmp/log" 2>&1; }
if run;then exit 1;fi
grep -q 'Install Google Chrome' "$tmp/log"
profile="$HOME/Library/Application Support/Quilldrop Chrome Test"
for folder in Applications 'System Applications'; do
 exe="$HOME/$folder/Google Chrome.app/Contents/MacOS/Google Chrome"
 mkdir -p "$(dirname "$exe")"
 cat >"$exe" <<'SH'
#!/bin/bash
printf '%s\n' "$0" "$@" > "$HOME/arguments"
SH
 chmod +x "$exe"
 run
 grep -Fxq -- "$exe" "$HOME/arguments"
 grep -Fxq -- "--user-data-dir=$profile" "$HOME/arguments"
 grep -Fxq -- '--remote-debugging-address=127.0.0.1' "$HOME/arguments"
 grep -Fxq -- '--remote-debugging-port=0' "$HOME/arguments"
 grep -Fxq -- 'https://chatgpt.com/' "$HOME/arguments"
 if grep -Eq -- 'ignore-certificate|no-sandbox|disable-web-security' "$HOME/arguments";then exit 1;fi
 touch "$profile/fixture"
done
test -f "$profile/fixture"
ln -s nowhere "$profile/SingletonLock"
if run;then exit 1;fi
grep -q 'in use' "$tmp/log"
echo "PASS Chrome missing, system and user installations, spaces, loopback CDP, profile reuse and profile lock"
