#!/bin/bash
# Copyright (c) 2026 Software Security Consultants, LLC.
# SPDX-License-Identifier: MIT
set -eu
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
export RUSTUP_HOME=${RUSTUP_HOME:-$HOME/.rustup}
trap 'rm -rf "$tmp"' EXIT
export CARGO_HOME=${CARGO_HOME:-$HOME/.cargo} CARGO_NET_OFFLINE=true
mkdir "$tmp/run" "$tmp/repo"
tar --exclude=.git --exclude=dist --exclude=target -cf - . | tar -xf - -C "$tmp/repo"
cd "$tmp/repo"
sed -i -E 's/"key":"[^"]+"/"key":null/' protocol/rules/source.json
export CARGO_TARGET_DIR="$tmp/target"
sed -i "s|/usr/bin/secret-tool|$(command -v secret-tool)|" crates/desktop/src/identity/keystore.rs
export HOME="$tmp" XDG_RUNTIME_DIR="$tmp/run" XDG_DATA_HOME="$tmp/data" XDG_CONFIG_HOME="$tmp/config" XDG_CACHE_HOME="$tmp/cache"
unset GNOME_KEYRING_CONTROL DISPLAY
dbus-run-session -- bash -ec '
echo disposable | gnome-keyring-daemon --unlock --components=secrets
QD_DISPOSABLE_PUBLISHER=yes cargo test --locked --manifest-path crates/publisher/Cargo.toml disposable_recovery -- --ignored
# A throwaway credential in this private D-Bus, never a release password.
service=com.softwaresecurityconsultants.quilldrop.publisher.v1
secret-tool clear service "$service" account desktop
fixture="local regression password only"
printf "%s\n%s\n" "$fixture" "$fixture" | script -qec "bash packaging/macos/sign.sh init 1 --recovery" /dev/null >"$HOME/created"
backup="$HOME/.quilldrop-publisher/publisher-v1.qdkey"
grep -Fq "$backup" "$HOME/created"
test "$(stat -c %a "$backup")" = 600
grep -q "^Quilldrop-Publisher-v1[.]" "$backup"
bash packaging/macos/sign.sh public >"$HOME/original"
printf "%s\n" "$fixture" | script -qec "bash packaging/macos/sign.sh recovery" /dev/null >"$HOME/verified"
grep -q "Encrypted key pair verified" "$HOME/verified"
if printf "wrong\n" | script -qec "bash packaging/macos/sign.sh recovery" /dev/null >/dev/null; then exit 1; fi
secret-tool clear service "$service" account desktop
if printf "wrong\nRESTORE\n" | script -qec "bash packaging/macos/sign.sh restore" /dev/null >/dev/null; then exit 1; fi
if secret-tool lookup service "$service" account desktop >/dev/null; then exit 1; fi
printf "%s\nRESTORE\n" "$fixture" | script -qec "bash packaging/macos/sign.sh restore" /dev/null >"$HOME/restored"
bash packaging/macos/sign.sh public >"$HOME/after"
cmp "$HOME/original" "$HOME/after"
echo PASS publisher recovery file, password checks and restore
bash packaging/macos/sign.sh init 1 </dev/null
cp "$HOME/.quilldrop-publisher/public/rules.json" "$HOME/first"
bash packaging/macos/sign.sh init 1 </dev/null
cmp "$HOME/first" "$HOME/.quilldrop-publisher/public/rules.json"
bash packaging/macos/sign.sh public | grep -q "SHA-256"
if bash packaging/macos/sign.sh init 1 --recovery </dev/null; then exit 1; fi
bash packaging/macos/sign.sh sign 2 </dev/null
bash packaging/macos/sign.sh sign 1 --content
cp "$HOME/.quilldrop-publisher/public/content.json" "$HOME/content-copy"
bash packaging/macos/sign.sh sign 1 --content
cmp "$HOME/content-copy" "$HOME/.quilldrop-publisher/public/content.json"
bash packaging/macos/sign.sh verify --content
revision=$(grep -m1 revision protocol/rules/browser.json | tr -dc "0-9")
bash packaging/macos/sign.sh sign "$revision" protocol/rules/browser.json --browser
bash packaging/macos/sign.sh verify --browser
bash packaging/macos/sign.sh verify
echo test >"$HOME/test.dmg"
cargo run --locked --quiet -p quilldrop-publish -- --metadata release 0.5.59 "$HOME/test.dmg"
cp "$HOME/.quilldrop-publisher/public/release.json" "$HOME/release"
cargo run --locked --quiet -p quilldrop-publish -- --metadata release 0.5.59 "$HOME/test.dmg"
cmp "$HOME/release" "$HOME/.quilldrop-publisher/public/release.json"
secret-tool clear service com.softwaresecurityconsultants.quilldrop.publisher.v1 account desktop
if bash packaging/macos/sign.sh sign 3 </dev/null; then exit 1; fi
if secret-tool lookup service com.softwaresecurityconsultants.quilldrop.publisher.v1 account desktop >/dev/null; then exit 1; fi
bash packaging/macos/sign.sh verify
echo PASS publisher key reuse, missing key rejection and preserved last signature
'
