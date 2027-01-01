#!/bin/bash
# Copyright (c) 2026 Software Security Consultants, LLC.
# SPDX-License-Identifier: MIT
# Isolated Linux Secret Service. Only --live permits a real key and one paid pairing.
set -eu
set +x
umask 077
cd "$(dirname "$0")/../.."
case "${1:-}" in --live) : "${OPENAI_API_KEY:?Set privately}" ;; "") unset OPENAI_API_KEY ;; *) exit 2 ;; esac
credential=${OPENAI_API_KEY:-}; unset OPENAI_API_KEY DEBUG PWDEBUG NODE_DEBUG
for bin in cargo node chromium secret-tool gnome-keyring-daemon dbus-run-session;do command -v "$bin" >/dev/null;done
tmp=$(mktemp -d)
data=$(mktemp -d /dev/shm/qd-test.XXXXXXXX)
trap 'rm -rf "$tmp" "$data"' EXIT
mkdir "$tmp/src" "$data/run"
export CARGO_TARGET_DIR="$PWD/dist/api-ui-target"
cp crates/desktop/src/transfer/archive.rs crates/preflight/src/platform.rs "$tmp/src"
sed "s|/usr/bin/secret-tool|$(command -v secret-tool)|" crates/desktop/src/identity/keystore.rs >"$tmp/src/keystore.rs"
cat >"$tmp/Cargo.toml" <<'TOML'
[package]
name="qd-ui-test"
edition="2021"
version="0.1.0"
[dependencies]
rustls-platform-verifier="0.7.1"
ring="0.17.14"
base64="0.22"
zeroize="1.9"
serde_json="1"
rustls={version="0.23",default-features=false,features=["std","ring","tls12"]}
TOML
echo "#[path=\"$PWD/crates/desktop/src/api/mod.rs\"] mod api;" >"$tmp/src/main.rs"
cat >>"$tmp/src/main.rs" <<'RUST'

mod archive;
mod keystore;
mod platform;
use serde_json::{json,Value};
fn main(){
 platform::init(std::env::temp_dir().join("policy"),Box::new(|_|eprintln!("TLS report updated"))).unwrap();
 let v:Value=serde_json::from_reader(std::io::stdin()).unwrap();
 let get=|k:&str|v[k].as_str().map(str::to_owned);
 let result=api::dispatch(v["action"].as_str().unwrap(),get("key"),get("model"),v["cents"].as_u64().and_then(|n|n.try_into().ok()),get("invitation"),get("fingerprint"));
 println!("{}",match result {Ok(v)=>json!({"ok":v}),Err(code)=>json!({"err":code})});
}
RUST
sed -i '1i#![allow(dead_code)]' "$tmp/src/main.rs"
env -u OPENAI_API_KEY cargo test --offline --manifest-path "$tmp/Cargo.toml"
env -u OPENAI_API_KEY cargo build --offline --manifest-path "$tmp/Cargo.toml"
export HOME="$data" XDG_RUNTIME_DIR="$data/run" XDG_DATA_HOME="$data/data" XDG_CONFIG_HOME="$data/config" XDG_CACHE_HOME="$data/cache" TMPDIR="$tmp"
unset DBUS_SESSION_BUS_ADDRESS GNOME_KEYRING_CONTROL DISPLAY WAYLAND_DISPLAY
printf "%s" "$credential" | dbus-run-session -- bash -ec 'head -c 32 /dev/urandom | base64 | env -u OPENAI_API_KEY gnome-keyring-daemon --unlock --components=secrets
node tests/api/linux-ui.js "$@"' bash "$@"
