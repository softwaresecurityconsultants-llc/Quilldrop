#!/bin/bash
# Copyright (c) 2026 Software Security Consultants, LLC.
# SPDX-License-Identifier: MIT
# Test real GNOME Secret Service in an isolated D-Bus and temporary home.
set -eu
umask 077
for tool in secret-tool gnome-keyring-daemon dbus-run-session cargo; do command -v "$tool" >/dev/null || { echo "Missing $tool" >&2; exit 1; }; done
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
export RUSTUP_HOME=${RUSTUP_HOME:-$HOME/.rustup}
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/src" "$tmp/run"
export CARGO_HOME=${CARGO_HOME:-$HOME/.cargo}
cp crates/desktop/src/transfer/archive.rs crates/desktop/src/identity/authority.rs "$tmp/src/"
cp crates/desktop/src/identity/linux.rs "$tmp/src/linux_identity.rs"
sed '/^#\[tauri::command\]/d' crates/desktop/src/projects.rs >"$tmp/src/projects.rs"
sed "s|/usr/bin/secret-tool|$(command -v secret-tool)|" crates/desktop/src/identity/keystore.rs >"$tmp/src/keystore.rs"
cat >"$tmp/Cargo.toml" <<'EOF'
[package]
name="linux_keys"
edition="2021"
version="0.1.0"
[dependencies]
ring="0.17.14"
zeroize="1.9"
base64="0.22"
serde={version="1",features=["derive"]}
EOF
cat >"$tmp/src/lib.rs" <<'EOF'
#![cfg(test)]
mod archive;
mod authority;
mod projects;
mod keystore;
mod linux_identity;
#[test]
fn real_secret_service(){
 use projects::*;
 use keystore::{Platform,KeyStore};
 use base64::{Engine,engine::general_purpose::STANDARD};
 let svc="com.softwaresecurityconsultants.quilldrop.project.v1";
 crate::keystore::contract(&Platform,"com.softwaresecurityconsultants.quilldrop.qa.provider","fixture");
 assert!(Platform.put(svc,"empty",&[]).is_err());
 assert!(Platform.get(svc,"empty").unwrap().is_none());
 let id=save_project("Blue Lantern".into()).unwrap();
 let second=save_project("Second".into()).unwrap();
 let bus=std::env::var_os("DBUS_SESSION_BUS_ADDRESS").unwrap();
 std::env::set_var("DBUS_SESSION_BUS_ADDRESS",format!("unix:path={}/missing",std::env::var("HOME").unwrap()));
 assert!(Platform.get(svc,&id).is_err());
 assert!(open_project(id.clone()).is_err());
 assert!(save_project("Failed write".into()).is_err());
 assert!(delete_project(id.clone()).is_err());
 assert_eq!(list_projects().unwrap().len(),2);
 std::env::set_var("DBUS_SESSION_BUS_ADDRESS",bus);
 assert_ne!(Platform.get(svc,&id).unwrap(),Platform.get(svc,&second).unwrap());
 assert_eq!(open_project(id.clone()).unwrap(),"Blue Lantern");
 delete_project(id.clone()).unwrap();
 assert!(Platform.get(svc,&id).unwrap().is_none());
 assert!(open_project(id).is_err());
 assert_eq!(open_project(second.clone()).unwrap(),"Second");
 let original=Platform.get(svc,&second).unwrap().unwrap();
 Platform.remove(svc,&second).unwrap();
 assert_eq!(open_project(second.clone()).unwrap_err(),"Project key unavailable");
 assert!(delete_project(second.clone()).is_err());
 Platform.put(svc,&second,&[1;32]).unwrap();
 assert!(delete_project(second.clone()).is_err());
 assert_eq!(Platform.get(svc,&second).unwrap().unwrap().as_slice(),&[1;32]);
 Platform.put(svc,&second,&original).unwrap();
 assert_eq!(open_project(second.clone()).unwrap(),"Second");
 delete_project(second).unwrap();
 assert!(list_projects().unwrap().is_empty());
 let path=std::path::PathBuf::from(std::env::var("HOME").unwrap()).join("Trust");
 let signer=linux_identity::Keychain;
 let a=authority::issue(&path,"12345678-1234-1234-1234-123456789abc",&"A".repeat(64),&signer).unwrap();
 let digest="d".repeat(64);
 let b=authority::sign_setup(&path,&digest,&signer).unwrap();
 assert_eq!(a.public,b.public);
 ring::signature::UnparsedPublicKey::new(&ring::signature::ECDSA_P256_SHA256_ASN1,STANDARD.decode(a.public).unwrap()).verify(format!("Quilldrop setup ZIP v1\n{digest}").as_bytes(),&STANDARD.decode(b.signature).unwrap()).unwrap();
 Platform.remove("com.softwaresecurityconsultants.quilldrop.signing.v1","desktop").unwrap();
 assert!(authority::sign_setup(&path,&digest,&signer).is_err());
 assert!(authority::issue(&path,"12345678-1234-1234-1234-123456789abc",&"A".repeat(64),&signer).is_err());
 assert!(Platform.get("com.softwaresecurityconsultants.quilldrop.signing.v1","desktop").unwrap().is_none());
}
EOF
chmod 700 "$tmp/run"
export HOME="$tmp" XDG_RUNTIME_DIR="$tmp/run" XDG_DATA_HOME="$tmp/data" XDG_CONFIG_HOME="$tmp/config" XDG_CACHE_HOME="$tmp/cache"
unset DBUS_SESSION_BUS_ADDRESS GNOME_KEYRING_CONTROL DISPLAY WAYLAND_DISPLAY
dbus-run-session -- bash -ec 'echo disposable | gnome-keyring-daemon --unlock --components=secrets
cargo test --offline --manifest-path "$HOME/Cargo.toml" real_secret_service'
