#!/bin/bash
# Copyright (c) 2026 Software Security Consultants, LLC.
# SPDX-License-Identifier: MIT
# Exercise the production Rust store in an isolated process with an in-memory Keychain.
set -eu
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/src"
cp crates/desktop/src/transfer/archive.rs "$tmp/src/"
sed '/^#\[tauri::command\]/d;s/use security_framework::passwords::\*/use crate::fake::*/' crates/desktop/src/projects.rs >"$tmp/src/projects.rs"
sed '/^#\[cfg(target_os.*linux/,$d; /^#\[cfg(target_os.*macos/d;s/security_framework::passwords/crate::fake/g' crates/desktop/src/identity/keystore.rs >"$tmp/src/keystore.rs"
cat >"$tmp/Cargo.toml"  <<'EOF'
[package]
name="project-tests"
edition="2021"
version="0.1.0"
[dependencies]
ring="=0.17.14"
zeroize="=1.9.2"
EOF
cat >"$tmp/src/lib.rs" <<'EOF'
#![cfg(test)]
mod archive;
mod projects;
mod keystore;
mod fake {
use std::{collections::HashMap,sync::{Mutex,LazyLock}};
static KEYS:LazyLock<Mutex<HashMap<String,Vec<u8>>>>=LazyLock::new(Default::default);
#[derive(Debug)]
pub struct ErrCode(i32);
impl ErrCode{pub fn code(&self)->i32{self.0}}
fn check(service:&str)->Result<(),ErrCode>{
assert_eq!(service,"com.softwaresecurityconsultants.quilldrop.project.v1");
if std::env::var_os("LOCKED").is_some(){return Err(ErrCode(-1))}
Ok(())
}
pub fn set_generic_password(s:&str,id:&str,k:&[u8])->Result<(),ErrCode>{
check(s)?;assert_eq!(k.len(),32);
assert!(KEYS.lock().unwrap().insert(id.into(),k.to_vec()).is_none());Ok(())
}
pub fn get_generic_password(s:&str,id:&str)->Result<Vec<u8>,ErrCode>{
check(s)?;KEYS.lock().unwrap().get(id).cloned().ok_or(ErrCode(-25300))
}
pub fn delete_generic_password(s:&str,id:&str)->Result<(),ErrCode>{
check(s)?;KEYS.lock().unwrap().remove(id).ok_or(ErrCode(-25300))?;Ok(())
}
}
#[test]
fn lifecycle(){
use projects::*;
use std::{env,fs};
env::set_var("HOME",env!("CARGO_MANIFEST_DIR"));
env::remove_var("LOCKED");
keystore::contract(&keystore::Platform,"com.softwaresecurityconsultants.quilldrop.project.v1","fixture");
let a=save_project("private URL".into()).unwrap();
let b=save_project("private URL".into()).unwrap();
let key=|id:&str|fake::get_generic_password("com.softwaresecurityconsultants.quilldrop.project.v1",id);
assert_ne!(key(&a).unwrap(),key(&b).unwrap());
assert_eq!(list_projects().unwrap().len(),2);
assert!(delete_project("../bad".into()).is_err());
let p=std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(".local/share/Quilldrop/Projects").join(format!("{a}.qdp"));
let bytes=fs::read(&p).unwrap();
assert!(!bytes.windows(7).any(|s|s==b"private"));
env::set_var("LOCKED","1");
assert!(open_project(a.clone()).is_err());
assert!(save_project("sample".into()).is_err());
assert!(delete_project(a.clone()).is_err());
env::remove_var("LOCKED");
assert_eq!(list_projects().unwrap().len(),2);
assert_eq!(open_project(a.clone()).unwrap(),"private URL");
fs::write(&p,&bytes[..16]).unwrap();
assert!(open_project(a.clone()).is_err());
assert!(delete_project(a.clone()).is_err());assert!(p.exists()&&key(&a).is_ok());
fs::write(&p,&bytes).unwrap();
let original=key(&a).unwrap();let svc="com.softwaresecurityconsultants.quilldrop.project.v1";
fake::delete_generic_password(svc,&a).unwrap();
assert_eq!(open_project(a.clone()).unwrap_err(),"Project key unavailable");
assert!(delete_project(a.clone()).is_err());assert_eq!(fs::read(&p).unwrap(),bytes);
fake::set_generic_password(svc,&a,&[7;32]).unwrap();
assert_eq!(open_project(a.clone()).unwrap_err(),"Project authentication failed");
assert!(delete_project(a.clone()).is_err());assert!(p.exists());
fake::delete_generic_password(svc,&a).unwrap();fake::set_generic_password(svc,&a,&original).unwrap();
delete_project(a.clone()).unwrap();
assert!(!p.exists()&&key(&a).is_err());
assert!(delete_project(a).is_err());
assert_eq!(open_project(b.clone()).unwrap(),"private URL");
delete_project(b).unwrap();
assert!(list_projects().unwrap().is_empty());
}
EOF
cargo test --manifest-path "$tmp/Cargo.toml" --offline
