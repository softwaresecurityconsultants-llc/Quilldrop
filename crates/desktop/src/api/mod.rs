// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
// Only a newly entered credential crosses IPC. Never return credentials or remote errors.
use crate::{
    keystore::{KeyStore, Platform},
    platform,
};
use serde_json::{json, Value};
use std::sync::Mutex;
use zeroize::Zeroizing;
mod http;
mod pairing;
type Result<T> = std::result::Result<T, &'static str>;
const SERVICE: &str = "com.softwaresecurityconsultants.quilldrop.openai.v1";
const ACCOUNT: &str = "desktop";
static LOCK: Mutex<()> = Mutex::new(());
pub fn dispatch(
    action: &str,
    key: Option<String>,
    model: Option<String>,
    cents: Option<u32>,
    invitation: Option<String>,
    fingerprint: Option<String>,
) -> Result<Value> {
    let draft = key.map(Zeroizing::new);
    let _guard = LOCK.try_lock().map_err(|_| "busy")?;
    let store = &Platform;
    let read = || store.get(SERVICE, ACCOUNT).map_err(|_| "storage");
    if action == "save" {
        let k = draft.ok_or("invalid")?;
        if !valid(&k) {
            return Err("invalid");
        }
        store
            .put(SERVICE, ACCOUNT, k.as_bytes())
            .map_err(|_| "storage")?;
        if read()?.as_deref().map(Vec::as_slice) != Some(k.as_bytes()) {
            return Err("storage");
        }
        return Ok(json!(true));
    }
    if draft.is_some() {
        return Err("invalid");
    }
    match action {
        "status" => Ok(json!(read()?.is_some())),
        "forget" => {
            store.remove(SERVICE, ACCOUNT).map_err(|_| "storage")?;
            if read()?.is_some() {
                return Err("storage");
            }
            Ok(json!(false))
        }
        "test" | "pair" => {
            let model = model
                .as_deref()
                .filter(|m| matches!(*m, "gpt-5.4" | "gpt-5.4-mini"))
                .ok_or("model")?;
            let bytes = read()?.ok_or("missing")?;
            let key = std::str::from_utf8(&bytes)
                .ok()
                .filter(|s| valid(s))
                .ok_or("invalid")?;
            if action == "test" {
                let data = http::request(
                    key,
                    "GET",
                    &format!("models/{model}"),
                    "application/json",
                    &[],
                )?;
                let result: Value = serde_json::from_slice(&data).map_err(|_| "access")?;
                if result["id"] != model || result["object"] != "model" {
                    return Err("access");
                }
                return Ok(json!(true));
            }
            pairing::run(
                key,
                model,
                cents.unwrap_or_default(),
                invitation.as_deref().ok_or("invalid")?,
                fingerprint.as_deref().ok_or("invalid")?,
            )
        }
        _ => Err("invalid"),
    }
}
fn valid(k: &str) -> bool {
    k.starts_with("sk-")
        && (20..=512).contains(&k.len())
        && k.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn key_format() {
        let sample = "sk-example0000000000000000";
        assert!(valid(sample));
        for s in [
            "",
            "sk-",
            "invalid0000000000000000",
            "sk-example0000000000000000\r\n",
            "sk-example0000000000000000 ",
            "sk-example00000000000000é",
            &sample.repeat(30),
        ] {
            assert!(!valid(s))
        }
    }
    #[test]
    fn reject_unknown_before_storage() {
        for action in ["read", "dump", "save", "pair", "test"] {
            assert!(dispatch(action, None, Some("other".into()), None, None, None).is_err())
        }
    }
}
