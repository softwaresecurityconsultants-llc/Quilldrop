// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
use super::platform;
#[path = "../../crates/desktop/src/api/http.rs"]
mod http;
use std::{
    env,
    io::{Read, Write},
};
type Result<T> = std::result::Result<T, &'static str>;
fn policy() -> Result<()> {
    let mut dir = if cfg!(target_os = "macos") {
        std::path::PathBuf::from(env::var_os("HOME").ok_or("HOME")?)
            .join("Library/Application Support")
    } else if let Some(p) = env::var_os("XDG_DATA_HOME") {
        p.into()
    } else {
        std::path::PathBuf::from(env::var_os("HOME").ok_or("HOME")?).join(".local/share")
    };
    dir.push("com.softwaresecurityconsultants.quilldrop/tls-policy");
    platform::init(
        dir,
        Box::new(|v| {
            if let Some(r) = v["reports"].get("openai") {
                if r["system"] != true {
                    eprintln!("OpenAI TLS blocked: system trust failed.")
                } else if v["strict"] == true {
                    eprintln!(
                        "OpenAI TLS blocked: restricted CA verification failed in Strict mode."
                    )
                } else {
                    eprintln!("OpenAI TLS warning: only system trust passed. HTTPS traffic could be inspected.")
                }
            }
        }),
    )?;
    if env::var("QD_STRICT_TLS").as_deref() == Ok("1") {
        platform::require_strict()?
    }
    Ok(())
}
pub fn run(args: &[String]) -> Result<()> {
    if args.len() == 2 && args[1] == "--check-tls" {
        policy()?;
        drop(http::connect()?);
        println!("OpenAI TLS allowed under current policy. No HTTP request sent to OpenAI.");
        return Ok(());
    }
    if args.len() != 4 {
        return Err("usage: api-http METHOD PATH MIME");
    }
    let key = zeroize::Zeroizing::new(env::var("OPENAI_API_KEY").map_err(|_| "missing API key")?);
    let mut body = vec![];
    std::io::stdin()
        .take(2_000_000)
        .read_to_end(&mut body)
        .map_err(|_| "input")?;
    let output = request(&key, &args[1], &args[2], &args[3], &body)?;
    std::io::stdout().write_all(&output).map_err(|_| "output")
}
pub fn request(key: &str, method: &str, path: &str, mime: &str, body: &[u8]) -> Result<Vec<u8>> {
    static POLICY: std::sync::OnceLock<Result<()>> = std::sync::OnceLock::new();
    (*POLICY.get_or_init(policy))?;
    http::request(key, method, path, mime, body)
}
