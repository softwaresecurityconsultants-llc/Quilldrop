// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
// Operator only. No publishing commands are registered with the desktop.
mod archive {
    pub type Result<T> = std::result::Result<T, String>;
}
#[path = "../../desktop/src/identity/keystore.rs"]
mod keystore;
use archive::Result;
use keystore::{KeyStore, Platform};
use std::{
    env, fs,
    io::{self, IsTerminal, Write},
};
use zeroize::Zeroizing;
type Secret = Zeroizing<String>;
fn ask(label: &str, secret: bool) -> Result<Secret> {
    if !io::stdin().is_terminal() {
        return Err("Use an interactive terminal".into());
    }
    eprint!("{label} ");
    io::stderr().flush().map_err(|_| "prompt")?;
    struct Restore(libc::termios);
    impl Drop for Restore {
        fn drop(&mut self) {
            unsafe {
                libc::tcsetattr(0, libc::TCSANOW, &self.0);
            }
            eprintln!()
        }
    }
    let _guard = if secret {
        unsafe {
            let mut old = std::mem::zeroed();
            if libc::tcgetattr(0, &mut old) != 0 {
                return Err("Terminal unavailable".into());
            }
            let mut mode = old;
            mode.c_lflag &= !libc::ECHO;
            if libc::tcsetattr(0, libc::TCSANOW, &mode) != 0 {
                return Err("Cannot hide password".into());
            }
            Some(Restore(old))
        }
    } else {
        None
    };
    let mut v = Secret::default();
    if io::stdin().read_line(&mut v).map_err(|_| "input")? == 0 {
        return Err("Cancelled".into());
    }
    while v.ends_with(['\n', '\r']) {
        v.pop();
    }
    Ok(v)
}
#[allow(dead_code)]
#[path = "../../desktop/src/identity/authority.rs"]
mod authority;
#[allow(dead_code)]
#[cfg(target_os = "linux")]
#[path = "../../desktop/src/identity/linux.rs"]
mod identity;
#[cfg(target_os = "macos")]
mod identity {
    include!("../../desktop/src/identity/macos.rs");
    include!("import_macos.rs");
}
mod recovery;
mod metadata;
fn sign_metadata() -> Result<()> {
    use std::io::Read;
    let mut bytes = Vec::new();
    io::stdin()
        .take(262145)
        .read_to_end(&mut bytes)
        .map_err(|_| "input")?;
    if bytes.len() > 262144 {
        return Err("Oversize request".into());
    }
    let request: serde_json::Value =
        serde_json::from_slice(&bytes).map_err(|_| "Invalid request")?;
    let result = attest(&request)?;
    println!(
        "{}",
        serde_json::to_string(&result).map_err(|_| "Signature format")?
    );
    Ok(())
}

fn attest(request: &serde_json::Value) -> Result<authority::Attestation> {
    let payload = request["payload"].as_str().ok_or("Missing payload")?;
    let expected = match &request["expected"] {
        serde_json::Value::String(s) if s.len() == 88 => Some(s.as_str()),
        serde_json::Value::Null if request["initialize"] == true => None,
        _ => return Err("Missing publisher pin".into()),
    };
    let domain = match request["kind"].as_str() {
        Some("rules") => "Quilldrop rules v1",
        Some("content") if expected.is_some() => "Quilldrop content v1",
        Some("release") => "Quilldrop release v1",
        _ => return Err("Unknown purpose".into()),
    };
    let (dir, _lock) = recovery::locked_directory()?;
    let pin = dir.join("publisher.pub");
    let prior = authority::read_pin(&pin).map_err(|_| "Unreadable publisher pin")?;
    if prior.is_none() && expected.is_none() && dir.join("publisher-v1.qdkey").try_exists().map_err(|_| "Cannot check recovery file")? {
        return Err("Recovery file exists. Use bash sign.sh restore before initializing.".into());
    }
    if prior.is_some() && expected.is_some() && prior.as_deref() != expected {
        return Err("Wrong publisher identity".into());
    }
    let message = format!("{domain}\n{payload}");
    let result = identity::sign_as(
        "com.softwaresecurityconsultants.quilldrop.publisher.v1",
        message.as_bytes(),
        expected.or(prior.as_deref()),
    )
    .map_err(|_| "Unlock the original publisher key store and retry. Do not replace the key.")?;
    if prior.is_none() {
        let tmp = dir.join("publisher.pub.new");
        fs::write(&tmp, &result.public)
            .and_then(|_| fs::rename(tmp, pin))
            .map_err(|_| "Cannot save public pin")?;
    }
    Ok(result)
}

fn main() -> Result<()> {
    if env::args().nth(1).as_deref() == Some("--metadata") {
        return metadata::run(env::args().skip(2).collect()).map_err(|e|e.to_string());
    }

    if env::args().nth(1).as_deref() == Some("--keys") {
        return recovery::run(env::args().skip(2).collect());
    }
    if env::args().nth(1).as_deref() == Some("--sign") {
        return sign_metadata();
    }
    Err("Use --keys, --sign or --metadata for local signing".into())
}
