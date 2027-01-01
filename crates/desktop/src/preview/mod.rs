// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use ring::{
    digest::{digest, SHA256},
    signature::{UnparsedPublicKey, ECDSA_P256_SHA256_ASN1},
};
use crate::platform::checked_roots;
use serde_json::{json, Value};
use std::{
    fs::OpenOptions,
    io::Read,
    net::{TcpStream, ToSocketAddrs},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
type Check<T> = Result<T, &'static str>;
fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
fn hash(b: &[u8]) -> String {
    hex(digest(&SHA256, b).as_ref())
}
fn valid(s: &str, n: usize) -> bool {
    s.len() == n
        && s.bytes()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
}
fn now() -> Check<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "time")?
        .as_millis() as u64)
}
fn roots() -> Check<rustls::RootCertStore> {
    checked_roots(include_bytes!("preview.pem"))
}
pub fn openai_tls() -> Check<()> {
    tls("api.openai.com")
}
fn tls(host: &str) -> Check<()> {
    secure_stream(host).map(drop)
}
fn secure_stream(host: &str) -> Check<rustls::StreamOwned<rustls::ClientConnection, TcpStream>> {
    let cfg = crate::platform::config()?;
    let name = host.to_string().try_into().map_err(|_| "tls")?;
    let mut conn = rustls::ClientConnection::new(cfg.into(), name).map_err(|_| "tls")?;
    let limit = Duration::from_secs(12);
    let mut socket = (host, 443)
        .to_socket_addrs()
        .map_err(|_| "network")?
        .take(4)
        .find_map(|a| TcpStream::connect_timeout(&a, Duration::from_secs(3)).ok())
        .ok_or("network")?;
    socket.set_read_timeout(Some(limit)).map_err(|_| "network")?;
    socket.set_write_timeout(Some(limit)).map_err(|_| "network")?;
    crate::platform::handshake(host, &mut conn, &mut socket, roots())?;
    Ok(rustls::StreamOwned::new(conn, socket))
}
fn verify(
    bytes: &[u8],
    host: &str,
    pin: &str,
    id: &str,
    nonce: &str,
    start: u64,
    ack: Option<&str>,
) -> Check<Value> {
    let outer: Value = serde_json::from_slice(bytes).map_err(|_| "file")?;
    let field = |k: &str| outer[k].as_str().ok_or("file");
    let public = STANDARD.decode(field("key")?).map_err(|_| "signature")?;
    if hash(&public) != pin {
        return Err("pin");
    }
    if public.len() != 91
        || hex(&public[..27]) != "3059301306072a8648ce3d020106082a8648ce3d03010703420004"
    {
        return Err("signature");
    }
    let body = field("body")?;
    let sig = STANDARD
        .decode(field("signature")?)
        .map_err(|_| "signature")?;
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, &public[26..])
        .verify(body.as_bytes(), &sig)
        .map_err(|_| "signature")?;
    let p: Value = serde_json::from_str(body).map_err(|_| "binding")?;
    if p["purpose"] != "Quilldrop thread lab v2"
        || p["nonce"] != nonce
        || p["audience"] != host
        || p["fingerprint"] != pin
        || p["binding"] != hash(format!("quilldrop-thread-v2/{id}").as_bytes())
    {
        return Err("binding");
    }
    let issued = p["issued"].as_u64().ok_or("time")?;
    let end = issued.checked_add(60000).ok_or("time")?;
    let time = now()?;
    if p["expires"] != end
        || time < start
        || time - start >= 60000
        || issued < start.saturating_sub(5000)
        || issued > time + 5000
        || time >= end
    {
        return Err("time");
    }
    let mut data = p["pairing"].clone();
    if !data.is_object() {
        return Err("binding");
    }
    if let Some(a) = ack {
        if data["kind"] != "listener-closing" || data["ack"] != hash(a.as_bytes()) {
            return Err("binding");
        }
        return Ok(json!({"receipt":true}));
    }
    data["nonce"] = json!(nonce);
    Ok(data)
}
pub fn run(config: &str, folder: &Path, send: impl FnOnce(String) -> bool) -> Check<String> {
    monitored(config, folder, send, || true)
}
pub fn monitored(
    config: &str,
    folder: &Path,
    send: impl FnOnce(String) -> bool,
    alive: impl Fn() -> bool,
) -> Check<String> {
    let args: Vec<_> = config.split_whitespace().collect();
    let (host, pin, id, nonce, ack) = match args.as_slice() {
        ["QD_CONNECT", h, p, url] => {
            let id = url
                .strip_prefix("https://chatgpt.com/local/")
                .or_else(|| url.strip_prefix("https://chatgpt.com/c/"))
                .ok_or("settings")?;
            (
                *h,
                *p,
                id,
                hex(&crate::archive::random::<32>().map_err(|_| "settings")?),
                None,
            )
        }
        ["ACK", h, n, s, p, id]
            if valid(n, 64) && s.len() == 86 && URL_SAFE_NO_PAD.decode(s).is_ok() =>
        {
            (*h, *p, *id, n.to_string(), Some(*s))
        }
        _ => return Err("settings"),
    };
    if !valid(
        host.strip_suffix("--3000--preview.chatgpt.site")
            .ok_or("settings")?,
        32,
    ) || !valid(pin, 64)
        || id.len() != 36
        || !id.bytes().enumerate().all(|(i, c)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                c == b'-'
            } else {
                c.is_ascii_hexdigit() && !c.is_ascii_uppercase()
            }
        })
    {
        return Err("settings");
    }
    if !folder.is_dir() {
        return Err("access");
    }
    tls(host)?;
    let (kind, path) = match ack {
        Some(a) => ("shutdown", format!("accept/{nonce}/{a}")),
        None => ("proof", format!("download/{nonce}")),
    };
    let file = folder.join(format!("Quilldrop-{nonce}-{kind}.json"));
    let start = now()?;
    let timer = Instant::now();
    if !send(format!("https://{host}/{path}")) {
        return Err("browser");
    }
    while timer.elapsed() < Duration::from_secs(60) {
        match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&file)
        {
            Ok(f) => {
                let m = f.metadata().map_err(|_| "file")?;
                if !m.is_file() || m.nlink() != 1 || m.len() > 8192 {
                    return Err("file");
                }
                if m.len() > 0 {
                    let mut bytes = Vec::new();
                    f.take(8193).read_to_end(&mut bytes).map_err(|_| "file")?;
                    if bytes.len() as u64 != m.len() {
                        return Err("file");
                    }
                    let mut data = verify(&bytes, host, pin, id, &nonce, start, ack)?;
                    let modified = m
                        .modified()
                        .map_err(|_| "file")?
                        .duration_since(UNIX_EPOCH)
                        .map_err(|_| "file")?
                        .as_nanos();
                    data["file"] = json!({"digest":hash(&bytes),"inode":m.ino().to_string(),"modified":modified.to_string()});
                    return Ok(data.to_string());
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Err(_) => return Err("access"),
        }
        if !alive() {
            return Err("closed");
        }
        std::thread::sleep(Duration::from_millis(300));
    }
    Err("timeout")
}

#[cfg(test)]
mod root_tests {
    use super::*;
    #[test]
    fn reference_bundle_is_intact() {
        assert_eq!(roots().unwrap().len(), 8);
        let mut changed = include_bytes!("preview.pem").to_vec();
        changed.push(b' ');
        assert!(matches!(checked_roots(&changed), Err("policy")));
    }
}
