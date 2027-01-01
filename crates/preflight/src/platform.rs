// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
//! The platform always authenticates the peer. The bundled roots can only narrow access.
use rustls::{
    client::danger::ServerCertVerifier,
    pki_types::{CertificateDer, ServerName, UnixTime},
    RootCertStore,
};
use rustls_platform_verifier::{BuilderVerifierExt, Verifier};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    fs,
    io::Write,
    path::{Path, PathBuf},
    sync::{Mutex, OnceLock},
    time::{SystemTime, UNIX_EPOCH},
};

type Result<T> = std::result::Result<T, &'static str>;
#[derive(Default)]
struct State {
    strict: bool,
    unreadable: bool,
    path: Option<PathBuf>,
    reports: BTreeMap<&'static str, Value>,
    revision: u64,
}
static STATE: OnceLock<Mutex<State>> = OnceLock::new();
type Notify = Box<dyn Fn(Value) + Send + Sync>;
static NOTIFY: OnceLock<Notify> = OnceLock::new();
fn state() -> Result<std::sync::MutexGuard<'static, State>> {
    STATE
        .get_or_init(Default::default)
        .lock()
        .map_err(|_| "policy")
}
fn load(path: &Path) -> Result<bool> {
    match fs::read(path) {
        Ok(v) if v == b"strict\n" => Ok(true),
        Ok(v) if v == b"system\n" => Ok(false),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && !path.is_symlink() => Ok(false),
        _ => Err("policy"),
    }
}
fn save(path: &Path, strict: bool) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let parent = path.parent().ok_or("policy")?;
    fs::create_dir_all(parent).map_err(|_| "policy")?;
    let tmp = parent.join(format!(
        ".tls-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| "policy")?
            .as_nanos()
    ));
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(|_| "policy")?;
    if file
        .write_all(if strict { b"strict\n" } else { b"system\n" })
        .and_then(|_| file.sync_all())
        .and_then(|_| fs::rename(&tmp, path))
        .is_err()
    {
        let _ = fs::remove_file(tmp);
        return Err("policy");
    }
    Ok(())
}
pub fn init(path: PathBuf, notify: Notify) -> Result<()> {
    let mut s = state()?;
    let setting = load(&path);
    s.unreadable = setting.is_err();
    s.strict = setting.unwrap_or(true);
    s.path = Some(path);
    NOTIFY.set(notify).map_err(|_| "policy")
}
impl State {
    fn view(&self) -> Value {
        json!({"strict":self.strict,"unreadable":self.unreadable,"reports":self.reports,"revision":self.revision})
    }
    fn update(&mut self, strict: bool) -> Result<()> {
        save(self.path.as_deref().ok_or("policy")?, strict)?;
        self.strict = strict;
        self.unreadable = false;
        self.revision += 1;
        Ok(())
    }
}
pub fn settings(change: Option<bool>) -> Result<Value> {
    let mut s = state()?;
    if let Some(v) = change {
        s.update(v)?
    }
    Ok(s.view())
}
fn decision(system: bool, reference: bool, strict: bool) -> Result<()> {
    if !system {
        Err("tls")
    } else if strict && !reference {
        Err("issuer")
    } else {
        Ok(())
    }
}
pub fn checked_roots(pem: &[u8]) -> Result<rustls::RootCertStore> {
    use rustls::pki_types::pem::PemObject;
    let hash = ring::digest::digest(&ring::digest::SHA256, pem).as_ref().iter().map(|b| format!("{b:02x}")).collect::<String>();
    if hash != "24c475a347c35d76e8084bddc7bde6e0eb0eadf252ef738c347bdf3af859a2fe" {
        return Err("policy");
    }
    let mut store = rustls::RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(pem) {
        store.add(cert.map_err(|_| "tls")?).map_err(|_| "tls")?;
    }
    if store.len() != 8 {
        return Err("tls");
    }
    Ok(store)
}
pub fn require_strict() -> Result<()> {
    state()?.strict = true;
    Ok(())
}
fn scope(host: &str) -> &'static str {
    match host {
        "chatgpt.com" => "chat",
        "api.openai.com" => "openai",
        _ => "preview",
    }
}
fn report(host: &str, system: bool, reference: bool, chain: &[CertificateDer<'_>]) -> Result<()> {
    let mut s = state()?;
    let key = scope(host);
    let result = decision(system, reference, s.strict);
    let mut changed = false;
    if !system || !reference {
        let fingerprint = chain.first().map(|cert| {
            ring::digest::digest(&ring::digest::SHA256, cert.as_ref())
                .as_ref()
                .iter()
                .map(|v| format!("{v:02x}"))
                .collect::<String>()
        });
        let data = json!({"system":system,"reference":reference,"fingerprint":fingerprint,"chainLength":chain.len()});
        if s.reports.get(key) != Some(&data) {
            s.reports.insert(key, data);
            changed = true;
        }
    } else if s.reports.remove(key).is_some() {
        changed = true
    }
    if changed {
        s.revision += 1;
        let snapshot = s.view();
        drop(s);
        if let Some(cb) = NOTIFY.get() {
            cb(snapshot)
        } else if system && !reference {
            eprintln!("TLS warning for {key}. System trust succeeded. Restricted verification did not pass.")
        }
    }
    result
}
fn provider() -> std::sync::Arc<rustls::crypto::CryptoProvider> {
    rustls::crypto::ring::default_provider().into()
}
pub fn config() -> Result<rustls::ClientConfig> {
    rustls::ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .map_err(|_| "tls")?
        .with_platform_verifier()
        .map_err(|_| "tls")
        .map(|b| b.with_no_client_auth())
}
fn reference_ok(
    host: &str,
    chain: &[CertificateDer<'_>],
    now: UnixTime,
    roots: Result<RootCertStore>,
) -> bool {
    let Ok(roots) = roots else { return false };
    let Ok(name) = ServerName::try_from(host) else {
        return false;
    };
    let Some((leaf, rest)) = chain.split_first() else {
        return false;
    };
    let Ok(verifier) =
        rustls::client::WebPkiServerVerifier::builder_with_provider(roots.into(), provider())
            .build()
    else {
        return false;
    };
    verifier
        .verify_server_cert(leaf, rest, &name, &[], now)
        .is_ok()
}
// CDP supplies the observed certificate chain. Browser security checks run before this.
pub fn browser(
    chain: &[CertificateDer<'_>],
    now: UnixTime,
    roots: Result<RootCertStore>,
) -> Result<()> {
    let (leaf, rest) = chain.split_first().ok_or("chain")?;
    let host = "chatgpt.com";
    let name = ServerName::try_from(host).unwrap();
    let valid = Verifier::new(provider())
        .map_err(|_| "tls")?
        .verify_server_cert(leaf, rest, &name, &[], now)
        .is_ok();
    report(
        host,
        valid,
        valid && reference_ok(host, chain, now, roots),
        chain,
    )
}
// Called immediately after an authenticated handshake, before any HTTP bytes or browser handoff.
pub fn handshake(
    host: &str,
    conn: &mut rustls::ClientConnection,
    socket: &mut std::net::TcpStream,
    roots: Result<RootCertStore>,
) -> Result<()> {
    let valid = conn.complete_io(socket).is_ok() && !conn.is_handshaking();
    let chain = conn.peer_certificates().unwrap_or_default();
    let valid = valid && !chain.is_empty();
    report(
        host,
        valid,
        valid && reference_ok(host, chain, UnixTime::now(), roots),
        chain,
    )
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn system_only_warns_by_default() {
        assert_eq!(decision(true, false, false), Ok(()))
    }
    #[test]
    fn strict_adds_a_gate() {
        assert_eq!(decision(true, false, true), Err("issuer"))
    }
    #[test]
    fn restricted_cannot_override_os() {
        for strict in [true, false] {
            for reference in [true, false] {
                assert_eq!(decision(false, reference, strict), Err("tls"))
            }
        }
    }
    #[test]
    fn both_accept_in_either_mode() {
        for strict in [true, false] {
            assert!(decision(true, true, strict).is_ok())
        }
    }
    #[test]
    fn settings_roundtrip() {
        let dir = std::env::temp_dir().join(format!(
            "qd-policy-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&dir).unwrap();
        let file = dir.join("tls-policy");
        assert!(!load(&file).unwrap());
        let mut s = State {
            path: Some(file.clone()),
            ..Default::default()
        };
        for v in [true, true, false, false, true] {
            s.update(v).unwrap();
            assert_eq!(load(&file), Ok(v));
            assert_eq!(s.strict, v)
        }
        fs::write(&file, "broken").unwrap();
        assert!(load(&file).is_err());
        s.path = Some(dir.clone());
        assert!(s.update(false).is_err());
        assert!(s.strict);
        fs::remove_file(file).unwrap();
        fs::remove_dir(dir).unwrap()
    }
}

#[test]
fn openai_policy() {
    assert_eq!(scope("api.openai.com"), "openai");
    assert_eq!(scope("api.openai.com.example"), "preview");
    assert!(checked_roots(b"invalid").is_err());
    for strict in [true, false] {
        assert!(decision(false,true,strict).is_err());
        assert_eq!(decision(true,false,strict).is_ok(), !strict);
        assert!(decision(true,true,strict).is_ok());
    }
}
