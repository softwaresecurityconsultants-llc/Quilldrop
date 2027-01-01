// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
use crate::archive::Result;
use zeroize::Zeroizing;
pub trait KeychainProvider {
    fn get(&self, service: &str, id: &str) -> Result<Option<Zeroizing<Vec<u8>>>>;
    fn put(&self, service: &str, id: &str, key: &[u8]) -> Result<()>;
    fn remove(&self, service: &str, id: &str) -> Result<()>;
}
pub use self::KeychainProvider as KeyStore;

#[cfg(test)]
fn test_bytes() -> [u8; 32] {
    use std::io::Read;
    let mut bytes = [0; 32];
    std::fs::File::open("/dev/urandom")
        .unwrap()
        .read_exact(&mut bytes)
        .unwrap();
    bytes
}
#[cfg(test)]
pub fn contract(provider: &dyn KeychainProvider, service: &str, account: &str) {
    let other = format!("{account}-other");
    assert!(provider.get(service, account).unwrap().is_none());
    assert!(provider.get(service, &other).unwrap().is_none());
    let sample = Zeroizing::new(test_bytes());
    let second = Zeroizing::new(test_bytes());
    provider.put(service, account, &sample[..]).unwrap();
    provider.put(service, account, &sample[..]).unwrap();
    provider.put(service, &other, &second[..]).unwrap();
    assert!(provider.get(service, account).unwrap().unwrap().as_slice() == &sample[..]);
    provider.remove(service, account).unwrap();
    provider.remove(service, account).unwrap();
    assert!(provider.get(service, account).unwrap().is_none());
    assert!(provider.get(service, &other).unwrap().unwrap().as_slice() == &second[..]);
    provider.remove(service, &other).unwrap();
    assert!(provider.get(service, &other).unwrap().is_none());
}

#[cfg(target_os = "macos")]
pub struct MacKeychainProvider;
#[cfg(target_os = "macos")]
pub use self::MacKeychainProvider as Platform;
#[cfg(target_os = "macos")]
impl KeychainProvider for MacKeychainProvider {
    fn get(&self, s: &str, id: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
        match security_framework::passwords::get_generic_password(s, id) {
            Ok(k) => Ok(Some(Zeroizing::new(k))),
            Err(e) if e.code() == -25300 => Ok(None),
            _ => Err("Unlock Keychain and retry".into()),
        }
    }
    fn put(&self, s: &str, id: &str, k: &[u8]) -> Result<()> {
        if k.is_empty() {
            return Err("Empty key".into());
        }
        if self.get(s, id)?.as_deref().map(Vec::as_slice) == Some(k) {
            return Ok(());
        }
        security_framework::passwords::set_generic_password(s, id, k)
            .map_err(|_| "Keychain unavailable")?;
        match self.get(s, id)? {
            Some(saved) if saved.as_slice() == k => Ok(()),
            _ => Err("Keychain write unconfirmed".into()),
        }
    }
    fn remove(&self, s: &str, id: &str) -> Result<()> {
        match security_framework::passwords::delete_generic_password(s, id) {
            Ok(()) if self.get(s, id)?.is_none() => Ok(()),
            Err(e) if e.code() == -25300 => Ok(()),
            _ => Err("Keychain deletion failed. Retry deletion.".into()),
        }
    }
}
#[cfg(target_os = "linux")]
pub struct LinuxSecretService;
#[cfg(target_os = "linux")]
pub use self::LinuxSecretService as Platform;
#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use base64::{engine::general_purpose::STANDARD, Engine};
    use std::{
        io::Write,
        process::{Command, Stdio},
    };
    fn run(op: &str, s: &str, id: &str, key: Option<&[u8]>) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let mut cmd = Command::new("/usr/bin/secret-tool");
        cmd.arg(op);
        if key.is_some() {
            cmd.arg("--label=Quilldrop");
        }
        let err = "Secret Service unavailable. Unlock your keyring and retry.";
        let mut child = cmd
            .args(["service", s, "account", id])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|_| err)?;
        let mut input = child.stdin.take().ok_or(err)?;
        let written = key.map(|k| input.write_all(Zeroizing::new(STANDARD.encode(k)).as_bytes()));
        drop(input);
        let out = child.wait_with_output().map_err(|_| err)?;
        let bytes = Zeroizing::new(out.stdout);
        if matches!(written, Some(Err(_))) {
            return Err(err.into());
        }
        if !out.status.success() {
            if op != "store"
                && out.status.code() == Some(1)
                && out.stderr.is_empty()
                && bytes.is_empty()
            {
                return Ok(None);
            }
            return Err(err.into());
        }
        if op != "lookup" {
            return Ok(None);
        }
        let k = STANDARD
            .decode(bytes.strip_suffix(b"\n").unwrap_or(&bytes))
            .map_err(|_| err)?;
        if k.is_empty() {
            return Err(err.into());
        }
        Ok(Some(Zeroizing::new(k)))
    }
    impl KeychainProvider for LinuxSecretService {
        fn get(&self, s: &str, id: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
            run("lookup", s, id, None)
        }
        fn put(&self, s: &str, id: &str, k: &[u8]) -> Result<()> {
            if k.is_empty() {
                return Err("Empty key".into());
            }
            if self.get(s, id)?.as_deref().map(Vec::as_slice) == Some(k) {
                return Ok(());
            }
            run("store", s, id, Some(k))?;
            if self.get(s, id)?.as_deref().map(Vec::as_slice) != Some(k) {
                return Err("Key storage unconfirmed".into());
            }
            Ok(())
        }
        fn remove(&self, s: &str, id: &str) -> Result<()> {
            run("clear", s, id, None)?;
            Ok(())
        }
    }
}

#[cfg(all(test, target_os = "macos"))]
#[test]
#[ignore = "Uses unique disposable Keychain entries"]
fn mac_provider_roundtrip() {
    let id = base64::Engine::encode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        test_bytes(),
    );
    contract(&MacKeychainProvider, "com.softwaresecurityconsultants.quilldrop.qa.provider", &id)
}
