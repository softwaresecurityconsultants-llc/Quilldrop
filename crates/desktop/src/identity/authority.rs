// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
// The provider signs typed statements for invitations and complete setup ZIP digests.
use base64::{engine::general_purpose::STANDARD, Engine};
use std::{fs, io::Write, path::Path};
#[derive(serde::Serialize)]
pub struct Attestation {
    pub public: String,
    pub signature: String,
}
pub trait Authority {
    fn sign(&self, statement: &[u8], expected: Option<&str>) -> Result<Attestation, ()>;
}

pub fn issue(dir: &Path, id: &str, fp: &str, signer: &dyn Authority) -> Result<Attestation, ()> {
    if id.len() != 36
        || !id.bytes().enumerate().all(|(n, b)| {
            if [8, 13, 18, 23].contains(&n) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
        || !matches!(fp.len(), 40 | 64)
        || !fp
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_lowercase())
    {
        return Err(());
    }
    fs::create_dir_all(dir).map_err(|_| ())?;
    let lock = fs::File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open(dir.join("identity.lock"))
        .map_err(|_| ())?;
    lock.lock().map_err(|_| ())?;
    let pin = dir.join("MacIdentity.pub");
    let old = read_pin(&pin)?;
    let statement = format!("Quilldrop Mac invitation v1\n{id}\n{fp}");
    let result = signer.sign(statement.as_bytes(), old.as_deref())?;
    match old {
        Some(ref key) if *key != result.public => return Err(()),
        None => fs::File::create_new(pin)
            .and_then(|mut f| {
                f.write_all(result.public.as_bytes())?;
                f.sync_all()
            })
            .map_err(|_| ())?,
        _ => {}
    }
    Ok(result)
}

pub fn sign_setup(dir: &Path, digest: &str, signer: &dyn Authority) -> Result<Attestation, ()> {
    if digest.len() != 64
        || !digest
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return Err(());
    }
    let pin = read_pin(&dir.join("MacIdentity.pub"))?.ok_or(())?;
    let statement = format!("Quilldrop setup ZIP v1\n{digest}");
    let result = signer.sign(statement.as_bytes(), Some(&pin))?;
    if result.public != pin {
        return Err(());
    }
    Ok(result)
}

pub fn read_pin(path: &Path) -> Result<Option<String>, ()> {
    match path.symlink_metadata() {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Ok(m) if m.is_file() && m.len() <= 128 => {}
        _ => return Err(()),
    }
    let data = fs::read_to_string(path).map_err(|_| ())?;
    let data = data.trim();
    let bytes = STANDARD.decode(data).map_err(|_| ())?;
    if bytes.len() != 65 || bytes[0] != 4 {
        return Err(());
    }
    Ok(Some(data.to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    struct Mock(Cell<usize>);
    impl Authority for Mock {
        fn sign(&self, msg: &[u8], expected: Option<&str>) -> Result<Attestation, ()> {
            if expected.is_none() {
                self.0.set(self.0.get() + 1)
            }
            Ok(Attestation {
                public: STANDARD.encode([4u8; 65]),
                signature: STANDARD.encode(msg),
            })
        }
    }
    #[test]
    fn pin_survives_relaunch_and_rejects_changes() {
        let dir = std::env::temp_dir().join(format!("qd-test-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let key = Mock(Cell::new(0));
        let fp = "A".repeat(40);
        let one = "1277b568-7cef-4391-b3a4-f6aeb8e6d703";
        let two = "1277b568-7cef-4391-b3a4-f6aeb8e6d704";
        let digest = "ab".repeat(32);
        assert!(sign_setup(&dir, &digest, &key).is_err());
        let first = issue(&dir, one, &fp, &key).unwrap();
        let second = issue(&dir, two, &fp, &key).unwrap();
        let zip = sign_setup(&dir, &digest, &key).unwrap();
        assert_eq!(first.public, zip.public);
        assert!(sign_setup(&dir, "short", &key).is_err());
        assert_eq!(first.public, second.public);
        assert_ne!(first.signature, second.signature);
        assert!(issue(&dir, "bad", &fp, &key).is_err());
        let mut other = [4u8; 65];
        other[1] = 7;
        fs::write(dir.join("MacIdentity.pub"), STANDARD.encode(other)).unwrap();
        assert!(issue(&dir, one, &fp, &key).is_err());
        fs::write(dir.join("MacIdentity.pub"), "broken").unwrap();
        assert!(issue(&dir, one, &fp, &key).is_err());
        assert_eq!(key.0.get(), 1);
        fs::remove_dir_all(dir).unwrap();
    }
}
