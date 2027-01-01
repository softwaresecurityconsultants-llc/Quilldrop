// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
// Only the operator binary can create or restore an encrypted publisher backup.
use super::{ask, authority, identity, Result};
#[cfg(target_os = "linux")]
use super::{KeyStore, Platform};
use base64::{engine::general_purpose::STANDARD, Engine};
use ring::{
    aead, digest, pbkdf2,
    rand::{SecureRandom, SystemRandom},
    signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING},
};
use std::{
    env,
    fs::{self, File},
    io::{Read, Write},
    num::NonZeroU32,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;
const SERVICE: &str = "com.softwaresecurityconsultants.quilldrop.publisher.v1";
const PREFIX: &str = "Quilldrop-Publisher-v1.";
const INVALID: &str = "Incorrect recovery password or damaged publisher backup";
const MISMATCH: &str = "Publisher identity mismatch. No key was replaced.";
const TAKEN: &str =
    "Publisher already exists. No key was replaced. Use public or recovery to inspect it.";
const STORAGE: &str = "Unlock the publisher key store and retry";
type Bytes = Zeroizing<Vec<u8>>;

pub fn locked_directory() -> Result<(PathBuf, File)> {
    let home = PathBuf::from(env::var_os("HOME").ok_or("Missing home")?);
    if !home.is_absolute() {
        return Err("Use an absolute HOME".into());
    }
    let dir = home.join(".quilldrop-publisher");
    fs::create_dir_all(&dir).map_err(|_| "Cannot prepare publisher directory")?;
    let lock = File::options()
        .write(true)
        .create(true)
        .truncate(false)
        .custom_flags(libc::O_NOFOLLOW)
        .open(dir.join("identity.lock"))
        .map_err(|_| "Cannot open lock")?;
    lock.lock().map_err(|_| "Cannot lock signing identity")?;
    if dir.join("rules.pem").try_exists().map_err(|_| STORAGE)? {
        return Err("Legacy signing key found. Stop and plan migration.".into());
    }
    Ok((dir, lock))
}
fn generate() -> Result<Bytes> {
    let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &SystemRandom::new())
        .map_err(|_| "Cannot create publisher key")?;
    Ok(Zeroizing::new(doc.as_ref().to_vec()))
}
fn point(key: &[u8]) -> Result<Vec<u8>> {
    let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, key, &SystemRandom::new())
        .map_err(|_| INVALID)?;
    Ok(pair.public_key().as_ref().to_vec())
}
// Security.framework takes X9.63 public point || private scalar. Accept only
// ring's fixed P-256 PKCS#8 v1 encoding, after full key consistency validation.
#[cfg(any(target_os = "macos", test))]
fn x963(key: &[u8]) -> Result<Bytes> {
    let public = point(key)?;
    if key.len() != 138
        || key[32..36] != [1, 1, 4, 32]
        || key[68..73] != [0xa1, 0x44, 3, 0x42, 0]
        || key[73..] != public
    {
        return Err(INVALID.into());
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(97));
    bytes.extend_from_slice(&public);
    bytes.extend_from_slice(&key[36..68]);
    Ok(bytes)
}
fn cipher(password: &str, salt: &[u8]) -> Result<aead::LessSafeKey> {
    let mut key = Zeroizing::new([0; 32]);
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        NonZeroU32::new(600_000).unwrap(),
        salt,
        password.as_bytes(),
        &mut key[..],
    );
    Ok(aead::LessSafeKey::new(
        aead::UnboundKey::new(&aead::AES_256_GCM, &key[..]).map_err(|_| INVALID)?,
    ))
}
fn encrypt(key: &[u8], password: &str) -> Result<String> {
    if password.chars().count() < 16 || password.trim().is_empty() {
        return Err("Use a strong password of at least 16 characters".into());
    }
    let mut header = [0u8; 28];
    SystemRandom::new()
        .fill(&mut header)
        .map_err(|_| "Random generator unavailable")?;
    let mut body = Zeroizing::new(Vec::with_capacity(key.len() + 16));
    body.extend_from_slice(key);
    cipher(password, &header[..16])?
        .seal_in_place_append_tag(
            aead::Nonce::try_assume_unique_for_key(&header[16..]).map_err(|_| INVALID)?,
            aead::Aad::from(PREFIX.as_bytes()),
            &mut *body,
        )
        .map_err(|_| INVALID)?;
    let mut bytes = header.to_vec();
    bytes.extend_from_slice(&body);
    Ok(format!("{PREFIX}{}", STANDARD.encode(bytes)))
}
fn decrypt(text: &str, password: &str) -> Result<Bytes> {
    let mut bytes = Zeroizing::new(
        STANDARD
            .decode(text.strip_prefix(PREFIX).ok_or(INVALID)?)
            .map_err(|_| INVALID)?,
    );
    if bytes.len() != 28 + 138 + 16 {
        return Err(INVALID.into());
    }
    let (header, body) = bytes.split_at_mut(28);
    let raw = cipher(password, &header[..16])?
        .open_in_place(
            aead::Nonce::try_assume_unique_for_key(&header[16..]).map_err(|_| INVALID)?,
            aead::Aad::from(PREFIX.as_bytes()),
            body,
        )
        .map_err(|_| INVALID)?;
    point(raw)?;
    Ok(Zeroizing::new(raw.to_vec()))
}
fn read(path: &Path) -> Result<String> {
    let mut data = String::new();
    File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .and_then(|f| f.take(1025).read_to_string(&mut data))
        .map_err(|_| "Cannot read recovery file")?;
    if data.len() > 1024 {
        return Err(INVALID.into());
    }
    Ok(data.trim().to_owned())
}
fn save(path: &Path, key: &[u8], password: &str) -> Result<Bytes> {
    let text = encrypt(key, password)?;
    let mut f = File::options()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|_| "Cannot create backup. Existing files are never overwritten.")?;
    writeln!(f, "{text}")
        .and_then(|_| f.sync_all())
        .map_err(|_| "Backup incomplete. Key not imported.")?;
    File::open(path.parent().ok_or(INVALID)?)
        .and_then(|d| d.sync_all())
        .map_err(|_| "Cannot confirm backup directory write")?;
    let verified = decrypt(&read(path)?, password)?;
    if point(&verified)? != point(key)? {
        return Err(MISMATCH.into());
    }
    Ok(verified)
}
fn available() -> Result<()> {
    #[cfg(target_os = "linux")]
    let exists = Platform.get(SERVICE, "desktop")?.is_some();
    #[cfg(target_os = "macos")]
    let exists = identity::occupied(SERVICE).map_err(|_| STORAGE)?;
    if exists {
        Err(TAKEN.into())
    } else {
        Ok(())
    }
}
fn install(key: &[u8], expected: Option<&str>) -> Result<String> {
    let pin = STANDARD.encode(point(key)?);
    if expected.is_some_and(|p| p != pin) {
        return Err(MISMATCH.into());
    }
    available()?;
    #[cfg(target_os = "linux")]
    Platform.put(SERVICE, "desktop", key)?;
    #[cfg(target_os = "macos")]
    identity::import(SERVICE, &x963(key)?)
        .map_err(|_| "Keychain import failed. Keep the encrypted recovery file.")?;
    identity::sign_as(
        SERVICE,
        b"Quilldrop publisher recovery check v1",
        Some(&pin),
    )
    .map_err(|_| "Keychain readback failed. Keep the backup and check access.")?;
    Ok(pin)
}
fn spki(point: &[u8]) -> Vec<u8> {
    let mut der = vec![
        0x30, 0x59, 0x30, 0x13, 6, 7, 0x2a, 0x86, 0x48, 0xce, 0x3d, 2, 1, 6, 8, 0x2a, 0x86, 0x48,
        0xce, 0x3d, 3, 1, 7, 3, 0x42, 0,
    ];
    der.extend_from_slice(point);
    der
}
fn describe(point: &[u8]) {
    let der = spki(point);
    println!("Publisher public key (SPKI)  {}", STANDARD.encode(&der));
    let hash = digest::digest(&digest::SHA256, &der);
    println!(
        "SHA-256  {}",
        hash.as_ref()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    );
}
fn copy(text: &str) -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        use std::process::{Command, Stdio};
        let mut child = Command::new("/usr/bin/pbcopy")
            .stdin(Stdio::piped())
            .spawn()
            .map_err(|_| "Cannot open clipboard")?;
        let write = child
            .stdin
            .take()
            .ok_or("Clipboard unavailable")?
            .write_all(text.as_bytes());
        if child.wait().is_ok_and(|r| r.success()) && write.is_ok() {
            println!("Copied to the macOS clipboard.");
            return Ok(());
        }
    }
    let _ = text;
    Err("Copy requires a working macOS clipboard".into())
}
pub fn run(args: Vec<String>) -> Result<()> {
    let op = args.first().map(String::as_str).unwrap_or("");
    let clipboard = args.get(1).is_some_and(|arg| arg == "--copy");
    match op {
        "public" | "recovery" if args.len() == 1 || (args.len() == 2 && clipboard) => (),
        "restore" if args.len() <= 2 && !clipboard => (),
        "create" if args.len() == 1 => (),
        _ => return Err("Use public [--copy], recovery [--copy] or restore [FILE]".into()),
    }
    let (dir, _lock) = locked_directory()?;
    let path = dir.join("publisher-v1.qdkey");
    let pinfile = dir.join("publisher.pub");
    let local = authority::read_pin(&pinfile).map_err(|_| "Invalid local publisher pin")?;
    let source: serde_json::Value = serde_json::from_slice(
        &fs::read("protocol/rules/source.json").map_err(|_| "Missing protocol/rules/source.json")?,
    )
    .map_err(|_| "Invalid source configuration")?;
    let configured = match source.get("key") {
        Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::String(v)) => {
            let der = STANDARD.decode(v).map_err(|_| MISMATCH)?;
            if der.len() != 91 || der[26] != 4 || spki(&der[26..]) != der {
                return Err(MISMATCH.into());
            }
            Some(STANDARD.encode(&der[26..]))
        }
        _ => return Err(MISMATCH.into()),
    };
    if local.is_some() && configured.is_some() && local != configured {
        return Err(MISMATCH.into());
    }
    let expected = local.as_deref().or(configured.as_deref());
    if op == "public" {
        let public = STANDARD
            .decode(expected.ok_or("Initialize a publisher first")?)
            .map_err(|_| MISMATCH)?;
        describe(&public);
        if clipboard {
            copy(&STANDARD.encode(spki(&public)))?
        }
        return Ok(());
    }
    let source_path = if op == "restore" && args.len() == 2 {
        PathBuf::from(&args[1])
    } else {
        path.clone()
    };
    println!(
        "Encrypted publisher recovery file  {}",
        source_path.display()
    );
    let key = if op == "create" {
        if expected.is_some() {
            return Err(TAKEN.into());
        }
        available()?;
        if path.try_exists().map_err(|_| STORAGE)? {
            return Err("Backup exists. Use restore.".into());
        }
        let password = ask("New recovery password (16+ characters):", true)?;
        if *password != *ask("Confirm recovery password:", true)? {
            return Err("Passwords do not match".into());
        }
        save(&path, &generate()?, &password)?
    } else {
        let text = read(&source_path)?;
        let key = decrypt(&text, &ask("Recovery password:", true)?)?;
        let public = point(&key)?;
        if expected.is_some_and(|p| p != STANDARD.encode(&public)) {
            return Err(MISMATCH.into());
        }
        describe(&public);
        if op == "recovery" {
            println!("Encrypted key pair verified.");
            if clipboard {
                copy(&text)?
            }
            return Ok(());
        }
        available()?;
        if ask(
            "Check this fingerprint against your saved record. Type RESTORE to import:",
            false,
        )?
        .as_str()
            != "RESTORE"
        {
            return Err("Cancelled".into());
        }
        key
    };
    let pin = install(&key, expected)?;
    if local.is_none() {
        let mut out = File::options()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(pinfile)
            .map_err(|_| "Key imported. Cannot create pin.")?;
        out.write_all(pin.as_bytes())
            .and_then(|_| out.sync_all())
            .map_err(|_| "Key imported. Cannot confirm pin.")?;
    }
    if op == "create" {
        describe(&point(&key)?)
    }
    println!("Key store signing check passed. Retain your encrypted file and recovery password.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    const TEST: &str = "disposable fixture only";
    #[test]
    fn complete_key_and_apple_encoding() {
        let key = generate().unwrap();
        let encoded = x963(&key).unwrap();
        assert!(EcdsaKeyPair::from_private_key_and_public_key(
            &ECDSA_P256_SHA256_ASN1_SIGNING,
            &encoded[65..],
            &encoded[..65],
            &SystemRandom::new()
        )
        .is_ok());
        assert_eq!(spki(&encoded[..65]).len(), 91);
        assert!(x963(&key[..120]).is_err());
        assert!(encrypt(&key, "short").is_err());
        let text = encrypt(&key, TEST).unwrap();
        assert!(!text.contains(&STANDARD.encode(&key[..])));
        assert!(*decrypt(&text, TEST).unwrap() == *key);
        assert!(decrypt(&text, "wrong password").is_err());
        assert!(decrypt(&text[1..], TEST).is_err());
        assert!(decrypt(&text[..100], TEST).is_err());
        for index in [0, 16, 28, 181] {
            let mut data = STANDARD.decode(&text[PREFIX.len()..]).unwrap();
            data[index] ^= 1;
            assert!(decrypt(&format!("{PREFIX}{}", STANDARD.encode(data)), TEST).is_err());
        }
    }
    #[test]
    fn never_overwrite() {
        use std::os::unix::fs::PermissionsExt;
        let path = env::temp_dir().join(format!("qd-recovery-{}.qdkey", std::process::id()));
        let key = generate().unwrap();
        assert!(*save(&path, &key, TEST).unwrap() == *key);
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o077, 0);
        let old = read(&path).unwrap();
        assert!(save(&path, &generate().unwrap(), TEST).is_err());
        assert_eq!(read(&path).unwrap(), old);
        fs::remove_file(path).unwrap();
    }
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "Requires the disposable D-Bus session in tests/publisher-keys.sh"]
    fn disposable_recovery() {
        assert_eq!(env::var("QD_DISPOSABLE_PUBLISHER").as_deref(), Ok("yes"));
        available().unwrap();
        let key = generate().unwrap();
        let backup = encrypt(&key, TEST).unwrap();
        let saved = install(&decrypt(&backup, TEST).unwrap(), None).unwrap();
        assert!(install(&key, None).is_err());
        Platform.remove(SERVICE, "desktop").unwrap();
        assert!(install(&generate().unwrap(), Some(&saved)).is_err());
        available().unwrap();
        assert_eq!(
            install(&decrypt(&backup, TEST).unwrap(), Some(&saved)).unwrap(),
            saved
        );
    }
}
