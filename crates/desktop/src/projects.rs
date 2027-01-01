// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
use crate::archive::*;
use crate::keystore::{KeyStore, Platform};
use std::{
    fs,
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::PathBuf,
};
use zeroize::Zeroizing;
const SERVICE: &str = "com.softwaresecurityconsultants.quilldrop.project.v1";
fn root() -> Result<PathBuf> {
    #[cfg(target_os = "linux")]
    let p = PathBuf::from(std::env::var_os("HOME").ok_or("No home folder")?)
        .join(".local/share/Quilldrop/Projects");
    #[cfg(target_os = "macos")]
    let p = PathBuf::from(std::env::var_os("HOME").ok_or("No home folder")?)
        .join("Library/Application Support/Quilldrop/Projects");
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&p)
        .map_err(|_| "Cannot create project folder")?;
    if p.is_symlink() || !p.is_dir() {
        return Err("Invalid project folder".into());
    }
    Ok(p)
}
fn path(id: &str) -> Result<PathBuf> {
    if !valid(id) {
        return Err("Invalid project ID".into());
    }
    Ok(root()?.join(format!("{id}.qdp")))
}
#[tauri::command]
pub fn save_project(data: String) -> Result<String> {
    let id = random::<16>()?
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let p = path(&id)?;
    let key = Zeroizing::new(random::<32>()?);
    let bytes = encrypt(&id, &key[..], data.into_bytes())?;
    let mut file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&p)
        .map_err(|_| "Cannot create project")?;
    if file
        .write_all(&bytes)
        .and_then(|_| file.sync_all())
        .is_err()
    {
        let _ = fs::remove_file(p);
        return Err("Cannot save project".into());
    }
    if Platform.put(SERVICE, &id, &key[..]).is_err() {
        let _ = fs::remove_file(p);
        return Err("Keychain unavailable. Project was not saved.".into());
    }
    Ok(id)
}
#[tauri::command]
pub fn list_projects() -> Result<Vec<(String, u64)>> {
    let mut out = vec![];
    for entry in fs::read_dir(root()?).map_err(|_| "Cannot list projects")? {
        let e = entry.map_err(|_| "Cannot read project entry")?;
        let name = e.file_name();
        if let Some(id) = name
            .to_str()
            .and_then(|s| s.strip_suffix(".qdp"))
            .filter(|s| valid(s))
        {
            if !e.file_type().is_ok_and(|t| t.is_file()) {
                continue;
            }
            let stamp = e
                .metadata()
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map_or(0, |d| d.as_secs());
            out.push((id.to_owned(), stamp))
        }
    }
    out.sort_by_key(|v| std::cmp::Reverse(v.1));
    Ok(out)
}
#[tauri::command]
pub fn open_project(id: String) -> Result<String> {
    let p = path(&id)?;
    if p.is_symlink() || !p.is_file() {
        return Err("Project unavailable".into());
    }
    let mut bytes = vec![];
    fs::File::open(p)
        .and_then(|f| f.take((MAX + 33) as u64).read_to_end(&mut bytes))
        .map_err(|_| "Cannot read project")?;
    let key = Platform
        .get(SERVICE, &id)
        .map_err(|_| "Project key access denied")?
        .ok_or("Project key unavailable")?;
    decrypt(&id, &key, bytes)
}
#[tauri::command]
pub fn delete_project(id: String) -> Result<()> {
    let p = path(&id)?;
    // Never destroy a snapshot after a denied lookup or failed authentication.
    let verified = Zeroizing::new(open_project(id.clone())?);
    drop(verified);
    Platform
        .remove(SERVICE, &id)
        .map_err(|_| "Key removal unconfirmed")?;
    if !matches!(Platform.get(SERVICE, &id), Ok(None)) {
        return Err("Key removal unconfirmed".into());
    }
    match fs::remove_file(&p) {
        Ok(()) => (),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
        _ => return Err("Key removed. Review the residual encrypted file.".into()),
    }
    if p.try_exists().unwrap_or(true) || !matches!(Platform.get(SERVICE, &id), Ok(None)) {
        return Err("Deletion could not be confirmed".into());
    }
    Ok(())
}

#[cfg(all(test, target_os = "macos"))]
#[test]
#[ignore = "Uses the current user's Mac Keychain for a fresh disposable project"]
fn disposable_project_keychain_roundtrip() {
    let sample = "Blue Lantern";
    let id = save_project(sample.into()).unwrap();
    let key_ok = Platform
        .get(SERVICE, &id)
        .unwrap()
        .map(|key| key.len() == 32)
        .unwrap_or(false);
    let listed = list_projects().map(|v| v.iter().any(|(k, _)| k == &id));
    let opened = open_project(id.clone());
    delete_project(id.clone()).unwrap();
    assert!(Platform.get(SERVICE, &id).unwrap().is_none());
    assert!(!path(&id).unwrap().exists());
    assert!(key_ok && listed.unwrap());
    assert_eq!(opened.unwrap(), sample);
}
