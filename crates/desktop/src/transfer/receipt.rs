// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
use std::{fs, path::Path, time::UNIX_EPOCH};
pub fn retire(
    folder: &Path,
    nonce: &str,
    kind: &str,
    digest: &str,
    inode: &str,
    modified: &str,
    move_to_trash: impl FnOnce(&Path) -> Result<(), ()>,
) -> Result<(), ()> {
    use ring::digest::{digest as hash, SHA256};
    use std::os::unix::fs::MetadataExt;
    if nonce.len() != 64
        || !nonce.bytes().all(|b| b.is_ascii_hexdigit())
        || !matches!(kind, "proof" | "shutdown")
    {
        return Err(());
    }
    let file = folder.join(format!("Quilldrop-{nonce}-{kind}.json"));
    let check = || -> Result<(), ()> {
        let m = file.symlink_metadata().map_err(|_| ())?;
        if !m.is_file()
            || m.len() > 8192
            || m.nlink() != 1
            || m.ino().to_string() != inode
            || m.modified()
                .map_err(|_| ())?
                .duration_since(UNIX_EPOCH)
                .map_err(|_| ())?
                .as_nanos()
                .to_string()
                != modified
        {
            return Err(());
        }
        Ok(())
    };
    check()?;
    if hash(&SHA256, &fs::read(&file).map_err(|_| ())?)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>()
        != digest
    {
        return Err(());
    }
    check()?;
    move_to_trash(&file)
}
