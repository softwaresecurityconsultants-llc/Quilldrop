// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
// Deterministic source ZIP. Inspect exactly the bytes written, without globbing or following links.
use flate2::{write::DeflateEncoder, Compression};
use regex::bytes::Regex;
use std::{
    collections::HashSet,
    fs,
    io::{self, Write},
    path::{Component, Path},
};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
fn input(name: &str, deny: &Regex) -> Result<Vec<u8>> {
    let p = Path::new(name);
    if name.is_empty()
        || name.contains('\\')
        || name.split('/').any(|s| {
            s.is_empty()
                || s == "."
                || s == ".."
                || s == "node_modules"
                || s == "target"
                || s == ".git"
        })
        || p.components().any(|c| !matches!(c, Component::Normal(_)))
        || p.ancestors().any(Path::is_symlink)
        || !p.is_file()
    {
        return Err(format!("Invalid manifest path {name}").into());
    }
    let data = fs::read(p)?;
    inspect(name, &data, deny)?;
    Ok(data)
}
fn inspect(name: &str, data: &[u8], deny: &Regex) -> Result<()> {
    let p = Path::new(name);
    let ext = p
        .extension()
        .unwrap_or_default()
        .to_string_lossy()
        .to_ascii_lowercase();

    if matches!(
        ext.as_str(),
        "p12" | "pfx" | "jks" | "key" | "keystore" | "qdkey"
    ) || deny.is_match(data)
    {
        return Err(format!("Review required for {name}").into());
    }
    Ok(())
}
fn pack(root: &str) -> Result<Vec<u8>> {
    if !Regex::new(r"^Quilldrop-[0-9]+\.[0-9]+\.[0-9]+$")?.is_match(root.as_bytes()) {
        return Err("Invalid package name".into());
    }
    let deny = pattern()?;
    let mut zip = Vec::new();
    let mut central = Vec::new();
    let mut seen = HashSet::new();
    let list = fs::read_to_string("crates/publisher/files.txt")?;
    for name in list.lines() {
        if !seen.insert(name.to_lowercase()) {
            return Err("Duplicate manifest entry".into());
        }
        let data = input(name, &deny)?;
        let path = format!("{root}/{name}");
        let mut compressor = DeflateEncoder::new(Vec::new(), Compression::default());
        compressor.write_all(&data)?;
        let bytes = compressor.finish()?;
        let offset = u32::try_from(zip.len())?;
        let mode: u32 = if name.ends_with(".command") || name.ends_with(".sh") {
            0o100755
        } else {
            0o100644
        };
        // ZIP32 headers, UTF-8 flag, midnight 2026-01-01. No data descriptors.
        let mut meta = vec![];
        for v in [20u16, 0x800, 8, 0, 0x5c21] {
            meta.extend(v.to_le_bytes())
        }
        for v in [
            crc32fast::hash(&data),
            u32::try_from(bytes.len())?,
            u32::try_from(data.len())?,
        ] {
            meta.extend(v.to_le_bytes())
        }
        meta.extend(u16::try_from(path.len())?.to_le_bytes());
        meta.extend([0, 0]);
        zip.extend(b"PK\x03\x04");
        zip.extend_from_slice(&meta);
        zip.extend(path.as_bytes());
        zip.extend(bytes);
        central.extend(b"PK\x01\x02\x14\x03");
        central.extend(meta);
        central.extend([0; 6]);
        central.extend((mode << 16).to_le_bytes());
        central.extend(offset.to_le_bytes());
        central.extend(path.as_bytes());
    }
    let count = u16::try_from(seen.len())?;
    let (offset, size) = (u32::try_from(zip.len())?, u32::try_from(central.len())?);
    if count == 0 || offset.checked_add(size).is_none() {
        return Err("Invalid archive size".into());
    }
    zip.extend(central);
    zip.extend(b"PK\x05\x06\0\0\0\0");
    for _ in 0..2 {
        zip.extend(count.to_le_bytes())
    }
    zip.extend(size.to_le_bytes());
    zip.extend(offset.to_le_bytes());
    zip.extend([0, 0]);
    println!("{count} files checked and packaged");
    Ok(zip)
}
fn pattern() -> Result<Regex> {
    Ok(Regex::new(
        r#"(?-u)-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY(?: BLOCK)?-----|"(?:d|privateKey)"\s*:\s*"[a-zA-Z0-9_+/=-]{40,}"|(?:sk-(?:proj-)?|ghp_)[A-Za-z0-9_-]{35,}|(?:^|\s)AKIA[A-Z0-9]{16}\b"#,
    )?)
}
fn git(args: &[&str]) -> Result<Vec<u8>> {
    let output = std::process::Command::new("git").args(args).output()?;
    if !output.status.success() {
        return Err("Git scan failed".into());
    }
    Ok(output.stdout)
}
fn history() -> Result<()> {
    let deny = pattern()?;
    let mut n = 0;
    for name in std::str::from_utf8(&git(&[
        "ls-files",
        "-z",
        "--cached",
        "--others",
        "--exclude-standard",
    ])?)?
    .split_terminator('\0')
    {
        if Path::new(name).exists() {
            input(name, &deny)?;
            n += 1
        }
    }
    for line in std::str::from_utf8(&git(&["rev-list", "--objects", "--all"])?)?.lines() {
        let Some((oid, name)) = line.split_once(' ') else {
            continue;
        };
        if git(&["cat-file", "-t", oid])? == b"blob\n" {
            inspect(name, &git(&["cat-file", "blob", oid])?, &deny)?;
            n += 1
        }
    }
    println!("{n} working tree files and reachable Git objects checked");
    Ok(())
}
fn main() -> Result<()> {
    let root = std::env::args().nth(1).ok_or("Supply package name")?;
    if root == "--history" {
        return history();
    }
    if let Some(file) = root.strip_prefix("--verify=") {
        let name = Path::new(file)
            .file_stem()
            .and_then(|s| s.to_str())
            .ok_or("Expected Quilldrop-VERSION.zip")?;
        if fs::read(file)? != pack(name)? {
            return Err("ZIP differs from verified source inputs".into());
        }
        println!("Exact archive match");
        return Ok(());
    }
    let data = pack(&root)?;
    fs::create_dir_all("dist")?;
    let tmp = format!("dist/.{root}-{}.tmp", std::process::id());
    let mut f = fs::File::create_new(&tmp)?;
    let result = (|| -> io::Result<()> {
        f.write_all(&data)?;
        f.sync_all()?;
        fs::rename(&tmp, format!("dist/{root}.zip"))
    })();
    if result.is_err() {
        let _ = fs::remove_file(tmp);
    }
    Ok(result?)
}
