// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
use std::{
    fs::File,
    io::{self, Write},
    path::{Path, PathBuf},
};
pub fn create(dir: &Path, name: &str, bytes: &[u8]) -> io::Result<PathBuf> {
    if name.is_empty()
        || name.starts_with(['.', ' '])
        || name.ends_with(['.', ' '])
        || name.contains(['/', '\\', ':', '*', '?', '"', '<', '>', '|'])
        || name
            .chars()
            .any(|c| c.is_control() || matches!(c,'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}'))
        || bytes.len() > 639600000
    {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let (stem, ext) = name
        .rfind('.')
        .map(|i| name.split_at(i))
        .unwrap_or((name, ""));
    for n in 0..10000 {
        let filename = if n == 0 {
            name.to_owned()
        } else {
            format!("{stem} ({n}){ext}")
        };
        let path = dir.join(filename);
        let mut opts = File::options();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&path) {
            Ok(mut f) => {
                f.write_all(bytes)?;
                return Ok(path);
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::ErrorKind::AlreadyExists.into())
}
#[test]
fn saves_without_overwriting() {
    let d = std::env::temp_dir().join(format!("quilldrop-save-{}", std::process::id()));
    std::fs::create_dir(&d).unwrap();
    for n in ["../escape", "/tmp/file", "a\\b", ".hidden", "dir:file", ""] {
        assert!(create(&d, n, b"").is_err())
    }
    let a = create(&d, "demo file.txt", b"first").unwrap();
    let b = create(&d, "demo file.txt", b"second").unwrap();
    assert_eq!(b, d.join("demo file (1).txt"));
    assert_eq!(std::fs::read(a).unwrap(), b"first");
    assert_eq!(std::fs::read(b).unwrap(), b"second");
    std::fs::remove_dir_all(&d).unwrap();
}
