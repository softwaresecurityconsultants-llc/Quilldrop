// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    fs, io,
    path::{Path, PathBuf},
    time::SystemTime,
};

#[derive(Default)]
pub struct Outbox {
    files: HashMap<String, HashMap<PathBuf, Receipt>>,
    closed: HashSet<String>,
}
#[derive(PartialEq)]
struct Receipt {
    modified: SystemTime,
    #[cfg(unix)]
    identity: (u64, u64),
    hash: [u8; 32],
}
impl Receipt {
    fn from(path: &Path, data: &[u8]) -> io::Result<Self> {
        #[cfg(unix)]
        use std::os::unix::fs::MetadataExt;
        let m = path.symlink_metadata()?;
        if !m.is_file() || m.len() != data.len() as u64 || m.len() > 32000000 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(Self {
            modified: m.modified()?,
            #[cfg(unix)]
            identity: (m.dev(), m.ino()),
            hash: Sha256::digest(data).into(),
        })
    }
    fn matches(&self, path: &Path) -> bool {
        let Ok(m) = path.symlink_metadata() else {
            return false;
        };
        if !m.is_file() || m.len() > 32000000 || path.canonicalize().as_deref().ok() != Some(path) {
            return false;
        }
        fs::read(path)
            .and_then(|bytes| Self::from(path, &bytes))
            .is_ok_and(|r| r == *self)
    }
}
impl Outbox {
    pub fn unchanged(&self, id: &str, path: &Path) -> bool {
        let Some(parent) = path.parent().and_then(|p| p.canonicalize().ok()) else { return false };
        let Some(name) = path.file_name() else { return false };
        let path = parent.join(name);
        self.files.get(id).and_then(|files| files.get(&path)).is_some_and(|r| r.matches(&path))
    }
    pub fn write(&mut self, id: &str, path: &Path, data: &[u8]) -> io::Result<()> {
        use std::io::Write;
        if self.closed.contains(id) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let files = self.files.entry(id.to_owned()).or_default();
        let path = path
            .parent()
            .unwrap()
            .canonicalize()?
            .join(path.file_name().unwrap());
        if let Some(r) = files.get(&path) {
            return if r.matches(&path) && Receipt::from(&path, data)? == *r {
                Ok(())
            } else {
                Err(io::ErrorKind::AlreadyExists.into())
            };
        }
        let mut f = fs::File::create_new(&path)?;
        f.write_all(data)?;
        drop(f);
        let r = Receipt::from(&path, data)?;
        files.insert(path, r);
        Ok(())
    }
    pub fn disconnect(&mut self, id: String, mut trash: impl FnMut(&Path) -> bool) -> bool {
        self.closed.insert(id.clone());
        let mut ok = true;
        for (path, r) in self.files.remove(&id).unwrap_or_default() {
            if path
                .symlink_metadata()
                .is_err_and(|e| e.kind() == io::ErrorKind::NotFound)
            {
                continue;
            }
            if !r.matches(&path) || !trash(&path) {
                ok = false
            }
        }
        ok
    }
}
#[test]
fn only_unchanged_generated_files() {
    let root = std::env::temp_dir().join(format!("quilldrop-receipts-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let mut book = Outbox::default();
    let paths = [
        "generated",
        "changed",
        "manual",
        "other",
        "late",
        "replaced",
    ]
    .map(|s| root.join(s));
    let [a, b, c, d, e, f] = &paths;
    fs::write(c, b"safe").unwrap();
    assert!(book.write("a", c, b"safe").is_err());
    for p in [a, b, f] {
        book.write("a", p, b"demo").unwrap()
    }
    book.write("a", a, b"demo").unwrap();
    book.write("b", d, b"demo").unwrap();
    fs::write(b, b"edit").unwrap();
    fs::rename(f, root.join("old")).unwrap();
    fs::write(f, b"copy").unwrap();
    assert!(book.unchanged("a", a));
    for path in [b, c, d, e, f] {
        assert!(!book.unchanged("a", path));
    }
    let mut moved = vec![];
    assert!(!book.disconnect("a".into(), |p| {
        moved.push(p.to_owned());
        true
    }));
    assert_eq!(moved, vec![a.canonicalize().unwrap()]);
    assert!(book.write("a", e, b"late").is_err());
    assert!(book.disconnect("b".into(), |p| p == d.canonicalize().unwrap()));
    fs::remove_dir_all(root).unwrap();
}
