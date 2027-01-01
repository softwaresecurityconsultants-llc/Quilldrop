// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
use std::fs;
pub const BUNDLED_PROMPTS: &str = include_str!("../../../protocol/prompts/Prompts.txt");
pub const JAVA: &str = include_str!("../../../protocol/prompts/JavaPrompts.txt");
pub fn selected(
    legacy: &std::path::Path,
    method: &str,
) -> Result<(std::path::PathBuf, String), ()> {
    match method {
        "01-java21" => {
            let path = legacy
                .with_file_name("receivers")
                .join(method)
                .join("Prompts.txt");
            let value = match path.symlink_metadata() {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => JAVA.to_owned(),
                _ => read_override(&path)?,
            };
            Ok((path, value))
        }
        _ => Err(()),
    }
}
pub fn method_path(path: &std::path::Path) -> std::path::PathBuf {
    path.with_file_name("receivers")
        .join("01-java21")
        .join("Prompts.txt")
}
pub fn effective(path: &std::path::Path) -> Result<String, ()> {
    let custom = method_path(path);
    match custom.symlink_metadata() {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => read_override(path),
        _ => read_override(&custom),
    }
}
pub fn read_override(path: &std::path::Path) -> Result<String, ()> {
    match path.symlink_metadata() {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(BUNDLED_PROMPTS.to_owned()),
        Ok(meta) if meta.is_file() && meta.len() <= 65536 => {
            fs::read_to_string(path).map_err(|_| ())
        }
        _ => Err(()),
    }
}
#[test]
fn prompt_override_and_fallback() {
    let dir = std::env::temp_dir().join(format!("qd-prompts-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let path = dir.join("Prompts.txt");
    assert_eq!(read_override(&path).unwrap(), BUNDLED_PROMPTS);
    fs::write(&path, "Override").unwrap();
    assert_eq!(read_override(&path).unwrap(), "Override");
    assert_eq!(effective(&path).unwrap(), "Override");
    assert_eq!(selected(&path, "01-java21").unwrap().1, JAVA);
    assert!(selected(&path, "../other").is_err());
    let specific = method_path(&path);
    fs::create_dir_all(specific.parent().unwrap()).unwrap();
    fs::write(&specific, "Custom Java").unwrap();
    assert_eq!(effective(&path).unwrap(), "Custom Java");
    fs::remove_file(specific).unwrap();
    fs::remove_dir_all(dir.join("receivers")).unwrap();
    fs::write(&path, vec![65; 65537]).unwrap();
    assert!(read_override(&path).is_err());
    fs::write(&path, [255]).unwrap();
    assert!(read_override(&path).is_err());
    fs::remove_file(&path).unwrap();
    assert_eq!(read_override(&path).unwrap(), BUNDLED_PROMPTS);
    fs::remove_dir(dir).unwrap();
}
