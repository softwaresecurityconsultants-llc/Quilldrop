// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
pub fn matches_session(name: &str, tag: &str, pair: bool) -> bool {
    name.len() <= 255 && tag.strip_prefix("Quilldrop-")
        .is_some_and(|hex| hex.len() == 16 && hex.bytes().all(|c| c.is_ascii_hexdigit()))
        && name
            .strip_prefix(tag)
            .and_then(|s| s.strip_prefix('-'))
            .is_some_and(|s| valid(s, pair))
}
fn valid(name: &str, pair: bool) -> bool {
    let lower = name.to_ascii_lowercase();
    let suffix = if lower.starts_with("status") {
        ".txt"
    } else if !pair {
        ".asc"
    } else if lower.starts_with("fingerprint") {
        ".txt"
    } else {
        ".json"
    };
    let Some(stem) = lower.strip_suffix(suffix) else {
        return false;
    };
    let stem = match stem.rsplit_once(" (") {
        Some((pre, rest)) if rest.strip_suffix(')').is_some_and(digits) => pre,
        _ => stem,
    };
    if stem == "status" {
        return true;
    }
    if pair {
        return stem == "pairing-reply" || stem == "fingerprint";
    }
    if stem == "cleanup" {
        return true;
    }
    stem.strip_prefix("reply-")
        .is_some_and(|s| s.split('+').all(|part| part.split('.').all(digits)))
}
pub fn digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit())
}
pub fn outgoing(name: &str) -> bool {
    let Some((tag, name)) = name
        .strip_prefix("Quilldrop-")
        .and_then(|s| s.split_once('-'))
    else {
        return false;
    };
    if tag.len() != 16 || !tag.bytes().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }
    if let Some((number, part)) = name
        .strip_prefix("request-")
        .and_then(|x| x.strip_suffix(".qdb"))
        .and_then(|x| x.split_once("-p"))
    {
        return digits(number)
            && part
                .split_once("-of-")
                .is_some_and(|(i, n)| i.len() == 2 && n.len() == 2 && digits(i) && digits(n));
    }
    name == "end.asc"
        || name
            .strip_prefix("Verify-")
            .and_then(|v| v.strip_suffix(".txt"))
            .is_some_and(|v| v.len() == 16 && v.bytes().all(|b| b.is_ascii_hexdigit()))
        || name
            .strip_prefix("Setup-")
            .and_then(|v| v.strip_suffix(".zip"))
            .is_some_and(|v| v.len() == 16 && v.bytes().all(|b| b.is_ascii_hexdigit()))
        || name
            .strip_prefix("request-")
            .and_then(|s| s.strip_suffix(".asc"))
            .is_some_and(digits)
}
#[test]
fn filenames() {
    for pair in [true, false] {
        assert!(valid("status (1).txt", pair));
        assert!(!valid("status.asc", pair));
        assert!(!valid("status2.txt", pair));
    }
    for n in ["reply-0001.1.asc", "reply-1.1+2.1 (3).asc"] {
        assert!(valid(n, false))
    }
    for n in [
        "reply-1.asc.part",
        "../reply-1.asc",
        "request-1.asc",
        "secret.asc",
        "reply-.asc",
        "reply-1/2.asc",
    ] {
        assert!(!valid(n, false))
    }
    assert!(!valid("expired (1).json", false));
    assert!(!valid("expired.json", true));
    assert!(!valid("expired.asc", false));
    assert!(valid("cleanup (1).asc", false));
    assert!(!valid("cleanup.txt", false));
    assert!(!valid("cleanup.asc", true));
    assert!(outgoing("Quilldrop-abcde123456789ab-end.asc"));
    assert!(outgoing(
        "Quilldrop-abcde123456789ab-Verify-0000111122223333.txt"
    ));
    assert!(!outgoing("Quilldrop-abcde123456789ab-Verify-../bad.txt"));
    assert!(valid("pairing-reply (1).json", true));
    assert!(valid("fingerprint (2).txt", true));
    assert!(!valid("fingerprint.txt", false));
    assert!(!valid("other.txt", true));
    assert!(!valid("unrelated.json", true));
    assert!(outgoing("Quilldrop-abcde123456789ab-request-0001.asc"));
    assert!(outgoing(
        "Quilldrop-abcde123456789ab-Setup-0000111122223333.zip"
    ));
    assert!(!outgoing("Quilldrop-abcde123456789ab-Setup-../private.zip"));
    assert!(!outgoing(
        "Quilldrop-abcde123456789ab-Setup-0000111122223333.txt"
    ));
    assert!(!outgoing("Quilldrop-abcde123456789ab-Setup-wrong.zip"));
    let tag = "Quilldrop-abcde123456789ab";
    assert!(matches_session(
        "Quilldrop-abcde123456789ab-reply-0001.1.asc",
        tag,
        false
    ));
    assert!(!matches_session(
        "Quilldrop-ffffffffffffffff-reply-0001.1.asc",
        tag,
        false
    ));
    assert!(!matches_session("reply-0001.1.asc", tag, false));
    assert!(!matches_session(
        "Quilldrop-abcde123456789ab-../reply-0001.1.asc",
        tag,
        false
    ));
    assert!(!outgoing("request-../a.asc"));
    assert!(!outgoing("abcde123456789ab-request-0001.asc"));
    assert!(!matches_session(
        "abcde123456789ab-reply-0001.1.asc",
        tag,
        false
    ));
    assert!(matches_session(
        "Quilldrop-abcde123456789ab-pairing-reply.json",
        tag,
        true
    ));
}

// A saved attachment must never enter the inbox under a transport filename.
pub fn saved_name(name: String) -> String {
    if let Some((tag, suffix)) = name
        .to_ascii_lowercase()
        .strip_prefix("quilldrop-")
        .and_then(|s| s.split_once('-'))
    {
        if tag.len() == 16
            && tag.bytes().all(|c| c.is_ascii_hexdigit())
            && (valid(suffix, true) || valid(suffix, false))
        {
            return format!("Saved-{name}");
        }
    }
    name
}
#[test]
fn saved_files_are_not_transport() {
    for n in [
        "status.txt",
        "fingerprint.txt",
        "pairing-reply.json",
        "reply-0001.1.asc",
    ] {
        let name = format!("Quilldrop-1234567890abcdef-{n}");
        assert_eq!(saved_name(name.clone()), format!("Saved-{name}"));
    }
    assert_eq!(saved_name("report.txt".into()), "report.txt");
}

#[cfg(unix)]
pub fn retire_matching(
    path: &std::path::Path,
    raw: &str,
    stamp: u64,
    maximum: u64,
    mut retire: impl FnMut(&std::path::Path) -> bool,
) -> Result<bool, ()> {
    use std::time::UNIX_EPOCH;
    let meta = path.symlink_metadata().map_err(|_| ())?;
    use std::os::unix::fs::MetadataExt;
    if !meta.is_file()
        || meta.nlink() != 1
        || meta.len() != raw.len() as u64
        || meta.len() > maximum
        || meta
            .modified()
            .map_err(|_| ())?
            .duration_since(UNIX_EPOCH)
            .map_err(|_| ())?
            .as_millis()
            != stamp as u128
    {
        return Err(());
    }
    if std::fs::read(path).map_err(|_| ())? != raw.as_bytes() {
        return Err(());
    }
    // Retry a transient Finder failure only while this exact file remains unchanged.
    for attempt in 0..3 {
        let now = path.symlink_metadata().map_err(|_| ())?;
        if !now.is_file()
            || now.nlink() != 1
            || now.dev() != meta.dev()
            || now.ino() != meta.ino()
            || now.ctime() != meta.ctime()
            || now.ctime_nsec() != meta.ctime_nsec()
            || now.len() != meta.len()
            || now.modified().map_err(|_| ())? != meta.modified().map_err(|_| ())?
        {
            return Err(());
        }
        if retire(path) {
            return Ok(true);
        }
        if attempt < 2 {
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
    }
    Err(())
}

#[cfg(all(test, unix))]
#[test]
fn retire_only_unchanged_verified_inbox_files() {
    use std::{
        fs,
        os::unix::fs::symlink,
        time::{SystemTime, UNIX_EPOCH},
    };
    let folder = std::env::temp_dir().join(format!(
        "qd-retire-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir(&folder).unwrap();
    let file = folder.join("Quilldrop-0123456789abcdef-reply-0002.1.asc");
    let other = folder.join("saved");
    fs::write(&file, "cipher").unwrap();
    let stamp = fs::metadata(&file)
        .unwrap()
        .modified()
        .unwrap()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    for (raw, time) in [("edited", stamp), ("cipher", stamp + 1)] {
        assert!(retire_matching(&file, raw, time, 100, |_| panic!()).is_err());
    }
    symlink(&file, &other).unwrap();
    assert!(retire_matching(&other, "cipher", stamp, 100, |_| panic!()).is_err());
    fs::remove_file(&other).unwrap();
    fs::hard_link(&file, &other).unwrap();
    assert!(retire_matching(&file, "cipher", stamp, 100, |_| panic!()).is_err());
    fs::remove_file(&other).unwrap();
    let mut count = 0;
    retire_matching(&file, "cipher", stamp, 100, |p| {
        count += 1;
        count == 2 && fs::rename(p, &other).is_ok()
    })
    .unwrap();
    assert_eq!(count, 2);
    assert!(!file.exists());
    assert_eq!(fs::read_to_string(&other).unwrap(), "cipher");
    fs::rename(&other, &file).unwrap();
    assert!(retire_matching(&file, "cipher", stamp, 100, |p| {
        assert!(!other.exists());
        fs::rename(p, &other).unwrap();
        fs::write(p, "cipher").unwrap();
        false
    })
    .is_err());
    assert!(file.exists());
    fs::remove_dir_all(folder).unwrap();
}
