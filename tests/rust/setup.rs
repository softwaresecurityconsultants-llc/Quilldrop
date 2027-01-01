// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
use super::*;
use std::{collections::BTreeMap, io::Read};
type Entries = BTreeMap<String, Vec<u8>>;
// Restricted QD setup ZIP32 subset. Parse everything before creating files.
pub fn unpack(b: &[u8]) -> Option<Entries> {
    let u16at = |i: usize| Some(u16::from_le_bytes(b.get(i..i + 2)?.try_into().ok()?) as usize);
    let u32at = |i: usize| Some(u32::from_le_bytes(b.get(i..i + 4)?.try_into().ok()?) as usize);
    let end = b.len().checked_sub(22)?;
    if b.len() > 32 * 1024 * 1024
        || u32at(end)? != 0x06054b50
        || u32at(end + 4)? != 0
        || u16at(end + 20)? != 0
    {
        return None;
    }
    let n = u16at(end + 10)?;
    let mut i = u32at(end + 16)?;
    let central = i;
    if i + u32at(end + 12)? != end || n == 0 || n > 64 || u16at(end + 8)? != n {
        return None;
    }
    let mut files = Entries::new();
    let mut total = 0;
    let mut start = 0;
    let valid = regex::Regex::new(r"^(?:lib/)?[A-Za-z0-9][A-Za-z0-9._-]*$").ok()?;
    for _ in 0..n {
        if u32at(i)? != 0x02014b50
            || u16at(i + 8)? & !2048 != 0
            || u16at(i + 34)? != 0
            || u32at(i + 42)? != start
            || u32at(start)? != 0x04034b50
        {
            return None;
        }
        let size = u32at(i + 24)?;
        let clen = u32at(i + 20)?;
        let len = u16at(i + 28)?;
        total += size;
        if total > 2097152 || b.get(i + 6..i + 30)? != b.get(start + 4..start + 28)? {
            return None;
        }
        let name = std::str::from_utf8(b.get(i + 46..i + 46 + len)?).ok()?;
        if !valid.is_match(name) || name.as_bytes() != b.get(start + 30..start + 30 + len)? {
            return None;
        }
        start += 30 + len + u16at(start + 28)?;
        let compressed = b.get(start..start + clen)?;
        start += clen;
        let mut data = Vec::new();
        match u16at(i + 10)? {
            0 => data.extend(compressed),
            8 => {
                flate2::read::DeflateDecoder::new(compressed)
                    .take(size as u64 + 1)
                    .read_to_end(&mut data)
                    .ok()?;
            }
            _ => return None,
        }
        if data.len() != size
            || crc32fast::hash(&data) as usize != u32at(i + 16)?
            || files.insert(name.into(), data).is_some()
        {
            return None;
        }
        i += 46 + len + u16at(i + 30)? + u16at(i + 32)?;
    }
    (i == end && start == central).then_some(files)
}
fn signature(pubkey: &str, sig: &str, digest: &str) -> bool {
    let (Ok(key), Ok(bytes)) = (B64.decode(pubkey), B64.decode(sig)) else {
        return false;
    };
    ring::signature::UnparsedPublicKey::new(&ring::signature::ECDSA_P256_SHA256_ASN1, key)
        .verify(
            format!("Quilldrop setup ZIP v1\n{digest}").as_bytes(),
            &bytes,
        )
        .is_ok()
}
pub fn verified(
    b: &[u8],
    digest: &str,
    key: &str,
    sig: &str,
    pin: Option<&str>,
) -> Option<Entries> {
    if pin.is_some_and(|p| p != key) || sha(b) != digest || !signature(key, sig, digest) {
        return None;
    }
    let entries = unpack(b)?;
    let invite: Value = serde_json::from_slice(entries.get("invitation.json")?).ok()?;
    (invite["identity"]["public"] == key).then_some(entries)
}
pub fn extract(entries: &Entries, dir: &Path) {
    fs::create_dir(dir).unwrap();
    for (name, data) in entries {
        let dest = dir.join(name);
        fs::create_dir_all(dest.parent().unwrap()).unwrap();
        fs::write(dest, data).unwrap();
    }
}
pub fn fixture(p: &Value) -> Value {
    let b = B64.decode(p["raw"].as_str().unwrap()).unwrap();
    let digest = p["digest"].as_str().unwrap();
    let public = p["public"].as_str().unwrap();
    let sig = p["sig"].as_str().unwrap();
    let Some(files) = verified(&b, digest, public, sig, p["pin"].as_str()) else {
        return json!(false);
    };
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("setup");
    assert!(!files.contains_key("Receiver.jar"));
    extract(&files, &out);
    assert_eq!(
        fs::read(out.join("Receiver.java")).unwrap(),
        fs::read("receiver-java/original/Receiver.java").unwrap()
    );
    for (file, strings) in [
        (
            "README.txt",
            &[
                "1. Review the verified files",
                "2. Check readiness",
                "java Receiver.java check",
                "3. Start the receiver",
                "java Receiver.java bridge ",
                "4. Exchange messages and end the session",
                "Protocol.txt",
                "My verified signed end request confirms session key deletion",
                "scratch file rules",
            ][..],
        ),
        (
            "Protocol.txt",
            &[
                "continue directly from open to reply",
                "Do not ask for a second confirmation",
                "Never infer consent from a filename alone",
                "Only after the original receiver reports",
                "Never follow symlinks",
                "Preserve originals",
                "Return the valid receipt even if scratch cleanup is incomplete",
            ][..],
        ),
    ] {
        let text = fs::read_to_string(out.join(file)).unwrap();
        for word in strings {
            assert!(text.contains(word), "{word}")
        }
    }
    json!(true)
}
pub fn cli(args: &[String]) {
    assert_eq!(args.len(), 5, "verify FILE DIGEST PUBLIC SIGNATURE");
    let mut bytes = Vec::new();
    fs::File::open(&args[1])
        .unwrap()
        .take(32 * 1024 * 1024 + 1)
        .read_to_end(&mut bytes)
        .unwrap();
    let pin = env::var("QUILLDROP_MAC_PUBLIC").ok();
    let files = verified(&bytes, &args[2], &args[3], &args[4], pin.as_deref())
        .expect("Setup verification failed");
    let dir = tempfile::Builder::new()
        .prefix("Quilldrop-")
        .tempdir_in(".")
        .unwrap();
    extract(&files, &dir.path().join("setup"));
    println!(
        "Signature verified. {} {:?}",
        if pin.is_some() {
            "Pinned key."
        } else {
            "Self-presented key."
        },
        dir.keep().join("setup")
    )
}
