// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
use ring::{
    aead::*,
    rand::{SecureRandom, SystemRandom},
};
pub const MAX: usize = 16 * 1024 * 1024;
pub type Result<T> = std::result::Result<T, String>;
pub fn valid(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|v| v.is_ascii_hexdigit() && !v.is_ascii_uppercase())
}
pub fn random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0; N];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| "Random generation failed")?;
    Ok(bytes)
}
fn cipher(key: &[u8]) -> Result<LessSafeKey> {
    UnboundKey::new(&AES_256_GCM, key)
        .map(LessSafeKey::new)
        .map_err(|_| "Invalid project key".into())
}
pub fn encrypt(id: &str, key: &[u8], mut bytes: Vec<u8>) -> Result<Vec<u8>> {
    if !valid(id) || bytes.len() > MAX {
        return Err("Invalid project or transcript over 16 MB".into());
    }
    let nonce = random::<12>()?;
    cipher(key)?
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(id.as_bytes()),
            &mut bytes,
        )
        .map_err(|_| "Encryption failed")?;
    Ok([b"QDP1".as_slice(), &nonce, &bytes].concat())
}
pub fn decrypt(id: &str, key: &[u8], mut bytes: Vec<u8>) -> Result<String> {
    if !valid(id) || bytes.len() < 32 || bytes.len() > MAX + 32 || !bytes.starts_with(b"QDP1") {
        return Err("Invalid project".into());
    }
    let nonce = Nonce::try_assume_unique_for_key(&bytes[4..16]).map_err(|_| "Invalid nonce")?;
    let plain = cipher(key)?
        .open_in_place(nonce, Aad::from(id.as_bytes()), &mut bytes[16..])
        .map_err(|_| "Project authentication failed")?;
    String::from_utf8(plain.to_vec()).map_err(|_| "Invalid text".into())
}
#[test]
fn integrity() {
    let id = "0123456789abcdef0123456789abcdef";
    let key = random::<32>().unwrap();
    let msg = "Blue Lantern 🏮";
    let enc = encrypt(id, &key, msg.as_bytes().to_vec()).unwrap();
    assert_eq!(decrypt(id, &key, enc.clone()).unwrap(), msg);
    assert!(!enc.windows(4).any(|w| w == b"Blue"));
    assert!(decrypt(id, &[0; 32], enc.clone()).is_err());
    assert!(decrypt(&"a".repeat(32), &key, enc.clone()).is_err());
    for i in 0..enc.len() {
        let mut b = enc.clone();
        b[i] ^= 1;
        assert!(decrypt(id, &key, b).is_err());
        assert!(decrypt(id, &key, enc[..i].to_vec()).is_err())
    }
    assert!(!valid("../"));
    assert!(encrypt(id, &key, vec![0; MAX + 1]).is_err());
}
