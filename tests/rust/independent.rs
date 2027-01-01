// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
use super::*;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as URL;
use ring::{aead, signature};
pub fn check(op: &str, p: &Value, work: &Path) -> Value {
    let key = work.join("fixture.key");
    if op == "rsa" {
        let output = Command::new("openssl")
            .args(["genrsa", "-out"])
            .arg(&key)
            .arg("3072")
            .output()
            .unwrap();
        assert!(output.status.success());
        let public = Command::new("openssl")
            .args(["rsa", "-in"])
            .arg(&key)
            .args(["-pubout", "-outform", "DER"])
            .output()
            .unwrap();
        assert!(public.status.success());
        return json!(B64.encode(public.stdout));
    }
    let [h, k, iv, b, t]: [&str; 5] = p["raw"]
        .as_str()
        .unwrap()
        .split('.')
        .collect::<Vec<_>>()
        .try_into()
        .unwrap();
    fs::write(work.join("wrapped"), URL.decode(k).unwrap()).unwrap();
    let result = Command::new("openssl")
        .current_dir(work)
        .args([
            "pkeyutl",
            "-decrypt",
            "-inkey",
            "fixture.key",
            "-in",
            "wrapped",
            "-pkeyopt",
            "rsa_padding_mode:oaep",
            "-pkeyopt",
            "rsa_oaep_md:sha256",
            "-pkeyopt",
            "rsa_mgf1_md:sha256",
        ])
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let k =
        aead::LessSafeKey::new(aead::UnboundKey::new(&aead::AES_256_GCM, &result.stdout).unwrap());
    let mut bytes = URL.decode(b).unwrap();
    bytes.extend(URL.decode(t).unwrap());
    let jws = std::str::from_utf8(
        k.open_in_place(
            aead::Nonce::try_assume_unique_for_key(&URL.decode(iv).unwrap()).unwrap(),
            aead::Aad::from(h.as_bytes()),
            &mut bytes,
        )
        .unwrap(),
    )
    .unwrap();
    let (body, sig) = jws.rsplit_once('.').unwrap();
    let spki = URL.decode(p["public"].as_str().unwrap()).unwrap();
    signature::UnparsedPublicKey::new(
        &signature::ECDSA_P256_SHA256_FIXED,
        &spki[spki.len() - 65..],
    )
    .verify(body.as_bytes(), &URL.decode(sig).unwrap())
    .unwrap();
    json!(jws)
}
