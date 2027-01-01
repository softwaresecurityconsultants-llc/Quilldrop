// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
use crate::{
    authority::{Attestation, Authority},
    keystore::{KeyStore, Platform},
};
use base64::{engine::general_purpose::STANDARD, Engine};
use ring::{
    rand::SystemRandom,
    signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING},
};
pub struct Keychain;
impl Authority for Keychain {
    fn sign(&self, message: &[u8], expected: Option<&str>) -> Result<Attestation, ()> {
        sign_as("com.softwaresecurityconsultants.quilldrop.signing.v1", message, expected)
    }
}
pub fn sign_as(service: &str, message: &[u8], expected: Option<&str>) -> Result<Attestation, ()> {
    let rng = SystemRandom::new();
    let alg = &ECDSA_P256_SHA256_ASN1_SIGNING;
    let s = service;
    let id = "desktop";
    let key = match Platform.get(s, id).map_err(|_| ())? {
        Some(k) => k,
        None if expected.is_none() => {
            let doc = EcdsaKeyPair::generate_pkcs8(alg, &rng).map_err(|_| ())?;
            Platform.put(s, id, doc.as_ref()).map_err(|_| ())?;
            Platform.get(s, id).map_err(|_| ())?.ok_or(())?
        }
        _ => return Err(()),
    };
    let pair = EcdsaKeyPair::from_pkcs8(alg, &key, &rng).map_err(|_| ())?;
    let public = STANDARD.encode(pair.public_key().as_ref());
    if expected.is_some_and(|k| k != public) {
        return Err(());
    }
    let signature = STANDARD.encode(pair.sign(&rng, message).map_err(|_| ())?.as_ref());
    Ok(Attestation { public, signature })
}
