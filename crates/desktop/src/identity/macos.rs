// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
// Security.framework owns the persistent signing key. Only the public point is exported.
use super::authority::{Attestation, Authority};
use base64::{engine::general_purpose::STANDARD, Engine};
use core_foundation::{
    base::{CFType, CFTypeRef, TCFType},
    boolean::CFBoolean,
    data::{CFData, CFDataRef},
    dictionary::{CFDictionary, CFDictionaryRef},
    number::CFNumber,
    string::CFString,
};
use std::ptr::{null, null_mut};
type Ref = CFTypeRef;
#[link(name = "Security", kind = "framework")]
extern "C" {
    static kSecClass: Ref;
    static kSecClassKey: Ref;
    static kSecAttrKeyType: Ref;
    static kSecAttrKeyTypeECSECPrimeRandom: Ref;
    static kSecAttrKeyClass: Ref;
    static kSecAttrKeyClassPrivate: Ref;
    static kSecAttrApplicationTag: Ref;
    static kSecAttrLabel: Ref;
    static kSecAttrIsPermanent: Ref;
    static kSecAttrIsExtractable: Ref;
    static kSecAttrKeySizeInBits: Ref;
    static kSecPrivateKeyAttrs: Ref;
    static kSecReturnRef: Ref;
    static kSecKeyAlgorithmECDSASignatureMessageX962SHA256: Ref;
    fn SecItemCopyMatching(query: CFDictionaryRef, result: *mut Ref) -> i32;
    fn SecKeyCreateRandomKey(params: CFDictionaryRef, error: *mut Ref) -> Ref;
    fn SecKeyCopyPublicKey(key: Ref) -> Ref;
    fn SecKeyCopyExternalRepresentation(key: Ref, error: *mut Ref) -> CFDataRef;
    fn SecKeyCreateSignature(
        key: Ref,
        algorithm: Ref,
        data: CFDataRef,
        error: *mut Ref,
    ) -> CFDataRef;
    fn SecKeyVerifySignature(
        key: Ref,
        algorithm: Ref,
        data: CFDataRef,
        signature: CFDataRef,
        error: *mut Ref,
    ) -> bool;
}
unsafe fn borrowed(r: Ref) -> CFType {
    CFType::wrap_under_get_rule(r)
}
unsafe fn owned(r: Ref) -> Result<CFType, ()> {
    if r.is_null() {
        Err(())
    } else {
        Ok(CFType::wrap_under_create_rule(r))
    }
}
unsafe fn bytes(r: CFDataRef) -> Result<CFData, ()> {
    if r.is_null() {
        Err(())
    } else {
        Ok(CFData::wrap_under_create_rule(r))
    }
}
pub struct Keychain;
impl Authority for Keychain {
    fn sign(&self, message: &[u8], expected: Option<&str>) -> Result<Attestation, ()> {
        sign_as("com.softwaresecurityconsultants.quilldrop.invitation-signing.v1", message, expected)
    }
}
pub fn sign_as(service: &str, message: &[u8], expected: Option<&str>) -> Result<Attestation, ()> {
    // All Create/Copy references are checked for null and released by CF wrappers.
    unsafe {
        let tag = CFData::from_buffer(service.as_bytes());
        let yes = CFBoolean::true_value();
        let kind = borrowed(kSecAttrKeyTypeECSECPrimeRandom);
        let query = CFDictionary::from_CFType_pairs(&[
            (borrowed(kSecClass), borrowed(kSecClassKey)),
            (borrowed(kSecAttrKeyType), kind.clone()),
            (
                borrowed(kSecAttrKeyClass),
                borrowed(kSecAttrKeyClassPrivate),
            ),
            (borrowed(kSecAttrApplicationTag), tag.as_CFType()),
            (borrowed(kSecReturnRef), yes.as_CFType()),
        ]);
        let mut found = null();
        let key = match SecItemCopyMatching(query.as_concrete_TypeRef(), &mut found) {
            0 => owned(found)?,
            -25300 if expected.is_none() => {
                let attrs = CFDictionary::from_CFType_pairs(&[
                    (borrowed(kSecAttrApplicationTag), tag.as_CFType()),
                    (borrowed(kSecAttrIsPermanent), yes.as_CFType()),
                    (
                        borrowed(kSecAttrIsExtractable),
                        CFBoolean::false_value().as_CFType(),
                    ),
                    (borrowed(kSecAttrLabel), CFString::new(service).as_CFType()),
                ]);
                let settings = CFDictionary::from_CFType_pairs(&[
                    (borrowed(kSecAttrKeyType), kind),
                    (
                        borrowed(kSecAttrKeySizeInBits),
                        CFNumber::from(256i32).as_CFType(),
                    ),
                    (borrowed(kSecPrivateKeyAttrs), attrs.as_CFType()),
                ]);
                owned(SecKeyCreateRandomKey(
                    settings.as_concrete_TypeRef(),
                    null_mut(),
                ))?
            }
            _ => return Err(()),
        };
        let pubkey = owned(SecKeyCopyPublicKey(key.as_CFTypeRef()))?;
        let point = bytes(SecKeyCopyExternalRepresentation(
            pubkey.as_CFTypeRef(),
            null_mut(),
        ))?;
        let public = STANDARD.encode(point.bytes());
        if point.bytes().len() != 65
            || point.bytes()[0] != 4
            || expected.is_some_and(|x| x != public)
        {
            return Err(());
        }
        let msg = CFData::from_buffer(message);
        let alg = kSecKeyAlgorithmECDSASignatureMessageX962SHA256;
        let sig = bytes(SecKeyCreateSignature(
            key.as_CFTypeRef(),
            alg,
            msg.as_concrete_TypeRef(),
            null_mut(),
        ))?;
        if !SecKeyVerifySignature(
            pubkey.as_CFTypeRef(),
            alg,
            msg.as_concrete_TypeRef(),
            sig.as_concrete_TypeRef(),
            null_mut(),
        ) {
            return Err(());
        }
        Ok(Attestation {
            public,
            signature: STANDARD.encode(sig.bytes()),
        })
    }
}
