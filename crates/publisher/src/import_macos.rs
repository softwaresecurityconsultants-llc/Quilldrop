// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
// Included only by the publisher. Never expose import in the customer app.
#[link(name = "Security", kind = "framework")]
extern "C" {
    static kSecValueRef: Ref;
    fn SecItemAdd(query: CFDictionaryRef, result: *mut Ref) -> i32;
    fn SecKeyCreateWithData(data: CFDataRef, attrs: CFDictionaryRef, error: *mut Ref) -> Ref;
}
pub fn occupied(service: &str) -> Result<bool, ()> {
    unsafe {
        let tag = CFData::from_buffer(service.as_bytes());
        let query = CFDictionary::from_CFType_pairs(&[
            (borrowed(kSecClass), borrowed(kSecClassKey)),
            (
                borrowed(kSecAttrKeyClass),
                borrowed(kSecAttrKeyClassPrivate),
            ),
            (borrowed(kSecAttrApplicationTag), tag.as_CFType()),
        ]);
        match SecItemCopyMatching(query.as_concrete_TypeRef(), null_mut()) {
            0 => Ok(true),
            -25300 => Ok(false),
            _ => Err(()),
        }
    }
}
pub fn import(service: &str, x963: &[u8]) -> Result<(), ()> {
    if occupied(service)? {
        return Err(());
    }
    unsafe {
        let tag = CFData::from_buffer(service.as_bytes());
        let no = CFBoolean::false_value();
        let attrs = CFDictionary::from_CFType_pairs(&[
            (
                borrowed(kSecAttrKeyType),
                borrowed(kSecAttrKeyTypeECSECPrimeRandom),
            ),
            (
                borrowed(kSecAttrKeyClass),
                borrowed(kSecAttrKeyClassPrivate),
            ),
            (
                borrowed(kSecAttrKeySizeInBits),
                CFNumber::from(256i32).as_CFType(),
            ),
            (borrowed(kSecAttrIsExtractable), no.as_CFType()),
        ]);
        let data = CFData::from_buffer(x963);
        let key = owned(SecKeyCreateWithData(
            data.as_concrete_TypeRef(),
            attrs.as_concrete_TypeRef(),
            null_mut(),
        ))?;
        let add = CFDictionary::from_CFType_pairs(&[
            (borrowed(kSecClass), borrowed(kSecClassKey)),
            (borrowed(kSecValueRef), key),
            (borrowed(kSecAttrApplicationTag), tag.as_CFType()),
            (borrowed(kSecAttrLabel), CFString::new(service).as_CFType()),
            (borrowed(kSecAttrIsExtractable), no.as_CFType()),
        ]);
        if SecItemAdd(add.as_concrete_TypeRef(), null_mut()) == 0 {
            Ok(())
        } else {
            Err(())
        }
    }
}
