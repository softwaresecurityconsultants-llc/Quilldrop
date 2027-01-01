// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
// Chrome security plus platform trust. The restricted roots supply an additional signal.
use base64::{engine::general_purpose::STANDARD, Engine};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use serde_json::Value;
type R<T> = Result<T, &'static str>;
pub(crate) fn roots() -> R<Vec<CertificateDer<'static>>> {
    let policy: Value =
        serde_json::from_str(include_str!("../policy.json")).map_err(|_| "policy")?;
    let raw = include_str!("../certs/roots.pem");
    let fingerprint = ring::digest::digest(&ring::digest::SHA256, include_bytes!("../policy.json"))
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    if fingerprint != "83489a21e5341a2ac32f7e49e408ccbebf614649ef02fd1c7ea3ed2a128e7f4c"
        || policy["version"] != 1
    {
        return Err("policy");
    }
    let all = raw
        .split("-----BEGIN CERTIFICATE-----")
        .skip(1)
        .map(|s| {
            let data = s
                .split("-----END CERTIFICATE-----")
                .next()
                .unwrap()
                .split_whitespace()
                .collect::<String>();
            STANDARD
                .decode(data)
                .map(CertificateDer::from)
                .map_err(|_| "policy")
        })
        .collect::<R<Vec<_>>>()?;
    let mut enabled = Vec::new();
    for entry in policy["roots"].as_array().ok_or("policy")? {
        let cert = all
            .iter()
            .find(|c| {
                let h = ring::digest::digest(&ring::digest::SHA256, c.as_ref())
                    .as_ref()
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>();
                entry["sha256"] == h
            })
            .ok_or("policy")?;
        if entry["enabled"].as_bool().ok_or("policy")? {
            enabled.push(cert.clone())
        }
    }
    if enabled.is_empty() {
        return Err("policy");
    }
    Ok(enabled)
}
pub(crate) fn validate(v: &Value, now: UnixTime) -> R<()> {
    let s = &v["certificateSecurityState"];
    if v["securityState"] != "secure"
        || s["modernSSL"] != true
        || s["certificateHasWeakSignature"] == true
        || s["certificateHasSha1Signature"] == true
        || s["certificateNetworkError"]
            .as_str()
            .is_some_and(|x| !x.is_empty())
    {
        return Err("tls");
    }
    validate_chain(&s["certificate"], now)
}
pub(crate) fn validate_chain(certs: &Value, now: UnixTime) -> R<()> {
    let list = certs
        .as_array()
        .filter(|a| (1..=12).contains(&a.len()))
        .ok_or("chain")?;
    let chain = list
        .iter()
        .map(|s| {
            STANDARD
                .decode(s.as_str().ok_or("chain")?)
                .map(CertificateDer::from)
                .map_err(|_| "chain")
        })
        .collect::<R<Vec<_>>>()?;
    let leaf = webpki::EndEntityCert::try_from(&chain[0]).map_err(|_| "chain")?;
    leaf.verify_is_valid_for_subject_name(&ServerName::try_from("chatgpt.com").unwrap())
        .map_err(|_| "hostname")?;
    let reference = roots().and_then(|certs| {
        let mut store = rustls::RootCertStore::empty();
        for cert in certs {
            store.add(cert).map_err(|_| "policy")?;
        }
        Ok(store)
    });
    crate::platform::browser(&chain, now, reference)
}
