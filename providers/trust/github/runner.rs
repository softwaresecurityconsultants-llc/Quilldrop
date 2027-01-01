// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
// Optional manual CI job only. No network calls during certification.
use super::*;
use std::{io::Write, process::Stdio};
const ISSUER: &str = "https://token.actions.githubusercontent.com";
fn fetch(url: &str, auth: bool) -> Value {
    let mut cmd = Command::new("/usr/bin/curl");
    cmd.env_remove("CURL_CA_BUNDLE").env_remove("SSL_CERT_FILE").env_remove("SSL_CERT_DIR");
    cmd.args([
        "-q",
        "--fail",
        "--silent",
        "--max-time",
        "8",
        "--max-filesize",
        "1048576",
        "--proto",
        "=https",
        "--write-out",
        "\n%{http_code}",
        "--header",
        "@-",
        "--url",
        url,
    ])
    .env_remove("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
    .env_remove("ACTIONS_ID_TOKEN_REQUEST_URL")
    .stdin(Stdio::piped())
    .stdout(Stdio::piped());
    let mut child = cmd.spawn().unwrap();
    let mut input = child.stdin.take().unwrap();
    if auth {
        let token = env::var("ACTIONS_ID_TOKEN_REQUEST_TOKEN").unwrap();
        assert!(token.bytes().all(|b| b.is_ascii_graphic()));
        writeln!(input, "Authorization: Bearer {token}").unwrap();
    }
    drop(input);
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "Issuer request failed");
    let data = out
        .stdout
        .strip_suffix(
            b"
200",
        )
        .expect("Issuer response rejected");
    serde_json::from_slice(data).expect("Expected JSON")
}
pub fn keys() -> Value {
    let info = fetch(&format!("{ISSUER}/.well-known/openid-configuration"), false);
    let url = format!("{ISSUER}/.well-known/jwks");
    assert_eq!(info["issuer"], ISSUER);
    assert_eq!(info["jwks_uri"], url);
    let data = fetch(&url, false);
    assert!(data["keys"]
        .as_array()
        .unwrap()
        .iter()
        .any(|k| k["kty"] == "RSA"
            && k["alg"] == "RS256"
            && k["use"] == "sig"
            && k["kid"].is_string()
            && k["e"].is_string()
            && k["n"].is_string()));
    data
}
pub fn request(p: &Value) -> Value {
    assert_eq!(env::var("QD_ACTIONS_TEST").as_deref(), Ok("live"));
    assert_eq!(env::var("GITHUB_ACTIONS").as_deref(), Ok("true"));
    match p.as_str().unwrap() {
        "policy" => {
            json!({"repositoryId":env::var("GITHUB_REPOSITORY_ID").unwrap(),"workflowRef":env::var("GITHUB_WORKFLOW_REF").unwrap(),"commit":env::var("GITHUB_SHA").unwrap()})
        }
        "keys" => keys(),
        aud => {
            assert!(regex::Regex::new("^urn:quilldrop:pair:[0-9a-f]{64}$")
                .unwrap()
                .is_match(aud));
            let url = env::var("ACTIONS_ID_TOKEN_REQUEST_URL").unwrap();
            assert!(regex::Regex::new(
                r"^https://[a-zA-Z0-9.-]+.actions.githubusercontent.com/[^#s]+$"
            )
            .unwrap()
            .is_match(&url));
            let join = if url.contains('?') { '&' } else { '?' };
            fetch(&format!("{url}{join}audience={aud}"), true)["value"].clone()
        }
    }
}
