// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
//! Isolated loopback. Trust settings are passed only to a disposable Linux subprocess.
//! No installation of certificates in a browser, user profile, or system keychain.
#[path = "../src/chat_trust.rs"]
mod chat_trust;
#[allow(dead_code)]
#[path = "../src/platform.rs"]
mod platform;
use base64::{engine::general_purpose::STANDARD, Engine};
use rustls::{
    pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer, UnixTime},
    RootCertStore,
};
use serde_json::json;
use std::{
    env, fs,
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    path::Path,
    process::Command,
    time::Duration,
};
#[test]
fn restricted_alone_never_approves_missing_evidence() {
    let missing = json!({"securityState":"secure","certificateSecurityState":{"modernSSL":true,"certificate":[]}});
    assert_eq!(
        chat_trust::validate(&missing, UnixTime::now()),
        Err("chain")
    );
}
#[test]
#[cfg(target_os = "linux")]
fn platform_matrix() {
    let root = env::temp_dir().join(format!(
        "qd-tls-{}-{}",
        std::process::id(),
        UnixTime::now().as_secs()
    ));
    fs::create_dir(&root).unwrap();
    struct Clean(std::path::PathBuf);
    impl Drop for Clean {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let _clean = Clean(root.clone());
    let openssl = |args: &[&str]| {
        let out = Command::new("openssl")
            .current_dir(&root)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    fs::write(root.join("root.cnf"),"[req]\nprompt=no\ndistinguished_name=dn\nx509_extensions=ca\n[dn]\nCN=Quilldrop temporary loopback root\n[ca]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n").unwrap();
    for name in ["ca.pem", "other.pem"] {
        openssl(&[
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-x509",
            "-days",
            "1",
            "-config",
            "root.cnf",
            "-keyout",
            &format!("{name}.key"),
            "-out",
            name,
        ])
    }
    openssl(&[
        "req",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-subj",
        "/CN=localhost",
        "-keyout",
        "leaf.key",
        "-out",
        "leaf.csr",
    ]);
    fs::write(root.join("ext"),"basicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,DNS:chatgpt.com\n").unwrap();
    openssl(&[
        "x509",
        "-req",
        "-in",
        "leaf.csr",
        "-days",
        "1",
        "-CA",
        "ca.pem",
        "-CAkey",
        "ca.pem.key",
        "-set_serial",
        "11",
        "-extfile",
        "ext",
        "-out",
        "leaf.pem",
    ]);
    fs::create_dir(root.join("empty")).unwrap();
    for (trusted, reference, strict, wrong, expected) in [
        (true, true, false, "localhost", "ok"),
        (true, true, true, "localhost", "ok"),
        (true, false, false, "localhost", "warn"),
        (true, false, true, "localhost", "issuer"),
        (false, true, false, "localhost", "tls"),
        (false, true, true, "localhost", "tls"),
        (false, false, false, "localhost", "tls"),
        (false, false, true, "localhost", "tls"),
        (true, true, false, "wrong.invalid", "tls"),
        (true, false, true, "wrong.invalid", "tls"),
    ] {
        let out = Command::new(env::current_exe().unwrap())
            .args(["--exact", "isolated_handshake", "--nocapture"])
            .env(
                "SSL_CERT_FILE",
                root.join(if trusted { "ca.pem" } else { "other.pem" }),
            )
            .env("SSL_CERT_DIR", root.join("empty"))
            .env("QD_TLS_DIR", &root)
            .env("QD_TLS_REFERENCE", reference.to_string())
            .env("QD_TLS_STRICT", strict.to_string())
            .env("QD_TLS_HOST", wrong)
            .env("QD_EXPECTED_TLS", expected)
            .output()
            .unwrap();
        assert!(
            out.status.success()
                && String::from_utf8_lossy(&out.stdout).contains("handshake checked"),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        println!("PASS system={trusted} restricted={reference} strict={strict} host={wrong} result={expected}");
    }
}
#[test]
#[cfg(target_os = "linux")]
fn isolated_handshake() {
    let Some(directory) = env::var_os("QD_TLS_DIR") else {
        return;
    };
    let dir = Path::new(&directory);
    let leaf = CertificateDer::from_pem_file(dir.join("leaf.pem")).unwrap();
    let key = PrivateKeyDer::from_pem_file(dir.join("leaf.key")).unwrap();
    let host = env::var("QD_TLS_HOST").unwrap();
    let expected = env::var("QD_EXPECTED_TLS").unwrap();
    let reference = env::var("QD_TLS_REFERENCE").unwrap() == "true";
    let strict = env::var("QD_TLS_STRICT").unwrap() == "true";
    let path = dir.join("settings");
    let (tx, rx) = std::sync::mpsc::channel();
    platform::init(path.clone(), Box::new(move |view| tx.send(view).unwrap())).unwrap();
    let previous = fs::read_to_string(&path).unwrap_or_default();
    assert_eq!(
        platform::settings(None).unwrap()["strict"],
        previous == "strict\n"
    );
    platform::settings(Some(strict)).unwrap();
    let make_store = || {
        let mut roots = RootCertStore::empty();
        roots
            .add(
                CertificateDer::from_pem_file(dir.join(if reference {
                    "ca.pem"
                } else {
                    "other.pem"
                }))
                .unwrap(),
            )
            .unwrap();
        Ok(roots)
    };
    let server = rustls::ServerConfig::builder_with_provider(
        rustls::crypto::ring::default_provider().into(),
    )
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![leaf.clone()], key)
    .unwrap();
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = l.local_addr().unwrap();
    let worker = std::thread::spawn(move || {
        let (s, _) = l.accept().unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut peer =
            rustls::StreamOwned::new(rustls::ServerConnection::new(server.into()).unwrap(), s);
        let mut body = [0; 4];
        peer.read_exact(&mut body).is_ok() && &body == b"PING"
    });
    let mut socket = TcpStream::connect(address).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut client = rustls::ClientConnection::new(
        platform::config().unwrap().into(),
        host.clone().try_into().unwrap(),
    )
    .unwrap();
    let verdict = platform::handshake(&host, &mut client, &mut socket, make_store());
    let snapshot = platform::settings(None).unwrap();
    let label = verdict
        .err()
        .unwrap_or(if snapshot["reports"]["preview"].is_object() {
            "warn"
        } else {
            "ok"
        });
    assert_eq!(label, expected);
    if expected == "ok" {
        assert!(rx.try_recv().is_err());
    } else {
        let observed = rx.try_recv().unwrap();
        assert_eq!(observed, snapshot);
        assert_eq!(observed["reports"]["preview"]["system"], expected != "tls");
        assert!(!observed.to_string().contains(&host));
    }
    if verdict.is_ok() {
        let mut stream = rustls::Stream::new(&mut client, &mut socket);
        stream.write_all(b"PING").unwrap();
        stream.flush().unwrap()
    }
    drop(socket);
    assert_eq!(worker.join().unwrap(), verdict.is_ok());
    if host == "localhost" {
        let chain = [leaf.clone()];
        assert_eq!(
            platform::browser(&chain, UnixTime::now(), make_store()),
            verdict
        );
        let state = json!({"securityState":"secure","certificateSecurityState":{"modernSSL":true,"certificate":[STANDARD.encode(leaf.as_ref())]}});
        let actual = chat_trust::validate(&state, UnixTime::now());
        let os = expected != "tls";
        assert_eq!(
            actual,
            if !os {
                Err("tls")
            } else if strict {
                Err("issuer")
            } else {
                Ok(())
            }
        );
        assert_eq!(
            platform::browser(&chain, UnixTime::now(), Err("policy")),
            actual
        );
        let before = platform::settings(None).unwrap();
        assert_eq!(before["reports"]["chat"]["system"], os);
        assert_eq!(before["reports"]["preview"], snapshot["reports"]["preview"]);
        assert_eq!(
            before["reports"]["chat"]["fingerprint"]
                .as_str()
                .unwrap()
                .len(),
            64
        );
        assert_eq!(
            platform::browser(&chain, UnixTime::now(), Err("policy")),
            actual
        );
        assert_eq!(
            platform::settings(None).unwrap(),
            before,
            "identical evidence should not repeat notifications"
        );
        if os && reference {
            platform::browser(&chain, UnixTime::now(), make_store()).unwrap();
            assert!(platform::settings(None).unwrap()["reports"]["chat"].is_null());
        }
        for when in [0, UnixTime::now().as_secs() + 86400 * 7] {
            assert_eq!(
                platform::browser(
                    &chain,
                    UnixTime::since_unix_epoch(Duration::from_secs(when)),
                    make_store()
                ),
                Err("tls")
            )
        }
    }
    println!("handshake checked");
}
