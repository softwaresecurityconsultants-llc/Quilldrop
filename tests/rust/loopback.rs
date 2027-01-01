// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
//! Loopback-only TLS fixtures. No system trust changes or real credentials.
use super::*;
use rustls::{
    pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer},
    ServerConfig, ServerConnection, StreamOwned,
};
use std::{
    io::{self, BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    sync::Arc,
    thread,
    time::Duration,
};
type Config = Arc<ServerConfig>;
fn certificate(dir: &Path) -> Config {
    fs::write(dir.join("openssl.cnf"),"[req]\nprompt=no\ndistinguished_name=dn\nx509_extensions=ext\n[dn]\nCN=localhost\n[ext]\nsubjectAltName=DNS:localhost\nbasicConstraints=CA:FALSE\n").unwrap();
    let out = Command::new("openssl")
        .current_dir(dir)
        .args([
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "1",
            "-config",
            "openssl.cnf",
            "-keyout",
            "key.pem",
            "-out",
            "cert.pem",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let cert = CertificateDer::from_pem_file(dir.join("cert.pem")).unwrap();
    let key = PrivateKeyDer::from_pem_file(dir.join("key.pem")).unwrap();
    Arc::new(
        ServerConfig::builder_with_provider(rustls::crypto::ring::default_provider().into())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap(),
    )
}
fn listener() -> TcpListener {
    TcpListener::bind("127.0.0.1:0").unwrap()
}
fn tls(socket: TcpStream, config: Config) -> StreamOwned<ServerConnection, TcpStream> {
    socket
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    StreamOwned::new(ServerConnection::new(config).unwrap(), socket)
}
pub fn https(body: String) -> Value {
    let dir = tempfile::tempdir().unwrap();
    let config = certificate(dir.path());
    let l = listener();
    let port = l.local_addr().unwrap().port();
    let worker = thread::spawn(move || {
        for i in 0..3 {
            let mut c = BufReader::new(tls(l.accept().unwrap().0, config.clone()));
            let mut line = String::new();
            if i == 0 {
                assert!(c.read_line(&mut line).is_err());
                continue;
            }
            loop {
                line.clear();
                assert!(c.read_line(&mut line).unwrap() > 0);
                if line == "\r\n" {
                    break;
                }
            }
            let status = if i == 1 {
                "200 OK"
            } else {
                "302 Found\r\nLocation: /other"
            };
            write!(
                c.get_mut(),
                "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
            c.get_mut().conn.send_close_notify();
            let _ = c.get_mut().flush();
        }
    });
    let get = |trust: bool| {
        let mut c = Command::new("curl");
        c.current_dir(dir.path()).args([
            "-q",
            "-4",
            "--noproxy",
            "*",
            "--max-time",
            "5",
            "--silent",
            "--tlsv1.2",
            "--write-out",
            "\n%{http_code}",
            "--cacert",
            if trust { "cert.pem" } else { "roots.pem" },
        ]);
        c.arg(format!("https://localhost:{port}/"))
            .output()
            .unwrap()
    };
    let roots = fs::read_to_string("crates/desktop/src/preview/preview.pem").unwrap();
    assert_eq!(roots.matches("BEGIN CERTIFICATE").count(), 8);
    fs::write(dir.path().join("roots.pem"), roots).unwrap();
    assert_eq!(get(false).status.code(), Some(60));
    let response = get(true);
    assert!(response.status.success());
    let raw = String::from_utf8(response.stdout).unwrap();
    assert!(get(true).stdout.ends_with(b"\n302"));
    worker.join().unwrap();
    serde_json::from_str(raw.strip_suffix("\n200").unwrap()).unwrap()
}
pub fn collect(p: &Value) -> Value {
    use std::os::unix::fs::symlink;
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let mode = p["mode"].as_str().unwrap();
    let nonce = p["nonce"].as_str().unwrap();
    assert!(nonce.len() == 64 && nonce.bytes().all(|b| b.is_ascii_hexdigit()));
    let kind = if mode == "shutdown" {
        "shutdown"
    } else {
        "proof"
    };
    let f = d.join(format!("Quilldrop-{nonce}-{kind}.json"));
    let data = p["data"].as_str().unwrap();
    let tmp = f.with_extension("json.crdownload");
    let other = d.join("other.json");
    fs::write(&tmp, data).unwrap();
    fs::write(&other, data).unwrap();
    match mode {
        "symlink" => symlink(&other, &f).unwrap(),
        "oversize" => fs::write(&f, vec![32; 8193]).unwrap(),
        "malformed" => fs::write(&f, "{").unwrap(),
        "partial only" | "valid" => (),
        _ => fs::write(&f, data).unwrap(),
    }
    let found = read_download(&f, (mode == "valid").then_some(tmp.as_path()), 20);
    if found.is_object() {
        assert_eq!(fs::read_to_string(&f).unwrap(), data)
    }
    found
}
pub fn read_download(f: &Path, complete: Option<&Path>, attempts: usize) -> Value {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    for i in 0..attempts {
        match fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&f)
        {
            Ok(file) => {
                let m = file.metadata().unwrap();
                if !m.is_file() || m.len() > 8192 || m.nlink() != 1 {
                    return json!("file");
                }
                let mut b = Vec::new();
                file.take(8193).read_to_end(&mut b).unwrap();
                if b.len() != m.len() as usize || serde_json::from_slice::<Value>(&b).is_err() {
                    return json!("file");
                }

                return json!({"digest":sha(&b),"inode":m.ino(),"modified":m.mtime(),"data":String::from_utf8(b).unwrap()});
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                if let Some(tmp) = complete.filter(|_| i == 0) {
                    fs::rename(tmp, f).unwrap()
                }
                thread::sleep(Duration::from_millis(10))
            }
            Err(_) => return json!("file"),
        }
    }
    json!("timeout")
}
pub fn roots() -> Value {
    let raw = fs::read("crates/preflight/policy.json").unwrap();
    assert_eq!(
        sha(&raw),
        "83489a21e5341a2ac32f7e49e408ccbebf614649ef02fd1c7ea3ed2a128e7f4c"
    );
    let policy: Value = serde_json::from_slice(&raw).unwrap();
    let mut enabled = policy["roots"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|v| v["enabled"] == true)
        .map(|v| v["sha256"].as_str().unwrap().to_owned())
        .collect::<Vec<_>>();
    let mut selected = Vec::new();
    for cert in CertificateDer::pem_file_iter("crates/preflight/certs/roots.pem").unwrap() {
        let id = sha(cert.unwrap().as_ref());
        if enabled.contains(&id) {
            selected.push(id)
        }
    }
    let mut preview = CertificateDer::pem_file_iter("crates/desktop/src/preview/preview.pem")
        .unwrap()
        .map(|c| sha(c.unwrap().as_ref()))
        .collect::<Vec<_>>();
    enabled.sort();
    selected.sort();
    preview.sort();
    assert_eq!(selected, enabled);
    assert_eq!(preview, enabled);
    json!(enabled.len())
}
