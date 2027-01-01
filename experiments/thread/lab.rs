// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
//! Explicitly invoked diagnostics. Never started during certification.
use super::*;
use rustls::pki_types::{pem::PemObject, CertificateDer};
use std::{
    io::{BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream, ToSocketAddrs},
    time::{Duration, Instant},
};

pub fn run(args: &[String], pipe: &mut cdp::Pipe, sid: &str) {
    let origin = env::var("QD_HOST").expect("Set QD_HOST to the preview domain");
    assert!(
        regex::Regex::new(r"^[0-9a-f]{32}--3000--preview\.chatgpt\.site$")
            .unwrap()
            .is_match(&origin)
    );
    let eval = |p: &mut cdp::Pipe, s: &str| p.eval(sid, s);
    if args[0] == "thread-server" {
        let id = env::var("CODEX_THREAD_ID").expect("No thread");
        let fp = eval(
            pipe,
            &format!(
                "receiver({},{}).then(r=>{{globalThis.labSigner=r;return r.fingerprint}})",
                json!(id),
                json!(origin)
            ),
        );
        let bind = match &args[1..] {
            [] => "127.0.0.1:3000",
            [flag] if flag == "--cloud" => "0.0.0.0:3000",
            _ => panic!("Use thread-server [--cloud]"),
        };
        let l = TcpListener::bind(bind).unwrap();
        l.set_nonblocking(true).unwrap();
        println!(
            "Thread diagnostic ready for one hour. Fingerprint {}",
            fp.as_str().unwrap()
        );
        let request =
            regex::Regex::new(r"^GET /(download|v2)/([0-9a-f]{64}) HTTP/1\.[01]$").unwrap();
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(3600) {
            let mut stream = match l.accept() {
                Ok((s, _)) => s,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(100));
                    continue;
                }
                Err(e) => panic!("{e}"),
            };
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let mut input = BufReader::new((&stream).take(8192));
            let mut line = String::new();
            if input.read_line(&mut line).is_err() {
                continue;
            }
            let Some(m) = request.captures(line.trim()) else {
                let _ = stream.write_all(
                    b"HTTP/1.1 404 Not Found\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
                );
                continue;
            };
            let nonce = &m[2];
            let mut header = String::new();
            while input.read_line(&mut header).unwrap_or_default() > 0
                && !header.ends_with("\r\n\r\n")
                && header != "\r\n"
            {}
            let body = eval(pipe, &format!("labSigner.answer('{}')", nonce)).to_string();
            let attachment = if &m[1] == "download" {
                format!("Content-Disposition: attachment; filename=\"Quilldrop-{nonce}-proof.json\"\r\n")
            } else {
                String::new()
            };
            let _=write!(stream,"HTTP/1.1 200 OK\r\nConnection: close\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nContent-Type: application/json\r\n{attachment}Content-Length: {}\r\n\r\n{body}",body.len());
        }
        return;
    }
    assert_eq!(args.len(), 1);
    let mut url = String::new();
    std::io::stdin().read_line(&mut url).unwrap();
    let id = regex::Regex::new(r"^https://chatgpt\.com/(?:local|c)/([a-f0-9-]{36})$")
        .unwrap()
        .captures(url.trim())
        .expect("Expected conversation URL")[1]
        .to_string();
    let pin = env::var("QD_PIN").ok();
    let delegated = args[0] == "thread-browser";
    if delegated {
        assert!(pin.is_some(), "Set QD_PIN")
    }
    let roots=(||{
        let mut roots=rustls::RootCertStore::empty();
        for c in CertificateDer::pem_slice_iter(include_bytes!("../../crates/desktop/src/preview/preview.pem")){
            roots.add(c.map_err(|_|"policy")?).map_err(|_|"policy")?;
        }
        if roots.len()!=8{return Err("policy")}
        Ok(roots)
    })();
    let config=platform::config().expect("System trust unavailable");
    let socket = (origin.as_str(), 443)
        .to_socket_addrs()
        .unwrap()
        .take(4)
        .find_map(|a| TcpStream::connect_timeout(&a, Duration::from_secs(3)).ok())
        .expect("Preview unreachable");
    socket
        .set_read_timeout(Some(Duration::from_secs(12)))
        .unwrap();
    socket
        .set_write_timeout(Some(Duration::from_secs(12)))
        .unwrap();
    let mut channel = rustls::StreamOwned::new(
        rustls::ClientConnection::new(config.into(), origin.clone().try_into().unwrap()).unwrap(),
        socket,
    );
    platform::handshake(&origin,&mut channel.conn,&mut channel.sock,roots).expect("Preview TLS refused");
    let nonce = eval(
        pipe,
        &format!(
            "globalThis.labCheck=challenge({},{},{});labCheck.nonce",
            json!(id),
            json!(origin),
            pin.map(|s| json!(s).to_string())
                .unwrap_or("undefined".into())
        ),
    );
    let nonce = nonce.as_str().unwrap();
    let data: Value = if delegated {
        let dir = PathBuf::from(env::var_os("HOME").unwrap()).join("Downloads");
        assert!(dir.is_dir());
        println!("LINK https://{origin}/download/{nonce}");
        let found = loopback::read_download(
            &dir.join(format!("Quilldrop-{nonce}-proof.json")),
            None,
            6000,
        );
        serde_json::from_str(found["data"].as_str().expect("No complete file")).unwrap()
    } else {
        write!(
            channel,
            "GET /v2/{nonce} HTTP/1.0\r\nHost: {origin}\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
        let mut bytes = Vec::new();
        channel.take(16385).read_to_end(&mut bytes).unwrap();
        assert!(bytes.len() <= 16384);
        let (header, body) = std::str::from_utf8(&bytes)
            .unwrap()
            .split_once("\r\n\r\n")
            .unwrap();
        assert_eq!(
            header.split_whitespace().nth(1),
            Some("200"),
            "Unexpected HTTP status"
        );
        assert!(
            header.lines().any(|l| l
                .split(';')
                .next()
                .unwrap()
                .eq_ignore_ascii_case("content-type: application/json"))
                && body.len() <= 8192
        );
        serde_json::from_str(body).unwrap()
    };
    let verified_signature = verify_signature(&data);
    let verified = eval(
        pipe,
        &format!(
            "labCheck.check(JSON.parse({}),Date.now(),()=>{})",
            json!(data.to_string()),
            verified_signature
        ),
    );
    println!(
        "Key status {}. Platform attestation unavailable. QD_BLOCKED",
        verified["key"]
    );
}
