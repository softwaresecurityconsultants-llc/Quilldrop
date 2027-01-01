// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
use super::platform;
use std::{
    env,
    io::{BufRead, BufReader, Read, Write},
    net::{TcpStream, ToSocketAddrs},
    time::Duration,
};
const HOST: &str = "api.openai.com";
type Result<T> = std::result::Result<T, &'static str>;
pub fn connect() -> Result<rustls::StreamOwned<rustls::ClientConnection, TcpStream>> {
    let proxy = env::var("https_proxy")
        .or_else(|_| env::var("HTTPS_PROXY"))
        .ok()
        .filter(|p| !p.is_empty());
    let dest = match &proxy {
        None => "api.openai.com:443",
        Some(p) => p
            .strip_prefix("http://")
            .ok_or("unsupported HTTPS proxy")?
            .trim_end_matches('/'),
    };
    let mut s = dest
        .to_socket_addrs()
        .map_err(|_| "network")?
        .take(4)
        .find_map(|a| TcpStream::connect_timeout(&a, Duration::from_secs(5)).ok())
        .ok_or("network")?;
    s.set_read_timeout(Some(Duration::from_secs(100)))
        .map_err(|_| "network")?;
    s.set_write_timeout(Some(Duration::from_secs(12)))
        .map_err(|_| "network")?;
    if proxy.is_some() {
        write!(s, "CONNECT {HOST}:443 HTTP/1.1\r\nHost: {HOST}:443\r\n\r\n")
            .map_err(|_| "proxy")?;
        let mut h = Vec::new();
        for b in (&mut s).take(16384).bytes() {
            h.push(b.map_err(|_| "proxy")?);
            if h.ends_with(b"\r\n\r\n") {
                break;
            }
        }
        if !h.ends_with(b"\r\n\r\n")
            || !(h.starts_with(b"HTTP/1.1 200 ") || h.starts_with(b"HTTP/1.0 200 "))
        {
            return Err("proxy");
        }
    }
    let mut conn =
        rustls::ClientConnection::new(platform::config()?.into(), HOST.try_into().unwrap())
            .map_err(|_| "tls")?;
    let roots = platform::checked_roots(include_bytes!("../preview/preview.pem"));
    platform::handshake(HOST, &mut conn, &mut s, roots)?;
    Ok(rustls::StreamOwned::new(conn, s))
}
fn response(mut r: impl BufRead, limit: usize) -> Result<Vec<u8>> {
    let mut line = String::new();
    r.read_line(&mut line).map_err(|_| "status")?;
    let status = line.split_whitespace().nth(1).ok_or("status")?;
    if !matches!(status, "200" | "201") {
        if status.len() == 3 && status.bytes().all(|b| b.is_ascii_digit()) {
            eprintln!("OpenAI HTTP {status}")
        }
        return Err(match status {
            "401" => "auth",
            "403" | "404" => "access",
            "429" => "quota",
            _ => "request",
        });
    }
    let mut length = None;
    let mut chunks = false;
    loop {
        line.clear();
        r.read_line(&mut line).map_err(|_| "header")?;
        if line == "\r\n" {
            break;
        }
        let (k, v) = line.split_once(':').ok_or("header")?;
        if k.eq_ignore_ascii_case("content-length") {
            if length.is_some() {
                return Err("duplicate length");
            }
            length = Some(v.trim().parse::<usize>().map_err(|_| "length")?);
        }
        if k.eq_ignore_ascii_case("transfer-encoding") {
            if chunks || !v.trim().eq_ignore_ascii_case("chunked") {
                return Err("encoding");
            }
            chunks = true;
        }
    }
    if chunks && length.is_some() {
        return Err("ambiguous framing");
    }
    let mut out = Vec::new();
    loop {
        let n = if chunks {
            line.clear();
            r.read_line(&mut line).map_err(|_| "chunk")?;
            usize::from_str_radix(line.trim(), 16).map_err(|_| "chunk")?
        } else {
            length.ok_or("missing length")?
        };
        if n > limit - out.len() {
            return Err("oversized");
        }
        let start = out.len();
        out.resize(start + n, 0);
        r.read_exact(&mut out[start..]).map_err(|_| "truncated")?;
        if !chunks {
            break;
        }
        let mut crlf = [0; 2];
        r.read_exact(&mut crlf).map_err(|_| "chunk")?;
        if &crlf != b"\r\n" {
            return Err("chunk");
        }
        if n == 0 {
            break;
        }
    }
    Ok(out)
}
pub fn request(key: &str, method: &str, path: &str, mime: &str, body: &[u8]) -> Result<Vec<u8>> {
    let route = if method == "GET" {
        path.strip_suffix("/files?limit=100").unwrap_or(path)
    } else {
        path
    };
    if !matches!(method, "GET" | "POST" | "DELETE")
        || !((method == "GET" && matches!(path, "models/gpt-5.4" | "models/gpt-5.4-mini"))
            || path == "responses"
            || path == "containers"
            || path.starts_with("containers/"))
        || (route.contains(".") && !path.starts_with("models/"))
        || !route
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-/".contains(&b))
        || key.is_empty()
        || key.len() > 4096
        || !key.bytes().all(|b| b.is_ascii_graphic())
        || !mime.bytes().all(|b| b.is_ascii_graphic() || b == b' ')
    {
        return Err("invalid API request");
    }
    let mut stream = connect()?;
    write!(stream,"{method} /v1/{path} HTTP/1.1\r\nHost: {HOST}\r\nAuthorization: Bearer {key}\r\nContent-Type: {mime}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",body.len())
        .and_then(|_|stream.write_all(body)).and_then(|_|stream.flush()).map_err(|_|"delivery unknown")?;
    // Signed and encrypted binary replies include several layers of base64.
    let limit = if method == "GET" && path.ends_with("/content") {
        3_000_000
    } else {
        2_000_000
    };
    response(BufReader::new(stream.take(limit as u64 + 100_000)), limit)
}
#[test]
fn framing() {
    assert_eq!(
        response(
            &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n"[..],
            2_000_000
        )
        .unwrap(),
        b"{}"
    );
    assert!(response(&b"HTTP/1.1 302 redirect\r\n\r\n"[..], 2_000_000).is_err());
    assert!(response(
        &b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nx"[..],
        2_000_000
    )
    .is_err());
}

#[test]
fn failures_do_not_echo_remote_content() {
    for (code, expected) in [
        (401, "auth"),
        (403, "access"),
        (404, "access"),
        (429, "quota"),
        (500, "request"),
        (307, "request"),
    ] {
        let raw = format!("HTTP/1.1 {code} remote text\r\n\r\nprivate content");
        assert_eq!(response(raw.as_bytes(), 2_000_000), Err(expected));
    }
}
#[test]
fn reject_invalid_requests_before_tls() {
    for (method, path, key, mime) in [
        ("GET", "models/other", "key", "application/json"),
        ("POST", "models/gpt-5.4", "key", "application/json"),
        ("GET", "containers/../models", "key", "application/json"),
        ("POST", "responses", "bad\r\nkey", "application/json"),
        ("POST", "responses", "key", "text/plain\nX: y"),
        ("GET", "https://example.org", "key", "application/json"),
    ] {
        assert_eq!(
            request(key, method, path, mime, &[]),
            Err("invalid API request")
        )
    }
}
#[test]
fn bounded_file_reads() {
    let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc";
    assert_eq!(response(&raw[..], 2), Err("oversized"));
    assert_eq!(response(&raw[..], 3).unwrap(), b"abc");
}
