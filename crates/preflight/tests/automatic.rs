// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
// Exercise the actual desktop pipe with no Tauri, internet or account required.
#[allow(dead_code)]
#[path = "../../desktop/src/browser/mod.rs"]
mod browser;
#[allow(dead_code)]
#[path="../src/platform.rs"]
mod platform;
#[path = "../../desktop/src/transfer/receipt.rs"]
mod receipt;
use browser::*;
use serde_json::json;
fn test_chrome() -> std::path::PathBuf {
    std::env::var_os("QD_CHROME")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| executable().unwrap())
}
#[test]
fn only_exact_conversations() {
    let id = "019b0000-0000-7000-8000-000000000000";
    for prefix in ["https://chatgpt.com/local/", "https://chatgpt.com/c/"] {
        let url = format!("{prefix}{id}");
        assert!(thread(&url));
        for suffix in ["/", "?a", "#b", "/../", "%2f", "0"] {
            assert!(!thread(&format!("{url}{suffix}")))
        }
        assert!(!thread(&url.to_uppercase()));
    }
    for prefix in [
        "http://chatgpt.com/c/",
        "https://chatgpt.com.example/c/",
        "https://chatgpt.com@other.org/c/",
        "https://chatgpt.com/codex/",
    ] {
        assert!(!thread(&format!("{prefix}{id}")))
    }
}
#[test]
#[ignore = "Requires Chrome or Chromium"]
fn real_pipe_and_restart() {
    use std::{fs, thread as threads, time::Duration};
    let root = std::env::temp_dir().join(format!("qd-browser-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let profile = root.join("test-profile");
    for attempt in 0..2 {
        let mut b = BrowserProvider::launch(&test_chrome(), &profile, &root, json!({})).unwrap();
        assert!(b.alive());
        let id = b.open("about:blank").unwrap();
        b.test_security_event(&id);
        let pages = b.pages().unwrap();
        assert!(pages.iter().any(|p| p["id"] == id));
        assert_eq!(
            b.action(&id, json!({"kind":"probe"}), &[]).unwrap()["state"],
            "login"
        );
        assert_eq!(b.action("missing", json!({}), &[]).unwrap_err(), "tab");
        b.close_for_test();
        for _ in 0..100 {
            if !profile.join("SingletonLock").is_symlink() {
                break;
            }
            threads::sleep(Duration::from_millis(50))
        }
        assert!(profile.join("Local State").is_file(), "profile {attempt}");
    }
    fs::remove_dir_all(root).unwrap();
}

#[test]
#[ignore = "Requires Chrome or Chromium"]
fn navigate_download_preserves_chat() {
    use std::{
        fs,
        io::{Read, Write},
        net::TcpListener,
        thread,
        time::Duration,
    };
    let root = std::env::temp_dir().join(format!("qd-navigation-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let mut b =
        BrowserProvider::launch(&test_chrome(), &root.join("profile"), &root, json!({})).unwrap();
    let chat = b.open("about:blank").unwrap();
    for kind in ["proof", "shutdown"] {
        let name = format!("Quilldrop-{}-{kind}.json", "a".repeat(64));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/fixture", listener.local_addr().unwrap());
        let header=format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Disposition: attachment; filename=\"{name}\"\r\nContent-Length: 2\r\nConnection: close\r\n\r\n");
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0; 4096];
            let n = stream.read(&mut buf).unwrap();
            assert!(buf[..n].starts_with(b"GET /fixture "));
            stream.write_all(header.as_bytes()).unwrap();
            thread::sleep(Duration::from_millis(250));
            stream.write_all(b"{}").unwrap();
        });
        b.preview_download(&url).unwrap();
        for _ in 0..100 {
            if fs::read(root.join(&name)).is_ok_and(|v| v == b"{}") {
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }
        assert_eq!(fs::read(root.join(&name)).unwrap(), b"{}");
        server.join().unwrap();
        use std::os::unix::fs::MetadataExt;
        let metadata = fs::metadata(root.join(&name)).unwrap();
        let inode = metadata.ino().to_string();
        let modified = metadata
            .modified()
            .unwrap()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
            .to_string();
        let digest = ring::digest::digest(&ring::digest::SHA256, b"{}")
            .as_ref()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        let nonce = "a".repeat(64);
        let unrelated = root.join("keep.txt");
        fs::write(&unrelated, "keep").unwrap();
        assert!(receipt::retire(
            &root,
            &nonce,
            kind,
            "incorrect",
            &inode,
            &modified,
            |_| panic!()
        )
        .is_err());
        let trash = root.join(format!("trash-{kind}"));
        receipt::retire(&root, &nonce, kind, &digest, &inode, &modified, |p| {
            fs::rename(p, &trash).map_err(|_| ())
        })
        .unwrap();
        assert!(!root.join(&name).exists());
        assert_eq!(fs::read(&trash).unwrap(), b"{}");
        fs::write(root.join(&name), "changed").unwrap();
        assert!(receipt::retire(
            &root,
            &nonce,
            kind,
            &digest,
            &inode,
            &modified,
            |_| panic!()
        )
        .is_err());
        assert_eq!(fs::read(root.join(&name)).unwrap(), b"changed");
        assert_eq!(fs::read(&unrelated).unwrap(), b"keep");
        assert!(b.pages().unwrap().iter().any(|p| p["id"] == chat));
    }
    // Simulate a login interstitial. This local fixture has no account or credentials.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/signin", listener.local_addr().unwrap());
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buf = [0; 4096];
        stream.read(&mut buf).unwrap();
        let page = r#"<input autocomplete="username"><script>fetch('/state-'+document.visibilityState)</script>"#;
        write!(stream,"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",page.len(),page).unwrap();
        drop(stream);
        listener.set_nonblocking(true).unwrap();
        for _ in 0..100 {
            if let Ok((mut stream, _)) = listener.accept() {
                stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let n = stream.read(&mut buf).unwrap_or(0);
                if buf[..n].starts_with(b"GET /state-") {
                    assert!(buf[..n].starts_with(b"GET /state-visible "));
                    return;
                }
            }
            thread::sleep(Duration::from_millis(50));
        }
        panic!("No preview visibility signal");
    });
    let before = b.pages().unwrap().len();
    b.preview_download(&url).unwrap();
    server.join().unwrap();
    let pages = b.pages().unwrap();
    assert_eq!(pages.len(), before + 1);
    assert!(pages.iter().any(|p| p["id"] == chat));
    b.close_for_test();
    for _ in 0..100 {
        if !root.join("profile/SingletonLock").is_symlink() {
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    fs::remove_dir_all(root).unwrap();
}
