// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
use super::*;
use cdp::Pipe;
pub fn run() {
    let root = tempfile::tempdir().unwrap();
    let base = root.path();
    let launch = |folder: &str, count| {
        let mut pipe = Pipe::launch(&base.join(folder), false);
        for _ in 0..200 {
            if pipe.call("", "Target.getTargets", json!({}))["targetInfos"]
                .as_array()
                .unwrap()
                .iter()
                .any(|t| t["type"] == "page")
            {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        let initial = pipe.call("", "Target.getTargets", json!({}));
        std::thread::sleep(std::time::Duration::from_millis(500));
        let first = initial["targetInfos"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["type"] == "page")
            .map(|t| t["targetId"].clone());
        for i in 0..count {
            let id = if i == 0 && first.is_some() {
                first.clone().unwrap()
            } else {
                pipe.call("", "Target.createTarget", json!({"url":"about:blank"}))["targetId"]
                    .clone()
            };
            let attached = pipe.call(
                "",
                "Target.attachToTarget",
                json!({"targetId":id,"flatten":true}),
            );
            let sid = attached["sessionId"].as_str().unwrap();
            pipe.call(sid, "Page.enable", json!({}));
            let title = format!("Offline {folder} {i}");
            let frame =
                pipe.call(sid, "Page.getFrameTree", json!({}))["frameTree"]["frame"]["id"].clone();
            pipe.call(
                sid,
                "Page.setDocumentContent",
                json!({"frameId":frame,"html":format!("<title>{title}</title><input value={i}>")}),
            );
            let mut loaded = false;
            for _ in 0..100 {
                std::thread::sleep(std::time::Duration::from_millis(30));
                if pipe.call(
                    sid,
                    "Runtime.evaluate",
                    json!({"expression":"document.title"}),
                )["result"]["value"]
                    == title
                {
                    loaded = true;
                    break;
                }
            }
            assert!(loaded, "Missing {title}");
        }
        pipe
    };
    let probe = |label: &str, expected: &str, preferred: &str, fixed: bool| {
        let mut cmd = Command::new("cargo");
        cmd.args([
            "test",
            "--offline",
            "--locked",
            "--manifest-path",
            "crates/preflight/Cargo.toml",
            "profile_matrix_probe",
            "--",
            "--ignored",
            "--nocapture",
        ])
        .env("QD_PREFERRED", preferred)
        .env("QD_TEST_BASE", base)
        .env("QD_EXPECT", expected)
        .env_remove("QD_FIXED");
        if fixed {
            cmd.env("QD_FIXED", "1");
        }
        let out = cmd.output().unwrap();
        let msg = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success() && msg.contains("1 passed"),
            "{label}: {msg} {}",
            String::from_utf8_lossy(&out.stderr)
        );
        println!("PASS {label}")
    };
    let primary = "Experimental Chrome";
    let secondary = "Chrome 2";
    probe("No browsers", "0", "0", false);
    // Exercise synthetic locks before Chrome can leave a SingletonLock behind.
    fs::create_dir(base.join(primary)).unwrap();
    let lock = base.join(primary).join("SingletonLock");
    for pid in [2147483647, std::process::id()] {
        let target = std::path::PathBuf::from(format!("test-{pid}"));
        std::os::unix::fs::symlink(&target, &lock).unwrap();
        probe("Stale or unrelated PID", "0", "0", false);
        assert_eq!(fs::read_link(&lock).unwrap(), target);
        fs::remove_file(&lock).unwrap();
    }
    let mut everyday = launch("Ordinary", 15);
    probe("15 ordinary tabs", "0", "0", false);
    std::thread::sleep(std::time::Duration::from_millis(500));
    let first = launch(primary, 8);
    probe("Primary busy", "1", "0", false);
    probe("Fixed cannot switch", "busy", "0", true);
    let second = launch(secondary, 5);
    for opt in ["0", "1"] {
        probe("Both occupied", "busy", opt, false)
    }
    drop(second);
    probe("Secondary released", "1", "0", false);
    drop(first);
    probe("Primary released", "0", "0", false);
    probe("Saved secondary", "1", "1", false);
    let second = launch(secondary, 4);
    probe("Secondary busy", "0", "1", false);
    drop(second);
    for _ in 0..3 {
        let ctx = launch(primary, 3);
        probe("Restart", "1", "0", false);
        drop(ctx);
        probe("Released", "0", "0", false)
    }
    let tabs = everyday.call("", "Target.getTargets", json!({}));
    let mut titles = Vec::new();
    for tab in tabs["targetInfos"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|t| t["type"] == "page")
    {
        let session = everyday.call(
            "",
            "Target.attachToTarget",
            json!({"targetId":tab["targetId"],"flatten":true}),
        );
        titles.push(
            everyday
                .eval(session["sessionId"].as_str().unwrap(), "document.title")
                .as_str()
                .unwrap()
                .to_owned(),
        );
    }
    assert_eq!(titles.len(), 15, "{titles:?}");
    for i in 0..15 {
        assert!(titles.contains(&format!("Offline Ordinary {i}")))
    }
    println!("PASS ordinary tabs preserved");
}
