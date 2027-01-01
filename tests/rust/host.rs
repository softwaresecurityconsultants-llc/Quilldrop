// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
#[path = "../../providers/trust/github/runner.rs"]
mod actions;
#[path = "../../experiments/thread/lab.rs"]
mod lab;
mod loopback;
#[allow(dead_code)]
#[path = "../../crates/preflight/src/platform.rs"]
mod platform;
#[cfg(feature="direct-tests")]
#[path="../direct/openai.rs"]
mod openai;
mod profiles;
#[cfg(feature = "direct-tests")]
#[path = "../direct/cli.rs"]
mod cli;
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde_json::{json, Value};
use std::{
    env, fs,
    path::{Path, PathBuf},
    process::{Child, Command},
};
mod cdp;
#[cfg(all(feature = "direct-tests", target_os = "linux"))]
#[path = "../direct/channel.rs"]
mod direct;
mod independent;
mod receiver;
mod setup;
fn assets() -> Value {
    let mut a = json!({});
    for p in [
        "protocol/rules/browser.json",
        "protocol/profiles/linux.json",
        "protocol/receivers/registry.json",
        "protocol/ai/api/codex/automatic.txt",
        "protocol/prompts/JavaPrompts.txt",
        "web/locales/en.json",
        "web/locales/es.json",
        "web/locales/registry.json",
        "docs/Checks.md",
        "docs/Errors.md",
        "tests/fixtures/qa/ChatMock.html",
        "tests/fixtures/qa/Connection.html",
        "crates/desktop/src/browser/browser.js",
        "crates/preflight/src/chat.js",
    ] {
        a[p] = json!(fs::read_to_string(p).expect(p));
    }
    a["protocol/receivers/01-java21/Receiver.java"] =
        json!({"base64":B64.encode(fs::read("receiver-java/original/Receiver.java").unwrap())});
    for f in fs::read_dir("protocol/receivers/01-java21").unwrap() {
        let p = f.unwrap().path();
        if p.is_file() {
            a[p.to_str().unwrap()] = if p.extension().and_then(|e|e.to_str())==Some("jar") {json!({"base64":B64.encode(fs::read(&p).unwrap())})} else {json!(fs::read_to_string(&p).unwrap())};
        }
    }
    a
}
fn xml(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}
pub fn run() {
    let args = env::args().skip(1).collect::<Vec<_>>();
    if args.first().map(String::as_str) == Some("verify") {
        return setup::cli(&args);
    }
    #[cfg(feature="direct-tests")]
    if args.first().map(String::as_str)==Some("api-http"){
        if let Err(e)=openai::run(&args){eprintln!("{e}");std::process::exit(1)}
        return;
    }
    assert!(!args.is_empty(), "Supply a test group");
    if args[0] == "actions-discovery" {
        println!(
            "Verified GitHub issuer, {} public keys",
            actions::keys()["keys"].as_array().unwrap().len()
        );
        return;
    }
    if args[0] == "profiles" {
        return profiles::run();
    }
    #[cfg(all(feature = "direct-tests", target_os = "linux"))]
    let mut channel = if args.as_slice() == ["direct-agent"] {
        Some(direct::start())
    } else {
        None
    };
    let temp = tempfile::tempdir().unwrap();
    let work = temp.path();
    fs::create_dir(work.join("downloads")).unwrap();
    let mut pipe = cdp::Pipe::launch(
        &work.join("profile"),
        env::var_os("QD_DRAG_TEST").is_some() || env::var("QD_HEADED").as_deref() == Ok("1"),
    );
    let controller = pipe.page(work);
    let sid = controller["sid"].as_str().unwrap();
    let url = "https://runner.invalid/";
    pipe.route(
        url,
        b"<!doctype html><title>Quilldrop offline tests</title>",
        "",
    );
    pipe.navigate(sid, url);
    let mut source = format!("const fixtures={},work={};\n", assets(), json!(work));
    for f in [
        "web/engine/jose.js",
        "web/engine/trust.js",
        "web/engine/session.js",
        "protocol/ai/api/codex/contract.js",
        "web/engine/packages.js",
        "web/provider.js",
        "web/ui/presenter.js",
        "tests/browser/driver.js",
        "tests/browser/protocol.js",
        "tests/browser/transport.js",
        "providers/trust/github/provider.js",
        "tests/browser/attestation.js",
    ] {
        source.push_str(&fs::read_to_string(f).expect(f));
        source.push_str("\n;\n");
    }
    if matches!(
        args[0].as_str(),
        "thread-client" | "thread-browser" | "thread-server"
    ) {
        pipe.eval(sid, &source);
        return lab::run(&args, &mut pipe, sid);
    }
    source.push_str("\n(function(window){\n");
    source.push_str(&fs::read_to_string("web/engine/rules.js").unwrap());
    source.push_str("\n})();\n");
    source.push_str("\nasync function register(){\n");
    for arg in &args {
        assert!(arg.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'));
        let f = format!("tests/browser/{arg}.js");
        #[cfg(all(feature = "direct-tests", target_os = "linux"))]
        let f = if arg == "direct-agent" && channel.is_some() {
            "tests/direct/scenario.js".to_string()
        } else {
            f
        };
        let fixture = if matches!(arg.as_str(), "automatic-ui" | "direct-agent") {
            fs::read_to_string("tests/browser/desktop-fixture.js").unwrap()
        } else {
            String::new()
        };
        if env::var_os("QD_TRACE").is_some() {
            eprintln!("{} offset {}", arg, source.lines().count() + 1);
        }
        source.push_str(&format!(
            "await (async()=>{{\n{fixture}\n{}\n}})();\n",
            fs::read_to_string(&f).expect(&f)
        ));
    }
    source.push_str("}\nstart();void 0");
    pipe.eval(sid, &source);
    let mut receiver = receiver::Session::default();
    let mut reply = Value::Null;
    let mut results = String::new();
    let mut n = 0;
    let mut failures = 0;
    loop {
        let request = pipe.eval(sid, &format!("nextCommand({reply})"));
        let op = request[0].as_str().unwrap();
        let p = &request[1];
        if env::var_os("QD_TRACE").is_some() {
            eprintln!(
                "{} {} {}",
                op,
                p["method"],
                p["params"]["expression"]
                    .as_str()
                    .unwrap_or("")
                    .chars()
                    .take(75)
                    .collect::<String>()
            );
        }
        reply = match op {
            "downloadText" => {
                let d = work.join("downloads");
                let f = d.join(p.as_str().unwrap());
                assert_eq!(f.parent(), Some(d.as_path()));
                json!(fs::read_to_string(f).unwrap())
            }
            "verify" => setup::fixture(p),
            "rsa" | "jws" => independent::check(op, p, work),
            "actions" => actions::request(p),
            "roots" => loopback::roots(),
            "collect" => loopback::collect(p),
            "https" => loopback::https(p.to_string()),
            #[cfg(all(feature = "direct-tests", target_os = "linux"))]
            "direct" => channel.as_mut().expect("Direct test only").dispatch(p),
            "receiver" => receiver.request(work, p),
            "signature" => verify_signature(p),
            "log" => {
                println!("{}", p.as_str().unwrap());
                Value::Null
            }
            "sample" => {
                let path = work.join(p.as_str().unwrap());
                assert_eq!(path.parent(), Some(work));
                if !path.exists() {
                    fs::write(&path, b"sample").unwrap();
                }
                json!(path)
            }
            "save" => {
                let path = work.join(p["name"].as_str().unwrap());
                assert_eq!(path.parent(), Some(work));
                let bytes = B64.decode(p["data"].as_str().unwrap()).unwrap();
                assert!(!bytes.is_empty() && bytes.len() <= 32000000);
                for needle in ["fixture-sensitive-", "confidential test body"] {
                    assert!(!bytes.windows(needle.len()).any(|w| w == needle.as_bytes()))
                }
                fs::write(&path, &bytes).unwrap();
                json!(sha(&bytes))
            }
            "result" => {
                n += 1;
                let title = p["title"].as_str().unwrap();
                let err = p["error"].as_str().unwrap_or("");
                let mut failure = String::new();
                if err.is_empty() {
                    println!("PASS {title}");
                } else {
                    failures += 1;
                    eprintln!("FAIL {title}\n{err}");
                    failure = format!("<failure>{}</failure>", xml(err));
                }
                results += &format!(
                    "<testcase name=\"{}\" time=\"{}\">{failure}</testcase>\n",
                    xml(title),
                    p["seconds"]
                );
                Value::Null
            }
            "done" => break,
            _ => pipe.dispatch(op, p, work),
        };
    }
    if args.iter().any(|v| {
        matches!(
            v.as_str(),
            "automatic-ui" | "engine" | "rules" | "trust" | "contract" | "watcher"
        )
    }) {
        fs::create_dir_all("dist").unwrap();
        fs::write(
            "dist/ui-tests.xml",
            format!("<testsuite tests=\"{n}\" failures=\"{failures}\">\n{results}</testsuite>"),
        )
        .unwrap();
    }
    println!("{n} tests, {failures} failed");
    assert!(n > 0 && failures == 0);
}
fn sha(data: &[u8]) -> String {
    ring::digest::digest(&ring::digest::SHA256, data)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn verify_signature(p: &Value) -> Value {
    let key = B64.decode(p["key"].as_str().unwrap()).unwrap();
    let sig = B64.decode(p["signature"].as_str().unwrap()).unwrap();
    json!(
        key.len() == 91
            && B64.encode(&key[..27]) == "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE"
            && ring::signature::UnparsedPublicKey::new(
                &ring::signature::ECDSA_P256_SHA256_ASN1,
                &key[26..]
            )
            .verify(p["body"].as_str().unwrap().as_bytes(), &sig)
            .is_ok()
    )
}
