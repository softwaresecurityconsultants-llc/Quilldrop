// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
// Offline source-to-asset build. No signing key or network is needed.
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
};
fn read(p: &str) -> String {
    fs::read_to_string(p).unwrap_or_else(|e| panic!("{p}: {e}"))
}
fn data(p: &str) -> Value {
    serde_json::from_str(&read(p)).unwrap_or_else(|e| panic!("{p}: {e}"))
}
fn write(p: &str, s: &str) {
    if fs::read(p).ok().as_deref() != Some(s.as_bytes()) {
        fs::write(p, s).unwrap_or_else(|e| panic!("{p}: {e}"))
    }
}
fn hash(bytes: &[u8]) -> String {
    ring::digest::digest(&ring::digest::SHA256, bytes)
        .as_ref()
        .iter()
        .map(|v| format!("{v:02x}"))
        .collect()
}
fn encode(p: &str) -> String {
    STANDARD.encode(fs::read(p).unwrap_or_else(|e| panic!("{p}: {e}")))
}
fn js(v: &Value) -> String {
    v.to_string().replace('<', "\\u003c")
}
fn files(path: &str, ext: &str) -> BTreeSet<String> {
    fs::read_dir(path)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == ext))
        .map(|p| p.file_stem().unwrap().to_str().unwrap().to_owned())
        .collect()
}
fn roots() -> String {
    let raw = read("crates/preflight/policy.json");
    assert_eq!(
        hash(raw.as_bytes()),
        "83489a21e5341a2ac32f7e49e408ccbebf614649ef02fd1c7ea3ed2a128e7f4c",
        "Unexpected root policy"
    );
    let policy: Value = serde_json::from_str(&raw).unwrap();
    let enabled: BTreeSet<_> = policy["roots"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["enabled"] == true)
        .map(|r| r["sha256"].as_str().unwrap())
        .collect();
    let mut certs = BTreeMap::new();
    let begin = "-----BEGIN CERTIFICATE-----";
    let end = "-----END CERTIFICATE-----";
    for block in read("crates/preflight/certs/roots.pem")
        .split(begin)
        .skip(1)
    {
        let body = block.split_once(end).unwrap().0;
        let digest = hash(
            &STANDARD
                .decode(body.split_whitespace().collect::<String>())
                .unwrap(),
        );
        if enabled.contains(digest.as_str()) {
            certs.insert(digest, format!("{begin}{body}{end}\n"));
        }
    }
    assert_eq!(enabled.len(), 8);
    assert_eq!(certs.len(), 8);
    certs.into_values().collect()
}
fn receiver_provenance() {
    let manifest=data("receiver-java/runtime-manifest.json");
    assert_eq!(manifest["schema"],1);
    assert_eq!(manifest["javaRelease"],11);
    let profile=manifest["profile"].as_str().expect("receiver profile");
    assert!(["protected","obfuscated","unprotected"].contains(&profile));
    assert_eq!(manifest["tamperProtection"],profile=="protected");
    assert_eq!(manifest["obfuscated"],profile!="unprotected");
    if let Ok(expected)=std::env::var("QD_RECEIVER_PROFILE"){assert_eq!(profile,expected,"Generate the requested receiver profile with a full JDK");}
    for (path, expected) in manifest["inputs"].as_object().expect("receiver manifest inputs") {
        assert_eq!(hash(&fs::read(path).expect(path)),expected.as_str().unwrap(),"Receiver input changed: {path}; run bash scripts/obfuscate-receiver.sh");
    }
    let path="protocol/receivers/01-java21/Receiver.jar";
    assert_eq!(manifest["output"]["path"],path);
    assert_eq!(hash(&fs::read(path).unwrap()),manifest["output"]["sha256"].as_str().unwrap(),"Generated Receiver is stale; regenerate it");
    assert!(fs::metadata(path).unwrap().len()<1_900_000,"Receiver must fit the setup's 2 MiB total limit");
}
fn main() {
    receiver_provenance();
    let pem = roots();
    let reg = data("protocol/receivers/registry.json");
    let method = "01-java21";
    assert_eq!(reg["methods"], json!([method]));
    assert_eq!(reg["defaultMethod"], method);
    assert_eq!(reg["profile"], "linux");
    let profile = data("protocol/profiles/linux.json");
    let folder = format!("protocol/receivers/{method}");
    let spec = data(&format!("{folder}/method.json"));
    assert_eq!(spec["id"], method);
    assert_eq!(spec["shared"], json!([]));
    assert_eq!(spec["templates"], "Prompts.txt");
    let runtime = ["Receiver.jar", "profile.json", "Protocol.txt"];
    assert_eq!(spec["runtime"], json!(runtime));
    let phases = "protocol/ai/api/codex/phases";
    let order="compatibility intro welcome setup retry request single multiple roundtrip recall during end postcleanup";
    assert_eq!(
        files(phases, "txt"),
        order.split_whitespace().map(str::to_string).collect()
    );
    let disclosure=if data("receiver-java/runtime-manifest.json")["obfuscated"]==true {"Receiver.jar is intentionally obfuscated for intellectual-property protection."} else {"Receiver.jar is an unobfuscated receiver build without optional tamper checks."};
    let prompts = order
        .split_whitespace()
        .map(|k| format!("[{k}]\n{}\n", read(&format!("{phases}/{k}.txt")).trim()))
        .collect::<Vec<_>>()
        .join("\n").replace("{{RECEIVER_DISCLOSURE}}",disclosure);
    let recipient = data("tests/fixtures/diagnostics/recipient.json");
    if !recipient.is_null() {
        assert_eq!(recipient.as_object().unwrap().len(), 2);
        let n = recipient["n"].as_str().unwrap();
        assert_eq!(n.len(), 512);
        let bytes = URL_SAFE_NO_PAD.decode(n).unwrap();
        assert!(bytes[0] >= 128 && bytes[383] & 1 == 1);
        assert_eq!(recipient["kid"], hash(&bytes).to_uppercase());
    }
    let profile_text = format!("{profile}\n");
    let mut bundle = json!({});
    for f in runtime {
        bundle[f] = json!(if f == "profile.json" {
            STANDARD.encode(&profile_text)
        } else {
            encode(&format!("{folder}/{f}"))
        });
    }
    let assets = json!({(method):{"label":spec["label"],"defaults":prompts,"profile":profile,"files":bundle}});
    let manifest = read("crates/desktop/Cargo.toml");
    let version = manifest
        .lines()
        .find_map(|l| {
            l.strip_prefix("version = \"")
                .and_then(|l| l.strip_suffix('"'))
        })
        .unwrap();
    assert!(
        version.split('.').count() == 3 && version.split('.').all(|s| s.parse::<u32>().is_ok())
    );
    let cfg = "crates/desktop/tauri.conf.json";
    let mut conf = data(cfg);
    conf["version"] = json!(version);
    conf["app"]["windows"][0]["title"] = json!(format!("Quilldrop {version}"));
    let plist = "packaging/macos/Info.plist";
    let mut xml = read(plist);
    for key in ["CFBundleShortVersionString", "CFBundleVersion"] {
        let tag = format!("<key>{key}</key><string>");
        let a = xml.find(&tag).unwrap() + tag.len();
        let b = a + xml[a..].find("</string>").unwrap();
        xml.replace_range(a..b, version);
    }
    let mut html = read("web/ui/index.html");
    for name in [
        "ai/api/codex/contract.js",
        "engine/rules.js",
        "engine/jose.js",
        "engine/trust.js",
        "engine/session.js",
        "engine/packages.js",
        "provider.js",
        "ui/presenter.js",
        "ui/tls.js",
        "ui/chat.js",
        "ui/diagnostics.js",
        "ui/automatic.js",
        "ui/projects.js",
    ] {
        let base = if name.starts_with("ai/") {
            "protocol"
        } else {
            "web"
        };
        let marker = format!("<!--{name}-->");
        assert!(html.contains(&marker), "Missing {marker}");
        html = html.replace(
            &marker,
            &format!(
                "<script>{}</script>",
                read(&format!("{base}/{name}")).replace("</script", "<\\/script")
            ),
        );
    }
    let mut catalogs = json!({});
    for lang in files("web/locales", "json") {
        catalogs[&lang] = data(&format!("web/locales/{lang}.json"));
    }
    let mut films = json!({});
    for name in
        "tls pairing automatic login intro zip url line send finish projects all".split_whitespace()
    {
        let path = format!("docs/video/{name}.mp4");
        if Path::new(&path).is_file() {
            films[name] = json!(encode(&path));
        }
    }
    html = html.replace("{{VERSION}}", version);
    html = html.replace("{{SSC_LOGO}}", &encode("web/ui/ssc.png"));
    for (marker, value) in [
        ("/*assets*/{}", assets),
        ("/*sscRecipient*/null", recipient),
        ("/*catalogs*/null", catalogs),
        (
            "/*automaticCheck*/null",
            json!(read("protocol/ai/api/codex/automatic.txt").trim()),
        ),
        ("/*defaultMethod*/null", json!(method)),
        ("/*films*/{}", films),
        (
            "/*notices*/{}",
            json!({
                "quilldropTerms": read("LICENSE"),
                "nativeTerms": read("docs/Native-Notices.txt")
            }),
        ),
        ("/*defaults*/null", json!(prompts)),
    ] {
        assert!(html.contains(marker), "Missing {marker}");
        html = html.replace(marker, &js(&value));
    }
    html=html.replace("/*pinned-build*/false",if data("protocol/rules/source.json")["key"].is_string() {"true"} else {"false"});
    for key in ["defaults", "browser"] {
        let marker = format!("/*rules-{key}*/null");
        assert!(html.contains(&marker));
        html = html.replace(&marker, &js(&data(&format!("protocol/rules/{key}.json"))));
    }
    for p in [
        "protocol/prompts/Prompts.txt",
        "protocol/prompts/JavaPrompts.txt",
        &format!("{folder}/Prompts.txt"),
    ] {
        write(p, &prompts)
    }
    write(&format!("{folder}/profile.json"), &profile_text);
    write(cfg, &format!("{conf:#}\n"));
    write(plist, &xml);
    write("crates/desktop/src/preview/preview.pem", &pem);
    fs::create_dir_all(Path::new("crates/desktop/web")).unwrap();
    write("crates/desktop/web/index.html", &html);
    write(
        "tests/fixtures/qa/Quilldrop Demo.html",
        &html
            .replace("/*desktopRequired*/true", "/*desktopRequired*/false")
            .replace(
                "<strong>Quilldrop</strong>",
                "<strong>Quilldrop · QA only</strong>",
            ),
    );
}
