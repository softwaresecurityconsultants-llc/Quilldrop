// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
// Validate operator input before signing. Verify the actual Web Crypto envelope before saving.
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use ring::{
    digest,
    signature::{UnparsedPublicKey, ECDSA_P256_SHA256_ASN1, ECDSA_P256_SHA256_FIXED},
};
use serde_json::{json, Value as V};
use std::{
    fs,
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};
type R<T> = Result<T, Box<dyn std::error::Error>>;
const SOURCE: &str = "protocol/rules/source.json";
const SPKI:&[u8]=b"\x30\x59\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07\x03\x42\x00";
fn require(ok: bool) -> R<()> {
    if ok {
        Ok(())
    } else {
        Err("Invalid signed metadata or settings".into())
    }
}
fn text(x: &V) -> R<&str> {
    x.as_str().ok_or("Expected string".into())
}
fn num(x: &V) -> R<u64> {
    x.as_u64()
        .filter(|n| *n <= 9007199254740991)
        .ok_or("Invalid integer".into())
}
fn load(path: &str) -> R<V> {
    Ok(serde_json::from_slice(&fs::read(path)?)?)
}
fn exact(x: &V, keys: &str) -> R<()> {
    require(x.as_object().is_some_and(|o| {
        o.len() == keys.split_whitespace().count()
            && keys.split_whitespace().all(|k| o.contains_key(k))
    }))
}
fn checked_text(s: &str, max: usize) -> R<()> {
    require(
        !s.trim().is_empty()
            && s.encode_utf16().count() <= max
            && !s
                .chars()
                .any(|c| matches!(c as u32,0..=8|11..=31|127|8234..=8238|8294..=8297)),
    )
}
fn labels(v: &V, base: &V) -> R<()> {
    if base.is_string() {
        let s = text(v)?;
        checked_text(s, 600)?;
        return require(!s.contains(['<', '>', '\n']));
    }
    let model = base.as_object().ok_or("Invalid locale")?;
    require(v.as_object().is_some_and(|o| o.len() == model.len()))?;
    for (k, b) in model {
        labels(&v[k], b)?
    }
    Ok(())
}
fn content() -> R<V> {
    Ok(
        json!({"schema":"v1","automatic":fs::read_to_string("protocol/ai/api/codex/automatic.txt")?.trim(),"prompts":fs::read_to_string("protocol/prompts/JavaPrompts.txt")?.trim(),"locales":{"en":load("web/locales/en.json")?,"es":load("web/locales/es.json")?}}),
    )
}
fn sections(s: &str) -> R<std::collections::BTreeMap<&str, String>> {
    let mut map = std::collections::BTreeMap::new();
    let mut key = "";
    for line in s.trim_start_matches('\u{feff}').lines() {
        if let Some(k) = line
            .trim_end()
            .strip_prefix('[')
            .and_then(|l| l.strip_suffix(']'))
            .filter(|k| !k.is_empty() && k.bytes().all(|c| c.is_ascii_lowercase()))
        {
            require(map.insert(k, String::new()).is_none())?;
            key = k
        } else if let Some(v) = map.get_mut(key) {
            v.push_str(line);
            v.push('\n')
        } else {
            require(line.trim().is_empty())?
        }
    }
    for (name, fields) in [
        ("intro", "verification fingerprint"),
        ("setup", "id tag fingerprint"),
        ("request", "id tag number batch"),
        ("end", "id tag"),
        ("multiple", "count"),
        ("single", ""),
    ] {
        let v = map.get(name).ok_or("Missing prompt section")?;
        require(
            !v.trim().is_empty()
                && fields
                    .split_whitespace()
                    .all(|k| v.contains(&format!("{{{k}}}"))),
        )?;
    }
    require(map["setup"].contains("java -jar Receiver.jar bridge"))?;
    Ok(map)
}
fn markers(s: &str) -> R<std::collections::BTreeSet<String>> {
    let mut result = std::collections::BTreeSet::new();
    for token in s.split(|c: char| !c.is_ascii_alphanumeric() && c != '_') {
        if token.starts_with("QD_") {
            result.insert(token.to_owned());
        }
    }
    for field in s
        .split('{')
        .skip(1)
        .filter_map(|t| t.split_once('}').map(|a| a.0))
    {
        if !field.is_empty()
            && field
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            require(matches!(
                field,
                "id" | "tag"
                    | "fingerprint"
                    | "number"
                    | "count"
                    | "batch"
                    | "reason"
                    | "storageRoot"
                    | "verification"
                    | "packageName"
            ))?;
            result.insert(format!("{{{field}}}"));
        }
    }
    Ok(result)
}
fn validate(kind: &str, s: &V, rev: u64) -> R<()> {
    match kind {
        "rules" => {
            exact(s, "maxFiles partSize paths")?;
            require(
                (1..=20).contains(&num(&s["maxFiles"])?)
                    && (1000000..=32000000).contains(&num(&s["partSize"])?),
            )?;
            let paths = s["paths"].as_array().ok_or("Missing paths")?;
            require((1..=8).contains(&paths.len()))?;
            for path in paths {
                let parts = text(path)?.split('/');
                require(
                    parts.clone().count() <= 3
                        && parts.into_iter().all(|p| {
                            (1..=32).contains(&p.len())
                                && p.bytes().all(|b| {
                                    b.is_ascii_lowercase()
                                        || b.is_ascii_digit()
                                        || b == b'_'
                                        || b == b'-'
                                })
                        }),
                )?
            }
        }
        "browser" => {
            let mut keys="schema revision selectors loginLabels sendLabels receiptLabels replyLabels openLabels saveLabels".to_owned();
            if s.get("moreLabels").is_some() {
                keys.push_str(" moreLabels")
            }
            exact(s, &keys)?;
            require(s["schema"] == "v1" && num(&s["revision"])? == rev)?;
            let selectors = &s["selectors"];
            exact(selectors,"account assistant attachment attention busy codex composer editor error file fileLink fileMenu fileTitle history link login loginControls saveItem send upload user")?;
            for v in selectors.as_object().unwrap().values() {
                let v = text(v)?;
                checked_text(v, 400)?;
                require(!v.chars().any(|c| "{};:\\<>`".contains(c)))?
            }
            for key in keys.split_whitespace().skip(3) {
                let a = s[key].as_array().ok_or("Invalid labels")?;
                require((1..=20).contains(&a.len()))?;
                for item in a {
                    let v = text(item)?;
                    require(
                        (1..=60).contains(&v.len())
                            && v.bytes().all(|b| {
                                b.is_ascii_lowercase()
                                    || b.is_ascii_digit()
                                    || b == b' '
                                    || b == b'-'
                            }),
                    )?;
                    if key != "loginLabels" {
                        let words = format!(" {v} ");
                        require(
                            ![
                                "approve",
                                "allow",
                                "accept",
                                "confirm",
                                "authorize",
                                "login",
                                "sign in",
                                "delete",
                                "run",
                                "execute",
                            ]
                            .iter()
                            .any(|w| words.contains(&format!(" {w} "))),
                        )?
                    }
                }
            }
        }
        "content" => {
            let base = content()?;
            exact(s, "automatic locales prompts schema")?;
            require(s["schema"] == "v1")?;
            labels(&s["locales"], &base["locales"])?;
            for lang in ["en", "es"] {
                require(s["locales"][lang]["schema"] == "v1")?
            }
            let a = text(&s["automatic"])?;
            checked_text(a, 2000)?;
            require(a.contains("3000") && markers(a)? == markers(text(&base["automatic"])?)?)?;
            let p = text(&s["prompts"])?;
            checked_text(p, 65536)?;
            let sections1 = sections(p)?;
            let expected = sections(text(&base["prompts"])?)?;
            require(sections1.keys().eq(expected.keys()))?;
            for (k, v) in sections1 {
                require(!v.trim().is_empty() && markers(&v)? == markers(&expected[k])?)?
            }
        }
        _ => return Err("Unknown metadata type".into()),
    }
    Ok(())
}
fn point(key: &str) -> R<Vec<u8>> {
    let der = B64.decode(key)?;
    require(der.len() == SPKI.len() + 65 && der.starts_with(SPKI) && der[SPKI.len()] == 4)?;
    Ok(der[SPKI.len()..].to_vec())
}
fn verify(raw: &[u8], key: &str, kind: &str, now: u64) -> R<V> {
    require(raw.len() <= if kind == "content" { 131072 } else { 8192 })?;
    let envelope: V = serde_json::from_slice(raw)?;
    exact(&envelope, "payload signature")?;
    let payload = text(&envelope["payload"])?;
    let domain = if kind == "browser" { "rules" } else { kind };
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point(key)?)
        .verify(
            format!("Quilldrop {domain} v1\n{payload}").as_bytes(),
            &B64.decode(text(&envelope["signature"])?)?,
        )
        .map_err(|_| "Bad signature")?;
    let r: V = serde_json::from_str(payload)?;
    let expires = num(&r["expires"])?;
    if kind == "release" {
        exact(&r, "expires sha256 version")?;
        let v = text(&r["version"])?;
        let hash = text(&r["sha256"])?;
        require(
            expires > now
                && expires <= now + 366 * 86400
                && version(v)
                && hash.len() == 64
                && hash
                    .bytes()
                    .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
        )?;
    } else {
        exact(&r, "expires issued revision settings")?;
        let issued = num(&r["issued"])?;
        let rev = num(&r["revision"])?;
        require(rev > 0 && issued <= now && expires > issued && expires - issued <= 90 * 86400)?;
        validate(kind, &r["settings"], rev)?;
    }
    Ok(r)
}
fn version(v: &str) -> bool {
    v.split('.').count() == 3
        && v.split('.')
            .all(|t| (1..=6).contains(&t.len()) && t.bytes().all(|b| b.is_ascii_digit()))
}
fn save(p: &Path, value: &V) -> R<()> {
    let tmp = p.with_extension(format!("{}.tmp", std::process::id()));
    let mut f = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&tmp)?;
    writeln!(f, "{value}")?;
    f.sync_all()?;
    fs::rename(tmp, p)?;
    Ok(())
}
// The system signing API produces DER. Convert only after ring has verified it.
fn fixed(der: &[u8]) -> R<[u8; 64]> {
    let mut out = [0; 64];
    let mut pos = 2;
    for start in [0, 32] {
        require(der.get(pos) == Some(&2))?;
        let len = *der.get(pos + 1).ok_or("Missing scalar")? as usize;
        pos += 2;
        let part = der.get(pos..pos + len).ok_or("Bad scalar")?;
        pos += len;
        let part = part.strip_prefix(&[0]).unwrap_or(part);
        require((1..=32).contains(&part.len()))?;
        out[start + 32 - part.len()..start + 32].copy_from_slice(part);
    }
    require(pos == der.len())?;
    Ok(out)
}
pub(super) fn run(args: Vec<String>) -> R<()> {
    let op = args.first().ok_or("Missing command")?.as_str();
    let kind = match args.as_slice() {
        [_, _, _] if op == "release" => "release",
        [_, flag] if op == "verify" && flag == "--content" => "content",
        [_, flag] if op == "verify" && flag == "--browser" => "browser",
        [_, _, flag] if op == "sign" && flag == "--content" => "content",
        [_, _, _, flag] if op == "sign" && flag == "--browser" => "browser",
        [_, _, flag, _] if op == "sign" && flag == "--browser" => "browser",
        [_] if op == "verify" => "rules",
        [_, _] | [_, _, _] if matches!(op, "init" | "sign") => "rules",
        _ => return Err("Invalid metadata command".into()),
    };
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let mut source = load(SOURCE)?;
    let key = source["key"].as_str().map(str::to_owned);
    require(key.is_some() || (op == "init" && source["key"].is_null()))?;
    let dir = PathBuf::from(std::env::var_os("HOME").ok_or("No home directory")?)
        .join(".quilldrop-publisher/public");
    let target = dir.join(format!("{kind}.json"));
    let verified = || -> R<V> {
        verify(
            &fs::read(&target)?,
            key.as_deref().ok_or("No publisher key")?,
            kind,
            now,
        )
    };
    if op == "verify" {
        let prior = verified()?;
        require(num(&prior["expires"])? > now)?;
        println!("Verified revision {}", prior["revision"]);
        return Ok(());
    }
    let body = if op == "release" {
        require(version(&args[1]))?;
        let hash: String = digest::digest(&digest::SHA256, &fs::read(&args[2])?)
            .as_ref()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        if target.try_exists()? {
            let prior = verified()?;
            if prior["version"] == args[1] && prior["sha256"] == hash {
                return Ok(());
            }
        }
        json!({"version":args[1],"sha256":hash,"expires":now+365*86400})
    } else {
        let rev = args[1].parse::<u64>()?;
        require((1..=9007199254740991).contains(&rev))?;
        let settings = if kind == "content" {
            content()?
        } else {
            let path = args
                .iter()
                .skip(2)
                .find(|s| s.as_str() != "--browser")
                .map(String::as_str)
                .unwrap_or("protocol/rules/defaults.json");
            load(path)?
        };
        validate(kind, &settings, rev)?;
        if key.is_some() && target.try_exists()? {
            let prior = verified()?;
            let last = num(&prior["revision"])?;
            if last > rev {
                return Err("Use a higher revision".into());
            }
            if last == rev {
                require(prior["settings"] == settings && num(&prior["expires"])? > now)?;
                println!("Already signed {}", target.display());
                return Ok(());
            }
        }
        json!({"revision":rev,"issued":now,"expires":now+30*86400,"settings":settings})
    };
    let payload = body.to_string();
    let domain = if kind == "browser" { "rules" } else { kind };
    let expected = key
        .as_deref()
        .map(point)
        .transpose()?
        .map(|v| B64.encode(v));
    let att = super::attest(
        &json!({"expected":expected,"payload":payload,"kind":domain,"initialize":op=="init"}),
    )?;
    let public = B64.decode(att.public)?;
    let der = B64.decode(att.signature)?;
    let spki = B64.encode([SPKI, &public].concat());
    require(key.as_ref().is_none_or(|k| k == &spki))?;
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, &public)
        .verify(format!("Quilldrop {domain} v1\n{payload}").as_bytes(), &der)
        .map_err(|_| "Signature failed verification")?;
    let raw = json!({"payload":payload,"signature":B64.encode(fixed(&der)?)});
    require(verify(&serde_json::to_vec(&raw)?, &spki, kind, now)? == body)?;
    if key.is_none() {
        source["key"] = json!(spki);
        save(Path::new(SOURCE), &source)?
    }
    fs::create_dir_all(dir)?;
    save(&target, &raw)?;
    println!("Signed {}", target.display());
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn settings_and_rejections() {
        let mut rules = json!({"paths":["local","c"],"partSize":32000000,"maxFiles":20});
        assert!(validate("rules", &rules, 1).is_ok());
        rules["paths"] = json!(["../c"]);
        assert!(validate("rules", &rules, 1).is_err());
        let mut browser: V =
            serde_json::from_str(include_str!("../../../protocol/rules/browser.json")).unwrap();
        let rev = num(&browser["revision"]).unwrap();
        validate("browser", &browser, rev).unwrap();
        browser["sendLabels"] = json!(["approve"]);
        assert!(validate("browser", &browser, rev).is_err());
        assert!(fixed(&[]).is_err());
        assert!(!version("../app"));
    }
}
