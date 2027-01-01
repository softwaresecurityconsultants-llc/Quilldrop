// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
use super::{
    batch_dir,
    browser::{thread, BrowserProvider, HOME},
    filter, login,
};
use serde_json::{json, Value};
use std::sync::Mutex;
use tauri::Manager;
#[derive(Default)]
pub struct SignIn(Mutex<Option<login::Login>>);
pub type Chrome = Mutex<Option<BrowserProvider>>;
pub fn running(app: &tauri::AppHandle) -> bool {
    app.state::<Chrome>()
        .lock()
        .is_ok_and(|mut lock| lock.as_mut().is_some_and(|b| b.alive()))
}
pub fn proof(app: &tauri::AppHandle, url: &str) -> bool {
    app.state::<Chrome>()
        .lock()
        .ok()
        .and_then(|mut lock| lock.as_mut()?.preview_download(url).ok())
        .is_some()
}
#[tauri::command]
pub async fn browser_step(app: tauri::AppHandle, action: Value) -> Result<Value, &'static str> {
    tauri::async_runtime::spawn_blocking(move || step(&app, action))
        .await
        .map_err(|_| "closed")?
}
fn step(app: &tauri::AppHandle, action: Value) -> Result<Value, &'static str> {
    let field = |k: &str| action[k].as_str().ok_or("wrong");
    let kind = field("kind")?;
    let root = super::data_root(app).map_err(|_| "profile")?;
    if kind == "catalog" {
        return catalog(&root, field("locale")?);
    }
    if kind == "rules" {
        let path = root.join("browser.json");
        if !path.exists() {
            return Ok(Value::Null);
        }
        if !path
            .symlink_metadata()
            .is_ok_and(|m| m.is_file() && m.len() <= 8192)
        {
            return Err("rules");
        }
        return serde_json::from_slice(&std::fs::read(path).map_err(|_| "rules")?)
            .map_err(|_| "rules");
    }
    let state = app.state::<Chrome>();
    let mut lock = state.lock().map_err(|_| "closed")?;
    let managed = root.join("Automatic Chrome");
    let test_path = app
        .path()
        .home_dir()
        .map_err(|_| "profile")?
        .join("Library/Application Support/Quilldrop Chrome Test");
    let available = cfg!(target_os = "macos") && login::initialized(&test_path);
    let saved = login::selected(&root);
    if kind == "profiles" {
        return Ok(json!({"available":available,"selected":saved}));
    }
    let test = if kind == "prepare" {
        action["test"].as_bool().unwrap_or(saved)
    } else {
        saved
    };
    if test && !available {
        return Err("missingProfile");
    }
    let profile = if test { test_path } else { managed };
    if profile.is_symlink() {
        return Err("profile");
    }
    if kind == "closed" {
        if login::busy(&profile)? {
            return Ok(json!(false));
        }
        if let Some(browser) = lock.as_mut() {
            if browser.alive() && browser.pages().is_ok_and(|pages| !pages.is_empty()) {
                return Ok(json!(false));
            }
        }
        *lock = None;
        return Ok(json!(true));
    }
    if matches!(kind, "prepare" | "launch" | "signed") {
        let sign = app.state::<SignIn>();
        let mut pending = sign.0.lock().map_err(|_| "closed")?;
        if let Some(login) = pending.as_mut() {
            match login.released(action["confirmed"] == true) {
                Ok(false) => {
                    return if kind == "launch" || login.profile != profile {
                        Err("profile")
                    } else {
                        Ok(json!(false))
                    }
                }
                Err(e) => {
                    *pending = None;
                    return Err(e);
                }
                Ok(true) => {
                    *pending = None;
                }
            }
        }
        if kind == "signed" {
            return Ok(json!(true));
        }
        if kind == "prepare" {
            let manual = action["manual"] == true;
            if lock.as_mut().is_some_and(|b| b.alive()) {
                if test != saved || manual {
                    return Err("profile");
                }
                return Ok(json!(true));
            }
            *lock = None;
            if login::busy(&profile)? {
                return Err("profile");
            }
            std::fs::create_dir_all(&root).map_err(|_| "profile")?;
            login::choose(&root, test)?;
            if !manual
                && login::initialized(&profile)
                && (test || root.join("AutomaticChromeStarted").is_file())
            {
                return Ok(json!(true));
            }
            let child = super::browser::manual(&profile)?;
            *pending = Some(login::Login::new(profile, child));
            return Ok(json!(false));
        }
    }
    if kind == "launch" {
        let rules = action["rules"].clone();
        let reused = lock
            .as_mut()
            .is_some_and(|b| b.alive() && b.pages().is_ok());
        if !reused {
            *lock = None;
            if login::busy(&profile)? || !login::initialized(&profile) {
                return Err("profile");
            }
            let folder = super::downloads(app).map_err(|_| "downloads")?;
            *lock = Some(BrowserProvider::launch(
                &super::browser::executable()?,
                &profile,
                &folder,
                rules.clone(),
            )?);
        }
        let browser = lock.as_mut().ok_or("closed")?;
        browser.rules = rules;
        let pages = browser.pages()?;
        let target = if let Some(p) = pages.iter().find(|p| p["url"] == HOME) {
            p["id"].clone()
        } else {
            json!(browser.open(HOME)?)
        };
        if !test {
            let _ = std::fs::File::create_new(root.join("AutomaticChromeStarted"));
        }
        return Ok(json!({"target":target,"reused":reused,"product":browser.product}));
    }
    let browser = lock.as_mut().ok_or("closed")?;
    match kind {
        "pages" => return Ok(json!(browser.pages()?)),
        "open" => {
            let url = field("url")?;
            if url != HOME && !thread(url) {
                return Err("wrong");
            }
            return Ok(json!(browser.open(url)?));
        }
        "focus" | "stage" | "send" | "probe" | "bind" | "preflight" | "connect" | "collect" => {}
        _ => return Err("wrong"),
    }
    let mut paths = vec![];
    if kind == "stage" {
        let names = action["names"].as_array().ok_or("files")?;
        if names.len() > 20 {
            return Err("files");
        }
        for n in names {
            let name = n.as_str().ok_or("files")?;
            if !filter::outgoing(name) || !name.starts_with(&format!("{}-", field("tag")?)) {
                return Err("files");
            }
            let path = batch_dir(app, field("session")?, field("batch")?, false)
                .map_err(|_| "files")?
                .join(name);
            if !path
                .symlink_metadata()
                .is_ok_and(|m| m.is_file() && m.len() > 0 && m.len() <= 32000000)
            {
                return Err("files");
            }
            if !app
                .state::<super::Outbox>()
                .lock()
                .map_err(|_| "files")?
                .unchanged(field("session")?, &path)
            {
                return Err("files");
            }
            paths.push(path);
        }
    }
    let target = field("target")?.to_owned();
    browser.action(&target, action, &paths)
}

// Localized copy is data only. Reject paths, non-regular files and large input.
fn catalog(root: &std::path::Path, locale: &str) -> Result<Value, &'static str> {
    use std::{io::Read, os::unix::fs::OpenOptionsExt};
    let mut segments = locale.split('-');
    let lang = segments.next().unwrap_or("");
    if !(2..=3).contains(&lang.len())
        || segments.clone().count() > 1
        || segments.any(|s| s.len() != 2)
        || !locale.bytes().all(|b| b.is_ascii_lowercase() || b == b'-')
        || locale.matches('-').count() > 1
    {
        return Err("locale");
    }
    let dir = root.join("Locales");
    if !dir.exists() {
        return Ok(Value::Null);
    }
    if !dir.symlink_metadata().is_ok_and(|m| m.is_dir()) {
        return Err("locale");
    }
    let path = dir.join(format!("{locale}.json"));
    if !path.exists() {
        return Ok(Value::Null);
    }
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| "locale")?;
    if !f.metadata().is_ok_and(|m| m.is_file() && m.len() <= 131072) {
        return Err("locale");
    }
    let mut data = Vec::new();
    f.take(131073)
        .read_to_end(&mut data)
        .map_err(|_| "locale")?;
    if data.len() > 131072 {
        return Err("locale");
    }
    serde_json::from_slice(&data).map_err(|_| "locale")
}

#[test]
fn localized_copy_is_bounded() {
    use std::{fs, os::unix::fs::symlink};
    let root = std::env::temp_dir().join(format!("qd-locale-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let dir = root.join("Locales");
    fs::create_dir(&dir).unwrap();
    assert_eq!(catalog(&root, "es-mx").unwrap(), Value::Null);
    for name in ["../en", "/en", "EN", "a", "en-us-us", "en-"] {
        assert!(catalog(&root, name).is_err());
    }
    let file = dir.join("es.json");
    fs::write(&file, r#"{"schema":"v1"}"#).unwrap();
    assert_eq!(catalog(&root, "es").unwrap()["schema"], "v1");
    symlink(&file, dir.join("en.json")).unwrap();
    assert!(catalog(&root, "en").is_err());
    fs::write(&file, vec![b' '; 131073]).unwrap();
    assert!(catalog(&root, "es").is_err());
    fs::remove_dir_all(root).unwrap();
}
