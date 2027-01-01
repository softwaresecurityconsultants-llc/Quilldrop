// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
use crate::{automatic, authority, cleanup, download, filter, mac_identity, preview, prompts, receipt, transfer};
#[tauri::command]
pub(crate) fn diagnostic_platform() -> serde_json::Value {
    #[cfg(target_os = "macos")]
    let version = std::process::Command::new("/usr/bin/sw_vers").arg("-productVersion")
        .output().ok().filter(|o| o.status.success()).and_then(|o| String::from_utf8(o.stdout).ok());
    #[cfg(not(target_os = "macos"))]
    let version = std::fs::read_to_string("/etc/os-release").ok().and_then(|s|
        s.lines().find_map(|l| l.strip_prefix("PRETTY_NAME=").map(|v| v.trim_matches('"').to_owned())));
    serde_json::json!({"os":std::env::consts::OS,"architecture":std::env::consts::ARCH,
        "version":version.unwrap_or_default().trim().chars().take(96).collect::<String>()})
}
pub(crate) fn data_root(app: &tauri::AppHandle) -> ResultOf<PathBuf> {
    app.path().app_data_dir().map_err(|_| ())
}
#[tauri::command]
pub(crate) fn retire_download(
    app: tauri::AppHandle,
    nonce: String,
    kind: String,
    digest: String,
    inode: String,
    modified: String,
) -> ResultOf<()> {
    receipt::retire(&downloads(&app)?,&nonce,&kind,&digest,&inode,&modified,|path|trash::delete(path).map_err(|_|()))
}
#[tauri::command]
pub(crate) async fn browser_challenge(app: tauri::AppHandle, config: String, automatic: Option<bool>) -> ResultOf<String> {
    let folder = downloads(&app)?;
    if config.len() > 512 {
        return Ok("settings".into());
    }
    tauri::async_runtime::spawn_blocking(move || {
        // Only the verifier constructs a URL, after host validation and platform TLS verification.
        if automatic == Some(true) {
            preview::monitored(&config,&folder,|url|automatic::proof(&app,&url),||automatic::running(&app))
        } else {
            preview::run(&config,&folder,|url|tauri_plugin_opener::open_url(url,None::<&str>).is_ok())
        }.unwrap_or_else(str::to_owned)
    }).await.map_err(|_|())
}
#[tauri::command]
pub(crate) fn invitation_identity(
    app: tauri::AppHandle,
    id: String,
    fingerprint: String,
) -> ResultOf<(Option<authority::Attestation>, Option<String>)> {
    let dir = data_root(&app)?.join("Trust");
    let receiver = authority::read_pin(&dir.join("Receiver.pub"))?;
    let mac = Some(authority::issue(
        &dir,
        &id,
        &fingerprint,
        &mac_identity::Keychain,
    )?);
    Ok((mac, receiver))
}
#[tauri::command]
pub(crate) fn sign_setup(app: tauri::AppHandle, digest: String) -> ResultOf<authority::Attestation> {
        let dir = data_root(&app)?.join("Trust");
        authority::sign_setup(&dir, &digest, &mac_identity::Keychain)
}
pub(crate) type Outbox = Mutex<cleanup::Outbox>;
use base64::{engine::general_purpose::STANDARD, Engine};
use std::{
    fs,
    io::{Read, Write},
    path::PathBuf,
    sync::Mutex,
    time::UNIX_EPOCH,
};
use tauri::{Manager, State};
pub(crate) type Folder = Mutex<Option<PathBuf>>;
pub(crate) type ResultOf<T> = Result<T, ()>;
#[derive(serde::Serialize)]
pub(crate) struct Entry {
    name: String,
    stamp: u64,
    size: u64,
}
pub(crate) fn limit(pair: bool) -> u64 {
    if pair {
        65536
    } else {
        15728640
    }
}
pub(crate) fn downloads(app: &tauri::AppHandle) -> ResultOf<PathBuf> {
    let path = app.path().download_dir().or_else(|_| app.path().home_dir().map(|p| p.join("Downloads"))).map_err(|_| ())?;
    if path.is_dir() && fs::read_dir(&path).is_ok() { Ok(path) } else { Err(()) }
}
pub(crate) fn current(state: &Folder) -> ResultOf<PathBuf> {
    state.lock().map_err(|_| ())?.clone().ok_or(())
}
#[tauri::command]
pub(crate) fn watch(app: tauri::AppHandle, state: State<Folder>, pick: bool) -> ResultOf<Option<String>> {
    let path = if pick {
        rfd::FileDialog::new().pick_folder()
    } else {
        Some(downloads(&app)?)
    };
    let label = path.as_ref().map(|p| {
        p.file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned()
    });
    if path.is_some() {
        *state.lock().map_err(|_| ())? = path;
    }
    Ok(label)
}
#[tauri::command]
pub(crate) async fn list(state: State<'_, Folder>, pair: bool, tag: String) -> ResultOf<Vec<Entry>> {
    let dir = current(&state)?;
    tauri::async_runtime::spawn_blocking(move || scan_folder(&dir, pair, &tag)).await.map_err(|_| ())?
}
pub(crate) fn scan_folder(dir: &std::path::Path, pair: bool, tag: &str) -> ResultOf<Vec<Entry>> {
    use std::os::unix::fs::MetadataExt;
    let mut entries = Vec::new();
    for entry in fs::read_dir(dir).map_err(|_| ())? {
        let item = entry.map_err(|_| ())?;
        let Ok(name) = item.file_name().into_string() else { continue };
        if !filter::matches_session(&name, tag, pair) { continue; }
        let meta = match item.metadata() {
            Ok(meta) => meta,
            Err(e) if e.kind()==std::io::ErrorKind::NotFound => continue,
            Err(_) => return Err(()),
        };
        if !meta.is_file() || meta.nlink()!=1 || meta.len()==0 || meta.len()>limit(pair) {continue;}
        entries.push(Entry { name, stamp: modified_ms(&meta), size: meta.len() });
    }
    Ok(entries)
}
pub(crate) fn modified_ms(meta: &fs::Metadata) -> u64 {
    meta.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as u64).unwrap_or_default()
}
#[tauri::command]
pub(crate) async fn read_reply(state: State<'_, Folder>, name: String, pair: bool, tag: String, stamp:u64, size:u64) -> Result<String, &'static str> {
    let dir = current(&state).map_err(|_| "denied")?;
    tauri::async_runtime::spawn_blocking(move || read_candidate(&dir, &name, pair, &tag, stamp, size)).await.map_err(|_| "read")?
}
pub(crate) fn read_candidate(dir:&std::path::Path, name:&str, pair:bool, tag:&str, stamp:u64, size:u64) -> Result<String,&'static str> {
    use std::os::unix::fs::{OpenOptionsExt,MetadataExt};
    if !filter::matches_session(name,tag,pair)||size==0||size>limit(pair){return Err("invalid")}
    let classify=|e:std::io::Error| match e.kind(){
        std::io::ErrorKind::NotFound=>"gone",
        std::io::ErrorKind::PermissionDenied=>"denied",
        _=>"read",
    };
    let path=dir.join(name);
    let before=path.symlink_metadata().map_err(classify)?;
    let same=|m:&fs::Metadata|m.is_file()&&m.nlink()==1&&m.len()==size&&modified_ms(m)==stamp
        &&m.ino()==before.ino()&&m.dev()==before.dev()&&m.ctime()==before.ctime()&&m.ctime_nsec()==before.ctime_nsec();
    if !same(&before){return Err("gone")}
    let f=fs::File::options().read(true).custom_flags(libc::O_NOFOLLOW|libc::O_NONBLOCK).open(&path).map_err(classify)?;
    if !same(&f.metadata().map_err(classify)?){return Err("gone")}
    let mut text=String::new();
    f.take(size+1).read_to_string(&mut text).map_err(classify)?;
    if text.len() as u64!=size||!same(&path.symlink_metadata().map_err(classify)?){return Err("gone")}
    Ok(text)
}
#[test]
pub(crate) fn downloads_flood_and_recovery(){
    use std::os::unix::fs::{PermissionsExt,symlink};
    let dir=std::env::temp_dir().join(format!("qd-watch-{}",std::process::id()));
    fs::create_dir(&dir).unwrap();
    let tag="Quilldrop-aaaaaaaaaaaaaaaa";
    let path=dir.join(format!("{tag}-reply-0001.1.asc"));
    for i in 0..3000{fs::write(dir.join(format!("unrelated-{i}")),b"x").unwrap()}
    for suffix in ["reply-2.asc.part","reply-3.asc.crdownload","reply-4.asc.exe","request-5.asc","pairing-reply.json"]{
        fs::write(dir.join(format!("{tag}-{suffix}")),b"x").unwrap();
    }
    fs::write(&path,b"valid").unwrap();
    symlink(&path,dir.join(format!("{tag}-reply-6.asc"))).unwrap();
    fs::hard_link(dir.join("unrelated-1"),dir.join(format!("{tag}-reply-7.asc"))).unwrap();
    let entries=scan_folder(&dir,false,tag).unwrap();
    assert_eq!(entries.len(),1);
    let item=&entries[0];
    let read=||read_candidate(&dir,&item.name,false,tag,item.stamp,item.size);
    assert_eq!(read().unwrap(),"valid");
    if unsafe{libc::geteuid()}!=0{
        fs::set_permissions(&path,fs::Permissions::from_mode(0)).unwrap();
        assert_eq!(read(),Err("denied"));
        fs::set_permissions(&path,fs::Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(&dir,fs::Permissions::from_mode(0)).unwrap();
        assert!(scan_folder(&dir,false,tag).is_err());
        fs::set_permissions(&dir,fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(scan_folder(&dir,false,tag).unwrap().len(),1);
        assert_eq!(read().unwrap(),"valid");
    }
    fs::write(&path,b"changed").unwrap();
    assert_eq!(read(),Err("gone"));
    fs::remove_file(&path).unwrap();
    assert_eq!(read(),Err("gone"));
    symlink(dir.join("unrelated-2"),&path).unwrap();
    assert_eq!(read(),Err("gone"));
    assert_eq!(fs::read(dir.join("unrelated-2")).unwrap(),b"x");
    fs::remove_dir_all(dir).unwrap();
}
#[tauri::command]
pub(crate) fn copy_prompt(text: String) -> ResultOf<()> {
    arboard::Clipboard::new()
        .map_err(|_| ())?
        .set_text(text)
        .map_err(|_| ())
}
#[tauri::command]
pub(crate) fn workspace(app: tauri::AppHandle) -> ResultOf<()> {
    let dir = data_root(&app)?.join("Workspace");
    fs::create_dir_all(&dir).map_err(|_| ())?;
    tauri_plugin_opener::open_path(dir, None::<&str>).map_err(|_| ())
}
pub(crate) fn batch_dir(app: &tauri::AppHandle, session: &str, batch: &str, plain: bool) -> ResultOf<PathBuf> {
    if session.len() != 36
        || !session.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
        || !(batch == "Setup" || batch == "End" || filter::digits(batch))
    {
        return Err(());
    }
    let dir = data_root(app)?
        .join("Workspace")
        .join(session)
        .join(if plain {
            "Readable Originals"
        } else {
            "Outbox"
        })
        .join(batch);
    fs::create_dir_all(&dir).map_err(|_| ())?;
    Ok(dir)
}
#[tauri::command]
pub(crate) fn keep_originals(app: tauri::AppHandle) -> bool {
    app.state::<OriginalSetting>()
        .0
        .is_checked()
        .unwrap_or(false)
}
#[tauri::command]
pub(crate) fn original(
    app: tauri::AppHandle,
    session: String,
    batch: String,
    name: String,
    data: String,
) -> ResultOf<()> {
    if !keep_originals(app.clone()) {
        return Err(());
    }
    let dir = batch_dir(&app, &session, &batch, true)?;
    download::create(&dir, &name, &STANDARD.decode(data).map_err(|_| ())?).map_err(|_| ())?;
    Ok(())
}
#[tauri::command]
pub(crate) fn reveal(
    app: tauri::AppHandle,
    name: String,
    session: String,
    batch: String,
    data: String,
    selection: Vec<String>,
) -> ResultOf<()> {
    if !filter::outgoing(&name) || selection.iter().any(|n| !filter::outgoing(n)) {
        return Err(());
    }
    let dir = batch_dir(&app, &session, &batch, false)?;
    let path = dir.join(name);
    let bytes = STANDARD.decode(data).map_err(|_| ())?;
    if bytes.len() > 32000000 {
        return Err(());
    }
    app.state::<Outbox>()
        .lock()
        .map_err(|_| ())?
        .write(&session, &path, &bytes)
        .map_err(|_| ())?;
    if !selection.is_empty() {
        tauri_plugin_opener::reveal_items_in_dir(selection.into_iter().map(|n| dir.join(n)))
            .map_err(|_| ())?;
    }
    Ok(())
}
#[tauri::command]
pub(crate) async fn disconnect_outbox(book: State<'_, Outbox>, session: String) -> ResultOf<bool> {
    Ok(book
        .lock()
        .map_err(|_| ())?
        .disconnect(session, |p| trash::delete(p).is_ok()))
}
#[tauri::command]
pub(crate) fn save(app: tauri::AppHandle, name: String, data: String) -> ResultOf<(String, bool)> {
    let dir = downloads(&app)?;
    let name = filter::saved_name(name);
    let path =
        download::create(&dir, &name, &STANDARD.decode(data).map_err(|_| ())?).map_err(|_| ())?;
    let shown = tauri_plugin_opener::reveal_item_in_dir(&path).is_ok();
    Ok((
        path.file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned(),
        shown,
    ))
}
#[tauri::command]
pub(crate) fn show_saved(app: tauri::AppHandle, name: String) -> ResultOf<()> {
    if std::path::Path::new(&name).file_name() != Some(std::ffi::OsStr::new(&name))
        || name.contains(['/', '\\', ':'])
    {
        return Err(());
    }
    let path = downloads(&app)?.join(name);
    if !path.symlink_metadata().map_err(|_| ())?.is_file() {
        return Err(());
    }
    tauri_plugin_opener::reveal_item_in_dir(path).map_err(|_| ())
}
pub(crate) struct OriginalSetting(pub(crate) MenuCheck);
pub(crate) type MenuCheck = tauri::menu::CheckMenuItem<tauri::Wry>;
#[tauri::command]
pub(crate) async fn presented(
    state: State<'_, Folder>,
    name: String,
    tag: String,
    raw: String,
    stamp: u64,
) -> ResultOf<bool> {
    let pair = !name.to_ascii_lowercase().ends_with(".asc");
    if !filter::matches_session(&name, &tag, pair) {
        return Err(());
    }
    let path = current(&state)?.join(&name);
    filter::retire_matching(&path, &raw, stamp, limit(pair), |p| trash::delete(p).is_ok())
}
pub(crate) type DragReport = tauri::ipc::Channel<String>;

#[tauri::command]
pub(crate) fn export_files(
    window: tauri::WebviewWindow,
    app: tauri::AppHandle,
    session: String,
    batches: Vec<String>,
    names: Vec<String>,
    dragging: bool,
    report: DragReport,
) -> Result<(), &'static str> {
    if names.is_empty() || names.len() > 20 || names.iter().any(|n| !filter::outgoing(n)) {
        return Err("Invalid file selection");
    }
    if batches.len() != names.len() {
        return Err("Invalid file selection");
    }
    let mut paths = Vec::new();
    for (name, batch) in names.iter().zip(&batches) {
        let dir = batch_dir(&app, &session, batch, false).map_err(|_| "Outbox unavailable")?;
        paths.push(dir.join(name));
    }
    for path in &paths {
        if !path
            .symlink_metadata()
            .is_ok_and(|m| m.is_file() && m.len() > 0)
        {
            return Err("Missing or invalid outbox file");
        }
    }
    use transfer::FileTransfer;
    transfer::Native::export(window,app,paths,dragging,report)
}
pub(crate) fn prompt_path(app: &tauri::AppHandle) -> ResultOf<PathBuf> {
    Ok(app
        .path()
        .config_dir()
        .map_err(|_| ())?
        .join("Quilldrop")
        .join("qd2")
        .join("Prompts.txt"))
}
#[tauri::command]
pub(crate) fn read_prompts(app: tauri::AppHandle, method: String) -> ResultOf<String> {
    Ok(prompts::selected(&prompt_path(&app)?, &method)?.1)
}
#[tauri::command]
pub(crate) fn edit_prompts(app: tauri::AppHandle, method: String) -> ResultOf<()> {
    let legacy = prompt_path(&app)?;
    let (path, initial) = prompts::selected(&legacy, &method)?;
    fs::create_dir_all(path.parent().ok_or(())?).map_err(|_| ())?;
    match fs::File::create_new(&path) {
        Ok(mut f) => f.write_all(initial.as_bytes()).map_err(|_| ())?,
        Err(e)
            if e.kind() == std::io::ErrorKind::AlreadyExists
                && path.symlink_metadata().map_err(|_| ())?.is_file() => {}
        _ => return Err(()),
    }
    tauri_plugin_opener::open_path(path, None::<&str>).map_err(|_| ())
}
#[derive(Default)]
pub(crate) struct SessionGuard(std::sync::atomic::AtomicBool);

#[tauri::command]
pub(crate) fn set_session_active(active: bool, guard: State<'_, SessionGuard>) {
    guard.0.store(active, std::sync::atomic::Ordering::SeqCst);
}

pub(crate) fn needs_end(app: &tauri::AppHandle) -> bool {
    if !app
        .state::<SessionGuard>()
        .0
        .load(std::sync::atomic::Ordering::SeqCst)
    {
        return false;
    }
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.set_focus();
        let _ = window.eval("window.requestSessionEnd?.()");
        return true;
    }
    false
}

