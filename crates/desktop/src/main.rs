// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
#[path="../../preflight/src/platform.rs"]
mod platform;
mod api;
mod browser;
#[path = "browser/automatic.rs"]
mod automatic;
#[path = "browser/login.rs"]
mod login;
mod commands;
mod identity;
mod preview;
mod projects;
mod prompts;
mod transfer;
use commands::*;
use identity::{authority, keystore};
#[cfg(target_os = "linux")]
use identity::linux as mac_identity;
#[cfg(target_os = "macos")]
use identity::macos as mac_identity;
use transfer::{archive, cleanup, download, filter, receipt};
use tauri::Manager;
use std::path::PathBuf;

#[tauri::command]
async fn openai_control(
    action: String,
    key: Option<String>,
    model: Option<String>,
    cents: Option<u32>,
    invitation: Option<String>,
    fingerprint: Option<String>,
) -> Result<serde_json::Value, String> {
    tauri::async_runtime::spawn_blocking(move || {
        api::dispatch(&action, key, model, cents, invitation, fingerprint)
    })
    .await
    .map_err(|_| "unavailable")?
    .map_err(str::to_owned)
}

#[tauri::command]
fn tls_policy(strict:Option<bool>)->Result<serde_json::Value,String>{
    platform::settings(strict).map_err(str::to_owned)
}
#[tauri::command]
async fn openai_tls() -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(preview::openai_tls)
        .await.map_err(|_| "TLS worker unavailable".to_owned())?
        .map_err(str::to_owned)
}
fn main() {
    tauri::Builder::default()
        .setup(|app|{
            let path=app.path().app_data_dir()?.join("tls-policy");
            let handle=app.handle().clone();
            platform::init(path,Box::new(move|snapshot|{
                if let Some(win)=handle.get_webview_window("main"){
                    let _=win.eval(format!("window.quilldropTLS?.({snapshot})"));
                }
            })).map_err(std::io::Error::other)?;
            Ok(())
        })
        .manage(SessionGuard::default())
        .on_window_event(|window, event| {
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                if needs_end(window.app_handle()) {
                    api.prevent_close();
                }
            }
        })
        .manage(automatic::Chrome::default())
        .manage(automatic::SignIn::default())
        .manage(Folder::default())
        .manage(Outbox::default())
        .menu(|app| {
            use tauri::menu::{Menu, SubmenuBuilder};
            let menu = Menu::default(app)?;
            let originals = MenuCheck::with_id(
                app,
                "qd-originals",
                "Keep Readable Originals on Disk",
                true,
                false,
                None::<&str>,
            )?;
            app.manage(OriginalSetting(originals.clone()));
            let inbox = SubmenuBuilder::new(app, "Inbox")
                .item(&originals)
                .text("qd-debug", "Transfer Diagnostics…")
                .text("qd-prompts", "Edit Prompts…")
                .text("qd-workspace", "Open Workspace")
                .text("qd-folder", "Choose Folder…")
                .text("qd-default", "Use Downloads")
                .text("qd-pause", "Pause Watching")
                .text("qd-open", "Open Reply…")
                .text("qd-repeat", "Show Last Outgoing File")
                .build()?;
            menu.append(&inbox)?;
            Ok(menu)
        })
        .on_menu_event(|app, event| {
            let script = match event.id().as_ref() {
                "qd-debug" => "window.showDragReport()",
                "qd-prompts" => "window.editPrompts()",
                "qd-workspace" => "window.__TAURI__.core.invoke(\"workspace\")",
                "qd-folder" => "watch(true)",
                "qd-default" => "watch(false)",
                "qd-pause" => "pause()",
                "qd-open" => "document.getElementById('incoming').click()",
                "qd-repeat" => "repeatFile()",
                _ => return,
            };
            if let Some(window) = app.get_webview_window("main") {
                let _ = window.eval(format!("if(window.quilldropReady===true){{{script}}}"));
            }
        })
        .invoke_handler(tauri::generate_handler![
            projects::save_project,projects::list_projects,projects::open_project,projects::delete_project,
            tls_policy,openai_tls,openai_control,commands::watch,
            commands::list,
            commands::read_reply,
            commands::presented,
            commands::disconnect_outbox,
            commands::diagnostic_platform,
            commands::browser_challenge,
            automatic::browser_step,
            commands::retire_download,
            commands::invitation_identity,
            commands::sign_setup,
            commands::read_prompts,
            commands::edit_prompts,
            commands::copy_prompt,
            commands::export_files,
            commands::reveal,
            commands::workspace,
            commands::keep_originals,
            commands::set_session_active,
            commands::original,
            commands::show_saved,
            commands::save
        ])
        .build(tauri::generate_context!())
        .expect("Quilldrop could not start")
        .run(|app, event| {
            if let tauri::RunEvent::ExitRequested { api, .. } = event {
                if needs_end(app) {
                    api.prevent_exit();
                }
            }
        });
}
