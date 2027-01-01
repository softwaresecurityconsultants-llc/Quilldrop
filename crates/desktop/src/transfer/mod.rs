// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
pub(crate) mod archive;
pub(crate) mod cleanup;
pub(crate) mod download;
pub(crate) mod filter;
pub(crate) mod receipt;
use super::{DragReport, PathBuf};
#[cfg(target_os = "macos")]
fn pasteboard_report(before: isize) -> String {
    use objc2_app_kit::{NSPasteboard, NSPasteboardNameDrag};
    // Inspect type declarations only, never the data behind the types.
    let board = NSPasteboard::pasteboardWithName(unsafe { NSPasteboardNameDrag });
    if board.changeCount() == before {
        return "Drag pasteboard unchanged at sampling time".into();
    }
    let Some(items) = board.pasteboardItems() else {
        return "Drag pasteboard items unavailable".into();
    };
    let mut flavors = std::collections::BTreeSet::new();
    let mut urls = 0;
    for item in items.iter() {
        for ty in item.types().iter() {
            let name = ty.to_string();
            if name == "public.file-url" {
                urls += 1
            }
            match name.as_str() {
                "public.file-url"
                | "public.url"
                | "public.utf8-plain-text"
                | "NSFilenamesPboardType"
                | "NSURLPboardType"
                | "public.data"
                | "public.text"
                | "NSStringPboardType" => {
                    flavors.insert(name);
                }
                _ => {
                    flavors.insert("other".into());
                }
            }
        }
    }
    format!(
        "Drag pasteboard · {} items · {} file URLs · {}",
        items.len(),
        urls,
        flavors.into_iter().collect::<Vec<_>>().join(", ")
    )
}
pub trait FileTransfer {
    fn export(
        window: tauri::WebviewWindow,
        app: tauri::AppHandle,
        paths: Vec<PathBuf>,
        dragging: bool,
        report: DragReport,
    ) -> Result<(), &'static str>;
}
pub struct Native;
impl FileTransfer for Native {
    fn export(
        window: tauri::WebviewWindow,
        app: tauri::AppHandle,
        paths: Vec<PathBuf>,
        dragging: bool,
        report: DragReport,
    ) -> Result<(), &'static str> {
        if !dragging {
            return arboard::Clipboard::new()
                .map_err(|_| "Clipboard unavailable")?
                .set()
                .file_list(&paths)
                .map_err(|_| "Clipboard refused files");
        }
        app.run_on_main_thread(move || {
            #[cfg(target_os = "linux")]
            let Ok(window) = window.gtk_window() else {
                let _ = report.send("Native window unavailable".into());
                return;
            };
            #[cfg(target_os = "macos")]
            let before = objc2_app_kit::NSPasteboard::pasteboardWithName(unsafe {
                objc2_app_kit::NSPasteboardNameDrag
            })
            .changeCount();
            let _ = report.send(format!("Native copy drag · {} files", paths.len()));
            let result_channel = report.clone();
            let result = drag::start_drag(
                &window,
                drag::DragItem::Files(paths),
                drag::Image::Raw(include_bytes!("../../icons/icon.png").to_vec()),
                move |outcome, _| {
                    let _ = result_channel.send(
                        match outcome {
                            drag::DragResult::Dropped => "Drop accepted by OS",
                            drag::DragResult::Cancel => "Cancelled or refused",
                        }
                        .into(),
                    );
                },
                drag::Options {
                    mode: drag::DragMode::Copy,
                    ..Default::default()
                },
            );
            if let Err(error) = result {
                let _ = report.send(
                    match error {
                        drag::Error::UnsupportedWindowHandle => "Unsupported window",
                        drag::Error::FailedToDrop => "Drop failed",
                        drag::Error::ImageNotFound => "Drag image missing",
                        _ => "Native drag failed",
                    }
                    .into(),
                );
                return;
            }
            #[cfg(target_os = "macos")]
            let _ = report.send(pasteboard_report(before));
        })
        .map_err(|_| "Cannot schedule native drag")
    }
}
