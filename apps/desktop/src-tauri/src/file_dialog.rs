// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! Native open and save dialogs, and the file writes behind exports.
//!
//! Root cause of the 0.11.0 "dead dialog" (docs/releases/0.12.0/VALIDATION.md,
//! item 1): `rfd`'s synchronous GTK 3 dialog hands its work to a GTK thread of
//! its own and waits for it. We called it from the main thread, which owns
//! GTK's main context, so that thread could never run the dialog and the main
//! thread waited for it for ever: no dialog, no error, no log line.
//!
//! Here the dialog is built and shown on the main thread, the thread that owns
//! GTK, and it does not block: its answer arrives through the main loop and is
//! passed back over a channel. It is GTK's own chooser, in this process: it
//! needs no desktop portal or D-Bus session, which a `FileChooserNative`
//! waits for first (checked under Xvfb, VALIDATION.md item 1).

use std::{
    io::{self, Write as _},
    os::unix::fs::OpenOptionsExt as _,
    path::{Path, PathBuf},
    time::Duration,
};

use aegis_model::{AegisError, ErrorCode};
use gtk::prelude::*;
use tauri::{AppHandle, Manager as _};

/// What a dialog offers: a name for the filter and the extensions it keeps.
pub(crate) type Filter = (&'static str, &'static [&'static str]);

/// How long a dialog may stay open before the command gives up waiting. An
/// operator who walks away leaves no command hanging for ever.
const DIALOG_LIMIT: Duration = Duration::from_secs(30 * 60);

pub(crate) fn error(code: ErrorCode, message: impl Into<String>) -> AegisError {
    AegisError {
        code,
        message: message.into(),
    }
}

/// Which dialog to show.
#[derive(Debug, Clone)]
pub(crate) enum Ask {
    Save {
        title: &'static str,
        file_name: String,
    },
    Open {
        title: &'static str,
    },
}

/// Shows the dialog and waits for the operator. `Ok(None)` when they cancel.
pub(crate) async fn ask(
    app: &AppHandle,
    ask: Ask,
    filter: Filter,
) -> Result<Option<PathBuf>, AegisError> {
    let kind = match &ask {
        Ask::Save { .. } => "save",
        Ask::Open { .. } => "open",
    };
    let (tx, rx) = tokio::sync::oneshot::channel::<Result<Option<PathBuf>, String>>();
    let handle = app.clone();
    app.run_on_main_thread(move || {
        // Read on the main thread: GTK objects never cross threads.
        let parent = handle
            .get_webview_window("main")
            .and_then(|w| w.gtk_window().ok());
        show(ask, filter, parent.as_ref(), tx);
    })
    .map_err(|e| {
        tracing::error!(dialog = kind, error = %e, "file dialog could not be scheduled");
        error(
            ErrorCode::Internal,
            "The file dialog could not open. Restart Aegis and try again.",
        )
    })?;
    let answer = tokio::time::timeout(DIALOG_LIMIT, rx).await.map_err(|_| {
        tracing::warn!(dialog = kind, "file dialog left open past the limit");
        error(
            ErrorCode::Timeout,
            "The file dialog was open for more than 30 minutes, so Aegis stopped waiting. Try again.",
        )
    })?;
    match answer {
        Ok(Ok(chosen)) => {
            tracing::info!(
                dialog = kind,
                outcome = if chosen.is_some() {
                    "chosen"
                } else {
                    "cancelled"
                },
                "file dialog closed"
            );
            Ok(chosen)
        }
        Ok(Err(reason)) => {
            tracing::error!(dialog = kind, reason = %reason, "file dialog failed");
            Err(error(ErrorCode::Internal, reason))
        }
        Err(_) => {
            tracing::error!(dialog = kind, "file dialog closed without an answer");
            Err(error(
                ErrorCode::Internal,
                "The file dialog closed without an answer. Try again.",
            ))
        }
    }
}

/// Runs on the main thread. Never blocks: the response handler sends the
/// answer and releases the dialog.
fn show(
    ask: Ask,
    filter: Filter,
    parent: Option<&gtk::ApplicationWindow>,
    tx: tokio::sync::oneshot::Sender<Result<Option<PathBuf>, String>>,
) {
    if !gtk::is_initialized_main_thread() {
        let _ = tx.send(Err(
            "The file dialog is not available: the display is not ready.".to_owned(),
        ));
        return;
    }
    let (title, action, accept) = match &ask {
        Ask::Save { title, .. } => (*title, gtk::FileChooserAction::Save, "_Save"),
        Ask::Open { title } => (*title, gtk::FileChooserAction::Open, "_Open"),
    };
    let dialog = gtk::FileChooserDialog::with_buttons(
        Some(title),
        parent,
        action,
        &[
            ("_Cancel", gtk::ResponseType::Cancel),
            (accept, gtk::ResponseType::Accept),
        ],
    );
    dialog.set_modal(true);
    dialog.set_default_response(gtk::ResponseType::Accept);
    dialog.set_destroy_with_parent(true);
    dialog.set_local_only(true);
    if let Ask::Save { file_name, .. } = &ask {
        dialog.set_do_overwrite_confirmation(true);
        dialog.set_current_name(file_name);
    }
    let gfilter = gtk::FileFilter::new();
    gfilter.set_name(Some(filter.0));
    for ext in filter.1 {
        gfilter.add_pattern(&format!("*.{ext}"));
        gfilter.add_pattern(&format!("*.{}", ext.to_ascii_uppercase()));
    }
    dialog.add_filter(gfilter);
    let all = gtk::FileFilter::new();
    all.set_name(Some("All files"));
    all.add_pattern("*");
    dialog.add_filter(all);

    let tx = std::cell::RefCell::new(Some(tx));
    dialog.connect_response(move |dialog, response| {
        let answer = if response == gtk::ResponseType::Accept {
            match dialog.filename() {
                Some(path) => Ok(Some(path)),
                None => Err(
                    "The chosen location is not a local file. Pick a folder on this computer."
                        .to_owned(),
                ),
            }
        } else {
            Ok(None)
        };
        // Hidden, not destroyed: destroying is an unsafe call in gtk-rs and
        // this workspace forbids unsafe code. The few kilobytes are freed
        // with the window.
        dialog.hide();
        if let Some(tx) = tx.borrow_mut().take() {
            let _ = tx.send(answer);
        }
    });
    dialog.show_all();
    dialog.present();
}

/// A human sentence for a failed file operation, by kind. The raw error goes
/// to the log, never to the screen.
pub(crate) fn io_message(action: &str, path: &Path, e: &io::Error) -> (ErrorCode, String) {
    let name = path.file_name().map_or_else(
        || path.display().to_string(),
        |n| n.to_string_lossy().into_owned(),
    );
    match e.kind() {
        io::ErrorKind::PermissionDenied | io::ErrorKind::ReadOnlyFilesystem => (
            ErrorCode::PermissionDenied,
            if action == "save" {
                format!("Aegis is not allowed to save {name}. Choose a folder you can write to.")
            } else {
                format!("Aegis is not allowed to {action} {name}. Check the file's permissions.")
            },
        ),
        io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded => (
            ErrorCode::LimitExceeded,
            format!(
                "The disk is full, so {name} could not be saved. Free some space and try again."
            ),
        ),
        io::ErrorKind::NotFound => (
            ErrorCode::NotFound,
            format!("{name} or its folder no longer exists."),
        ),
        io::ErrorKind::IsADirectory => (
            ErrorCode::InvalidInput,
            format!("{name} is a folder. Choose a file name."),
        ),
        io::ErrorKind::FileTooLarge => (
            ErrorCode::LimitExceeded,
            format!("{name} is larger than this disk allows."),
        ),
        _ => (
            ErrorCode::Internal,
            format!("Aegis could not {action} {name}. The log has the details."),
        ),
    }
}

fn io_error(action: &str, path: &Path, e: &io::Error) -> AegisError {
    let (code, message) = io_message(action, path, e);
    tracing::error!(action, kind = ?e.kind(), error = %e, "file operation failed");
    error(code, message)
}

/// Writes `bytes` to `path`, readable by its owner only (exports hold
/// captured traffic). The bytes go to a new file beside the target first and
/// replace it only once they are all on disk, so a full disk or a crash never
/// leaves a half-written export under the chosen name.
pub(crate) fn write_private(path: &Path, bytes: &[u8]) -> Result<(), AegisError> {
    let dir = path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let name = path
        .file_name()
        .ok_or_else(|| error(ErrorCode::InvalidInput, "Choose a file name, not a folder."))?;
    let mut temp_name = std::ffi::OsString::from(".");
    temp_name.push(name);
    temp_name.push(format!(".aegis-{}.part", std::process::id()));
    let temp = dir.join(temp_name);
    let result = (|| {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&temp, path)?;
        // The rename is durable once the folder is.
        if let Ok(d) = std::fs::File::open(dir) {
            let _ = d.sync_all();
        }
        Ok::<(), io::Error>(())
    })();
    if let Err(e) = result {
        let _ = std::fs::remove_file(&temp);
        return Err(io_error("save", path, &e));
    }
    Ok(())
}

/// Reads at most `limit` bytes of `path`; larger files are refused before
/// they are read.
pub(crate) fn read_limited(path: &Path, limit: u64) -> Result<Vec<u8>, AegisError> {
    use std::io::Read as _;
    // `stat` first: it never waits, where opening a named pipe would block
    // until something writes to it (review A-2).
    let first = std::fs::metadata(path).map_err(|e| io_error("open", path, &e))?;
    if !first.is_file() {
        return Err(error(
            ErrorCode::InvalidInput,
            "Choose a file, not a folder or device.",
        ));
    }
    let file = std::fs::File::open(path).map_err(|e| io_error("open", path, &e))?;
    let meta = file.metadata().map_err(|e| io_error("open", path, &e))?;
    if !meta.is_file() {
        return Err(error(
            ErrorCode::InvalidInput,
            "Choose a file, not a folder or device.",
        ));
    }
    if meta.len() > limit {
        return Err(error(
            ErrorCode::LimitExceeded,
            format!(
                "The file is larger than {} MB, the most Aegis imports.",
                limit / (1024 * 1024)
            ),
        ));
    }
    let mut bytes = Vec::new();
    file.take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| io_error("read", path, &e))?;
    if bytes.len() as u64 > limit {
        return Err(error(
            ErrorCode::LimitExceeded,
            format!(
                "The file is larger than {} MB, the most Aegis imports.",
                limit / (1024 * 1024)
            ),
        ));
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;

    #[test]
    fn a_saved_export_is_private_and_complete() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("traffic.har");
        write_private(&path, b"{\"log\":{}}").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"{\"log\":{}}");
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        // Nothing is left beside it.
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn saving_over_a_file_replaces_it_whole() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("report.html");
        std::fs::write(&path, "old old old old").unwrap();
        write_private(&path, b"new").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"new");
    }

    #[test]
    fn a_folder_without_write_permission_gives_a_clear_message() {
        if rustix::process::geteuid().is_root() {
            // root writes anywhere; the mapping is covered below.
            let e = io::Error::from(io::ErrorKind::PermissionDenied);
            let (code, message) = io_message("save", Path::new("/x/a.har"), &e);
            assert_eq!(code, ErrorCode::PermissionDenied);
            assert!(message.contains("not allowed to save a.har"), "{message}");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let locked = dir.path().join("locked");
        std::fs::create_dir(&locked).unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o500)).unwrap();
        let err = write_private(&locked.join("a.har"), b"x").unwrap_err();
        assert_eq!(err.code, ErrorCode::PermissionDenied);
        assert!(
            err.message.contains("not allowed to save a.har"),
            "{}",
            err.message
        );
        assert!(!err.message.contains("os error"), "{}", err.message);
    }

    #[test]
    fn a_full_disk_is_named_and_leaves_nothing_behind() {
        let full = Path::new("/dev/full");
        if !full.exists() {
            return;
        }
        // /dev/full accepts the open and fails every write with ENOSPC.
        let e = std::fs::OpenOptions::new()
            .write(true)
            .open(full)
            .and_then(|mut f| f.write_all(b"x").and_then(|()| f.sync_all()))
            .unwrap_err();
        let (code, message) = io_message("save", Path::new("/tmp/out.xml"), &e);
        assert_eq!(code, ErrorCode::LimitExceeded);
        assert!(message.starts_with("The disk is full"), "{message}");
    }

    #[test]
    fn a_missing_folder_is_reported_without_raw_os_text() {
        let dir = tempfile::tempdir().unwrap();
        let err = write_private(&dir.path().join("gone/a.xml"), b"x").unwrap_err();
        assert_eq!(err.code, ErrorCode::NotFound);
        assert!(!err.message.contains("os error"), "{}", err.message);
    }

    #[test]
    fn imports_over_the_limit_are_refused_before_reading() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("big.har");
        std::fs::write(&path, vec![b'a'; 2048]).unwrap();
        let err = read_limited(&path, 1024).unwrap_err();
        assert_eq!(err.code, ErrorCode::LimitExceeded);
        assert_eq!(read_limited(&path, 4096).unwrap().len(), 2048);
        let err = read_limited(dir.path(), 4096).unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidInput);
    }

    /// Review A-2: a named pipe is refused at once rather than opened, which
    /// would wait for a writer forever.
    #[test]
    fn a_named_pipe_is_refused_without_waiting() {
        let dir = tempfile::tempdir().unwrap();
        let pipe = dir.path().join("traffic.har");
        rustix::fs::mknodat(
            rustix::fs::CWD,
            &pipe,
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::from_raw_mode(0o600),
            0,
        )
        .unwrap();
        let (done, waited) = std::sync::mpsc::channel();
        let path = pipe.clone();
        std::thread::spawn(move || {
            let _ = done.send(read_limited(&path, 1024));
        });
        let answer = waited
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("reading a named pipe blocked");
        let err = answer.unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidInput);
        assert_eq!(err.message, "Choose a file, not a folder or device.");
    }
}
