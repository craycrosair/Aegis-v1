// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! The app's log: timestamped lines on stderr and in a file the operator can
//! read after the window is gone.
//!
//! `$XDG_STATE_HOME/aegis/logs/aegis.log` (or `~/.local/state/...`), 0600 in a
//! 0700 folder. The previous run's file is kept as `aegis.log.1`; a run that
//! writes more than [`MAX_FILE_BYTES`] stops adding to the file and says so,
//! so a busy proxy cannot fill the disk.
//!
//! What goes in: events (started, stopped, proxy port, exports, failures with
//! their error kind). What never goes in: request or response content,
//! headers, passphrases, keys or tokens. Callers log fields, not messages
//! that quote traffic.

use std::{
    fs::{self, DirBuilder, File, OpenOptions},
    io::{self, Write},
    os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, PoisonError},
};

use tracing_subscriber::fmt::MakeWriter;

pub(crate) const MAX_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// `$XDG_STATE_HOME/aegis/logs`, or `~/.local/state/aegis/logs`.
pub(crate) fn log_dir() -> Option<PathBuf> {
    let absolute = |name| {
        std::env::var_os(name)
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
    };
    absolute("XDG_STATE_HOME")
        .or_else(|| absolute("HOME").map(|home| home.join(".local/state")))
        .map(|base| base.join("aegis").join("logs"))
}

#[derive(Debug)]
struct FileSink {
    file: File,
    written: u64,
    cap: u64,
    capped: bool,
}

/// Writes every line to stderr and, until the cap, to the log file.
#[derive(Clone, Debug)]
pub(crate) struct Tee {
    file: Option<Arc<Mutex<FileSink>>>,
}

impl Tee {
    pub(crate) fn has_file(&self) -> bool {
        self.file.is_some()
    }
}

/// Opens the log file in `dir`, keeping the previous one as `aegis.log.1`.
pub(crate) fn open(dir: &Path) -> io::Result<Tee> {
    open_capped(dir, MAX_FILE_BYTES)
}

fn open_capped(dir: &Path, cap: u64) -> io::Result<Tee> {
    match DirBuilder::new().recursive(true).mode(0o700).create(dir) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    let path = dir.join("aegis.log");
    let open_log = || {
        OpenOptions::new()
            .append(true)
            .create(true)
            .mode(0o600)
            .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits().cast_signed())
            .open(&path)
    };
    let mut file = open_log()?;
    // The running Aegis holds a lock on its log. A second start (refused,
    // because the data folder is in use) adds its lines to that log instead
    // of moving it aside under the running app.
    if file.try_lock().is_ok() && file.metadata()?.len() > 0 {
        fs::rename(&path, dir.join("aegis.log.1"))?;
        file = open_log()?;
        let _ = file.try_lock();
    }
    Ok(Tee {
        file: Some(Arc::new(Mutex::new(FileSink {
            file,
            written: 0,
            cap,
            capped: false,
        }))),
    })
}

pub(crate) fn stderr_only() -> Tee {
    Tee { file: None }
}

pub(crate) struct Line<'a> {
    tee: &'a Tee,
}

impl Write for Line<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let _ = io::stderr().write_all(buf);
        if let Some(sink) = &self.tee.file {
            let mut sink = sink.lock().unwrap_or_else(PoisonError::into_inner);
            if !sink.capped {
                if sink.written + buf.len() as u64 > sink.cap {
                    sink.capped = true;
                    let _ = sink.file.write_all(
                        b"aegis: the log reached its size limit for this run; \
                          later lines go to stderr only\n",
                    );
                } else if sink.file.write_all(buf).is_ok() {
                    sink.written += buf.len() as u64;
                }
            }
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        if let Some(sink) = &self.tee.file {
            let _ = sink
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .file
                .flush();
        }
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for Tee {
    type Writer = Line<'a>;

    fn make_writer(&'a self) -> Self::Writer {
        Line { tee: self }
    }
}

/// Makes sure what was logged is on disk, at shutdown.
pub(crate) fn sync(tee: &Tee) {
    if let Some(sink) = &tee.file {
        let _ = sink
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .file
            .sync_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;

    #[test]
    fn the_log_is_private_keeps_the_last_run_and_stops_at_its_cap() {
        let dir = tempfile::tempdir().unwrap();
        let logs = dir.path().join("aegis/logs");
        let tee = open(&logs).unwrap();
        tee.make_writer().write_all(b"first run\n").unwrap();
        let mode = fs::metadata(logs.join("aegis.log"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        let dmode = fs::metadata(&logs).unwrap().permissions().mode() & 0o777;
        assert_eq!(dmode, 0o700);

        // While that run is alive, a second start appends and moves nothing.
        let second = open(&logs).unwrap();
        second.make_writer().write_all(b"refused start\n").unwrap();
        assert!(!logs.join("aegis.log.1").exists());
        drop(second);
        drop(tee);

        let tee = open_capped(&logs, 64).unwrap();
        assert_eq!(
            fs::read_to_string(logs.join("aegis.log.1")).unwrap(),
            "first run\nrefused start\n"
        );
        for _ in 0..10 {
            tee.make_writer().write_all(b"0123456789\n").unwrap();
        }
        let size = fs::metadata(logs.join("aegis.log")).unwrap().len();
        assert!(size <= 64 + 200, "{size}");
        assert!(
            fs::read_to_string(logs.join("aegis.log"))
                .unwrap()
                .ends_with("later lines go to stderr only\n")
        );
    }

    #[test]
    fn a_symlink_in_place_of_the_log_is_not_followed() {
        let dir = tempfile::tempdir().unwrap();
        let logs = dir.path().join("logs");
        fs::create_dir_all(&logs).unwrap();
        fs::set_permissions(&logs, fs::Permissions::from_mode(0o700)).unwrap();
        let target = dir.path().join("elsewhere");
        fs::write(&target, "").unwrap();
        std::os::unix::fs::symlink(&target, logs.join("aegis.log")).unwrap();
        assert!(open(&logs).is_err());
        assert_eq!(fs::read_to_string(&target).unwrap(), "");
    }
}
