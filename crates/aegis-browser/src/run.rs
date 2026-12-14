// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
//! The only place Aegis starts other programs: `certutil` on an Aegis-owned
//! NSS database, and the browsers. Arguments are passed as a list, never
//! through a shell, and nothing is read from the program but `certutil`'s
//! output.

use std::path::Path;
use std::process::{Child, Command, Stdio};

use crate::BrowserError;

fn database(db: &Path) -> String {
    format!("sql:{}", db.display())
}

#[allow(clippy::disallowed_methods)] // ADR-0017: certutil on an Aegis-owned database.
fn certutil_command(certutil: &Path, db: &Path, args: &[&str]) -> Command {
    let mut command = Command::new(certutil);
    command
        .arg("-d")
        .arg(database(db))
        .args(args)
        .stdin(Stdio::null())
        .env_remove("NSS_DEFAULT_DB_TYPE");
    command
}

/// Runs `certutil` and requires success.
pub(crate) fn certutil(certutil: &Path, db: &Path, args: &[&str]) -> Result<(), BrowserError> {
    let output = certutil_command(certutil, db, args)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()?;
    if output.status.success() {
        Ok(())
    } else {
        Err(BrowserError::Failed(format!(
            "certutil {} failed: {}",
            args.first().copied().unwrap_or_default(),
            String::from_utf8_lossy(&output.stderr).trim()
        )))
    }
}

/// Runs `certutil` and returns its standard output.
pub(crate) fn certutil_output(
    certutil: &Path,
    db: &Path,
    args: &[&str],
) -> Result<String, BrowserError> {
    let output = certutil_command(certutil, db, args)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()?;
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    } else {
        Err(BrowserError::Failed("certutil found nothing".to_owned()))
    }
}

/// Starts a browser detached from Aegis's standard streams.
pub(crate) fn spawn(
    executable: &Path,
    args: &[String],
    env: &[(String, String)],
) -> Result<Child, BrowserError> {
    #[allow(clippy::disallowed_methods)] // ADR-0017: a browser with an Aegis profile.
    let mut command = Command::new(executable);
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    for (key, value) in env {
        command.env(key, value);
    }
    command
        .spawn()
        .map_err(|e| BrowserError::Failed(format!("the browser could not be started: {e}")))
}
