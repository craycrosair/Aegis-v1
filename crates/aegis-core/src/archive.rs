// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! Encrypted project archives (ADR-0041): export a project as one sealed
//! file, and import such a file as a new project.

use std::io::{BufReader, BufWriter};
use std::path::{Path, PathBuf};

use aegis_ca::{ArchiveError, MIN_PASSPHRASE_CHARS, Zeroizing, open_archive, seal_archive};
use aegis_model::{ErrorCode, ImportedProject, Project, ProjectId};
use serde::{Deserialize, Serialize};

use crate::live::blocking;
use crate::{Aegis, Result, error, from_store};

/// The file name extension of an archive.
pub const ARCHIVE_EXTENSION: &str = "aegis-project";
const KIND: &str = "aegis-project";

/// What frame 0 of an archive says about it. Data, not instructions: only the
/// name is used, and it is checked like any typed name.
#[derive(Debug, Serialize, Deserialize)]
struct Manifest {
    kind: String,
    name: String,
    exported_at: i64,
    schema: i32,
    aegis: String,
}

fn from_archive(e: &ArchiveError) -> aegis_model::AegisError {
    match e {
        ArchiveError::Io(reason) => error(ErrorCode::Internal, format!("file error: {reason}")),
        ArchiveError::Crypto(reason) => error(ErrorCode::Internal, reason.clone()),
        other => error(ErrorCode::InvalidInput, other.to_string()),
    }
}

fn checked_passphrase(passphrase: &str) -> Result<()> {
    if passphrase.chars().count() < MIN_PASSPHRASE_CHARS {
        return Err(error(
            ErrorCode::InvalidInput,
            format!("the archive passphrase must be at least {MIN_PASSPHRASE_CHARS} characters"),
        ));
    }
    Ok(())
}

fn now_ms() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

/// A file beside `path`, readable by its owner only, for an archive being
/// written; it replaces the target only once it is complete, and is removed
/// if dropped before then.
fn partial_beside(path: &Path) -> Result<tempfile::NamedTempFile> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    tempfile::Builder::new()
        .prefix(".aegis-partial-")
        .tempfile_in(parent)
        .map_err(|e| {
            error(
                ErrorCode::PermissionDenied,
                format!("could not write in {}: {e}", parent.display()),
            )
        })
}

impl Aegis {
    /// Seals a consistent copy of the project into `dst` under `passphrase`.
    /// The project stays open meanwhile. Keyring secrets are not included.
    pub async fn project_export(
        &self,
        id: &ProjectId,
        dst: PathBuf,
        passphrase: Zeroizing<String>,
    ) -> Result<()> {
        let result = async {
            checked_passphrase(&passphrase)?;
            let inner = self.inner()?.clone();
            let db = self.db(id)?;
            let project = inner.store.project(id).map_err(from_store)?;
            blocking(move || {
                let staged = inner.store.stage().map_err(from_store)?;
                // VACUUM INTO wants a file that is absent or empty.
                db.snapshot_to(staged.path()).map_err(from_store)?;
                let manifest = serde_json::to_vec(&Manifest {
                    kind: KIND.to_owned(),
                    name: project.name,
                    exported_at: now_ms(),
                    schema: aegis_store::PROJECT_SCHEMA_VERSION,
                    aegis: env!("CARGO_PKG_VERSION").to_owned(),
                })
                .map_err(|e| error(ErrorCode::Internal, e.to_string()))?;
                let source = std::fs::File::open(staged.path())
                    .map_err(|e| error(ErrorCode::Internal, format!("file error: {e}")))?;
                let partial = partial_beside(&dst)?;
                seal_archive(
                    passphrase.as_bytes(),
                    &manifest,
                    &mut BufReader::new(source),
                    &mut BufWriter::new(partial.as_file()),
                )
                .map_err(|e| from_archive(&e))?;
                partial
                    .as_file()
                    .sync_all()
                    .map_err(|e| error(ErrorCode::Internal, format!("file error: {e}")))?;
                partial.persist(&dst).map_err(|e| {
                    error(
                        ErrorCode::PermissionDenied,
                        format!("could not write {}: {}", dst.display(), e.error),
                    )
                })?;
                Ok(())
            })
            .await
        }
        .await;
        self.audited("project_export", Some(id), result)
    }

    /// Opens the archive at `src` and adds it as a new project. Nothing is
    /// created unless the whole archive opens and its database passes the
    /// store's checks.
    pub async fn project_import(
        &self,
        src: PathBuf,
        passphrase: Zeroizing<String>,
    ) -> Result<ImportedProject> {
        let result = async {
            if passphrase.is_empty() {
                return Err(error(
                    ErrorCode::InvalidInput,
                    "enter the passphrase the archive was saved with",
                ));
            }
            let inner = self.inner()?.clone();
            blocking(move || {
                let source = open_regular_file(&src)?;
                let staged = inner.store.stage().map_err(from_store)?;
                let writer = staged.writer().map_err(from_store)?;
                let manifest = {
                    let mut out = BufWriter::new(&writer);
                    open_archive(passphrase.as_bytes(), &mut BufReader::new(source), &mut out)
                        .map_err(|e| from_archive(&e))?
                };
                writer
                    .sync_all()
                    .map_err(|e| error(ErrorCode::Internal, format!("file error: {e}")))?;
                drop(writer);
                let manifest: Manifest = serde_json::from_slice(&manifest)
                    .ok()
                    .filter(|m: &Manifest| m.kind == KIND)
                    .ok_or_else(|| {
                        error(ErrorCode::InvalidInput, "the archive's description is damaged")
                    })?;
                if manifest.schema > aegis_store::PROJECT_SCHEMA_VERSION {
                    return Err(error(
                        ErrorCode::InvalidInput,
                        format!(
                            "this archive was saved by Aegis {}, which is newer than this one; update Aegis to open it",
                            manifest.aegis.chars().take(20).collect::<String>()
                        ),
                    ));
                }
                // The name is text from the file: keep what a typed name may be.
                let name: String = manifest
                    .name
                    .chars()
                    .filter(|c| !c.is_control())
                    .take(100)
                    .collect();
                let name = if name.trim().is_empty() {
                    "Imported project".to_owned()
                } else {
                    name
                };
                inner
                    .store
                    .import_project(staged, &name)
                    .map_err(|e| match e {
                        aegis_store::StoreError::Corrupt => error(
                            ErrorCode::InvalidInput,
                            "the archive opened, but the project inside is damaged or not one Aegis made; nothing was imported",
                        ),
                        aegis_store::StoreError::NewerSchema => error(
                            ErrorCode::InvalidInput,
                            "the project inside was saved by a newer Aegis; update Aegis to open it",
                        ),
                        other => from_store(other),
                    })
                    .and_then(|project| brought(&inner.store, project))
            })
            .await
        }
        .await;
        self.audited("project_import", None, result)
    }
}

/// What an imported project brought that decides what Aegis sends or where,
/// read back from the project as it now is (ADR-0041 rule 6).
fn brought(store: &aegis_store::Store, project: Project) -> Result<ImportedProject> {
    let read = || -> std::result::Result<ImportedProject, aegis_store::StoreError> {
        let db = store.open_project(&project.id)?;
        let (_, scope) = db.scope()?;
        let oob = db.oob_settings()?;
        Ok(ImportedProject {
            scope,
            match_rules: db.match_rules()?,
            upstream: db.upstream_settings()?,
            session_rules: db.session_rules()?.into_iter().map(|r| r.name).collect(),
            collaborator: (!oob.poll_url.is_empty()).then_some(oob.poll_url),
            project: project.clone(),
        })
    };
    read().map_err(|e| {
        error(
            ErrorCode::Internal,
            format!(
                "the project was imported as {}, with its match-and-replace, upstream and session rules and its Collaborator server turned off, but what it brought could not be listed: {}",
                project.name,
                from_store(e).message
            ),
        )
    })
}

/// Opens `path` for reading only if it is a regular file. The type is read
/// with `stat` first, which never waits, so a named pipe or device chosen in
/// the file chooser is refused instead of blocking the import (review A-2),
/// and checked again on the file that was opened.
pub(crate) fn open_regular_file(path: &std::path::Path) -> Result<std::fs::File> {
    let not_a_file = || {
        error(
            ErrorCode::InvalidInput,
            format!(
                "{} is not a regular file; choose the .aegis-project file itself",
                path.display()
            ),
        )
    };
    let unreadable = |e: std::io::Error| {
        error(
            ErrorCode::InvalidInput,
            format!("could not read {}: {e}", path.display()),
        )
    };
    if !std::fs::metadata(path).map_err(unreadable)?.is_file() {
        return Err(not_a_file());
    }
    let file = std::fs::File::open(path).map_err(unreadable)?;
    if !file.metadata().map_err(unreadable)?.is_file() {
        return Err(not_a_file());
    }
    Ok(file)
}

#[cfg(test)]
mod tests {

    #[test]
    fn only_a_regular_file_is_opened_for_import() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("p.aegis-project");
        std::fs::write(&file, b"x").unwrap();
        assert!(super::open_regular_file(&file).is_ok());
        for other in [dir.path(), std::path::Path::new("/dev/null")] {
            let refused = super::open_regular_file(other).unwrap_err();
            assert!(
                refused.message.contains("not a regular file"),
                "{refused:?}"
            );
        }
        assert!(super::open_regular_file(&dir.path().join("missing")).is_err());
    }
    use super::*;

    #[test]
    fn short_passphrases_are_refused() {
        assert!(checked_passphrase("eleven char").is_err());
        assert!(checked_passphrase("twelve chars").is_ok());
    }
}
