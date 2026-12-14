// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
use aegis_model::ErrorCode;
use thiserror::Error;

/// Errors returned by [`crate::Store`] and [`crate::ProjectDb`].
///
/// Display messages are static and never include SQL, file paths, or user data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum StoreError {
    #[error("invalid project name")]
    InvalidName,
    #[error("a project with that name already exists")]
    NameTaken,
    #[error("record not found")]
    NotFound,
    #[error("project is archived")]
    Archived,
    #[error("not deleted: archive the project first and type its exact name")]
    DeleteRefused,
    #[error("invalid project settings")]
    InvalidSettings,
    #[error("invalid input")]
    InvalidInput,
    #[error("another Aegis is using this data folder; close it and try again")]
    InUse,
    #[error("unsafe storage permissions")]
    UnsafePermissions,
    #[error("database schema is newer than supported")]
    NewerSchema,
    #[error("database is corrupt")]
    Corrupt,
    #[error("storage I/O error")]
    Io,
    #[error("database operation failed")]
    Database,
}

impl StoreError {
    /// Returns the stable machine-readable error code for IPC and UI boundaries.
    #[must_use]
    pub const fn code(&self) -> ErrorCode {
        match self {
            Self::InvalidName
            | Self::NameTaken
            | Self::Archived
            | Self::DeleteRefused
            | Self::InvalidSettings
            | Self::InvalidInput => ErrorCode::InvalidInput,
            Self::NotFound => ErrorCode::NotFound,
            Self::InUse | Self::UnsafePermissions => ErrorCode::PermissionDenied,
            Self::NewerSchema | Self::Corrupt | Self::Io | Self::Database => ErrorCode::Internal,
        }
    }
}

impl From<std::io::Error> for StoreError {
    fn from(_err: std::io::Error) -> Self {
        Self::Io
    }
}

pub(crate) fn map_sqlite_err(err: rusqlite::Error) -> StoreError {
    match err {
        rusqlite::Error::QueryReturnedNoRows => StoreError::NotFound,
        rusqlite::Error::SqliteFailure(ffi_err, _) => match ffi_err.code {
            rusqlite::ErrorCode::NotADatabase | rusqlite::ErrorCode::DatabaseCorrupt => {
                StoreError::Corrupt
            }
            rusqlite::ErrorCode::ConstraintViolation => {
                if ffi_err.extended_code == rusqlite::ffi::SQLITE_CONSTRAINT_UNIQUE {
                    StoreError::NameTaken
                } else if ffi_err.extended_code == rusqlite::ffi::SQLITE_CONSTRAINT_CHECK {
                    StoreError::InvalidInput
                } else {
                    StoreError::Database
                }
            }
            _ => StoreError::Database,
        },
        _ => StoreError::Database,
    }
}
