// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
//! Firefox ESR and Chromium with Aegis profiles (ADR-0017).

use std::sync::Arc;

use aegis_browser::BrowserError;
use aegis_model::{AegisError, BrowserKind, BrowserStatus, ErrorCode, ProjectId};

use crate::{Aegis, Inner, Result, error};

const KINDS: [BrowserKind; 2] = [BrowserKind::Firefox, BrowserKind::Chromium];

fn browser_error(e: BrowserError) -> AegisError {
    let code = match e {
        BrowserError::NotInstalled(..) | BrowserError::NoCertutil => ErrorCode::NotFound,
        BrowserError::AlreadyRunning(_) => ErrorCode::InvalidInput,
        BrowserError::Failed(_) => ErrorCode::Internal,
    };
    error(code, e.to_string())
}

async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    tokio::task::spawn_blocking(work).await.unwrap_or_else(|_| {
        Err(error(
            ErrorCode::Internal,
            "the operation failed unexpectedly",
        ))
    })
}

fn statuses(inner: &Inner) -> Vec<BrowserStatus> {
    let root_pem = inner.ca.info().ok().flatten().map(|info| info.root_pem);
    KINDS
        .iter()
        .map(|kind| inner.browsers.status(*kind, root_pem.as_deref()))
        .collect()
}

/// Takes the Aegis CA out of both Aegis browser profiles.
pub(crate) async fn remove_trust_everywhere(inner: &Arc<Inner>) -> Result<()> {
    let inner = inner.clone();
    blocking(move || {
        for kind in KINDS {
            inner.browsers.remove_trust(kind).map_err(browser_error)?;
        }
        Ok(())
    })
    .await
}

impl Aegis {
    /// Both browsers: whether they are installed, open and trusting the CA.
    pub fn browser_status(&self) -> Result<Vec<BrowserStatus>> {
        Ok(statuses(self.inner()?))
    }

    /// Starts a browser that sends its traffic to this project's proxy and
    /// trusts the Aegis CA in its own profile only.
    pub async fn browser_open(
        &self,
        id: &ProjectId,
        kind: BrowserKind,
        url: Option<String>,
    ) -> Result<Vec<BrowserStatus>> {
        let inner = self.inner()?.clone();
        let result = async {
            let address = self.proxy_status(id)?.address.ok_or_else(|| {
                error(
                    ErrorCode::InvalidInput,
                    "start this project's proxy before opening a browser",
                )
            })?;
            let proxy = address
                .parse()
                .map_err(|_| error(ErrorCode::Internal, "the proxy address is not valid"))?;
            let url = url.map(|u| u.trim().to_owned()).filter(|u| !u.is_empty());
            let worker = inner.clone();
            blocking(move || {
                let root = worker
                    .ca
                    .info()
                    .ok()
                    .flatten()
                    .map(|_| worker.ca.root_path());
                worker
                    .browsers
                    .launch(kind, proxy, root.as_deref(), url.as_deref())
                    .map_err(browser_error)?;
                Ok(statuses(&worker))
            })
            .await
        }
        .await;
        self.audited("browser_open", Some(id), result)
    }

    /// "Remove CA trust": the Aegis profiles stop trusting the CA. The CA
    /// itself is kept.
    pub async fn browser_remove_trust(&self) -> Result<Vec<BrowserStatus>> {
        let inner = self.inner()?.clone();
        let result = async {
            remove_trust_everywhere(&inner).await?;
            Ok(statuses(&inner))
        }
        .await;
        self.audited("browser_remove_trust", None, result)
    }
}
