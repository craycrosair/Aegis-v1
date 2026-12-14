// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
use aegis_model::ErrorCode;
use aegis_scope::{Denied, ParseError};

/// Why a request did not complete. Messages carry no paths, queries or headers.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NetError {
    #[error("out of scope: {0}")]
    Denied(#[from] Denied),
    #[error("the project's scope could not be read, so nothing is allowed")]
    PolicyUnavailable,
    #[error("the name could not be resolved")]
    Resolve,
    #[error("could not connect")]
    Connect,
    #[error("TLS failed: {0}")]
    Tls(String),
    #[error("the server's HTTP response could not be read")]
    Http,
    #[error("the request timed out")]
    Timeout,
    #[error("the request was cancelled")]
    Cancelled,
    #[error("the project's scope changed while the request was running")]
    Revoked,
    #[error("the server redirected more often than the limit allows")]
    TooManyRedirects,
    #[error("the server sent a redirect that cannot be followed safely: {0}")]
    BadRedirect(ParseError),
    #[error("the server sent conflicting redirect targets")]
    AmbiguousRedirect,
    #[error("the URL cannot be sent as written; percent-encode unusual characters")]
    InvalidRequest,
    #[error("{0}")]
    Endpoint(crate::EndpointError),
    #[error("the service sent a response larger than Aegis accepts")]
    ResponseTooLarge,
}

impl NetError {
    #[must_use]
    pub const fn code(&self) -> ErrorCode {
        match self {
            Self::Denied(_) | Self::PolicyUnavailable | Self::Revoked => ErrorCode::OutOfScope,
            Self::Resolve | Self::Connect | Self::Http => ErrorCode::Network,
            Self::Tls(_) => ErrorCode::Tls,
            Self::Timeout => ErrorCode::Timeout,
            Self::Cancelled => ErrorCode::Cancelled,
            Self::TooManyRedirects => ErrorCode::LimitExceeded,
            Self::ResponseTooLarge => ErrorCode::LimitExceeded,
            Self::Endpoint(_) => ErrorCode::PermissionDenied,
            Self::BadRedirect(_) | Self::AmbiguousRedirect | Self::InvalidRequest => {
                ErrorCode::InvalidInput
            }
        }
    }
}
