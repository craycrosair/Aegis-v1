// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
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
    #[error("{0}")]
    Tls(TlsFailure),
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
    /// The policy refused the route picked for this connection
    /// ([`crate::Policy::accepts_route`]). Nothing was connected.
    #[error(
        "the upstream proxy settings changed, so it would go another way than approved. Nothing was sent"
    )]
    RouteChanged,
    #[error("{0}")]
    Endpoint(crate::EndpointError),
    #[error("the service sent a response larger than Aegis accepts")]
    ResponseTooLarge,
    #[error("upstream proxy \"{name}\": {failure}")]
    Upstream {
        name: String,
        failure: crate::UpstreamFailure,
    },
}

/// Why a TLS handshake failed, as a stable kind with a plain sentence.
///
/// The TLS library's own text (`invalid peer certificate: UnknownIssuer`)
/// is written to the log at debug level only; people see these sentences,
/// and history records them (F-11).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
pub enum TlsFailure {
    #[error("the server's certificate is for a different host name")]
    NameMismatch,
    #[error("the server's certificate has expired")]
    Expired,
    #[error("the server's certificate is not valid yet; check this computer's clock")]
    NotYetValid,
    #[error("the server's certificate is not signed by an authority this computer trusts")]
    UntrustedIssuer,
    #[error("the server's certificate has an invalid signature")]
    BadSignature,
    #[error("the server's certificate has been revoked")]
    Revoked,
    #[error("the server's certificate uses something Aegis cannot check")]
    UnsupportedCertificate,
    #[error("the server presented no certificate")]
    NoCertificate,
    #[error("the server and Aegis share no TLS version or cipher")]
    ProtocolMismatch,
    #[error("the server refused the TLS handshake")]
    ServerRefused,
    #[error("the TLS handshake failed")]
    HandshakeFailed,
    #[error("the host name cannot be used with TLS")]
    InvalidHostName,
    #[error("TLS could not be set up")]
    Setup,
}

impl TlsFailure {
    /// A stable identifier for logs and tests; never changes once shipped.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::NameMismatch => "tls.name_mismatch",
            Self::Expired => "tls.expired",
            Self::NotYetValid => "tls.not_yet_valid",
            Self::UntrustedIssuer => "tls.untrusted_issuer",
            Self::BadSignature => "tls.bad_signature",
            Self::Revoked => "tls.revoked",
            Self::UnsupportedCertificate => "tls.unsupported_certificate",
            Self::NoCertificate => "tls.no_certificate",
            Self::ProtocolMismatch => "tls.protocol_mismatch",
            Self::ServerRefused => "tls.server_refused",
            Self::HandshakeFailed => "tls.handshake_failed",
            Self::InvalidHostName => "tls.invalid_host_name",
            Self::Setup => "tls.setup",
        }
    }

    /// Classifies a TLS library error.
    #[must_use]
    pub fn from_rustls(error: &rustls::Error) -> Self {
        use rustls::CertificateError as C;
        match error {
            rustls::Error::InvalidCertificate(c) => match c {
                C::NotValidForName | C::NotValidForNameContext { .. } => Self::NameMismatch,
                C::Expired | C::ExpiredContext { .. } => Self::Expired,
                C::NotValidYet | C::NotValidYetContext { .. } => Self::NotYetValid,
                C::UnknownIssuer => Self::UntrustedIssuer,
                C::BadSignature => Self::BadSignature,
                C::Revoked => Self::Revoked,
                _ => Self::UnsupportedCertificate,
            },
            rustls::Error::NoCertificatesPresented => Self::NoCertificate,
            rustls::Error::PeerIncompatible(_) => Self::ProtocolMismatch,
            rustls::Error::AlertReceived(_) => Self::ServerRefused,
            _ => Self::HandshakeFailed,
        }
    }
}

impl NetError {
    #[must_use]
    pub const fn code(&self) -> ErrorCode {
        match self {
            Self::Denied(_) | Self::PolicyUnavailable | Self::Revoked => ErrorCode::OutOfScope,
            Self::Resolve | Self::Connect | Self::Http => ErrorCode::Network,
            Self::RouteChanged => ErrorCode::ApprovalRequired,
            Self::Tls(_) => ErrorCode::Tls,
            Self::Timeout => ErrorCode::Timeout,
            Self::Cancelled => ErrorCode::Cancelled,
            Self::TooManyRedirects => ErrorCode::LimitExceeded,
            Self::ResponseTooLarge => ErrorCode::LimitExceeded,
            Self::Endpoint(_) => ErrorCode::PermissionDenied,
            Self::BadRedirect(_) | Self::AmbiguousRedirect | Self::InvalidRequest => {
                ErrorCode::InvalidInput
            }
            Self::Upstream { failure, .. } => failure.error_code(),
        }
    }
}
