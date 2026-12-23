// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! Upstream proxies (ADR-0044): a second hop that only relays bytes.
//!
//! Aegis still resolves the target, checks every address against scope and
//! verifies TLS against the target's name. The upstream is asked to connect
//! to one checked address as an IP literal, so it never resolves a name and
//! cannot widen what scope allowed. Plain-HTTP targets are tunnelled too, so
//! the upstream cannot rewrite, cache or redirect a request.
//!
//! The upstream itself is the operator's choice, not a target: it may be on
//! loopback or the local network, but never an unspecified, multicast,
//! reserved or link-local address, and never one of Aegis's own listeners.
//! A user name and password go unencrypted to an HTTP or SOCKS5 upstream, so
//! that is refused for any upstream not on this machine unless the operator
//! ticked the box for it.

use std::{
    fmt,
    net::{IpAddr, SocketAddr},
    sync::Arc,
};

use aegis_model::{
    ErrorCode, MAX_UPSTREAM_PROXIES, MAX_UPSTREAM_RULES, UpstreamInputError, UpstreamKind,
    UpstreamProxy, UpstreamProxyInput, UpstreamRuleInput, UpstreamSettings,
};
use aegis_scope::{AddressClass, Host, classify};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

use crate::TlsFailure;

/// Longest answer to CONNECT that is read. A proxy's answer is a status line
/// and a few headers.
const MAX_CONNECT_REPLY: usize = 8 * 1024;

/// A user name and password for an upstream, held only as long as needed.
#[derive(Clone)]
pub struct ProxyCredentials {
    user: Zeroizing<String>,
    password: Zeroizing<String>,
}

impl ProxyCredentials {
    #[must_use]
    pub fn new(user: String, password: String) -> Self {
        Self {
            user: Zeroizing::new(user),
            password: Zeroizing::new(password),
        }
    }
}

/// Neither part is printed.
impl fmt::Debug for ProxyCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ProxyCredentials(..)")
    }
}

/// What the keyring gave for an upstream.
#[derive(Debug, Clone)]
pub enum UpstreamSecret {
    /// None is stored: the upstream is used without authentication.
    None,
    Present(ProxyCredentials),
    /// One is stored but could not be read; the upstream is not used. The
    /// sentence says why and what to do.
    Unavailable(String),
}

/// One upstream proxy, ready to be used. Built only by [`Routes::from_settings`]
/// from the operator's stored settings (ADR-0044); its fields are private.
#[derive(Debug, Clone)]
pub struct UpstreamRoute {
    pub(crate) id: i64,
    pub(crate) proxy: UpstreamProxyInput,
    pub(crate) secret: UpstreamSecret,
}

impl UpstreamRoute {
    #[must_use]
    pub fn name(&self) -> &str {
        &self.proxy.name
    }

    /// Its settings, without the user name and password.
    #[must_use]
    pub fn proxy(&self) -> &UpstreamProxyInput {
        &self.proxy
    }
}

/// A project's upstream proxies and the rules that choose them. Rules only
/// choose how a connection that scope already allowed travels.
#[derive(Debug, Clone, Default)]
pub struct Routes {
    proxies: Vec<Arc<UpstreamRoute>>,
    rules: Vec<UpstreamRuleInput>,
}

impl Routes {
    /// Every connection direct: what a project with no rules gets.
    #[must_use]
    pub fn direct() -> Self {
        Self::default()
    }

    /// Builds a project's routes from its stored settings, with `secret`
    /// giving each saved proxy's credentials from the keyring. Every proxy and
    /// rule is checked again; a setting that does not pass is refused whole,
    /// so a damaged row cannot quietly change the route.
    ///
    /// The one way to build routes outside this crate. The boundary check
    /// allows it only in the engine's upstream module, which reads the
    /// settings from the project database (ADR-0044).
    pub fn from_settings(
        settings: UpstreamSettings,
        mut secret: impl FnMut(&UpstreamProxy) -> UpstreamSecret,
    ) -> Result<Self, UpstreamInputError> {
        let proxies = settings
            .proxies
            .iter()
            .map(|saved| UpstreamRoute {
                id: saved.id,
                proxy: saved.proxy.clone(),
                secret: secret(saved),
            })
            .collect();
        Self::new(proxies, settings.rules)
    }

    pub(crate) fn new(
        proxies: Vec<UpstreamRoute>,
        rules: Vec<UpstreamRuleInput>,
    ) -> Result<Self, UpstreamInputError> {
        if proxies.len() > MAX_UPSTREAM_PROXIES {
            return Err(UpstreamInputError::TooManyProxies);
        }
        if rules.len() > MAX_UPSTREAM_RULES {
            return Err(UpstreamInputError::TooManyRules);
        }
        let mut checked = Vec::with_capacity(proxies.len());
        for route in proxies {
            let proxy = route.proxy.validated()?;
            checked.push(Arc::new(UpstreamRoute { proxy, ..route }));
        }
        let ids: Vec<i64> = checked.iter().map(|p| p.id).collect();
        let rules = rules
            .iter()
            .map(|rule| rule.validated(&ids))
            .collect::<Result<_, _>>()?;
        Ok(Self {
            proxies: checked,
            rules,
        })
    }

    /// The upstream the first matching rule that is on names, or `None` for
    /// a direct connection (a rule that says so, or no rule at all).
    #[must_use]
    pub fn pick(&self, host: &Host, port: u16) -> Option<Arc<UpstreamRoute>> {
        let host = match host {
            Host::Domain(name) => name.clone(),
            Host::Ip(ip) => ip.to_canonical().to_string(),
        };
        let rule = self
            .rules
            .iter()
            .find(|rule| rule.enabled && rule.matches(&host, port))?;
        let id = rule.upstream?;
        self.proxies.iter().find(|p| p.id == id).cloned()
    }
}

/// Why a connection through an upstream proxy failed. Messages carry no
/// credentials and no target path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpstreamFailure {
    /// The upstream's own name did not resolve.
    Resolve,
    /// The upstream resolves to an address that is never used.
    Address(&'static str),
    /// The upstream is one of Aegis's own listeners.
    OwnListener,
    /// A password would go unencrypted to an upstream on another machine.
    CleartextCredentials,
    /// The keyring could not give the stored credentials.
    CredentialsUnavailable(String),
    Unreachable,
    Tls(TlsFailure),
    NeedsCredentials,
    CredentialsRefused,
    /// The upstream refused to connect to this target.
    RefusedTarget,
    /// The upstream could not reach the target.
    TargetUnreachable,
    /// The target refused the upstream's connection (SOCKS5 reply 0x05).
    TargetRefusedConnection,
    /// The upstream does not support what Aegis asked for.
    Unsupported,
    /// A SOCKS5 upstream accepts neither of the ways Aegis offered to sign
    /// in (method 0xFF after a user name and password were offered).
    NoAcceptableMethod,
    /// Another status to CONNECT.
    Status(u16),
    /// Another SOCKS5 reply code, such as 0x01 (general failure).
    SocksReply(u8),
    /// The upstream closed the connection before the tunnel was open.
    Closed,
    /// The answer is not a proxy's.
    NotAProxy,
    /// Aegis could not resolve the target, and an upstream is never asked to.
    TargetNotResolved,
}

impl fmt::Display for UpstreamFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Resolve => f.write_str("its name could not be resolved"),
            Self::Address(class) => {
                write!(f, "it resolves to a {class} address, which is never used")
            }
            Self::OwnListener => f.write_str("it is one of Aegis's own listeners"),
            Self::CleartextCredentials => f.write_str(
                "it is not on this machine and its password would be sent unencrypted; \
                 use an HTTPS upstream, or tick \"send the password unencrypted\" for it",
            ),
            Self::CredentialsUnavailable(why) => write!(f, "its password could not be read: {why}"),
            Self::Unreachable => f.write_str("it could not be reached"),
            Self::Tls(failure) => write!(f, "TLS to it failed: {failure}"),
            Self::NeedsCredentials => f.write_str("it asks for a user name and password"),
            Self::CredentialsRefused => f.write_str("it refused the user name and password"),
            Self::RefusedTarget => f.write_str("it refused to connect to this target"),
            Self::TargetUnreachable => f.write_str("it could not reach the target"),
            Self::TargetRefusedConnection => {
                f.write_str("the target refused its connection (nothing is listening on that port)")
            }
            Self::Unsupported => f.write_str("it does not support the connection Aegis asked for"),
            Self::NoAcceptableMethod => {
                f.write_str("it accepts neither no password nor a user name and password")
            }
            Self::Status(status) => {
                write!(f, "it answered HTTP status {status} to the tunnel request")
            }
            Self::SocksReply(0x01) => {
                f.write_str("it reported a general failure (SOCKS reply 0x01)")
            }
            Self::SocksReply(code) => write!(f, "it reported failure code 0x{code:02x}"),
            Self::Closed => f.write_str("it closed the connection before the tunnel was open"),
            Self::NotAProxy => f.write_str("its answer is not a proxy's answer"),
            Self::TargetNotResolved => f.write_str(
                "Aegis could not resolve the target's name, and does not let an upstream \
                 proxy resolve names (ADR-0044); add the name to /etc/hosts or use its address",
            ),
        }
    }
}

impl UpstreamFailure {
    /// A stable identifier for logs and tests; never changes once shipped.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Resolve => "upstream.resolve",
            Self::Address(_) => "upstream.address",
            Self::OwnListener => "upstream.own_listener",
            Self::CleartextCredentials => "upstream.cleartext_credentials",
            Self::CredentialsUnavailable(_) => "upstream.credentials_unavailable",
            Self::Unreachable => "upstream.unreachable",
            Self::Tls(_) => "upstream.tls",
            Self::NeedsCredentials => "upstream.needs_credentials",
            Self::CredentialsRefused => "upstream.credentials_refused",
            Self::RefusedTarget => "upstream.refused_target",
            Self::TargetUnreachable => "upstream.target_unreachable",
            Self::TargetRefusedConnection => "upstream.target_refused_connection",
            Self::Unsupported => "upstream.unsupported",
            Self::NoAcceptableMethod => "upstream.no_acceptable_method",
            Self::Status(_) => "upstream.status",
            Self::SocksReply(_) => "upstream.socks_reply",
            Self::Closed => "upstream.closed",
            Self::NotAProxy => "upstream.not_a_proxy",
            Self::TargetNotResolved => "upstream.target_not_resolved",
        }
    }

    pub(crate) const fn error_code(&self) -> ErrorCode {
        match self {
            Self::Address(_) | Self::OwnListener | Self::CleartextCredentials => {
                ErrorCode::InvalidInput
            }
            Self::CredentialsUnavailable(_) | Self::NeedsCredentials | Self::CredentialsRefused => {
                ErrorCode::PermissionDenied
            }
            Self::Tls(_) => ErrorCode::Tls,
            _ => ErrorCode::Network,
        }
    }
}

/// Checks the upstream's resolved addresses, and that its credentials may be
/// sent to them. Every address must pass.
pub(crate) fn check(
    route: &UpstreamRoute,
    addresses: &[IpAddr],
    own_listeners: &[SocketAddr],
) -> Result<Vec<SocketAddr>, UpstreamFailure> {
    if addresses.is_empty() {
        return Err(UpstreamFailure::Resolve);
    }
    let port = route.proxy.port;
    let mut checked = Vec::with_capacity(addresses.len());
    let mut all_loopback = true;
    for ip in addresses {
        let ip = ip.to_canonical();
        let class = classify(ip);
        if class.never_allowed() || class == AddressClass::LinkLocal {
            return Err(UpstreamFailure::Address(class.describe()));
        }
        if own_listeners.iter().any(|own| {
            own.port() == port && (own.ip().to_canonical() == ip || own.ip().is_unspecified())
        }) {
            return Err(UpstreamFailure::OwnListener);
        }
        all_loopback &= class == AddressClass::Loopback;
        checked.push(SocketAddr::new(ip, port));
    }
    match &route.secret {
        UpstreamSecret::Unavailable(why) => {
            return Err(UpstreamFailure::CredentialsUnavailable(why.clone()));
        }
        UpstreamSecret::Present(_)
            if route.proxy.kind.sends_credentials_in_clear()
                && !all_loopback
                && !route.proxy.allow_cleartext_credentials =>
        {
            return Err(UpstreamFailure::CleartextCredentials);
        }
        _ => {}
    }
    Ok(checked)
}

/// What went wrong during a handshake: the upstream's answer, or the stream.
#[derive(Debug)]
pub(crate) enum HandshakeError {
    Upstream(UpstreamFailure),
    Io(std::io::Error),
}

impl From<std::io::Error> for HandshakeError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<UpstreamFailure> for HandshakeError {
    fn from(f: UpstreamFailure) -> Self {
        Self::Upstream(f)
    }
}

/// Opens a tunnel to `target` on a stream already connected to the upstream
/// (and, for an HTTPS upstream, already inside verified TLS).
pub(crate) async fn open_tunnel<S: AsyncRead + AsyncWrite + Unpin>(
    kind: UpstreamKind,
    stream: &mut S,
    target: SocketAddr,
    credentials: Option<&ProxyCredentials>,
) -> Result<(), HandshakeError> {
    match kind {
        UpstreamKind::Http | UpstreamKind::Https => http_connect(stream, target, credentials).await,
        UpstreamKind::Socks5 => socks5(stream, target, credentials).await,
    }
}

/// `CONNECT 203.0.113.7:443 HTTP/1.1`. Only a 2xx answer with nothing after
/// its headers opens the tunnel; anything else is refused.
async fn http_connect<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    target: SocketAddr,
    credentials: Option<&ProxyCredentials>,
) -> Result<(), HandshakeError> {
    let authority = target.to_string();
    let mut request = Zeroizing::new(format!(
        "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n"
    ));
    if let Some(c) = credentials {
        let pair = Zeroizing::new(format!("{}:{}", c.user.as_str(), c.password.as_str()));
        let encoded = base64(pair.as_bytes());
        request.push_str("Proxy-Authorization: Basic ");
        request.push_str(&encoded);
        request.push_str("\r\n");
    }
    request.push_str("\r\n");
    stream.write_all(request.as_bytes()).await?;
    stream.flush().await?;

    let mut reply = Vec::with_capacity(256);
    let mut chunk = [0_u8; 1024];
    let end = loop {
        if let Some(at) = find(&reply, b"\r\n\r\n") {
            break at + 4;
        }
        if reply.len() >= MAX_CONNECT_REPLY {
            return Err(UpstreamFailure::NotAProxy.into());
        }
        let room = (MAX_CONNECT_REPLY - reply.len()).min(chunk.len());
        let read = stream.read(&mut chunk[..room]).await?;
        if read == 0 {
            return Err(UpstreamFailure::Closed.into());
        }
        reply.extend_from_slice(&chunk[..read]);
    };
    let status = status_of(&reply).ok_or(UpstreamFailure::NotAProxy)?;
    match status {
        200..=299 => {
            // Nothing may follow a successful answer before the target
            // speaks: bytes here would be taken as the target's.
            if reply.len() > end {
                return Err(UpstreamFailure::NotAProxy.into());
            }
            Ok(())
        }
        407 if credentials.is_some() => Err(UpstreamFailure::CredentialsRefused.into()),
        407 => Err(UpstreamFailure::NeedsCredentials.into()),
        403 | 405 => Err(UpstreamFailure::RefusedTarget.into()),
        502..=504 => Err(UpstreamFailure::TargetUnreachable.into()),
        other => Err(UpstreamFailure::Status(other).into()),
    }
}

/// The status code of `HTTP/1.x NNN ...`.
fn status_of(reply: &[u8]) -> Option<u16> {
    let line_end = find(reply, b"\r\n")?;
    let line = std::str::from_utf8(&reply[..line_end]).ok()?;
    let mut parts = line.splitn(3, ' ');
    let version = parts.next()?;
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return None;
    }
    let code = parts.next()?;
    if code.len() != 3 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    code.parse().ok().filter(|c| (100..600).contains(c))
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// RFC 1928 CONNECT to an IP address, with RFC 1929 user name and password
/// when credentials are stored. Every read is of an exact length, so nothing
/// of the target's is consumed.
async fn socks5<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    target: SocketAddr,
    credentials: Option<&ProxyCredentials>,
) -> Result<(), HandshakeError> {
    let greeting: &[u8] = if credentials.is_some() {
        &[5, 2, 0x00, 0x02]
    } else {
        &[5, 1, 0x00]
    };
    stream.write_all(greeting).await?;
    stream.flush().await?;
    let mut choice = [0_u8; 2];
    read_exact(stream, &mut choice).await?;
    if choice[0] != 5 {
        return Err(UpstreamFailure::NotAProxy.into());
    }
    match (choice[1], credentials) {
        (0x00, _) => {}
        (0x02, Some(c)) => {
            let user = c.user.as_bytes();
            let password = c.password.as_bytes();
            let (Ok(user_len), Ok(password_len)) =
                (u8::try_from(user.len()), u8::try_from(password.len()))
            else {
                return Err(UpstreamFailure::CredentialsRefused.into());
            };
            let mut message = Zeroizing::new(Vec::with_capacity(3 + user.len() + password.len()));
            message.push(1);
            message.push(user_len);
            message.extend_from_slice(user);
            message.push(password_len);
            message.extend_from_slice(password);
            stream.write_all(&message).await?;
            stream.flush().await?;
            let mut status = [0_u8; 2];
            read_exact(stream, &mut status).await?;
            if status[0] != 1 {
                return Err(UpstreamFailure::NotAProxy.into());
            }
            if status[1] != 0 {
                return Err(UpstreamFailure::CredentialsRefused.into());
            }
        }
        (0xFF, None) => return Err(UpstreamFailure::NeedsCredentials.into()),
        (0xFF, Some(_)) => return Err(UpstreamFailure::NoAcceptableMethod.into()),
        // A user name and password, though Aegis offered none to send: it
        // wants them.
        (0x02, None) => return Err(UpstreamFailure::NeedsCredentials.into()),
        // A method Aegis did not offer.
        _ => return Err(UpstreamFailure::NotAProxy.into()),
    }

    let mut request = vec![5, 1, 0];
    match target.ip() {
        IpAddr::V4(v4) => {
            request.push(1);
            request.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            request.push(4);
            request.extend_from_slice(&v6.octets());
        }
    }
    request.extend_from_slice(&target.port().to_be_bytes());
    stream.write_all(&request).await?;
    stream.flush().await?;

    let mut head = [0_u8; 4];
    read_exact(stream, &mut head).await?;
    if head[0] != 5 || head[2] != 0 {
        return Err(UpstreamFailure::NotAProxy.into());
    }
    let bound = match head[3] {
        1 => 4,
        4 => 16,
        3 => {
            let mut len = [0_u8; 1];
            read_exact(stream, &mut len).await?;
            usize::from(len[0])
        }
        _ => return Err(UpstreamFailure::NotAProxy.into()),
    };
    // The bound address and port: read so the stream starts at the target's
    // first byte, and otherwise unused.
    let mut rest = vec![0_u8; bound + 2];
    read_exact(stream, &mut rest).await?;
    match head[1] {
        0x00 => Ok(()),
        0x02 => Err(UpstreamFailure::RefusedTarget.into()),
        0x03 | 0x04 | 0x06 => Err(UpstreamFailure::TargetUnreachable.into()),
        0x05 => Err(UpstreamFailure::TargetRefusedConnection.into()),
        0x07 | 0x08 => Err(UpstreamFailure::Unsupported.into()),
        code => Err(UpstreamFailure::SocksReply(code).into()),
    }
}

/// `read_exact` with end of stream reported as the upstream closing.
async fn read_exact<S: AsyncRead + Unpin>(
    stream: &mut S,
    buf: &mut [u8],
) -> Result<(), HandshakeError> {
    match stream.read_exact(buf).await {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
            Err(UpstreamFailure::Closed.into())
        }
        Err(e) => Err(e.into()),
    }
}

/// Standard base64 with padding, for HTTP Basic. Small enough not to need a
/// dependency.
fn base64(input: &[u8]) -> Zeroizing<String> {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Zeroizing::new(String::with_capacity(input.len().div_ceil(3) * 4));
    for chunk in input.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        let sextet = |shift: u32| char::from(ALPHABET[((n >> shift) & 0x3F) as usize]);
        out.push(sextet(18));
        out.push(sextet(12));
        out.push(if chunk.len() > 1 { sextet(6) } else { '=' });
        out.push(if chunk.len() > 2 { sextet(0) } else { '=' });
    }
    out
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use aegis_model::{UpstreamHostMatch, UpstreamProxyInput};
    use tokio::io::duplex;

    use super::*;

    fn route(kind: UpstreamKind, secret: UpstreamSecret, cleartext: bool) -> UpstreamRoute {
        UpstreamRoute {
            id: 1,
            proxy: UpstreamProxyInput {
                name: "corp".to_owned(),
                kind,
                host: "proxy.test".to_owned(),
                port: 3128,
                allow_cleartext_credentials: cleartext,
            },
            secret,
        }
    }

    fn creds() -> UpstreamSecret {
        UpstreamSecret::Present(ProxyCredentials::new("alice".into(), "s3cret".into()))
    }

    #[test]
    fn base64_matches_rfc_4648() {
        for (input, out) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64(input.as_bytes()).as_str(), out);
        }
    }

    #[test]
    fn the_first_matching_rule_decides_and_no_match_is_direct() {
        let rules = vec![
            UpstreamRuleInput {
                host_match: UpstreamHostMatch::Exact,
                host: "direct.example.com".into(),
                port: None,
                upstream: None,
                enabled: true,
            },
            UpstreamRuleInput {
                host_match: UpstreamHostMatch::Domain,
                host: "example.com".into(),
                port: Some(443),
                upstream: Some(1),
                enabled: true,
            },
        ];
        let routes = Routes::new(
            vec![route(UpstreamKind::Http, UpstreamSecret::None, false)],
            rules,
        )
        .unwrap();
        let host = |h: &str| Host::Domain(h.to_owned());
        assert!(routes.pick(&host("direct.example.com"), 443).is_none());
        assert_eq!(routes.pick(&host("a.example.com"), 443).unwrap().id, 1);
        assert!(routes.pick(&host("a.example.com"), 80).is_none());
        assert!(routes.pick(&host("other.test"), 443).is_none());
        assert!(Routes::direct().pick(&host("a.example.com"), 443).is_none());
    }

    #[test]
    fn a_rule_that_is_off_is_skipped_as_if_it_were_not_there() {
        let any = |upstream, enabled| UpstreamRuleInput {
            host_match: UpstreamHostMatch::Any,
            host: String::new(),
            port: None,
            upstream,
            enabled,
        };
        let host = Host::Domain("a.example.com".to_owned());
        let proxies = || vec![route(UpstreamKind::Http, UpstreamSecret::None, false)];
        // Off, and nothing after it: direct.
        let routes = Routes::new(proxies(), vec![any(Some(1), false)]).unwrap();
        assert!(routes.pick(&host, 443).is_none());
        // Off, then a direct rule on: the direct rule decides.
        let routes = Routes::new(proxies(), vec![any(Some(1), false), any(None, true)]).unwrap();
        assert!(routes.pick(&host, 443).is_none());
        // A direct rule off does not stop a later rule from choosing the upstream.
        let routes = Routes::new(proxies(), vec![any(None, false), any(Some(1), true)]).unwrap();
        assert_eq!(routes.pick(&host, 443).unwrap().id, 1);
    }

    #[test]
    fn a_rule_naming_a_missing_proxy_refuses_the_whole_route() {
        let rules = vec![UpstreamRuleInput {
            host_match: UpstreamHostMatch::Any,
            host: String::new(),
            port: None,
            upstream: Some(9),
            enabled: true,
        }];
        assert!(Routes::new(Vec::new(), rules).is_err());
    }

    #[test]
    fn unusable_upstream_addresses_are_refused() {
        let r = route(UpstreamKind::Socks5, UpstreamSecret::None, false);
        let own = ["127.0.0.1:3128".parse().unwrap()];
        for (ip, expected) in [
            ("0.0.0.0", "upstream.address"),
            ("224.0.0.1", "upstream.address"),
            ("169.254.1.1", "upstream.address"),
            ("127.0.0.1", "upstream.own_listener"),
            ("::ffff:127.0.0.1", "upstream.own_listener"),
        ] {
            let error = check(&r, &[ip.parse().unwrap()], &own).unwrap_err();
            assert_eq!(error.code(), expected, "{ip}");
        }
        let any = ["0.0.0.0:3128".parse().unwrap()];
        assert_eq!(
            check(&r, &["10.0.0.5".parse().unwrap()], &any).unwrap_err(),
            UpstreamFailure::OwnListener
        );
        assert!(check(&r, &["10.0.0.5".parse().unwrap()], &own).is_ok());
        assert!(check(&r, &["127.0.0.2".parse().unwrap()], &own).is_ok());
        // One bad answer refuses the name.
        let mixed = ["10.0.0.5".parse().unwrap(), "0.0.0.0".parse().unwrap()];
        assert!(check(&r, &mixed, &own).is_err());
    }

    #[test]
    fn clear_text_passwords_go_only_to_loopback_unless_ticked() {
        let lan: IpAddr = "10.0.0.5".parse().unwrap();
        let local: IpAddr = "127.0.0.1".parse().unwrap();
        for kind in [UpstreamKind::Http, UpstreamKind::Socks5] {
            let plain = route(kind, creds(), false);
            assert_eq!(
                check(&plain, &[lan], &[]).unwrap_err(),
                UpstreamFailure::CleartextCredentials
            );
            assert!(check(&plain, &[local], &[]).is_ok());
            // Loopback and another machine: refused.
            assert!(check(&plain, &[local, lan], &[]).is_err());
            assert!(check(&route(kind, creds(), true), &[lan], &[]).is_ok());
            assert!(check(&route(kind, UpstreamSecret::None, false), &[lan], &[]).is_ok());
        }
        assert!(check(&route(UpstreamKind::Https, creds(), false), &[lan], &[]).is_ok());
        let lost = route(
            UpstreamKind::Https,
            UpstreamSecret::Unavailable("locked".into()),
            false,
        );
        assert_eq!(
            check(&lost, &[local], &[]).unwrap_err().code(),
            "upstream.credentials_unavailable"
        );
    }

    /// Runs a handshake against a scripted upstream; returns what Aegis sent.
    async fn scripted(
        kind: UpstreamKind,
        target: &str,
        credentials: Option<ProxyCredentials>,
        answer: &'static [u8],
    ) -> (Result<(), HandshakeError>, Vec<u8>) {
        let (mut ours, mut theirs) = duplex(16 * 1024);
        let upstream = tokio::spawn(async move {
            let mut seen = vec![0_u8; 4096];
            let mut got = Vec::new();
            // Wait for Aegis to speak first, then answer everything at once.
            let n = theirs.read(&mut seen).await.unwrap();
            got.extend_from_slice(&seen[..n]);
            theirs.write_all(answer).await.unwrap();
            loop {
                match tokio::time::timeout(
                    std::time::Duration::from_millis(50),
                    theirs.read(&mut seen),
                )
                .await
                {
                    Ok(Ok(n)) if n > 0 => got.extend_from_slice(&seen[..n]),
                    _ => break,
                }
            }
            got
        });
        let result = open_tunnel(
            kind,
            &mut ours,
            target.parse().unwrap(),
            credentials.as_ref(),
        )
        .await;
        drop(ours);
        (result, upstream.await.unwrap())
    }

    fn failure(result: Result<(), HandshakeError>) -> UpstreamFailure {
        match result {
            Err(HandshakeError::Upstream(f)) => f,
            other => panic!("expected an upstream failure, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn connect_names_the_checked_address_never_a_host_name() {
        let (ok, sent) = scripted(
            UpstreamKind::Http,
            "[2001:db8::7]:443",
            None,
            b"HTTP/1.1 200 Connection established\r\n\r\n",
        )
        .await;
        assert!(ok.is_ok());
        assert_eq!(
            String::from_utf8(sent).unwrap(),
            "CONNECT [2001:db8::7]:443 HTTP/1.1\r\nHost: [2001:db8::7]:443\r\n\r\n"
        );
        let (_, sent) = scripted(
            UpstreamKind::Http,
            "203.0.113.7:80",
            Some(ProxyCredentials::new("alice".into(), "s3cret".into())),
            b"HTTP/1.0 200 OK\r\n\r\n",
        )
        .await;
        let text = String::from_utf8(sent).unwrap();
        assert!(text.starts_with("CONNECT 203.0.113.7:80 HTTP/1.1\r\n"));
        assert!(text.contains("\r\nProxy-Authorization: Basic YWxpY2U6czNjcmV0\r\n"));
    }

    #[tokio::test]
    async fn connect_answers_become_typed_failures() {
        for (answer, creds, expected) in [
            (
                &b"HTTP/1.1 407 Auth\r\n\r\n"[..],
                false,
                UpstreamFailure::NeedsCredentials,
            ),
            (
                b"HTTP/1.1 407 Auth\r\n\r\n",
                true,
                UpstreamFailure::CredentialsRefused,
            ),
            (
                b"HTTP/1.1 403 No\r\n\r\n",
                false,
                UpstreamFailure::RefusedTarget,
            ),
            (
                b"HTTP/1.1 502 Bad\r\n\r\n",
                false,
                UpstreamFailure::TargetUnreachable,
            ),
            (
                b"HTTP/1.1 418 Tea\r\n\r\n",
                false,
                UpstreamFailure::Status(418),
            ),
            (
                b"SSH-2.0-OpenSSH\r\n\r\n",
                false,
                UpstreamFailure::NotAProxy,
            ),
            // Bytes after the answer would be read as the target's.
            (
                b"HTTP/1.1 200 OK\r\n\r\nHTTP/1.1 200 OK\r\n",
                false,
                UpstreamFailure::NotAProxy,
            ),
            (b"HTTP/1.1 200 OK\r\n", false, UpstreamFailure::Closed),
        ] {
            let credentials = creds.then(|| ProxyCredentials::new("a".into(), "b".into()));
            let (result, _) =
                scripted(UpstreamKind::Http, "10.0.0.1:443", credentials, answer).await;
            assert_eq!(
                failure(result),
                expected,
                "{}",
                String::from_utf8_lossy(answer)
            );
        }
    }

    #[tokio::test]
    async fn an_endless_connect_answer_is_cut_off() {
        let (mut ours, mut theirs) = duplex(64 * 1024);
        tokio::spawn(async move {
            let mut buf = [0_u8; 256];
            let _ = theirs.read(&mut buf).await;
            let _ = theirs.write_all(b"HTTP/1.1 200 OK\r\n").await;
            let line = b"X-Filler: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n";
            while theirs.write_all(line).await.is_ok() {}
        });
        let result = open_tunnel(
            UpstreamKind::Http,
            &mut ours,
            "10.0.0.1:443".parse().unwrap(),
            None,
        )
        .await;
        assert_eq!(failure(result), UpstreamFailure::NotAProxy);
    }

    #[tokio::test]
    async fn socks5_sends_the_checked_address_and_reads_exact_lengths() {
        // Method 0, then success with an IPv4 bound address.
        let (ok, sent) = scripted(
            UpstreamKind::Socks5,
            "203.0.113.7:8443",
            None,
            &[5, 0, 5, 0, 0, 1, 10, 0, 0, 1, 0x1F, 0x90],
        )
        .await;
        assert!(ok.is_ok(), "{ok:?}");
        assert_eq!(sent, [5, 1, 0, 5, 1, 0, 1, 203, 0, 113, 7, 0x20, 0xFB]);
    }

    #[tokio::test]
    async fn socks5_authenticates_when_asked() {
        let (ok, sent) = scripted(
            UpstreamKind::Socks5,
            "10.0.0.1:80",
            Some(ProxyCredentials::new("al".into(), "pw".into())),
            &[5, 2, 1, 0, 5, 0, 0, 1, 0, 0, 0, 0, 0, 0],
        )
        .await;
        assert!(ok.is_ok(), "{ok:?}");
        assert_eq!(
            sent,
            [
                5, 2, 0, 2, 1, 2, b'a', b'l', 2, b'p', b'w', 5, 1, 0, 1, 10, 0, 0, 1, 0, 80
            ]
        );
    }

    #[tokio::test]
    async fn socks5_refusals_become_typed_failures() {
        let c = || Some(ProxyCredentials::new("a".into(), "b".into()));
        let reply = |code: u8| -> &'static [u8] {
            match code {
                1 => &[5, 0, 5, 1, 0, 1, 0, 0, 0, 0, 0, 0],
                2 => &[5, 0, 5, 2, 0, 1, 0, 0, 0, 0, 0, 0],
                4 => &[5, 0, 5, 4, 0, 1, 0, 0, 0, 0, 0, 0],
                5 => &[5, 0, 5, 5, 0, 1, 0, 0, 0, 0, 0, 0],
                7 => &[5, 0, 5, 7, 0, 1, 0, 0, 0, 0, 0, 0],
                _ => &[5, 0, 5, 9, 0, 1, 0, 0, 0, 0, 0, 0],
            }
        };
        for (answer, credentials, expected) in [
            (&[5_u8, 0xFF][..], None, UpstreamFailure::NeedsCredentials),
            (&[5, 0xFF], c(), UpstreamFailure::NoAcceptableMethod),
            (&[5, 2, 1, 1], c(), UpstreamFailure::CredentialsRefused),
            (reply(2), None, UpstreamFailure::RefusedTarget),
            (reply(4), None, UpstreamFailure::TargetUnreachable),
            (reply(5), None, UpstreamFailure::TargetRefusedConnection),
            (reply(7), None, UpstreamFailure::Unsupported),
            (reply(1), None, UpstreamFailure::SocksReply(1)),
            (reply(9), None, UpstreamFailure::SocksReply(9)),
            (&[4, 0], None, UpstreamFailure::NotAProxy),
            // A user name and password when none was offered: it wants them.
            (&[5, 2], None, UpstreamFailure::NeedsCredentials),
            // A method that was not offered at all.
            (&[5, 1], None, UpstreamFailure::NotAProxy),
            (&[5, 0, 5, 0, 0, 9], None, UpstreamFailure::NotAProxy),
            (&[5], None, UpstreamFailure::Closed),
        ] {
            let (result, _) =
                scripted(UpstreamKind::Socks5, "10.0.0.1:443", credentials, answer).await;
            assert_eq!(failure(result), expected, "{answer:?}");
        }
    }

    #[test]
    fn every_failure_reads_as_a_sentence() {
        assert_eq!(
            UpstreamFailure::SocksReply(1).to_string(),
            "it reported a general failure (SOCKS reply 0x01)"
        );
        assert_eq!(
            UpstreamFailure::SocksReply(0x0a).to_string(),
            "it reported failure code 0x0a"
        );
        assert_eq!(
            UpstreamFailure::Status(418).to_string(),
            "it answered HTTP status 418 to the tunnel request"
        );
    }
}
