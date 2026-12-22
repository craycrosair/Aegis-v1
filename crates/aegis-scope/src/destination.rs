// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! Strict parsing of destinations.
//!
//! Deliberately narrower than browsers: input that two parsers could read
//! differently is refused rather than repaired. The network layer builds the
//! connection and the request from these fields only, never from the string.

use std::{
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

use aegis_model::Scheme;
use idna::uts46::{AsciiDenyList, DnsLength, Hyphens, Uts46};

const MAX_URL_BYTES: usize = 8 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ParseError {
    #[error("the URL is longer than 8 KiB")]
    TooLong,
    #[error("the URL contains a space, control character or backslash")]
    ForbiddenCharacter,
    #[error("only http:// and https:// URLs are supported")]
    Scheme,
    #[error("user names and passwords in URLs are not accepted")]
    Userinfo,
    #[error("the host is missing or malformed")]
    Host,
    #[error("write IPv4 addresses as four plain decimal numbers")]
    AmbiguousAddress,
    #[error("write IPv4-mapped IPv6 addresses as IPv4")]
    MappedAddress,
    #[error("the port must be a number from 1 to 65535")]
    Port,
    #[error("percent-encode non-ASCII characters in the path and query")]
    NonAscii,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Host {
    /// Lowercase ASCII (punycode for international names), no trailing dot.
    Domain(String),
    Ip(IpAddr),
}

impl fmt::Display for Host {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Domain(name) => f.write_str(name),
            Self::Ip(IpAddr::V4(ip)) => ip.fmt(f),
            Self::Ip(IpAddr::V6(ip)) => write!(f, "[{ip}]"),
        }
    }
}

/// A parsed `http` or `https` URL.
#[derive(Clone, PartialEq, Eq)]
pub struct Destination {
    scheme: Scheme,
    host: Host,
    port: u16,
    path: String,
    query: Option<String>,
}

/// Shows the origin only: paths and queries can carry tokens.
impl fmt::Debug for Destination {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Destination({})", self.origin())
    }
}

fn check_characters(input: &str) -> Result<(), ParseError> {
    if input.len() > MAX_URL_BYTES {
        return Err(ParseError::TooLong);
    }
    if input
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || c == '\\')
    {
        return Err(ParseError::ForbiddenCharacter);
    }
    Ok(())
}

/// Parses a host without brackets or port: a name or an IPv4 address.
fn parse_name_or_ipv4(raw: &str) -> Result<Host, ParseError> {
    // '%' would be a second layer of encoding; brackets and delimiters have no
    // place in a name.
    if raw.contains(['%', '@', ':', '/', '?', '#', '[', ']', '*']) {
        return Err(ParseError::Host);
    }
    let mapped = Uts46::new()
        .to_ascii(
            raw.as_bytes(),
            AsciiDenyList::URL,
            Hyphens::Allow,
            DnsLength::Ignore,
        )
        .map_err(|_| ParseError::Host)?;
    let name = mapped.strip_suffix('.').unwrap_or(&mapped);
    let last = name.rsplit('.').next().unwrap_or_default();
    // The same test browsers use to decide that a host is an IPv4 address.
    let numeric = !last.is_empty()
        && (last.bytes().all(|b| b.is_ascii_digit())
            || last.starts_with("0x") && last[2..].bytes().all(|b| b.is_ascii_hexdigit()));
    if numeric {
        // `Ipv4Addr` rejects octal, hex and shortened forms; requiring the
        // input to be the canonical text also rejects look-alike digits.
        let ip: Ipv4Addr = name.parse().map_err(|_| ParseError::AmbiguousAddress)?;
        if ip.to_string() != raw {
            return Err(ParseError::AmbiguousAddress);
        }
        return Ok(Host::Ip(ip.into()));
    }
    let valid = !name.is_empty()
        && name.len() <= 253
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        });
    if !valid {
        return Err(ParseError::Host);
    }
    Ok(Host::Domain(name.to_owned()))
}

fn parse_ipv6(raw: &str) -> Result<Host, ParseError> {
    let ip: Ipv6Addr = raw.parse().map_err(|_| ParseError::Host)?;
    if ip.to_ipv4_mapped().is_some() {
        return Err(ParseError::MappedAddress);
    }
    Ok(Host::Ip(ip.into()))
}

/// A host as written in a scope rule: a name, IPv4, or IPv6 with or without
/// brackets. No port.
pub(crate) fn parse_rule_host(raw: &str) -> Result<Host, ParseError> {
    check_characters(raw)?;
    if let Some(inner) = raw.strip_prefix('[').and_then(|r| r.strip_suffix(']')) {
        return parse_ipv6(inner);
    }
    if raw.matches(':').count() > 1 {
        return parse_ipv6(raw);
    }
    parse_name_or_ipv4(raw)
}

fn parse_port(raw: &str) -> Result<u16, ParseError> {
    if raw.starts_with('0') || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ParseError::Port);
    }
    raw.parse().map_err(|_| ParseError::Port)
}

fn parse_authority(authority: &str, scheme: Scheme) -> Result<(Host, u16), ParseError> {
    if authority.contains('@') {
        return Err(ParseError::Userinfo);
    }
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        let (inner, after) = rest.split_once(']').ok_or(ParseError::Host)?;
        let port = match after {
            "" => None,
            _ => Some(after.strip_prefix(':').ok_or(ParseError::Host)?),
        };
        (parse_ipv6(inner)?, port)
    } else {
        let (host, port) = match authority.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        };
        (parse_name_or_ipv4(host)?, port)
    };
    let port = match port {
        Some(raw) => parse_port(raw)?,
        None => scheme.default_port(),
    };
    Ok((host, port))
}

/// Splits `path?query#fragment`. The fragment is never sent, so it is dropped.
fn split_target(target: &str) -> Result<(String, Option<String>), ParseError> {
    let target = target.split('#').next().unwrap_or_default();
    if !target.is_ascii() {
        return Err(ParseError::NonAscii);
    }
    let (path, query) = match target.split_once('?') {
        Some((path, query)) => (path, Some(query.to_owned())),
        None => (target, None),
    };
    let path = if path.is_empty() { "/" } else { path };
    Ok((path.to_owned(), query))
}

/// RFC 3986 §5.2.4, for merging relative redirect targets.
fn remove_dot_segments(path: &str) -> String {
    let mut out: Vec<&str> = Vec::new();
    let mut trailing = false;
    for segment in path.split('/').skip(1) {
        trailing = matches!(segment, "." | "..");
        match segment {
            "." => {}
            ".." => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    let mut result = format!("/{}", out.join("/"));
    if trailing && !result.ends_with('/') {
        result.push('/');
    }
    result
}

impl Destination {
    /// Parses an absolute URL.
    pub fn parse(input: &str) -> Result<Self, ParseError> {
        check_characters(input)?;
        let (scheme, rest) = input.split_once("://").ok_or(ParseError::Scheme)?;
        let scheme = if scheme.eq_ignore_ascii_case("http") {
            Scheme::Http
        } else if scheme.eq_ignore_ascii_case("https") {
            Scheme::Https
        } else {
            return Err(ParseError::Scheme);
        };
        let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let (authority, target) = rest.split_at(end);
        let (host, port) = parse_authority(authority, scheme)?;
        let (path, query) = split_target(target)?;
        let destination = Self {
            scheme,
            host,
            port,
            path,
            query,
        };
        // Punycode can make the canonical form longer than what was typed.
        if destination.url().len() > MAX_URL_BYTES {
            return Err(ParseError::TooLong);
        }
        Ok(destination)
    }

    /// This origin with the path and query of `target`, a request target that
    /// is sent byte for byte as written. A proxy's or Repeater's request may
    /// hold what a URL may not: a backslash, raw UTF-8, or more than 8 KiB.
    /// The scope is asked about a copy with such bytes percent-encoded, in
    /// which a backslash or a control character is no canonical path, so a
    /// rule limited to a path treats it as it treats any path two servers
    /// could read differently: never included, always excluded. The copy is
    /// for deciding only; send the target itself.
    #[must_use]
    pub fn with_target(&self, target: &[u8]) -> Self {
        let written = |bytes: &[u8]| {
            let mut out = String::with_capacity(bytes.len());
            for &b in bytes {
                if b.is_ascii_graphic() && b != b'\\' && b != b'#' {
                    out.push(char::from(b));
                } else {
                    out.push_str(&format!("%{b:02X}"));
                }
            }
            out
        };
        let (path, query) = match target.iter().position(|&b| b == b'?') {
            Some(at) => (&target[..at], Some(written(&target[at + 1..]))),
            None => (target, None),
        };
        Self {
            path: match path {
                [b'/', ..] => written(path),
                // These name the server, not a path.
                b"" | b"*" => "/".to_owned(),
                // Some servers take `logout` for `/logout`.
                _ => format!("/{}", written(path)),
            },
            query,
            ..self.clone()
        }
    }

    /// Resolves a `Location` header against this URL. The result carries no
    /// authorisation: it must be checked like any other destination.
    pub fn join(&self, location: &str) -> Result<Self, ParseError> {
        check_characters(location)?;
        let first = location.find(['/', '?', '#']).unwrap_or(location.len());
        if location[..first].contains(':') {
            // Has a scheme, so it must be a complete http(s) URL.
            return Self::parse(location);
        }
        if location.starts_with("//") {
            return Self::parse(&format!("{}:{location}", self.scheme.as_str()));
        }
        let mut next = self.clone();
        let reference = location.split('#').next().unwrap_or_default();
        if reference.is_empty() {
            return Ok(next);
        }
        let (path, query) = if let Some(query) = reference.strip_prefix('?') {
            split_target(&format!("{}?{query}", self.path))?
        } else if reference.starts_with('/') {
            split_target(reference)?
        } else {
            let base = &self.path[..=self.path.rfind('/').unwrap_or(0)];
            let (path, query) = split_target(&format!("{base}{reference}"))?;
            (remove_dot_segments(&path), query)
        };
        next.path = path;
        next.query = query;
        if next.url().len() > MAX_URL_BYTES {
            return Err(ParseError::TooLong);
        }
        Ok(next)
    }

    #[must_use]
    pub fn scheme(&self) -> Scheme {
        self.scheme
    }

    #[must_use]
    pub fn host(&self) -> &Host {
        &self.host
    }

    #[must_use]
    pub fn port(&self) -> u16 {
        self.port
    }

    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Value for the `Host` header.
    #[must_use]
    pub fn authority(&self) -> String {
        if self.port == self.scheme.default_port() {
            self.host.to_string()
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    /// `scheme://host[:port]`, safe to log.
    #[must_use]
    pub fn origin(&self) -> String {
        format!("{}://{}", self.scheme.as_str(), self.authority())
    }

    /// The origin-form request target.
    #[must_use]
    pub fn request_target(&self) -> String {
        match &self.query {
            Some(query) => format!("{}?{query}", self.path),
            None => self.path.clone(),
        }
    }

    /// The URL as Aegis understands it.
    #[must_use]
    pub fn url(&self) -> String {
        format!("{}{}", self.origin(), self.request_target())
    }
}
