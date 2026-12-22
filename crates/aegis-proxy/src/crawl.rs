// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! The crawl engine: it reads an HTML response and finds the in-scope links to
//! follow next. It does no I/O; the caller fetches each link through the scope
//! gate and records it. Link discovery and relative-URL resolution live here
//! so they can be tested on their own.
//!
//! Resolution is deliberately narrow. It follows `href`, `src` and `action`
//! targets, resolves them against the page they came from, and keeps only
//! those on the same scheme, host and port as the page. Anything the parser is
//! unsure of is dropped rather than guessed, and the scope gate checks every
//! destination again before it is fetched, so a slip here can only skip a link
//! or have one refused, never send a request out of scope.

use aegis_model::Scheme;

/// One address the crawler may fetch, already split into its parts.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Link {
    pub scheme: Scheme,
    pub host: String,
    pub port: u16,
    /// The path with its query, beginning with `/`.
    pub path: String,
}

impl Link {
    /// A stable key for the visited set: scheme, host (lowercased), port, path.
    #[must_use]
    pub fn key(&self) -> String {
        format!(
            "{}://{}:{}{}",
            self.scheme.as_str(),
            self.host.to_ascii_lowercase(),
            self.port,
            self.path
        )
    }

    /// Whether `other` is on the same scheme, host and port as this link, so
    /// the crawl stays on one origin.
    #[must_use]
    pub fn same_origin(&self, other: &Link) -> bool {
        self.scheme == other.scheme
            && self.port == other.port
            && self.host.eq_ignore_ascii_case(&other.host)
    }
}

/// The attributes whose values are links worth following.
const LINK_ATTRS: &[&str] = &["href", "src", "action"];

/// Finds the links in an HTML page and resolves each against `base`, keeping
/// only those on the same origin. The result is deduplicated and bounded.
#[must_use]
pub fn extract_links(base: &Link, html: &[u8], max: usize) -> Vec<Link> {
    let text = String::from_utf8_lossy(html);
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for raw in attribute_values(&text) {
        if out.len() >= max {
            break;
        }
        let Some(link) = resolve(base, &raw) else {
            continue;
        };
        if !base.same_origin(&link) {
            continue;
        }
        if seen.insert(link.key()) {
            out.push(link);
        }
    }
    out
}

/// Pulls the raw values of every `href`, `src` and `action` attribute out of a
/// scrap of HTML, lower-casing nothing and decoding only HTML entities that
/// matter for a URL.
fn attribute_values(html: &str) -> Vec<String> {
    let lower = html.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let orig = html.as_bytes();
    let mut values = Vec::new();
    for attr in LINK_ATTRS {
        let needle = attr.as_bytes();
        let mut from = 0;
        while let Some(rel) = find(&bytes[from..], needle) {
            let at = from + rel;
            from = at + needle.len();
            // The attribute name must stand alone (preceded by a space or tag
            // edge) and be followed by '='.
            let before_ok = at == 0
                || matches!(
                    bytes[at - 1],
                    b' ' | b'\t' | b'\n' | b'\r' | b'"' | b'\'' | b'<'
                );
            if !before_ok {
                continue;
            }
            let mut i = at + needle.len();
            while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b'\n' | b'\r') {
                i += 1;
            }
            if i >= bytes.len() || bytes[i] != b'=' {
                continue;
            }
            i += 1;
            while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b'\n' | b'\r') {
                i += 1;
            }
            if i >= bytes.len() {
                continue;
            }
            let value = match bytes[i] {
                b'"' | b'\'' => {
                    let quote = bytes[i];
                    let start = i + 1;
                    let mut j = start;
                    while j < bytes.len() && bytes[j] != quote {
                        j += 1;
                    }
                    &orig[start..j.min(orig.len())]
                }
                _ => {
                    let start = i;
                    let mut j = start;
                    while j < bytes.len()
                        && !matches!(bytes[j], b' ' | b'\t' | b'\n' | b'\r' | b'>')
                    {
                        j += 1;
                    }
                    &orig[start..j.min(orig.len())]
                }
            };
            let decoded = decode_entities(&String::from_utf8_lossy(value));
            let trimmed = decoded.trim();
            if !trimmed.is_empty() {
                values.push(trimmed.to_string());
            }
        }
    }
    values
}

/// Decodes the few HTML entities a URL commonly carries.
fn decode_entities(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&#38;", "&")
        .replace("&#x26;", "&")
}

/// Resolves one raw link value against the page it was found on. Returns
/// `None` for anything that is not an http(s) resource to fetch.
#[must_use]
pub fn resolve(base: &Link, raw: &str) -> Option<Link> {
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }
    // Drop in-page fragments and non-fetch schemes outright.
    if raw.starts_with('#') {
        return None;
    }
    let lower = raw.to_ascii_lowercase();
    for skip in [
        "javascript:",
        "mailto:",
        "tel:",
        "data:",
        "blob:",
        "about:",
        "ftp:",
        "sms:",
        "file:",
    ] {
        if lower.starts_with(skip) {
            return None;
        }
    }
    // Strip any fragment; it never changes which resource is fetched.
    let raw = raw.split('#').next().unwrap_or(raw);
    // As a browser reads a URL: tabs and line breaks are dropped, and what
    // may not stand in a request line is percent-encoded, so no link can add
    // a line to the request (E-22).
    let raw = &escaped(raw);

    if lower.starts_with("http://") || lower.starts_with("https://") {
        return parse_absolute(raw);
    }
    if let Some(rest) = raw.strip_prefix("//") {
        // Protocol-relative: inherit the base scheme.
        return parse_authority(base.scheme, rest);
    }
    if let Some(rest) = raw.strip_prefix('/') {
        // Root-relative.
        return Some(Link {
            scheme: base.scheme,
            host: base.host.clone(),
            port: base.port,
            path: normalize_path(&format!("/{rest}")),
        });
    }
    if raw.starts_with('?') {
        // Another query on the same page.
        let page = base.path.split('?').next().unwrap_or("/");
        return Some(Link {
            path: format!("{page}{raw}"),
            ..base.clone()
        });
    }
    // Relative to the base path's directory.
    let dir = base_dir(&base.path);
    Some(Link {
        scheme: base.scheme,
        host: base.host.clone(),
        port: base.port,
        path: normalize_path(&format!("{dir}{raw}")),
    })
}

fn escaped(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        match b {
            b'\t' | b'\n' | b'\r' => {}
            b if b.is_ascii_graphic() => out.push(char::from(b)),
            b => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// Where the redirect answering `base` leads, when that is on the same host:
/// often the login page, or the same site over https. It is fetched as a page
/// of its own, after its own scope check (E-8).
#[must_use]
pub fn redirect_link(base: &Link, location: &[u8]) -> Option<Link> {
    resolve(base, &String::from_utf8_lossy(location))
        .filter(|to| to.host.eq_ignore_ascii_case(&base.host))
}

fn parse_absolute(raw: &str) -> Option<Link> {
    let (scheme, rest) = if let Some(rest) = raw.strip_prefix("http://") {
        (Scheme::Http, rest)
    } else {
        (Scheme::Https, raw.strip_prefix("https://")?)
    };
    parse_authority(scheme, rest)
}

/// Parses `host[:port][/path]` (the part after the scheme) into a link.
fn parse_authority(scheme: Scheme, rest: &str) -> Option<Link> {
    // The authority runs to the first '/', '?' or end.
    let end = rest.find(['/', '?']).unwrap_or(rest.len());
    let authority = &rest[..end];
    let path_part = &rest[end..];
    if authority.is_empty() {
        return None;
    }
    // Reject userinfo: we never carry credentials from a page into a fetch.
    if authority.contains('@') {
        return None;
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => {
            let port: u16 = p.parse().ok()?;
            (h.to_string(), port)
        }
        None => (authority.to_string(), scheme.default_port()),
    };
    if host.is_empty() {
        return None;
    }
    let path = if path_part.is_empty() {
        "/".to_string()
    } else {
        normalize_path(path_part)
    };
    Some(Link {
        scheme,
        host,
        port,
        path,
    })
}

/// The directory of a path, with its trailing segment removed: `/a/b` -> `/a/`.
fn base_dir(path: &str) -> String {
    let path = path.split('?').next().unwrap_or(path);
    match path.rfind('/') {
        Some(i) => path[..=i].to_string(),
        None => "/".to_string(),
    }
}

/// Removes `.` and `..` segments from a path, keeping any query untouched.
fn normalize_path(path: &str) -> String {
    let (raw_path, query) = match path.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (path, None),
    };
    let mut segments: Vec<&str> = Vec::new();
    for seg in raw_path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                segments.pop();
            }
            other => segments.push(other),
        }
    }
    let mut out = String::from("/");
    out.push_str(&segments.join("/"));
    if raw_path.ends_with('/') && !out.ends_with('/') {
        out.push('/');
    }
    if let Some(q) = query {
        out.push('?');
        out.push_str(q);
    }
    out
}

/// A minimal substring search, so the engine pulls in no extra dependency.
fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Builds the raw HTTP/1.1 GET request bytes for a link. The caller sends this
/// through the scope gate; `update_length` on the request fixes the framing.
#[must_use]
pub fn request_for(link: &Link) -> Vec<u8> {
    let host_header = if link.port == link.scheme.default_port() {
        link.host.clone()
    } else {
        format!("{}:{}", link.host, link.port)
    };
    format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nAccept: text/html,application/xhtml+xml\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",
        link.path, host_header
    )
    .into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> Link {
        Link {
            scheme: Scheme::Https,
            host: "example.com".to_string(),
            port: 443,
            path: "/app/page".to_string(),
        }
    }

    #[test]
    fn resolves_root_relative() {
        let got = resolve(&base(), "/login").unwrap();
        assert_eq!(got.path, "/login");
        assert_eq!(got.host, "example.com");
        assert_eq!(got.port, 443);
    }

    #[test]
    fn resolves_relative_against_directory() {
        let got = resolve(&base(), "next").unwrap();
        assert_eq!(got.path, "/app/next");
    }

    #[test]
    fn resolves_dot_segments() {
        let got = resolve(&base(), "../other/./x").unwrap();
        assert_eq!(got.path, "/other/x");
    }

    #[test]
    fn keeps_query_and_strips_fragment() {
        let got = resolve(&base(), "/search?q=1#top").unwrap();
        assert_eq!(got.path, "/search?q=1");
    }

    #[test]
    fn parses_absolute_with_port() {
        let got = resolve(&base(), "http://other.test:8080/a").unwrap();
        assert_eq!(got.scheme, Scheme::Http);
        assert_eq!(got.host, "other.test");
        assert_eq!(got.port, 8080);
        assert_eq!(got.path, "/a");
    }

    #[test]
    fn protocol_relative_inherits_scheme() {
        let got = resolve(&base(), "//cdn.test/lib.js").unwrap();
        assert_eq!(got.scheme, Scheme::Https);
        assert_eq!(got.host, "cdn.test");
        assert_eq!(got.port, 443);
    }

    #[test]
    fn skips_non_fetch_schemes_and_fragments() {
        assert!(resolve(&base(), "mailto:a@b.com").is_none());
        assert!(resolve(&base(), "javascript:void(0)").is_none());
        assert!(resolve(&base(), "#section").is_none());
        assert!(resolve(&base(), "tel:+1").is_none());
        assert!(resolve(&base(), "data:text/plain,hi").is_none());
    }

    #[test]
    fn rejects_userinfo_authority() {
        assert!(resolve(&base(), "https://user:pass@evil.test/").is_none());
    }

    #[test]
    fn extract_keeps_same_origin_only() {
        let html = br#"
            <a href="/one">1</a>
            <a href='two'>2</a>
            <link href="/style.css">
            <script src="https://cdn.test/x.js"></script>
            <form action="/submit?a=1&amp;b=2"></form>
            <a href="https://example.com:443/three">3</a>
            <a href="mailto:x@y.z">mail</a>
        "#;
        let links = extract_links(&base(), html, 100);
        let paths: Vec<&str> = links.iter().map(|l| l.path.as_str()).collect();
        assert!(paths.contains(&"/one"));
        assert!(paths.contains(&"/app/two"));
        assert!(paths.contains(&"/style.css"));
        assert!(paths.contains(&"/submit?a=1&b=2"));
        assert!(paths.contains(&"/three"));
        // The cross-origin CDN script and the mailto are dropped.
        assert!(!links.iter().any(|l| l.host == "cdn.test"));
        assert_eq!(links.len(), 5);
    }

    #[test]
    fn extract_dedupes_and_bounds() {
        let html = br#"<a href="/x">a</a><a href="/x">b</a><a href="/y">c</a>"#;
        let links = extract_links(&base(), html, 100);
        assert_eq!(links.len(), 2);
        let capped = extract_links(&base(), html, 1);
        assert_eq!(capped.len(), 1);
    }

    #[test]
    fn request_for_omits_default_port() {
        let req = request_for(&base());
        let text = String::from_utf8(req).unwrap();
        assert!(text.starts_with("GET /app/page HTTP/1.1\r\n"));
        assert!(text.contains("\r\nHost: example.com\r\n"));
        assert!(!text.contains(":443"));
    }

    #[test]
    fn request_for_keeps_nondefault_port() {
        let link = Link {
            scheme: Scheme::Http,
            host: "h".to_string(),
            port: 8080,
            path: "/".to_string(),
        };
        let text = String::from_utf8(request_for(&link)).unwrap();
        assert!(text.contains("\r\nHost: h:8080\r\n"));
    }
}
