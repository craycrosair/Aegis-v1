// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! What each kind of scanner finding is, in general: a name, a background
//! that explains the weakness, the usual remediation, and a CWE reference
//! where the mapping is clear. A finding's own detail and remediation say
//! what was seen in one exchange; this says what that kind of issue means.

/// One kind of scanner finding, described in general.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IssueType {
    /// The finding kind, as the checks write it.
    pub kind: &'static str,
    pub name: &'static str,
    pub background: &'static str,
    pub remediation: &'static str,
    /// The CWE entry that names this weakness, only where the mapping is
    /// clear; none rather than a loose fit.
    pub cwe: Option<u32>,
}

const fn t(
    kind: &'static str,
    name: &'static str,
    background: &'static str,
    remediation: &'static str,
    cwe: Option<u32>,
) -> IssueType {
    IssueType {
        kind,
        name,
        background,
        remediation,
        cwe,
    }
}

/// Every kind the active checks, the passive checks and Collaborator raise.
pub const ISSUE_TYPES: &[IssueType] = &[
    // Active checks.
    t(
        "reflected-input",
        "Reflected cross-site scripting",
        "A value from the request is written into the HTML response without encoding. If an attacker can get a user to send a crafted value (a link is enough), the page runs the attacker's script in that user's session, with the user's access to the site.",
        "Encode every value for the place it is written (HTML text, attribute, script, URL) with the template engine's context-aware escaping, and add a Content-Security-Policy that forbids inline scripts as a second layer.",
        Some(79),
    ),
    t(
        "sql-error",
        "SQL injection (database error)",
        "A quote in the value made the response show a database error, which means the value reached an SQL statement as part of its text. Such a value can usually change what the statement does: read other rows, bypass a login, or change data.",
        "Pass values to the database only as bound parameters of prepared statements, never by building SQL text; give the application's database account the least rights it needs.",
        Some(89),
    ),
    t(
        "open-redirect",
        "Open redirect",
        "The response redirects the browser to an address taken from the request. A link on the trusted site can then send users anywhere, which phishing uses to borrow the site's name and which can leak tokens carried in the URL.",
        "Redirect only to paths on the same site, or to a fixed list of allowed destinations chosen by key, never to an address taken whole from the request.",
        Some(601),
    ),
    t(
        "template-injection",
        "Server-side template injection",
        "A template expression in the value was evaluated by the server: the response held its result. Template engines can often reach code execution on the server from such an expression.",
        "Never build templates from request values; pass values to fixed templates as data. Where users must write templates, use a sandboxed engine with no access to code or files.",
        Some(1336),
    ),
    t(
        "path-traversal",
        "Path traversal",
        "A path in the value climbed out of the folder it was meant for and the response held a system file. The parameter chooses which file the server reads, so other files on the server, such as configuration or keys, can be read the same way.",
        "Map request values to files through a fixed list or an identifier; if a path must be built, resolve it and check that it stays inside the allowed folder before opening it.",
        Some(22),
    ),
    t(
        "command-injection",
        "OS command injection",
        "The value reached an operating-system command: a shell evaluated what it carried. Whoever controls the value can run commands on the server with the application's rights.",
        "Do not pass request values to a shell. Call programs with an argument list and no shell, and accept only values that match a strict pattern.",
        Some(78),
    ),
    t(
        "header-injection",
        "HTTP response header injection",
        "Line breaks in the value were written into a response header, so a new header line was created. This lets an attacker set cookies, change caching or split the response.",
        "Reject or strip carriage return and line feed from any value written into a header, and use the framework's header API, which refuses them.",
        Some(113),
    ),
    t(
        "ssrf-oob",
        "Server-side request forgery (out-of-band)",
        "A URL placed in the value made something on the server side look up or fetch a host Aegis controls. The server can be made to reach other addresses too, including internal services the attacker cannot reach directly.",
        "Fetch only addresses from an allowed list chosen by key; if users must give URLs, resolve them, refuse internal and link-local addresses, and send the request from a network place with no internal access.",
        Some(918),
    ),
    t(
        "command-injection-oob",
        "OS command injection (out-of-band)",
        "A shell command placed in the value made the server look up a host Aegis controls, so the value was run by a shell. Whoever controls the value can run commands on the server.",
        "Do not pass request values to a shell. Call programs with an argument list and no shell, and accept only values that match a strict pattern.",
        Some(78),
    ),
    // Passive checks.
    t(
        "hsts-missing",
        "Strict-Transport-Security not set",
        "Without HSTS, a browser that is sent to the plain-HTTP address of the site (by a link or a typed name) makes that request unencrypted, where a network attacker can intercept it and keep the user on HTTP.",
        "Send Strict-Transport-Security with a max-age of at least six months on every HTTPS response, with includeSubDomains where every subdomain is HTTPS.",
        None,
    ),
    t(
        "hsts-weak",
        "Strict-Transport-Security max-age is short",
        "The HSTS policy expires quickly, so a browser that has not visited for a short while falls back to trying plain HTTP first.",
        "Set max-age to at least six months (15552000 seconds).",
        None,
    ),
    t(
        "content-type-options-missing",
        "X-Content-Type-Options not set",
        "Without nosniff, a browser may guess the type of a response from its content and, for example, run an uploaded file as a script or style.",
        "Send X-Content-Type-Options: nosniff on every response.",
        Some(693),
    ),
    t(
        "csp-missing",
        "Content-Security-Policy not set",
        "A Content-Security-Policy limits where scripts, styles and frames may load from. Without one, any script injection flaw runs with no second line of defence.",
        "Add a Content-Security-Policy that names the sources the page needs, forbids inline scripts where possible, and sets frame-ancestors.",
        Some(693),
    ),
    t(
        "referrer-policy-missing",
        "Referrer-Policy not set",
        "Without a Referrer-Policy, the browser's default decides how much of this page's URL is sent to other sites in the Referer header; tokens or identifiers in the URL can leak that way.",
        "Set Referrer-Policy, for example strict-origin-when-cross-origin or no-referrer.",
        None,
    ),
    t(
        "content-type-missing",
        "No Content-Type on a response with a body",
        "A response without a Content-Type leaves the browser to guess how to treat the body, which can make it treat data as a page or a script.",
        "Set an explicit Content-Type, with a charset for text, on every response that has a body.",
        None,
    ),
    t(
        "clickjacking",
        "No framing protection",
        "Another site can load this page in an invisible frame and lead the user to click on it while they think they are clicking something else (clickjacking).",
        "Set Content-Security-Policy frame-ancestors to the sites allowed to frame the page ('none' or 'self' in most cases), or X-Frame-Options: DENY or SAMEORIGIN for older browsers.",
        Some(1021),
    ),
    t(
        "cookie-no-secure",
        "Cookie without the Secure flag",
        "A cookie without Secure is also sent over plain HTTP, where a network attacker can read it; for a session cookie that means taking over the session.",
        "Set the Secure attribute on every cookie of an HTTPS site.",
        Some(614),
    ),
    t(
        "cookie-no-httponly",
        "Cookie without the HttpOnly flag",
        "Page scripts can read a cookie without HttpOnly, so a cross-site scripting flaw anywhere on the site can steal it.",
        "Set HttpOnly on every cookie that scripts do not need to read, session cookies above all.",
        Some(1004),
    ),
    t(
        "cookie-no-samesite",
        "Cookie without SameSite",
        "Without SameSite, whether the cookie is sent on requests started by other sites depends on the browser, which weakens protection against cross-site request forgery.",
        "Set SameSite=Lax or Strict on cookies; use None only for cookies that must go cross-site, and then with Secure.",
        Some(1275),
    ),
    t(
        "cookie-samesite-none-insecure",
        "Cookie with SameSite=None but without Secure",
        "Browsers reject a SameSite=None cookie that lacks Secure, and where it is accepted it also travels over plain HTTP.",
        "Add Secure to every cookie that sets SameSite=None.",
        Some(614),
    ),
    t(
        "cacheable-cookie",
        "Response sets a cookie and is publicly cacheable",
        "A shared cache may store a response marked public together with its Set-Cookie header and hand the same cookie, perhaps a session, to other users.",
        "Mark responses that set cookies Cache-Control: private, no-store.",
        Some(524),
    ),
    t(
        "version-disclosure",
        "Software version disclosed",
        "A header names the server software and its version, which lets an attacker look up known weaknesses of that version without probing.",
        "Remove or shorten version details in server banners where the platform allows it, and keep the software up to date either way.",
        Some(497),
    ),
    t(
        "cleartext-password",
        "Password field served over plain HTTP",
        "A login form on a plain-HTTP page sends the password unencrypted, and the page itself can be altered in transit to send it elsewhere.",
        "Serve every page with a password field, and post the form, over HTTPS only.",
        Some(319),
    ),
    t(
        "form-action-insecure",
        "Form on an HTTPS page posts to plain HTTP",
        "The page is encrypted but the form sends what the user types to a plain-HTTP address, where it can be read or changed in transit.",
        "Point every form action at an HTTPS address.",
        Some(319),
    ),
    t(
        "directory-listing",
        "Directory listing enabled",
        "The server lists the files of a folder, which can expose backups, configuration and other files that were never linked.",
        "Turn off automatic directory listings (for example Options -Indexes on Apache, autoindex off on nginx), or serve an index file.",
        Some(548),
    ),
    t(
        "error-disclosure",
        "Server error or stack trace in the response",
        "Unhandled errors shown to the client can reveal file paths, library versions, SQL and other internals that make other attacks easier.",
        "Show clients a generic error page and keep error details in server-side logs.",
        Some(209),
    ),
    t(
        "secret-in-response",
        "Credential exposed in a response",
        "The response held what looks like a live credential, such as an API key or private key; anyone who can read the response can reuse it.",
        "Remove the credential from the response and rotate it, since it has been exposed.",
        Some(200),
    ),
    t(
        "cors-wildcard-credentials",
        "CORS allows any origin with credentials",
        "Browsers refuse a wildcard origin together with credentials, but a server that sends this pair often reflects any requesting origin instead, which lets any site read responses with the user's cookies.",
        "Allow credentials only for an explicit list of trusted origins.",
        Some(942),
    ),
    t(
        "cors-null-credentials",
        "CORS allows the null origin with credentials",
        "Sandboxed frames and some redirects present the origin null, so any site can arrange to read the response with the user's cookies.",
        "Never allow the null origin; list explicit trusted origins.",
        Some(942),
    ),
    t(
        "cors-reflected-credentials",
        "CORS reflects the request's origin with credentials",
        "The server copies whatever origin asks into Access-Control-Allow-Origin and allows credentials, so any site the user visits can read the response with the user's cookies.",
        "Compare the origin with an explicit list of trusted origins and never echo it back otherwise.",
        Some(942),
    ),
    t(
        "mixed-content",
        "Mixed content on an HTTPS page",
        "The encrypted page loads a script, stylesheet, image or frame over plain HTTP, which a network attacker can replace; a replaced script or stylesheet controls the page.",
        "Load every subresource over HTTPS.",
        Some(319),
    ),
    t(
        "session-token-in-url",
        "Session token in the URL",
        "Values in the URL are kept in browser history and server and proxy logs, and are sent to other sites in the Referer header, so a token there leaks widely.",
        "Carry session tokens and keys in cookies or headers, never in the URL.",
        Some(598),
    ),
    t(
        "password-in-url",
        "Password in the URL",
        "A password in the URL is kept in browser history and server and proxy logs, and may be sent to other sites in the Referer header.",
        "Send passwords only in the body of a POST over HTTPS.",
        Some(598),
    ),
    t(
        "private-ip-disclosure",
        "Private IP address disclosed",
        "An internal network address in a response tells an attacker about the network behind the site, which helps aim other attacks such as server-side request forgery.",
        "Remove internal addresses from headers and pages sent to clients, or rewrite them at the proxy or load balancer.",
        Some(200),
    ),
    t(
        "cacheable-authenticated-response",
        "Authenticated response may be cached",
        "A response holding a user's own data that is not marked no-store or private may be kept by a shared cache or on the user's disk and shown to someone else later.",
        "Send Cache-Control: no-store on responses that hold a user's own data.",
        Some(525),
    ),
];

/// The description of a finding kind, if Aegis knows it.
#[must_use]
pub fn issue_type(kind: &str) -> Option<&'static IssueType> {
    ISSUE_TYPES.iter().find(|t| t.kind == kind)
}

/// The address of a CWE entry on MITRE's site.
#[must_use]
pub fn cwe_url(cwe: u32) -> String {
    format!("https://cwe.mitre.org/data/definitions/{cwe}.html")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The kinds a source file passes to its finding constructor.
    fn kinds_in(source: &str, call: &str) -> Vec<String> {
        source
            .match_indices(call)
            .filter_map(|(at, _)| {
                let rest = source[at + call.len()..].trim_start();
                let rest = rest.strip_prefix('"')?;
                Some(rest[..rest.find('"')?].to_owned())
            })
            .collect()
    }

    #[test]
    fn every_kind_a_check_raises_is_described() {
        let mut kinds = kinds_in(include_str!("passive.rs"), "finding(");
        kinds.retain(|k| !k.is_empty() && k.chars().all(|c| c.is_ascii_lowercase() || c == '-'));
        // The passive checks raise 26 kinds today; fewer means the scan of the
        // source above stopped finding them.
        assert!(kinds.len() >= 26, "{kinds:?}");
        for k in crate::active::ALL_CHECKS.iter().map(|c| c.kind()) {
            kinds.push(k.to_owned());
        }
        for k in &kinds {
            assert!(issue_type(k).is_some(), "no description for {k}");
        }
    }

    #[test]
    fn kinds_are_unique_and_every_entry_is_filled() {
        for (i, t) in ISSUE_TYPES.iter().enumerate() {
            assert!(
                ISSUE_TYPES[i + 1..].iter().all(|u| u.kind != t.kind),
                "{} twice",
                t.kind
            );
            assert!(!t.name.is_empty() && !t.background.is_empty() && !t.remediation.is_empty());
        }
        assert_eq!(
            cwe_url(79),
            "https://cwe.mitre.org/data/definitions/79.html"
        );
    }
}
