// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
//! Session handling types: per-project cookie jar, login/refresh macros with
//! dynamic token extraction, and session-handling rules with validity checks.

use std::fmt;

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::{RepeaterVersion, Scheme};

/// One cookie held in a project's cookie jar.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct SessionCookie {
    /// 0 for a cookie added by hand before it is stored.
    #[ts(type = "number")]
    pub id: i64,
    pub domain: String,
    pub path: String,
    pub name: String,
    pub value: String,
    pub secure: bool,
    pub http_only: bool,
    /// Unix milliseconds UTC, or `None` for a session cookie.
    #[ts(type = "number | null")]
    pub expires_at: Option<i64>,
    #[ts(type = "number")]
    pub updated_at: i64,
}

impl fmt::Debug for SessionCookie {
    // Cookie values are session credentials; keep them out of logs.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionCookie")
            .field("id", &self.id)
            .field("domain", &self.domain)
            .field("path", &self.path)
            .field("name", &self.name)
            .field("value_bytes", &self.value.len())
            .field("secure", &self.secure)
            .field("http_only", &self.http_only)
            .finish_non_exhaustive()
    }
}

/// Where a macro step pulls a dynamic value (such as a CSRF token) from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub enum MacroExtractSource {
    /// Value of the named response header.
    Header,
    /// Capture group 1 (or the whole match if there is no group 1) of a regex
    /// over the decoded response body.
    BodyRegex,
    /// `value` attribute of an HTML `<input>` whose `name` matches `pattern`.
    InputField,
}

/// Extracts one named variable from a macro step's response for subsequent
/// steps (`{{macro.<name>}}`) or request retries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct MacroExtractor {
    pub name: String,
    pub source: MacroExtractSource,
    pub pattern: String,
}

/// One HTTP request in a login or session-refresh macro.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct SessionMacroStep {
    pub scheme: Scheme,
    pub host: String,
    pub port: u16,
    pub protocol: RepeaterVersion,
    pub request: String,
    pub extractors: Vec<MacroExtractor>,
}

impl fmt::Debug for SessionMacroStep {
    // Macro steps may carry login credentials; keep raw request bytes out of logs.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionMacroStep")
            .field("scheme", &self.scheme)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("protocol", &self.protocol)
            .field("request_bytes", &self.request.len())
            .field("extractors", &self.extractors)
            .finish()
    }
}

/// An ordered sequence of HTTP requests that logs in or refreshes a session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct SessionMacro {
    /// 0 for a macro not saved yet.
    #[ts(type = "number")]
    pub id: i64,
    pub name: String,
    pub steps: Vec<SessionMacroStep>,
}

/// Conditions on a response that mean the current session has expired.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct SessionValidityCheck {
    /// HTTP status codes that trigger refresh (e.g. `401`, `403`).
    pub status_codes: Vec<u16>,
    /// Case-insensitive substring expected in `Location` on a 3xx redirect.
    pub redirect_contains: Option<String>,
    /// Case-insensitive substring matched against the decoded response body.
    pub body_contains: Option<String>,
}

/// A per-project session handling rule evaluated on outgoing tool requests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct SessionRule {
    /// 0 for a rule not saved yet.
    #[ts(type = "number")]
    pub id: i64,
    pub enabled: bool,
    pub name: String,
    pub position: i32,
    /// Optional host match (empty matches all in-scope hosts; `.example.com`
    /// matches subdomains; exact host otherwise).
    pub host_pattern: String,
    pub apply_repeater: bool,
    pub apply_scanner: bool,
    pub apply_intruder: bool,
    pub apply_crawler: bool,
    /// Inject matching cookies from the project's cookie jar and store
    /// `Set-Cookie` responses back into the jar.
    pub use_cookie_jar: bool,
    /// Optional macro to run when session validity fails (or before sending).
    #[ts(type = "number | null")]
    pub macro_id: Option<i64>,
    pub refresh_before_send: bool,
    pub validity: Option<SessionValidityCheck>,
}

/// One variable extracted during a macro test run.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub struct ExtractedVar {
    pub name: String,
    pub value: String,
}

impl fmt::Debug for ExtractedVar {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExtractedVar")
            .field("name", &self.name)
            .field("value_bytes", &self.value.len())
            .finish()
    }
}

/// Outcome of one step when running a session macro.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub struct MacroStepOutcome {
    pub step: u32,
    #[ts(type = "number | null")]
    pub exchange_id: Option<i64>,
    pub status: Option<u16>,
    pub error: Option<String>,
    pub extracted: Vec<ExtractedVar>,
}

/// Result of running a session macro on demand or during a test.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub struct MacroRunReport {
    #[ts(type = "number")]
    pub macro_id: i64,
    pub succeeded: bool,
    pub steps: Vec<MacroStepOutcome>,
    pub cookies_updated: u32,
}
