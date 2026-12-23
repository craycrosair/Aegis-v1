// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! Proxy, interception CA, history detail, Intercept, Repeater and browser
//! types exchanged with the UI (M1). Captured bytes cross as display text:
//! invalid UTF-8 and control characters are escaped by the engine.

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::Scheme;

/// Where the interception CA's private key is kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub enum CaProtection {
    /// The desktop keyring (Secret Service).
    SecretService,
    /// A file sealed with the operator's passphrase.
    Passphrase,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub enum CaState {
    /// No CA has been created.
    Missing,
    /// A CA exists but its key is not loaded, so HTTPS cannot be intercepted.
    Locked,
    Unlocked,
}

/// The interception CA as the UI shows it. Never carries key material.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub struct CaStatus {
    pub state: CaState,
    pub protection: Option<CaProtection>,
    /// SHA-256 of the certificate, colon-separated hex.
    pub fingerprint: Option<String>,
    pub subject: Option<String>,
    /// RFC 3339, UTC.
    pub not_before: Option<String>,
    pub not_after: Option<String>,
    /// The certificate in PEM form, for the operator to inspect or export.
    pub root_pem: Option<String>,
}

/// The proxy of one project.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub struct ProxyStatus {
    pub running: bool,
    /// `127.0.0.1:port` while running.
    pub address: Option<String>,
    /// The latest problem the operator must see, such as history that could
    /// not be written.
    pub problem: Option<String>,
    pub intercept_requests: bool,
    pub intercept_responses: bool,
    /// WebSocket messages are held, both directions.
    pub intercept_websockets: bool,
    pub held: u32,
    /// True when HTTPS cannot be intercepted because the CA is missing or locked.
    pub ca_needed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub enum HistorySource {
    Proxy,
    Repeater,
    Operation,
    Import,
    Intruder,
    Scanner,
    Sequencer,
    Crawler,
}

/// History filters. Every field that is set must match.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct HistoryQuery {
    pub host: Option<String>,
    pub method: Option<String>,
    pub status: Option<u16>,
    /// 1 to 5 for 1xx to 5xx.
    pub status_class: Option<u8>,
    /// Media type prefix, such as `text/html` or `image/`.
    pub mime: Option<String>,
    pub in_scope: Option<bool>,
    /// Unix milliseconds, inclusive.
    #[ts(type = "number | null")]
    pub from: Option<i64>,
    #[ts(type = "number | null")]
    pub to: Option<i64>,
    pub url_contains: Option<String>,
    /// Full-text search over the URL, headers and text bodies; at least three
    /// characters.
    pub text: Option<String>,
    /// Carries this tag.
    pub tag: Option<String>,
    pub highlight: Option<Highlight>,
    /// Has a comment, highlight or tag (true), or none (false).
    pub annotated: Option<bool>,
    /// Captured by the proxy, or made by this tool.
    pub source: Option<HistorySource>,
    /// Any of these sources; absent or empty for any. History asks for the
    /// proxy's traffic and imported traffic together.
    #[serde(default)]
    #[ts(optional)]
    pub sources: Option<Vec<HistorySource>>,
}

/// A row colour the operator picks for an exchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub enum Highlight {
    Red,
    Orange,
    Yellow,
    Green,
    Cyan,
    Blue,
    Pink,
    Gray,
}

/// The operator's comment, highlight and tags for one exchange. Saving
/// replaces all three.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct ExchangeAnnotation {
    pub comment: Option<String>,
    pub highlight: Option<Highlight>,
    pub tags: Vec<String>,
}

/// A tag in use in the project, with how many exchanges carry it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub struct TagCount {
    pub tag: String,
    #[ts(type = "number")]
    pub count: i64,
}

/// One row of the history table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub struct HistoryRow {
    #[ts(type = "number")]
    pub id: i64,
    pub source: HistorySource,
    #[ts(type = "number")]
    pub started_at: i64,
    /// Total time, from the first byte received to the last passed on,
    /// including any time held in Intercept.
    #[ts(type = "number | null")]
    pub duration_ms: Option<i64>,
    /// Time the exchange waited in Intercept for the operator (request and
    /// response together); absent when it was never held. The server's own
    /// time is `duration_ms - hold_ms` (F-09).
    #[ts(type = "number | null")]
    pub hold_ms: Option<i64>,
    pub scheme: Scheme,
    pub host: String,
    pub port: u16,
    pub remote_ip: Option<String>,
    /// The upstream proxy that carried it, by name; absent for a direct
    /// connection (ADR-0044).
    pub upstream: Option<String>,
    pub http_version: String,
    pub method: String,
    pub path: String,
    pub status: Option<u16>,
    pub mime: Option<String>,
    #[ts(type = "number")]
    pub request_size: i64,
    #[ts(type = "number | null")]
    pub response_size: Option<i64>,
    pub in_scope: bool,
    pub error: Option<String>,
    pub note: Option<String>,
    pub edited: bool,
    /// The operator's own comment.
    pub comment: Option<String>,
    pub highlight: Option<Highlight>,
    pub tags: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub struct HistoryPage {
    pub rows: Vec<HistoryRow>,
    /// Pass back to get the next page; absent on the last page.
    pub next: Option<String>,
    /// How many exchanges match the query, counted in the same read as
    /// `rows`. Given on the first page only; the Dashboard and History both
    /// show this number, so they cannot disagree (F-15).
    #[ts(type = "number | null")]
    pub total: Option<i64>,
}

/// A body as stored and, where it has a content coding, as decoded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub struct BodyView {
    /// Size on the wire, with content coding.
    #[ts(type = "number")]
    pub size: u64,
    /// Fewer bytes were kept than were sent.
    pub truncated: bool,
    /// The body was counted but not stored (project storage full).
    pub stored: bool,
    /// The kept bytes as display text, up to the display limit.
    pub raw: String,
    /// Only the first part of the kept bytes is shown in `raw`.
    pub raw_shortened: bool,
    /// Content coding removed, when the body had one and it could be removed.
    pub decoded: Option<String>,
    pub decoded_shortened: bool,
    /// Why the body could not be decoded, when it could not.
    pub decode_problem: Option<String>,
    /// The body (decoded when it was encoded) is not UTF-8 text.
    pub binary: bool,
}

/// One message of an exchange: start line and headers, then the body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub struct MessageView {
    pub head: String,
    pub body: Option<BodyView>,
}

/// Everything stored for one exchange.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub struct ExchangeView {
    pub row: HistoryRow,
    pub request: MessageView,
    pub response: Option<MessageView>,
    /// The messages as received, when they were edited in Intercept.
    pub original_request: Option<String>,
    pub original_response: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub enum HeldDirection {
    Request,
    Response,
    /// A WebSocket message from the browser.
    WsToServer,
    /// A WebSocket message from the server.
    WsToClient,
}

/// A message held by Intercept, as listed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub struct HeldItem {
    #[ts(type = "number")]
    pub id: u64,
    pub direction: HeldDirection,
    /// The history entry of a held response.
    #[ts(type = "number | null")]
    pub exchange_id: Option<i64>,
    pub method: String,
    pub url: String,
    pub status: Option<u16>,
    pub http_version: String,
    #[ts(type = "number")]
    pub held_at: i64,
    /// The body is not text, so the message can be forwarded or dropped but
    /// not edited.
    pub binary_body: bool,
}

/// A held message with its editable text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub struct HeldDetail {
    pub item: HeldItem,
    /// Exact text when `binary_body` is false; escaped for display otherwise.
    pub text: String,
}

/// The operator's choice for a held message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum HeldDecision {
    Forward,
    Drop,
    /// Send this text instead; with `update_length` Content-Length is set to
    /// the body's size.
    Edit {
        text: String,
        update_length: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub enum RepeaterVersion {
    Http1,
    Http2,
}

/// A Repeater tab, saved with the project.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct RepeaterTabView {
    /// 0 for a tab not saved yet.
    #[ts(type = "number")]
    pub id: i64,
    #[ts(type = "number")]
    pub position: i64,
    pub title: String,
    pub scheme: Scheme,
    pub host: String,
    pub port: u16,
    pub version: RepeaterVersion,
    /// The request exactly as it will be sent (HTTP/2: as text).
    pub request: String,
    pub update_length: bool,
    #[ts(type = "number | null")]
    pub last_exchange: Option<i64>,
}

/// The response a Repeater send received.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub struct RepeaterResponse {
    pub http_version: String,
    pub status: u16,
    /// Status line, headers and body as display text.
    pub text: String,
    #[ts(type = "number")]
    pub body_size: u64,
    pub body_truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub struct RepeaterResult {
    /// The tab as saved before sending; a new tab gets its id here.
    #[ts(type = "number")]
    pub tab_id: i64,
    /// The history entry of this send.
    #[ts(type = "number")]
    pub exchange_id: i64,
    #[ts(type = "number")]
    pub duration_ms: i64,
    pub response: Option<RepeaterResponse>,
    /// Why no response was received, or, beside one, why it stopped before
    /// its end.
    pub error: Option<String>,
    /// Variables from the active environment that were written into the
    /// request, by name, each once.
    pub variables_used: Vec<String>,
    /// `{{name}}` markers left as written because the active environment (or
    /// no environment) sets no such variable.
    pub variables_unset: Vec<String>,
    /// Redirects Repeater followed on its own after this send, in order, as
    /// the project's Repeater settings allow.
    pub hops: Vec<RepeaterHop>,
    /// The redirect the last response asks for, offered to follow by hand.
    pub redirect: Option<RepeaterRedirect>,
    /// Why a redirect was not followed on its own, or cannot be followed, or
    /// why the tab was not saved after it was sent.
    pub follow_note: Option<String>,
}

/// One redirect Repeater followed: a send of its own, recorded in history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub struct RepeaterHop {
    #[ts(type = "number")]
    pub exchange_id: i64,
    #[ts(type = "number")]
    pub duration_ms: i64,
    pub method: String,
    pub url: String,
    /// The request as sent, as display text.
    pub request: String,
    pub response: Option<RepeaterResponse>,
    /// Why no response was received, or, beside one, why it stopped before
    /// its end.
    pub error: Option<String>,
}

/// Where a redirect response points, worked out without sending anything.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub struct RepeaterRedirect {
    /// The exchange whose response asks for the redirect.
    #[ts(type = "number")]
    pub from_exchange: i64,
    pub status: u16,
    pub method: String,
    pub url: String,
    /// The same host name as the request it answers.
    pub same_host: bool,
    /// The scope allows the URL by name; its addresses are checked when it is
    /// sent.
    pub in_scope: bool,
}

/// What following one redirect by hand gave.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub struct RepeaterFollowed {
    pub hop: RepeaterHop,
    /// The redirect this hop's response asks for, if any.
    pub redirect: Option<RepeaterRedirect>,
    /// Why that redirect cannot be followed, when it cannot.
    pub follow_note: Option<String>,
}

/// When Repeater follows a redirect on its own after a send.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub enum RedirectFollow {
    /// Only when the operator presses Follow.
    #[default]
    Never,
    /// When the redirect stays on the same host name.
    SameHost,
    /// When the scope allows where it points.
    InScope,
}

impl RedirectFollow {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Never => "never",
            Self::SameHost => "same_host",
            Self::InScope => "in_scope",
        }
    }

    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "never" => Some(Self::Never),
            "same_host" => Some(Self::SameHost),
            "in_scope" => Some(Self::InScope),
            _ => None,
        }
    }
}

/// A project's Repeater settings. The hop limit is the project's
/// `max_redirects`, set in Request limits.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct RepeaterSettings {
    pub follow: RedirectFollow,
    /// Cookies a redirect sets go with the next hop.
    pub cookies: bool,
}

/// One environment variable. A secret value is masked in the editor until the
/// operator reveals it, and is never given to Aelo.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct EnvVariable {
    pub name: String,
    pub value: String,
    pub secret: bool,
}

/// A named set of variables that Repeater writes into a request where it says
/// `{{name}}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct EnvironmentView {
    /// 0 for one not saved yet.
    #[ts(type = "number")]
    pub id: i64,
    pub name: String,
    pub variables: Vec<EnvVariable>,
}

/// Every environment of a project and which one is active.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub struct Environments {
    #[ts(type = "number | null")]
    pub active: Option<i64>,
    pub environments: Vec<EnvironmentView>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub enum BrowserKind {
    Firefox,
    Chromium,
}

/// One of the browsers Aegis launches with its own profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub struct BrowserStatus {
    pub kind: BrowserKind,
    /// The executable that will be started, when one was found.
    pub executable: Option<String>,
    /// The Aegis profile trusts the current CA.
    pub trusts_ca: bool,
    /// A browser started by Aegis is still running.
    pub running: bool,
}

/// One request read from an API description, ready to open in Repeater.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub struct ImportedRequest {
    /// Its summary or operation id, or the folder path in a Postman collection.
    pub name: String,
    pub method: String,
    pub scheme: Scheme,
    /// A name, an address or a `{{variable}}` the environment supplies.
    pub host: String,
    pub port: u16,
    /// The request exactly as Repeater will show it, with CRLF line ends.
    pub request: String,
    /// What the project scope says about its host; `None` while the host is
    /// a variable.
    pub in_scope: Option<bool>,
}

/// What an OpenAPI 3, Swagger 2 or Postman 2 description holds. Nothing has
/// been sent or saved yet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub struct ImportPreview {
    /// "OpenAPI 3.0.3", "Swagger 2.0" or "Postman collection".
    pub format: String,
    pub title: String,
    pub requests: Vec<ImportedRequest>,
    /// A Postman collection's variables, which can become an environment.
    pub variables: Vec<EnvVariable>,
    pub warnings: Vec<String>,
}

/// One header an access role sets on a replayed request. An empty value
/// removes the header.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct AccessHeader {
    pub name: String,
    pub value: String,
}

/// A user, or nobody, that requests are replayed as: the headers that make a
/// request theirs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct AccessRoleView {
    /// 0 for one not saved yet.
    #[ts(type = "number")]
    pub id: i64,
    pub name: String,
    pub headers: Vec<AccessHeader>,
}

/// How a replay as another role compares with the original response.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub enum AccessVerdict {
    /// Refused: 401 or 403, or a redirect or client error where the
    /// original succeeded.
    Enforced,
    /// The same status and the same body: the role got what the original
    /// user got.
    Same,
    /// The same status and a body of nearly the same size.
    Similar,
    /// Anything else; worth a look.
    Different,
    /// No response.
    Failed,
}

/// One request replayed as one role.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub struct AccessCell {
    #[ts(type = "number")]
    pub role_id: i64,
    /// The replay in history, when it was sent.
    #[ts(type = "number | null")]
    pub exchange_id: Option<i64>,
    pub status: Option<u16>,
    #[ts(type = "number | null")]
    pub body_size: Option<u64>,
    pub verdict: AccessVerdict,
    /// Why, in words.
    pub detail: String,
}

/// One original request and its replays.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub struct AccessRow {
    #[ts(type = "number")]
    pub exchange_id: i64,
    pub method: String,
    pub host: String,
    pub path: String,
    pub status: Option<u16>,
    #[ts(type = "number | null")]
    pub body_size: Option<u64>,
    /// One per role, in the order asked; empty when the request could not be
    /// replayed, and `problem` says why.
    pub cells: Vec<AccessCell>,
    pub problem: Option<String>,
}

/// What an access test found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub struct AccessReport {
    pub rows: Vec<AccessRow>,
}

/// One method on one path of one origin, as seen in history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub struct SiteMapEntry {
    pub scheme: Scheme,
    pub host: String,
    pub port: u16,
    pub method: String,
    /// The request target without its query string.
    pub path: String,
    /// Exchanges in history that hit it.
    #[ts(type = "number")]
    pub count: i64,
    /// How many of those carried a query string.
    #[ts(type = "number")]
    pub with_query: i64,
    /// The newest of those exchanges.
    #[ts(type = "number")]
    pub latest_id: i64,
    pub latest_status: Option<u16>,
    pub latest_mime: Option<String>,
    pub in_scope: bool,
}

/// Every endpoint seen in a project's history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub struct SiteMap {
    pub entries: Vec<SiteMapEntry>,
    /// More endpoints exist than were listed.
    pub truncated: bool,
}

/// What a match-and-replace rule changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub enum MatchTarget {
    RequestHead,
    RequestBody,
    ResponseHead,
    ResponseBody,
}

/// A rule the proxy applies to messages as they pass. A head rule is tried
/// on each line of the head; a line it empties is removed, and an empty
/// pattern adds the replacement as a new line.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct MatchRule {
    pub enabled: bool,
    pub target: MatchTarget,
    /// The pattern is a regular expression; otherwise literal text.
    pub regex: bool,
    pub pattern: String,
    pub replacement: String,
    pub comment: String,
}

impl std::fmt::Debug for MatchRule {
    // Patterns and replacements can hold tokens; keep them out of logs.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MatchRule")
            .field("enabled", &self.enabled)
            .field("target", &self.target)
            .field("regex", &self.regex)
            .field("pattern_bytes", &self.pattern.len())
            .field("replacement_bytes", &self.replacement.len())
            .finish()
    }
}

/// What the rules make of a sample message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub struct MatchTestResult {
    /// The message after the rules, or None when no rule changed it.
    pub changed: Option<String>,
}

/// How payloads from the sets are placed in the marked positions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub enum IntruderAttack {
    Sniper,
    BatteringRam,
    Pitchfork,
    ClusterBomb,
}

/// Where a payload set's values come from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum PayloadSource {
    /// One payload per line.
    List { items: Vec<String> },
    /// `from` to `to` inclusive, by `step`.
    Numbers {
        #[ts(type = "number")]
        from: i64,
        #[ts(type = "number")]
        to: i64,
        #[ts(type = "number")]
        step: i64,
        hex: bool,
        min_digits: u8,
    },
    /// The empty payload `count` times, to repeat the base request.
    Null {
        #[ts(type = "number")]
        count: u64,
    },
}

/// One payload processing step, applied in order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum PayloadRule {
    Prefix {
        text: String,
    },
    Suffix {
        text: String,
    },
    Replace {
        pattern: String,
        replacement: String,
    },
    UrlEncodeAll,
    UrlDecode,
    Base64Encode,
    Base64Decode,
    HtmlEncode,
    Lowercase,
    Uppercase,
    Sha256Hex,
    Reverse,
}

/// A payload set as configured in the UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct PayloadSet {
    pub source: PayloadSource,
    pub rules: Vec<PayloadRule>,
    /// URL-encode the characters Burp encodes by default in the final payload.
    pub url_encode: bool,
}

/// What Intruder looks for in each response.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct IntruderGrep {
    /// Literal terms; each is a yes or no column.
    pub matches: Vec<String>,
    pub match_case: bool,
    /// Regular expressions; each extracts its first group, or the whole match.
    pub extracts: Vec<String>,
    /// Whether the response contains the payload as placed.
    pub reflected: bool,
}

/// One Intruder attack to run against a base request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct IntruderConfig {
    pub scheme: Scheme,
    pub host: String,
    pub port: u16,
    pub http2: bool,
    /// The base request, with payload positions marked by `§` on each side.
    pub template: String,
    pub attack: IntruderAttack,
    pub sets: Vec<PayloadSet>,
    pub grep: IntruderGrep,
    /// Recompute the body length header after placing payloads.
    pub update_length: bool,
}

/// One request of an attack and what its response showed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub struct IntruderRow {
    /// Request number, from 1.
    #[ts(type = "number")]
    pub index: u64,
    /// The payloads as listed, one per set used.
    pub payloads: Vec<String>,
    /// For Sniper: the position tested.
    pub position: Option<u32>,
    /// The sent request in history, when it was sent.
    #[ts(type = "number | null")]
    pub exchange_id: Option<i64>,
    pub status: Option<u16>,
    #[ts(type = "number | null")]
    pub body_size: Option<u64>,
    #[ts(type = "number | null")]
    pub duration_ms: Option<i64>,
    /// One per grep match term, in order.
    pub matches: Vec<bool>,
    /// One per grep extract term, in order.
    pub extracts: Vec<Option<String>>,
    /// A placed payload appears in the response.
    pub reflected: bool,
    /// Why this request was not sent, if it was not.
    pub error: Option<String>,
}

/// The result of an attack: what was configured and every request's row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub struct IntruderReport {
    #[ts(type = "number")]
    pub total: u64,
    pub positions: u32,
    pub match_terms: Vec<String>,
    pub extract_terms: Vec<String>,
    pub rows: Vec<IntruderRow>,
    /// True when the plan had more requests than one run sends; `rows` holds
    /// the first [`IntruderReport::total`] of them.
    pub truncated: bool,
}

/// How serious a scan issue is, in Burp's words.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub enum ScanSeverity {
    Info,
    Low,
    Medium,
    High,
}

/// How sure the scanner is that an issue is real, in Burp's words.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub enum ScanConfidence {
    Tentative,
    Firm,
    Certain,
}

/// What kind of input or response part an issue is tied to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub enum ScanPointKind {
    /// A name/value parameter in the query string or a form body. Both are
    /// one kind: most frameworks read them through the same lookup.
    Param,
    /// A request or response header, by name.
    Header,
    /// A cookie, by name.
    Cookie,
    /// A value inside a JSON body, by path.
    Json,
    /// A segment of the URL path, by position.
    PathSegment,
    /// Element text or an attribute value inside an XML body, by path.
    Xml,
}

/// The input or response part an issue is tied to, such as parameter `q` or
/// cookie `sid`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub struct ScanPoint {
    pub kind: ScanPointKind,
    pub name: String,
}

/// Where an active scan places its payloads in each request it probes.
/// Every probe is still checked against the scope when it is sent, and no
/// insertion point touches what decides where a request goes (the host, the
/// `Host` header, framing headers): a payload only ever changes a value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub struct ScanInsertionPoints {
    /// Query-string, form-body and multipart form-field values.
    pub params: bool,
    /// String and number values inside a JSON request body.
    pub json: bool,
    /// Element text and attribute values inside an XML request body.
    pub xml: bool,
    /// Cookie values in the `Cookie` header.
    pub cookies: bool,
    /// Request header values, other than `Host`, `Cookie` and the headers
    /// that frame or route the message.
    pub headers: bool,
    /// Each segment of the URL path.
    pub path_segments: bool,
}

impl Default for ScanInsertionPoints {
    /// Parameters and values in JSON and XML bodies: the inputs an
    /// application most often reads. Headers, cookies and path segments are
    /// chosen per scan.
    fn default() -> Self {
        Self {
            params: true,
            json: true,
            xml: true,
            cookies: false,
            headers: false,
            path_segments: false,
        }
    }
}

/// How much an active scan sends at each insertion point.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub enum ScanTier {
    /// Only the checks read from how the value comes back (reflection,
    /// database errors, redirects, header injection): the fewest requests.
    Light,
    /// Every check, one payload each.
    #[default]
    Normal,
    /// Every check, with further payloads for the same weaknesses (quote and
    /// backslash variants for database errors, a Windows path for traversal).
    Thorough,
}

/// One logical issue: one root cause at one place, however many times the
/// scanner saw it. Every sighting is kept as a [`ScanOccurrence`].
///
/// Which place counts depends on the check: a response-header weakness such as
/// missing framing protection is one issue per origin (`path` is empty), a
/// page-content issue is one per path (without its query string), and an
/// injection is one per path and parameter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub struct ScanIssue {
    #[ts(type = "number")]
    pub id: i64,
    /// Stable key for the kind of issue (the check that raised it).
    pub kind: String,
    /// The strongest severity among the occurrences.
    pub severity: ScanSeverity,
    /// The strongest confidence among the occurrences.
    pub confidence: ScanConfidence,
    pub title: String,
    pub detail: String,
    pub remediation: String,
    /// The origin's scheme, when known (findings kept from before 0.12.0 that
    /// lost their exchange do not know it).
    pub scheme: Option<Scheme>,
    pub host: String,
    pub port: Option<u16>,
    /// The path without its query string, or empty when the issue is about the
    /// whole origin.
    pub path: String,
    /// The parameter, cookie or header the issue is tied to, if any.
    pub point: Option<ScanPoint>,
    /// The exchange of the strongest occurrence.
    #[ts(type = "number | null")]
    pub exchange_id: Option<i64>,
    /// What shows the issue in the strongest occurrence, as display text.
    pub evidence: Option<String>,
    /// How many occurrences are kept.
    pub occurrences: u32,
    /// Occurrences seen after the per-issue cap was reached, counted but not
    /// kept.
    pub occurrences_dropped: u32,
    /// When the issue was first seen.
    #[ts(type = "number")]
    pub created_at: i64,
    /// When the issue was last seen.
    #[ts(type = "number")]
    pub last_seen_at: i64,
    /// When an active scan last re-tested this exact place with this check
    /// and its answers showed the issue is gone: "Not found in last scan".
    /// Never set by a passive scan or an out-of-band check; cleared when the
    /// issue is seen again or reopened.
    #[ts(type = "number | null")]
    pub retest_clean_at: Option<i64>,
    /// The last active scan re-tested this open issue's place and did not see
    /// it, and no answer to this check can prove that it is gone, so it is for
    /// the tester to check by hand and mark as fixed. `retest_note` is None
    /// then.
    pub retest_unproven: bool,
    /// Why the last active scan of an open issue's place did not show whether
    /// it is gone, as a clause: "the value did not come back". None when it
    /// was not re-tested, was seen again, or has `retest_unproven`,
    /// `retest_clean_at` or `fixed_at`.
    pub retest_note: Option<String>,
    /// When the operator marked the issue as fixed. Cleared when it is seen
    /// again in an answer got since, dismissed or reopened: without it (and
    /// without `retest_clean_at` and `dismissed_at`) the issue is open.
    #[ts(type = "number | null")]
    pub fixed_at: Option<i64>,
    /// When the operator dismissed the issue as no real one; cleared when they
    /// reopen it or mark it as fixed, and kept when it is seen again.
    #[ts(type = "number | null")]
    pub dismissed_at: Option<i64>,
    /// The probe exchange whose response holds the evidence, for what an
    /// active scan found: the exact request sent and its answer. None for what
    /// was found in recorded traffic, whose evidence is in `exchange_id`.
    #[ts(type = "number | null")]
    pub evidence_exchange_id: Option<i64>,
    /// The probe exchange behind the evidence was deleted from history.
    pub evidence_deleted: bool,
}

/// One sighting of an issue: the exchange it was seen in, the exact request
/// target and the evidence from that response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub struct ScanOccurrence {
    #[ts(type = "number")]
    pub id: i64,
    #[ts(type = "number")]
    pub issue_id: i64,
    /// The exchange it was seen in; empty if that exchange was deleted.
    #[ts(type = "number | null")]
    pub exchange_id: Option<i64>,
    /// The request target as sent, query string included.
    pub target: String,
    pub severity: ScanSeverity,
    pub confidence: ScanConfidence,
    pub detail: String,
    pub evidence: Option<String>,
    #[ts(type = "number")]
    pub first_seen_at: i64,
    #[ts(type = "number")]
    pub last_seen_at: i64,
    /// The probe exchange whose response holds this sighting's evidence,
    /// for an active finding.
    #[ts(type = "number | null")]
    pub evidence_exchange_id: Option<i64>,
    /// That probe exchange was deleted from history.
    pub evidence_deleted: bool,
}

/// Where in a response the Sequencer pulls the token to analyse.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub enum TokenSource {
    /// The value of a `Set-Cookie` cookie with this name.
    Cookie { name: String },
    /// The value of this response header.
    Header { name: String },
    /// The text between the first `after` and the next `before` in the body.
    Delimited { after: String, before: String },
    /// Capture group `group` of this regex over the response body.
    Regex { pattern: String, group: u32 },
}

/// A Sequencer run: send the request `count` times and take a token each time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub struct SequencerConfig {
    pub scheme: Scheme,
    pub host: String,
    pub port: u16,
    pub http2: bool,
    /// The base request to send each time, as raw bytes of text.
    pub request: String,
    pub count: u32,
    pub source: TokenSource,
}

/// How much a set of tokens varies.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub struct TokenAnalysis {
    pub count: u32,
    pub distinct: u32,
    pub min_len: u32,
    pub max_len: u32,
    pub charset_size: u32,
    /// Shannon entropy in bits at each character position.
    pub per_position_bits: Vec<f64>,
    /// The sum of the per-position bits: the token's estimated entropy.
    pub total_bits: f64,
}

/// The outcome of a Sequencer run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub struct SequencerReport {
    pub collected: u32,
    pub errors: u32,
    /// The first few tokens, for display.
    pub sample: Vec<String>,
    pub analysis: Option<TokenAnalysis>,
    /// A short quality word based on the estimated entropy.
    pub verdict: String,
    /// The run hit the request cap before sending them all.
    pub truncated: bool,
}

/// The outcome of a crawl: how far it reached and what the passive checks
/// found along the way.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub struct CrawlReport {
    /// Pages fetched and recorded, so the site map now holds them.
    pub pages_fetched: u32,
    /// In-scope links discovered across those pages.
    pub links_found: u32,
    /// The crawl stopped at the page cap with links still queued.
    pub truncated: bool,
    /// Issues the passive checks raised on the crawled responses.
    pub findings: Vec<ScanIssue>,
    /// The history ids of the exchanges the crawl recorded, in the order
    /// fetched, so a scan can audit exactly what the crawl found.
    #[ts(type = "Array<number>")]
    pub exchange_ids: Vec<i64>,
}

/// A WebSocket message's kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub enum WsMessageKind {
    Text,
    Binary,
    Close,
    Ping,
    Pong,
}

/// One WebSocket message recorded on an upgraded connection.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub struct WsMessageView {
    #[ts(type = "number")]
    pub id: i64,
    /// Browser to server when true, server to browser when false.
    pub from_client: bool,
    pub kind: WsMessageKind,
    /// The payload as text, when it is valid UTF-8 (Close frames: the reason).
    pub text: Option<String>,
    /// The payload as Base64, when it is not valid UTF-8.
    pub base64: Option<String>,
    /// A Close frame's status code.
    pub close_code: Option<u16>,
    /// The payload's full size in bytes.
    #[ts(type = "number")]
    pub size: u64,
    /// Bytes kept; less than `size` when the message was cut.
    #[ts(type = "number")]
    pub kept: u64,
    pub truncated: bool,
    /// Sent compressed (permessage-deflate).
    pub compressed: bool,
    /// Compressed, and could not be inflated: the bytes are the compressed ones.
    pub inflate_failed: bool,
    /// Messages in this direction seen just before this one but not recorded.
    pub lost_before: u32,
    #[ts(type = "number")]
    pub at: i64,
}

impl std::fmt::Debug for WsMessageView {
    // Payloads can carry session tokens; keep them out of logs.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WsMessageView")
            .field("id", &self.id)
            .field("from_client", &self.from_client)
            .field("kind", &self.kind)
            .field("size", &self.size)
            .finish_non_exhaustive()
    }
}

/// A page of one exchange's WebSocket messages, oldest first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub struct WsMessagePage {
    pub messages: Vec<WsMessageView>,
    /// Pass back as `after` for the next page; absent on the last page.
    #[ts(type = "number | null")]
    pub next: Option<i64>,
    /// Messages recorded for the exchange in all.
    #[ts(type = "number")]
    pub total: i64,
}

/// A WebSocket replay (work package B1b): a new connection opened with a
/// recorded handshake, on which the operator sends messages. Its messages,
/// both directions, are read with `ws_messages` for `exchange_id`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub struct WsReplayView {
    #[ts(type = "number")]
    pub replay: u64,
    /// The recorded exchange whose handshake was replayed.
    #[ts(type = "number")]
    pub source_exchange: i64,
    /// The replay's own history entry.
    #[ts(type = "number")]
    pub exchange_id: i64,
    /// The status the server answered the handshake with; absent when it
    /// did not answer.
    pub status: Option<u16>,
    pub open: bool,
    /// Why the connection is no longer open.
    pub ended: Option<String>,
}

/// A message to send on a replay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub struct WsReplayMessage {
    pub binary: bool,
    /// The text, or for a binary message its bytes in Base64.
    pub data: String,
}

/// What a traffic import (HAR or Burp saved items) recorded. Imported
/// exchanges are history only: nothing was sent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub struct HistoryImportReport {
    /// The format read, in words ("HAR", "Burp saved items XML").
    pub format: String,
    pub imported: u32,
    /// How many of those the project's scope rules allow today.
    pub in_scope: u32,
    /// Entries left out (not http or https, unreadable, over the cap).
    pub skipped: u32,
    /// The first few reasons entries were left out or changed.
    pub warnings: Vec<String>,
}

/// What an active scan did, beside the findings it left: how many probes went
/// out, and how many could not be sent or answered, with the first few reasons,
/// so a scan that silently probed nothing is visible.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub struct ActiveScanReport {
    /// Recorded requests that were probed.
    pub exchanges: u32,
    /// Probes that got an answer from the target.
    pub answered: u32,
    /// Probes the scope gate refused.
    pub refused: u32,
    /// Probes that were sent but failed (connection, TLS, timeout, invalid).
    pub failed: u32,
    /// The scan stopped at its request cap with probes left.
    pub truncated: bool,
    /// The scan was cancelled before it finished.
    pub cancelled: bool,
    /// Up to 20 distinct failure reasons, each with how often it happened.
    pub errors: Vec<ScanError>,
    /// Every finding the project now holds, worst first.
    pub findings: Vec<ScanIssue>,
    /// Collaborator payload hosts planted; callbacks to them become findings
    /// when Collaborator polls.
    pub oob_planted: u32,
}

/// How far a running active scan has got, counted by the engine as it goes.
/// No estimate: only what has happened.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub struct ActiveScanProgress {
    /// Recorded requests this scan probes.
    pub requests: u32,
    /// The request being probed now, counted from 1; 0 before the first.
    pub request: u32,
    /// That request's method and URL as recorded. Target text: show it as text.
    pub target: String,
    /// Probes handed to the scope gate so far.
    pub sent: u32,
    /// Probes the target answered.
    pub answered: u32,
    /// Probes the scope refused, with every probe of a request it refused
    /// before any was sent.
    pub refused: u32,
    /// Probes sent that failed (connection, TLS, timeout, invalid).
    pub failed: u32,
    /// Findings this scan has raised so far, before they are stored.
    pub hits: u32,
    /// The scan is paused and sends nothing until resumed.
    pub paused: bool,
}

/// Which of this project's tools have a run that has not ended yet. A run
/// that was told to stop counts until it has.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[allow(clippy::struct_excessive_bools)] // One answer per tool.
pub struct ActiveRuns {
    /// An active scan.
    pub scan: bool,
    /// A crawl.
    pub crawl: bool,
    /// An Intruder attack.
    pub intruder: bool,
    /// A Sequencer capture.
    pub sequencer: bool,
}

/// How far a running crawl has got, as the engine counts it. No estimate:
/// only what has happened.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub struct CrawlProgress {
    /// Pages fetched and recorded so far.
    pub pages_fetched: u32,
    /// The most pages this crawl fetches.
    pub max_pages: u32,
    /// Fetches that failed or that the scope refused; the crawl goes on.
    pub failed: u32,
    /// New same-origin links found so far.
    pub links_found: u32,
    /// Links waiting to be fetched.
    pub queued: u32,
    /// The URL being fetched now. Target text: show it as text.
    pub current: String,
}

/// Whether an active scan started now would place Collaborator payloads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub struct ScanOobState {
    /// True when the out-of-band client is on and its settings pass the
    /// checks a scan applies; the scan then plants payloads.
    pub on: bool,
    /// The payload domain the scan would use, when on.
    pub payload_domain: Option<String>,
    /// Why no payloads would be planted, when off, as the engine says it.
    pub reason: Option<String>,
}

/// What one kind of scanner finding is, in general.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub struct ScanIssueType {
    /// The finding kind, as in `ScanIssue::kind`.
    pub kind: String,
    pub name: String,
    /// What the weakness is and why it matters.
    pub background: String,
    /// The usual way to fix it.
    pub remediation: String,
    /// The CWE entry that names it, only where the mapping is clear.
    pub cwe: Option<u32>,
    /// That entry's address on MITRE's site.
    pub cwe_url: Option<String>,
}

/// One reason probes failed, and how many failed for it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub struct ScanError {
    pub reason: String,
    pub count: u32,
}

/// How far along a saved request is in the Organizer worklist.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub enum OrganizerState {
    Open,
    InProgress,
    Done,
}

/// A request a tester set aside in the Organizer, with their own title, note
/// and state. The request itself is kept by reference to its exchange, with
/// the key details copied so the row still reads if the exchange is removed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub struct OrganizerItem {
    #[ts(type = "number")]
    pub id: i64,
    /// The exchange this was saved from, if it is still in history.
    #[ts(type = "number | null")]
    pub exchange_id: Option<i64>,
    pub scheme: Scheme,
    pub method: String,
    pub host: String,
    /// The exchange's port, while the exchange is still in history.
    pub port: Option<u16>,
    pub path: String,
    pub status: Option<u16>,
    /// The tester's own title; defaults to the method and path when unset.
    pub title: String,
    /// The tester's free-text note.
    pub note: String,
    pub state: OrganizerState,
    #[ts(type = "number")]
    pub created_at: i64,
}

/// The out-of-band (Collaborator) client's settings, without the secret
/// (work package C4, ADR-0038).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub struct OobSettingsView {
    pub enabled: bool,
    /// The callback server's poll address, such as `http://127.0.0.1:8899`.
    pub poll_url: String,
    /// The DNS name payloads are made under, such as `oob.example.net`.
    pub payload_domain: String,
    /// A poll secret is kept in the OS keyring.
    pub secret_set: bool,
    /// Why the keyring could not be read, such as it being locked.
    pub secret_problem: Option<String>,
}

/// New out-of-band settings.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct OobSettingsInput {
    pub enabled: bool,
    pub poll_url: String,
    pub payload_domain: String,
    /// A new poll secret; absent keeps the one in the keyring, and an empty
    /// one forgets it.
    pub secret: Option<String>,
}

impl std::fmt::Debug for OobSettingsInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OobSettingsInput")
            .field("enabled", &self.enabled)
            .field("poll_url", &self.poll_url)
            .field("payload_domain", &self.payload_domain)
            .field("secret", &self.secret.as_ref().map(|_| "<set>"))
            .finish()
    }
}

/// A payload host handed out, to plant where a target may look it up.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub struct OobPayloadView {
    #[ts(type = "number")]
    pub id: i64,
    pub token: String,
    /// `<token>.<payload domain>`.
    pub host: String,
    #[ts(type = "number")]
    pub created_at: i64,
    pub note: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub enum OobProtocol {
    Dns,
    Http,
    Https,
}

/// A callback the server saw.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub struct OobInteractionView {
    #[ts(type = "number")]
    pub id: i64,
    pub protocol: OobProtocol,
    /// When the server saw it, Unix milliseconds.
    #[ts(type = "number")]
    pub at: i64,
    /// The address it came from.
    pub source: String,
    pub token: Option<String>,
    /// The name looked up (DNS) or the request head (HTTP, HTTPS).
    pub detail: String,
    /// The payload of this project it carried, if any.
    pub payload: Option<OobPayloadView>,
}

/// What one poll pulled.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub struct OobPollReport {
    /// Callbacks new to this project, newest first.
    pub added: Vec<OobInteractionView>,
    /// Callbacks that carried no payload of this project: counted, not kept.
    pub ignored: u32,
    /// Things the operator must know, such as callbacks the server dropped.
    pub warnings: Vec<String>,
}
